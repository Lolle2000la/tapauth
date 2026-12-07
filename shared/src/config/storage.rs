//! The on-disk posture of a secret: where the state directory is, and how a file in
//! it is written and read.
//!
//! The four file and directory primitives below are re-exported from the parent module
//! at their original visibility. Everything else here is reachable only through
//! [`super::ClientConfigManager`]: the 0700 directory and 0600 file modes, the
//! `tapauthd:tapauthd` chown, and the owner and mode a read accepts. What a config *is*
//! lives in `super`.

use super::{ConfigError, CONFIG_DIR};
use nix::unistd::{geteuid, User};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Get active state/config directory (allows override via TAPAUTH_STATE_DIR in development/testing)
pub fn get_config_dir() -> PathBuf {
    #[cfg(any(feature = "dev-state-override", test))]
    if let Ok(dir) = std::env::var("TAPAUTH_STATE_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(CONFIG_DIR)
}

/// Resolve the system user "tapauthd" to its UID (cached best-effort).
fn tapauthd_uid() -> Option<u32> {
    // If NSS lookup fails or user does not exist yet (during install), we return None
    // and default to accepting only root-owned files. Callers must handle None.
    User::from_name("tapauthd")
        .ok()
        .flatten()
        .map(|u| u.uid.as_raw())
}

/// Whether the effective UID is the tapauthd user.
fn is_euid_tapauthd() -> bool {
    match tapauthd_uid() {
        Some(uid) => geteuid().as_raw() == uid,
        None => false,
    }
}

/// Whether the effective UID is privileged for writes (tapauthd, root, or custom TAPAUTH_STATE_DIR)
fn is_euid_privileged_for_writes() -> bool {
    #[cfg(any(feature = "dev-state-override", test))]
    if std::env::var("TAPAUTH_STATE_DIR").is_ok() {
        return true;
    }
    is_euid_tapauthd() || nix::unistd::geteuid().as_raw() == 0
}

/// Chown a path to tapauthd:tapauthd when running as root
/// If tapauthd user doesn't exist (e.g., during development), skip chown silently
fn chown_to_tapauthd(path: &Path) -> Result<(), ConfigError> {
    #[cfg(any(feature = "dev-state-override", test))]
    if std::env::var("TAPAUTH_STATE_DIR").is_ok() {
        return Ok(());
    }
    // Only attempt when running as root
    if nix::unistd::geteuid().as_raw() != 0 {
        return Ok(());
    }
    let user = match User::from_name("tapauthd").ok().flatten() {
        Some(u) => u,
        None => {
            // tapauthd user doesn't exist (development mode or pre-install) - skip chown
            tracing::debug!("tapauthd user not found, skipping chown (development mode)");
            return Ok(());
        }
    };
    let uid = user.uid.as_raw();
    let gid = user.gid.as_raw();
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
    let rc = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

/// Ensure configuration directory exists with strict permissions (700)
pub fn ensure_secure_directory(path: &Path) -> Result<(), ConfigError> {
    // Only tapauthd or root may create/modify; if root, we will chown to tapauthd
    if !is_euid_privileged_for_writes() {
        return Err(ConfigError::InsufficientPermissions);
    }

    if !path.exists() {
        fs::create_dir_all(path)?;
    }

    // Set permissions to 700 (rwx for owner only)
    let metadata = fs::metadata(path)?;
    let mut permissions = metadata.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions)?;

    // Ensure ownership is tapauthd:tapauthd when invoked as root
    if !is_euid_tapauthd() {
        chown_to_tapauthd(path)?;
    }

    Ok(())
}

/// Atomically write `data` to `path` with `mode` set at file creation time,
/// optional `tapauthd:tapauthd` ownership before rename, `fsync` of the temp
/// file, atomic `rename`, and best-effort parent directory `fsync`.
pub fn write_atomic(
    path: &Path,
    data: &[u8],
    mode: u32,
    chown_tapauthd: bool,
) -> Result<(), ConfigError> {
    write_atomic_with_hook(path, data, mode, chown_tapauthd, || Ok(()))
}

/// Filename for the pre-truncate backup snapshot of `config.toml` stored in the `0700` state dir.
pub const CONFIG_BACKUP_FILENAME: &str = "config.toml.bak";

/// Path to the backup snapshot of `config.toml` inside the `0700` state directory.
pub(super) fn config_backup_path() -> PathBuf {
    get_config_dir().join(CONFIG_BACKUP_FILENAME)
}

/// Write a non-secret configuration file (`0644`, `tapauthd:tapauthd` when invoked
/// as root).
///
/// Prefers an atomic temp-file + `rename` via [`write_atomic`]. When creating the
/// sibling temp file fails with `PermissionDenied` on an existing file (for example
/// on packaged `/etc/tapauth/config.toml`, where `/etc/tapauth` is `0755 root:root`
/// and `config.toml` is `0644 tapauthd:tapauthd`), the fallback is a **non-atomic**
/// in-place `write + truncate + fsync`. Before truncating, it snapshots the
/// previous non-empty contents to [`CONFIG_BACKUP_FILENAME`] inside the `0700`
/// state directory so [`super::TapAuthConfig::load_from_path`] can recover if the
/// process is killed mid-write.
pub fn write_config_file(path: &Path, data: &[u8]) -> Result<(), ConfigError> {
    let backup = (path == Path::new(super::DEFAULT_CONFIG_PATH)).then(config_backup_path);
    write_config_file_with_backup(path, data, backup.as_deref())
}

pub(super) fn write_config_file_with_backup(
    path: &Path,
    data: &[u8],
    backup_path: Option<&Path>,
) -> Result<(), ConfigError> {
    match write_atomic(path, data, 0o644, true) {
        Ok(()) => Ok(()),
        Err(ConfigError::Io(ref err))
            if err.kind() == std::io::ErrorKind::PermissionDenied && path.exists() =>
        {
            tracing::debug!(
                "write_config_file: parent dir is not writable for {:?}; snapshotting backup and falling back to in-place write",
                path
            );
            if let Some(backup) = backup_path {
                let prev = fs::read(path)?;
                if !prev.is_empty() {
                    write_atomic(backup, &prev, 0o600, true).map_err(|backup_err| {
                        tracing::error!(
                            "Aborting in-place write to {:?}: failed to write backup {:?}: {}",
                            path,
                            backup,
                            backup_err
                        );
                        backup_err
                    })?;
                }
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)?;
            file.write_all(data)?;
            file.sync_all()?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn write_atomic_with_hook<F>(
    path: &Path,
    data: &[u8],
    mode: u32,
    chown_tapauthd: bool,
    pre_rename_hook: F,
) -> Result<(), ConfigError>
where
    F: FnOnce() -> Result<(), ConfigError>,
{
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");

    const MAX_TEMP_ATTEMPTS: usize = 8;
    let (mut file, tmp_path) = {
        let mut opened = None;
        for attempt in 0..MAX_TEMP_ATTEMPTS {
            let mut rand_bytes = [0u8; 8];
            getrandom::fill(&mut rand_bytes)
                .map_err(|e| ConfigError::Io(std::io::Error::other(e.to_string())))?;
            let candidate = parent.join(format!(".{file_name}.tmp.{}", hex::encode(rand_bytes)));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&candidate)
            {
                Ok(f) => {
                    opened = Some((f, candidate));
                    break;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        && attempt + 1 < MAX_TEMP_ATTEMPTS =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        opened.ok_or_else(|| {
            ConfigError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary file",
            ))
        })?
    };

    let write_res = (|| -> Result<(), ConfigError> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        // Explicitly apply mode in case process umask masked bits on creation.
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;

        if chown_tapauthd && !is_euid_tapauthd() {
            chown_to_tapauthd(&tmp_path)?;
        }

        pre_rename_hook()?;

        fs::rename(&tmp_path, path)?;

        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Write data to a file with strict owner-only permissions (600) atomically.
pub fn write_secure_file(path: &Path, data: &[u8]) -> Result<(), ConfigError> {
    // Only tapauthd or root may write; if root, we will chown to tapauthd
    if !is_euid_privileged_for_writes() {
        tracing::error!("write_secure_file: insufficient permissions");
        return Err(ConfigError::InsufficientPermissions);
    }

    tracing::debug!(
        "write_secure_file: writing {} bytes atomically to {:?}",
        data.len(),
        path
    );
    write_atomic(path, data, 0o600, true)?;
    tracing::debug!("write_secure_file: atomic write complete");

    Ok(())
}

/// Read data from a secure file
pub fn read_secure_file(path: &Path) -> Result<Vec<u8>, ConfigError> {
    // Verify file permissions
    let metadata = fs::metadata(path)?;
    let permissions = metadata.permissions();

    // Check ownership: accept root:root, tapauthd:tapauthd, or current user when TAPAUTH_STATE_DIR is active
    let owner_uid = metadata.uid();
    let current_euid = nix::unistd::geteuid().as_raw();
    let tap_uid = tapauthd_uid();
    #[cfg(any(feature = "dev-state-override", test))]
    let is_dev_dir = std::env::var("TAPAUTH_STATE_DIR").is_ok();
    #[cfg(not(any(feature = "dev-state-override", test)))]
    let is_dev_dir = false;

    let owner_ok = owner_uid == 0
        || tap_uid.map(|u| owner_uid == u).unwrap_or(false)
        || (is_dev_dir && owner_uid == current_euid);
    if !owner_ok {
        return Err(ConfigError::InsufficientPermissions);
    }

    // Check group/other permissions
    let mode = permissions.mode() & 0o777;

    // For simplicity and safety, enforce 0600 or 0400 for all files (keys and config)
    if mode != 0o600 && mode != 0o400 {
        return Err(ConfigError::InsufficientPermissions);
    }

    Ok(fs::read(path)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_atomic_write_preserves_prior_file_and_final_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "tapauth-storage-atomic-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("csk.key");

        write_atomic(&target, b"initial-secret", 0o600, false).unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Inject a failure after writing+fsyncing the temp file and before fs::rename.
        let err = write_atomic_with_hook(&target, b"partial-overwrite", 0o600, false, || {
            Err(ConfigError::Io(std::io::Error::other(
                "simulated crash before rename",
            )))
        });
        assert!(err.is_err());

        // Original bytes and mode must survive intact, and the temp file must be cleaned up.
        assert_eq!(fs::read(&target).unwrap(), b"initial-secret");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed atomic write must clean up its temp file"
        );

        write_atomic(&target, b"rotated-secret", 0o600, false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"rotated-secret");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_place_fallback_aborts_without_truncating_when_backup_fails() {
        struct RestoreDir(PathBuf);
        impl Drop for RestoreDir {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let dir =
            std::env::temp_dir().join(format!("tapauth-cfg02-backup-abort-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _guard = RestoreDir(dir.clone());

        let target = dir.join("config.toml");
        let original = b"udp_port = 36692\nuse_tpm = true\n";
        fs::write(&target, original).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        // Simulate root-owned 0755 /etc/tapauth so write_atomic hits PermissionDenied.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        // Point backup into a non-existent directory so write_atomic(backup) fails.
        let bad_backup = dir.join("missing-subdir/config.toml.bak");
        let err = write_config_file_with_backup(&target, b"udp_port = 40000\n", Some(&bad_backup));
        assert!(err.is_err(), "failed backup must abort in-place write");
        assert_eq!(
            fs::read(&target).unwrap(),
            original,
            "target must not be truncated or modified when backup fails"
        );
    }
}
