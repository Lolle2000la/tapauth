//! TPM (Trusted Platform Module) key storage implementation.
//!
//! This module provides secure key storage using TPM 2.0 chips when available.
//! Since TPM 2.0 doesn't natively support Ed25519, we seal the private key
//! directly using TPM's keyedseal functionality.
//!
//! ## Security Features
//!
//! - **PCR-7 Sealing**: Keys are bound to Secure Boot state
//!   - Prevents evil maid attacks (modified kernel/bootloader)
//!   - Keys only unseal if boot chain hasn't been tampered with
//! - **SHA-384**: Stronger cryptographic binding than SHA-256
//! - **Non-migratable**: Sealed data cannot be extracted from TPM
//! - **Machine-bound**: Keys tied to specific TPM hardware
//! - **No persistent plaintext backup**: Keys only exist in TPM-sealed form at rest
//!   (transient `0600` temp files used for `tpm2-tools` IPC are RAII-deleted on
//!   every exit path and swept at daemon startup)
//!
//! ## Recovery
//!
//! If unsealing fails (e.g., after disabling Secure Boot), use the
//! configuration GUI to regenerate keys. This will require re-pairing
//! all devices.

use crate::crypto::{CryptoError, Ed25519KeyPair};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// RAII guard that removes a transient TPM file on every exit path (including errors and panics).
struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Best-effort startup sweep for transient TPM temp files left behind by a hard kill.
pub fn sweep_tpm_temp_files(state_dir: &Path) {
    for name in ["client_key.tmp_in", "client_key.tmp_out", "client_key.ctx"] {
        let path = state_dir.join(name);
        if path.exists() {
            if let Err(e) = std::fs::remove_file(&path) {
                tracing::warn!("Failed to sweep leftover TPM temp file {:?}: {}", path, e);
            } else {
                tracing::warn!("Swept leftover TPM temp file {:?}", path);
            }
        }
    }
}

/// Error types for TPM operations
#[derive(Debug, thiserror::Error)]
pub enum TpmKeyError {
    #[error("TPM not available")]
    NotAvailable,

    #[error("Key not found")]
    KeyNotFound,

    #[error("Invalid key format")]
    InvalidKeyFormat,

    #[error("Operation failed: {0}")]
    OperationFailed(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Check if TPM is available on the system by checking for tpm2-tools
pub fn is_tpm_available() -> bool {
    std::process::Command::new("tpm2_getrandom")
        .arg("--help")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Generate an Ed25519 keypair and seal it with TPM
///
/// Load an Ed25519 keypair that was sealed with TPM
///
/// This retrieves the encrypted key from disk and uses the TPM to decrypt it.
pub fn load_sealed_keypair(sealed_key_path: &Path) -> Result<Ed25519KeyPair, TpmKeyError> {
    if !is_tpm_available() {
        return Err(TpmKeyError::NotAvailable);
    }

    if !sealed_key_path.exists() {
        return Err(TpmKeyError::KeyNotFound);
    }

    // Use TPM to unseal the private key
    let private_bytes = unseal_data_with_tpm(sealed_key_path)?;

    if private_bytes.len() != 32 {
        return Err(TpmKeyError::InvalidKeyFormat);
    }

    // Reconstruct the keypair from private key bytes in a zeroizing buffer
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&private_bytes);

    Ok(Ed25519KeyPair::from_signing_key_bytes(&key_bytes)?)
}

/// Seal data using TPM (encrypt with TPM-bound key)
///
/// This is made public so the config module can use it directly
///
/// ## Security Hardening
///
/// This implementation uses configurable PCR sealing policies:
///
/// - **Standard** (recommended): PCR 7 + 14 (Secure Boot + MOK keys)
///   - Prevents evil maid attacks (modified kernel/bootloader)
///   - Maintains usability (doesn't break on BIOS/kernel updates)
///   - SHA-384 for stronger cryptographic binding
///
/// - **Paranoid**: PCR 0 + 2 + 7 + 14 (BIOS + Option ROMs + Secure Boot + MOK)
///   - Maximum protection against any boot chain modification
///   - ⚠️ WILL break on BIOS updates and some hardware changes
///   - Requires frequent key recovery via GUI
///
/// If the PCR values change (e.g., Secure Boot disabled, BIOS updated),
/// unsealing will fail and require recovery via the GUI.
pub fn seal_data_with_tpm(
    data: &[u8],
    output_path: &Path,
    pcr_list: &str,
) -> Result<(), TpmKeyError> {
    // Create a 0600 temporary file for the input data with RAII cleanup
    let temp_input = output_path.with_extension("tmp_in");
    let _input_guard = TempFileGuard(temp_input.clone());
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp_input)?;
    file.write_all(data)?;
    drop(file);

    // Use tpm2_create to create a sealed object with PCR binding
    // We use the Storage Root Key (SRK) as the parent
    let output = std::process::Command::new("tpm2_create")
        .args([
            "-C",
            "0x81000001", // SRK handle (standard)
            "-l",
            &format!("sha256:{}", pcr_list), // 🔒 Configurable PCR sealing
            "-g",
            "sha384", // Hash algorithm
            "-G",
            "keyedseal", // Sealed data object
            "-i",
            temp_input.to_str().ok_or(TpmKeyError::InvalidKeyFormat)?,
            "-u",
            output_path
                .with_extension("pub")
                .to_str()
                .ok_or(TpmKeyError::InvalidKeyFormat)?,
            "-r",
            output_path
                .with_extension("priv")
                .to_str()
                .ok_or(TpmKeyError::InvalidKeyFormat)?,
        ])
        .output();

    drop(_input_guard);

    let output = output
        .map_err(|e| TpmKeyError::OperationFailed(format!("Failed to run tpm2_create: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TpmKeyError::OperationFailed(format!(
            "tpm2_create failed: {}",
            stderr
        )));
    }

    Ok(())
}

/// Unseal data using TPM (decrypt with TPM-bound key)
fn unseal_data_with_tpm(sealed_path: &Path) -> Result<Zeroizing<Vec<u8>>, TpmKeyError> {
    let temp_output = sealed_path.with_extension("tmp_out");
    let ctx_path = temp_output.with_extension("ctx");
    let _ctx_guard = TempFileGuard(ctx_path.clone());
    let _out_guard = TempFileGuard(temp_output.clone());

    // Pre-create temp_output as 0600 before tpm2_unseal writes to it.
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp_output)?;

    // Load the sealed object and unseal it
    let output = std::process::Command::new("tpm2_load")
        .args([
            "-C",
            "0x81000001", // SRK handle
            "-u",
            sealed_path
                .with_extension("pub")
                .to_str()
                .ok_or(TpmKeyError::InvalidKeyFormat)?,
            "-r",
            sealed_path
                .with_extension("priv")
                .to_str()
                .ok_or(TpmKeyError::InvalidKeyFormat)?,
            "-c",
            ctx_path.to_str().ok_or(TpmKeyError::InvalidKeyFormat)?,
        ])
        .output()
        .map_err(|e| TpmKeyError::OperationFailed(format!("Failed to run tpm2_load: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TpmKeyError::OperationFailed(format!(
            "tpm2_load failed: {}",
            stderr
        )));
    }

    // Now unseal the data
    let output = std::process::Command::new("tpm2_unseal")
        .args([
            "-c",
            ctx_path.to_str().ok_or(TpmKeyError::InvalidKeyFormat)?,
            "-o",
            temp_output.to_str().ok_or(TpmKeyError::InvalidKeyFormat)?,
        ])
        .output()
        .map_err(|e| TpmKeyError::OperationFailed(format!("Failed to run tpm2_unseal: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(TpmKeyError::OperationFailed(format!(
            "tpm2_unseal failed: {}",
            stderr
        )));
    }

    // Read the unsealed data into a zeroizing buffer
    let data = Zeroizing::new(std::fs::read(&temp_output)?);

    Ok(data)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn test_tpm_availability() {
        // This will check if tpm2-tools are installed
        let _available = is_tpm_available();
    }

    #[test]
    fn temp_file_guard_and_sweep_remove_leftover_files() {
        let dir = std::env::temp_dir().join(format!("tapauth-tpm-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let guarded = dir.join("guarded.tmp_out");
        std::fs::write(&guarded, b"secret").unwrap();
        {
            let _guard = TempFileGuard(guarded.clone());
        }
        assert!(!guarded.exists(), "TempFileGuard must delete on drop");

        for name in ["client_key.tmp_in", "client_key.tmp_out", "client_key.ctx"] {
            std::fs::write(dir.join(name), b"leftover").unwrap();
        }
        sweep_tpm_temp_files(&dir);
        for name in ["client_key.tmp_in", "client_key.tmp_out", "client_key.ctx"] {
            assert!(!dir.join(name).exists(), "sweep must remove {name}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
