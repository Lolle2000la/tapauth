//! TOML configuration file handling for TapAuth.
//!
//! Reads system-wide configuration from `/etc/tapauth/config.toml` with sensible defaults.
//! This file contains settings that affect runtime behavior but are not considered
//! persistent state (which is stored in `/var/lib/tapauth`).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
#[cfg(test)]
use std::time::Duration;

/// Default configuration path
pub const DEFAULT_CONFIG_PATH: &str = "/etc/tapauth/config.toml";

/// Default PAM authentication session timeout in seconds
pub const DEFAULT_PAM_TIMEOUT_SECS: u64 = 120;

/// The longest PAM authentication deadline a deployment may configure, in seconds.
///
/// A configured deadline is a hard ceiling on how long one authentication attempt
/// lives, and the phone holds one claim per in-flight challenge for a fixed age
/// (`IN_FLIGHT_MAX_AGE_MS`, `server-android/.../ble/BleAuthRequestGate.kt`): once a
/// claim is pruned there, the Client's next retransmission of that challenge is
/// answered as a replay and the GATT link is torn down, so an attempt permitted to
/// outlast the prune would be disconnected in the middle of its prompt. Ten minutes
/// is also the point past which a PAM deadline stops bounding a login and becomes a
/// hang. The relationship is asserted from the phone's side
/// (`SharedProtocolLiteralsTest`, server-android), which reads this constant out of
/// this file, so neither side can move alone.
pub const MAX_PAM_TIMEOUT_SECS: u64 = 600;

/// [`MAX_PAM_TIMEOUT_SECS`] applied to one configured PAM deadline as it is parsed.
///
/// Every crate that reads `/etc/tapauth/config.toml` applies it at its own
/// `Deserialize`, so the daemon's [`TapAuthConfig`] and the PAM module's `PamConfig`
/// cannot disagree about the ceiling.
///
/// The value is clamped to [`MAX_PAM_TIMEOUT_SECS`] with a warning rather than rejected:
/// a TOML error sends the whole file back to its defaults ([`TapAuthConfig::load_from_path`]),
/// so rejecting it would also silently reset `udp_port`, the transport toggles and the TPM
/// settings over a timeout an operator can simply lower.
pub fn bounded_pam_timeout<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let configured = u64::deserialize(deserializer)?;
    if configured <= MAX_PAM_TIMEOUT_SECS {
        return Ok(configured);
    }
    tracing::warn!(
        "A PAM timeout of {}s exceeds the {}s maximum: the phone prunes an in-flight \
         authentication challenge after that age, so a longer attempt would have its \
         retransmissions refused as replays. Using {}s.",
        configured,
        MAX_PAM_TIMEOUT_SECS,
        MAX_PAM_TIMEOUT_SECS
    );
    Ok(MAX_PAM_TIMEOUT_SECS)
}

/// Default PAM authentication timeout for GUI contexts whose conversation the
/// module cannot drive (the sequential path — a host the rule table in
/// `client-pam/src/policy/table.rs` does not classify as threaded), in seconds.
/// Mirrors the default in the PAM module's `PamConfig` (client-pam).
pub const DEFAULT_PAM_GUI_TIMEOUT_SECS: u64 = 30;

/// The PAM service names the module always refuses to take part in: `sshd` is
/// OpenSSH's compiled-in `PAMServiceName` default, `sshd-session` the name its
/// per-connection session binary uses on current releases. This list is the one
/// canonical definition (the PAM module's `RemoteRefuse` and its config parser both read it);
/// a deployment that renames `PAMServiceName` adds the new name to
/// `pam_refused_services`, which can only add, never remove.
pub const DEFAULT_PAM_REFUSED_SERVICES: &[&str] = &["sshd", "sshd-session"];

/// Default UDP port for authentication
const DEFAULT_UDP_PORT: u16 = 36692;

/// Transports are enabled by default
const DEFAULT_TRANSPORT_ENABLED: bool = true;

/// TPM PCR sealing policy - determines which Platform Configuration Registers
/// are used to seal the authentication keys.
///
/// PCRs measure system state at boot time. Sealing to PCRs means keys can only
/// be unsealed if the measured values match, providing protection against
/// boot chain tampering.
#[cfg(feature = "tpm")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TpmPcrPolicy {
    /// Standard security - binds to boot integrity only
    ///
    /// PCRs: 7 (Secure Boot state), 14 (MOK keys)
    ///
    /// **Reliability**: High - won't break on kernel or BIOS updates
    /// **Security**: Good - prevents evil maid attacks (modified bootloader)
    ///
    /// This is the recommended setting for most users.
    #[default]
    Standard,

    /// Maximum security - binds to full boot chain
    ///
    /// PCRs: 0 (BIOS), 2 (Option ROMs), 7 (Secure Boot), 14 (MOK)
    ///
    /// **Reliability**: Low - WILL break on BIOS updates, may break on hardware changes
    /// **Security**: Maximum - detects any boot chain modifications
    ///
    /// ⚠️ WARNING: This will require key recovery via GUI after:
    /// - BIOS/UEFI firmware updates
    /// - Secure Boot key changes
    /// - Some hardware changes
    ///
    /// Only use this if you understand the trade-offs and are prepared
    /// to regenerate keys (and re-pair devices) frequently.
    Paranoid,
}

#[cfg(feature = "tpm")]
impl TpmPcrPolicy {
    /// Get the PCR list for tpm2-tools commands
    ///
    /// Returns a comma-separated list like "7,14" or "0,2,7,14"
    pub fn pcr_list(&self) -> &'static str {
        match self {
            TpmPcrPolicy::Standard => "7,14",
            TpmPcrPolicy::Paranoid => "0,2,7,14",
        }
    }

    /// Get a human-readable description of what this policy protects against
    pub fn description(&self) -> &'static str {
        match self {
            TpmPcrPolicy::Standard => "Protects against modified bootloader/kernel (evil maid attacks). Won't break on updates.",
            TpmPcrPolicy::Paranoid => "Maximum protection - detects any boot chain changes. WILL break on BIOS updates.",
        }
    }
}

/// System-wide TapAuth configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TapAuthConfig {
    /// Authentication session timeout in seconds.
    /// Default: 120 seconds
    ///
    /// How long the PAM module waits for the daemon to complete an authentication
    /// attempt (including phone discovery, BLE/UDP exchange, and user interaction).
    /// After this deadline, the PAM module falls through to the next authentication
    /// method (typically password).
    ///
    /// Must be at least as long as the transport-level timeout so the daemon has
    /// time to complete BLE/UDP discovery and receive the phone's response.
    /// At most [`MAX_PAM_TIMEOUT_SECS`]; a longer value is clamped with a warning at parse time.
    #[serde(deserialize_with = "bounded_pam_timeout")]
    pub pam_operation_timeout_secs: u64,

    /// Authentication timeout for graphical PAM contexts whose conversation the
    /// module cannot drive (the sequential path: a host the rule table in
    /// `client-pam/src/policy/table.rs` does not classify as threaded).
    /// Default: 30 seconds
    ///
    /// In those contexts the TapAuth wait is capped at this duration before
    /// falling through to password entry. The PAM module additionally clamps this
    /// to `pam_operation_timeout_secs`, and only for a sequential host **without**
    /// a terminal; hosts whose conversation can be driven from a worker thread are
    /// bounded by `pam_operation_timeout_secs` instead.
    ///
    /// This field must exist here (not only in the PAM module's own parser)
    /// because the daemon rewrites the whole config file on SaveConfig; a
    /// missing field would silently delete the user's setting.
    /// At most [`MAX_PAM_TIMEOUT_SECS`], like the operation timeout.
    #[serde(deserialize_with = "bounded_pam_timeout")]
    pub pam_gui_timeout_secs: u64,

    /// Additional PAM service names the module must refuse to take part in.
    ///
    /// The built-ins ([`DEFAULT_PAM_REFUSED_SERVICES`]) are always refused; entries
    /// here are *added* to them and cannot remove one. A deployment that renames
    /// OpenSSH's `PAMServiceName` declares the rename here; without it that stack is
    /// treated as local and the phone is rung for a remote login.
    ///
    /// This field must exist here (not only in the PAM module's own parser)
    /// because the daemon rewrites the whole config file on SaveConfig; a
    /// missing field would silently delete the user's setting.
    pub pam_refused_services: Vec<String>,

    /// UDP port for authentication (default: 36692)
    pub udp_port: u16,

    /// Whether the Local Network (UDP multicast) transport may be
    /// used for authentication attempts (default: true).
    ///
    /// When disabled, the daemon will not multicast authentication requests
    /// over UDP and will not open the firewall port for them.
    pub enable_network: bool,

    /// Whether the Bluetooth Low Energy (BLE) transport may be used for
    /// authentication attempts (default: true).
    ///
    /// Only effective when the daemon is compiled with the `ble` feature.
    /// When disabled, the daemon will not advertise over BLE during
    /// authentication.
    pub enable_ble: bool,

    /// Whether to use TPM for key storage
    /// Requires TPM 2.0 hardware and tpm2-tools installed
    #[cfg(feature = "tpm")]
    pub use_tpm: bool,

    /// TPM PCR sealing policy - determines boot integrity checks
    ///
    /// - `standard`: Seals to PCR 7+14 (Secure Boot + MOK) - recommended
    /// - `paranoid`: Seals to PCR 0+2+7+14 (BIOS + Option ROMs + Secure Boot + MOK)
    ///
    /// Standard mode provides good security without breaking on updates.
    /// Paranoid mode provides maximum security but WILL break on BIOS updates.
    #[cfg(feature = "tpm")]
    pub tpm_pcr_policy: TpmPcrPolicy,
}

impl Default for TapAuthConfig {
    fn default() -> Self {
        Self {
            pam_operation_timeout_secs: DEFAULT_PAM_TIMEOUT_SECS,
            pam_gui_timeout_secs: DEFAULT_PAM_GUI_TIMEOUT_SECS,
            pam_refused_services: DEFAULT_PAM_REFUSED_SERVICES
                .iter()
                .map(|name| (*name).to_owned())
                .collect(),
            udp_port: DEFAULT_UDP_PORT,
            enable_network: DEFAULT_TRANSPORT_ENABLED,
            enable_ble: DEFAULT_TRANSPORT_ENABLED,
            #[cfg(feature = "tpm")]
            use_tpm: false,
            #[cfg(feature = "tpm")]
            tpm_pcr_policy: TpmPcrPolicy::default(),
        }
    }
}

impl TapAuthConfig {
    /// Load configuration, from `TAPAUTH_STATE_DIR/config.toml` (dev builds only) or
    /// [`DEFAULT_CONFIG_PATH`].
    pub fn load() -> Self {
        #[cfg(any(feature = "dev-state-override", test))]
        if let Ok(state_dir) = std::env::var("TAPAUTH_STATE_DIR") {
            let config_path = std::path::Path::new(&state_dir).join("config.toml");
            if config_path.exists() {
                return Self::load_from_path(config_path);
            }
        }
        Self::load_from_path(DEFAULT_CONFIG_PATH)
    }

    /// Strict loader that surfaces read/parse errors instead of silently falling back to defaults.
    ///
    /// Returns `Ok(Self::default())` only when the config file does not exist (`NotFound`).
    /// Security-sensitive callers (such as `use_tpm` checks in `load_keypair`/`save_keypair`) must
    /// use this rather than [`Self::load`] so a typo cannot silently downgrade TPM mode.
    pub fn try_load() -> Result<Self, super::ConfigError> {
        #[cfg(any(feature = "dev-state-override", test))]
        if let Ok(state_dir) = std::env::var("TAPAUTH_STATE_DIR") {
            let config_path = std::path::Path::new(&state_dir).join("config.toml");
            if config_path.exists() {
                return Self::try_load_from_path(config_path);
            }
        }
        Self::try_load_from_path(DEFAULT_CONFIG_PATH)
    }

    pub fn try_load_from_path<P: AsRef<Path>>(path: P) -> Result<Self, super::ConfigError> {
        let path = path.as_ref();
        let backup = if path == Path::new(DEFAULT_CONFIG_PATH) {
            Some(super::storage::config_backup_path())
        } else {
            None
        };
        Self::try_load_from_path_with_backup(path, backup.as_deref())
    }

    pub(crate) fn try_load_from_path_with_backup(
        path: &Path,
        backup_path: Option<&Path>,
    ) -> Result<Self, super::ConfigError> {
        let contents = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!("Config file {:?} not found; using defaults.", path);
                return Ok(Self::default());
            }
            Err(e) => {
                tracing::error!("Failed to read config from {:?}: {}", path, e);
                return Err(super::ConfigError::Io(e));
            }
        };

        if contents.trim().is_empty() {
            if let Some(backup) = backup_path {
                if let Ok(backup_text) = fs::read_to_string(backup) {
                    if !backup_text.trim().is_empty() {
                        if let Ok(config) = toml::from_str::<TapAuthConfig>(&backup_text) {
                            tracing::warn!(
                                "Config file {:?} is empty; recovered from backup snapshot {:?}",
                                path,
                                backup
                            );
                            return Ok(config);
                        }
                    }
                }
            }
            tracing::debug!(
                "Config file {:?} is empty with no backup (fresh install); using defaults.",
                path
            );
            return Ok(Self::default());
        } else {
            match toml::from_str::<TapAuthConfig>(&contents) {
                Ok(config) => {
                    #[cfg(feature = "tpm")]
                    tracing::info!(
                        "Loaded config from {:?}: pam_timeout={}s, udp_port={}, enable_network={}, enable_ble={}, use_tpm={}, tpm_pcr_policy={:?}",
                        path,
                        config.pam_operation_timeout_secs,
                        config.udp_port,
                        config.enable_network,
                        config.enable_ble,
                        config.use_tpm,
                        config.tpm_pcr_policy
                    );
                    #[cfg(not(feature = "tpm"))]
                    tracing::info!(
                        "Loaded config from {:?}: pam_timeout={}s, udp_port={}, enable_network={}, enable_ble={}",
                        path,
                        config.pam_operation_timeout_secs,
                        config.udp_port,
                        config.enable_network,
                        config.enable_ble,
                    );
                    return Ok(config);
                }
                Err(e) => {
                    tracing::error!("Failed to parse config from {:?}: {}.", path, e);
                }
            }
        }

        if let Some(backup) = backup_path {
            if let Ok(backup_text) = fs::read_to_string(backup) {
                if !backup_text.trim().is_empty() {
                    if let Ok(config) = toml::from_str::<TapAuthConfig>(&backup_text) {
                        tracing::warn!(
                            "Recovered config for {:?} from backup snapshot {:?}",
                            path,
                            backup
                        );
                        return Ok(config);
                    }
                }
            }
        }

        Err(super::ConfigError::InvalidConfig)
    }

    fn active_save_path() -> std::path::PathBuf {
        #[cfg(any(feature = "dev-state-override", test))]
        if let Ok(state_dir) = std::env::var("TAPAUTH_STATE_DIR") {
            return std::path::Path::new(&state_dir).join("config.toml");
        }
        std::path::PathBuf::from(DEFAULT_CONFIG_PATH)
    }

    /// Save configuration, to `TAPAUTH_STATE_DIR/config.toml` (dev builds only) or
    /// [`DEFAULT_CONFIG_PATH`].
    pub fn save(&self) -> std::io::Result<()> {
        self.save_to_path(Self::active_save_path())
    }

    /// Load configuration from a specific path, recovering from the backup snapshot
    /// when the primary file is empty or corrupt, or using defaults if neither is valid.
    pub fn load_from_path<P: AsRef<Path>>(path: P) -> Self {
        let path = path.as_ref();
        let backup = if path == Path::new(DEFAULT_CONFIG_PATH) {
            Some(super::storage::config_backup_path())
        } else {
            None
        };
        Self::load_from_path_with_backup(path, backup.as_deref())
    }

    pub(crate) fn load_from_path_with_backup(path: &Path, backup_path: Option<&Path>) -> Self {
        match Self::try_load_from_path_with_backup(path, backup_path) {
            Ok(cfg) => cfg,
            Err(_) => {
                tracing::warn!("Using default configuration for {:?}", path);
                Self::default()
            }
        }
    }

    /// Save configuration to a file
    pub fn save_to_path<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let path = path.as_ref();

        // Ensure parent directory exists (avoid EACCES if parent is root-owned 0755).
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }

        let contents = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        crate::config::storage::write_config_file(path, contents.as_bytes()).map_err(
            |e| match e {
                crate::config::ConfigError::Io(io_err) => io_err,
                other => std::io::Error::new(std::io::ErrorKind::PermissionDenied, other),
            },
        )?;

        Ok(())
    }

    /// Update only GUI-editable network/transport fields in the active config
    /// file, refusing to overwrite an unparseable file and preserving unknown or
    /// feature-gated (e.g. TPM) keys.
    pub fn update_file(
        udp_port: u16,
        enable_ble: Option<bool>,
        enable_network: Option<bool>,
    ) -> std::io::Result<(bool, bool)> {
        let path = Self::active_save_path();
        Self::update_file_at_path(path, udp_port, enable_ble, enable_network)
    }

    /// Update only `udp_port`, `enable_ble`, and `enable_network` at `path`.
    ///
    /// Refuses with an error if an existing file fails to parse as TOML rather
    /// than overwriting user configuration with defaults, and preserves all
    /// unknown keys and feature-gated keys (`use_tpm`, `tpm_pcr_policy`, etc.).
    /// Comments are not preserved because `toml::Table` does not retain them.
    pub fn update_file_at_path<P: AsRef<Path>>(
        path: P,
        udp_port: u16,
        enable_ble: Option<bool>,
        enable_network: Option<bool>,
    ) -> std::io::Result<(bool, bool)> {
        let path = path.as_ref();
        let mut table: toml::Table = if path.exists() {
            let raw = fs::read_to_string(path)?;
            toml::from_str(&raw)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        } else {
            let default_str = toml::to_string_pretty(&Self::default())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            toml::from_str(&default_str)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        };

        table.insert(
            "udp_port".to_string(),
            toml::Value::Integer(i64::from(udp_port)),
        );
        if let Some(ble) = enable_ble {
            table.insert("enable_ble".to_string(), toml::Value::Boolean(ble));
        }
        if let Some(network) = enable_network {
            table.insert("enable_network".to_string(), toml::Value::Boolean(network));
        }

        let effective_ble = table
            .get("enable_ble")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let effective_network = table
            .get("enable_network")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        if let Some(parent) = path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        let contents = toml::to_string_pretty(&table)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        crate::config::storage::write_config_file(path, contents.as_bytes()).map_err(
            |e| match e {
                crate::config::ConfigError::Io(io_err) => io_err,
                other => std::io::Error::new(std::io::ErrorKind::PermissionDenied, other),
            },
        )?;
        Ok((effective_ble, effective_network))
    }

    /// Get the operation timeout as a Duration.
    #[cfg(test)]
    pub fn operation_timeout(&self) -> Duration {
        Duration::from_secs(self.pam_operation_timeout_secs)
    }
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
    fn test_default_config() {
        let config = TapAuthConfig::default();
        assert_eq!(config.pam_operation_timeout_secs, 120);
        assert_eq!(config.pam_gui_timeout_secs, 30);
        assert_eq!(
            config.pam_refused_services,
            vec!["sshd".to_string(), "sshd-session".to_string()]
        );
        assert_eq!(config.udp_port, 36692);
        assert!(config.enable_network);
        assert!(config.enable_ble);
        #[cfg(feature = "tpm")]
        {
            assert!(!config.use_tpm);
            assert_eq!(config.tpm_pcr_policy, TpmPcrPolicy::Standard);
        }
        assert_eq!(config.operation_timeout(), Duration::from_secs(120));
    }

    #[test]
    fn test_parse_valid_toml() {
        #[cfg(feature = "tpm")]
        let toml = r#"
            pam_operation_timeout_secs = 5
            pam_gui_timeout_secs = 15
            pam_refused_services = ["sshd", "sshd-renamed"]
            udp_port = 12345
            enable_network = false
            enable_ble = false
            use_tpm = true
            tpm_pcr_policy = "paranoid"
        "#;
        #[cfg(not(feature = "tpm"))]
        let toml = r#"
            pam_operation_timeout_secs = 5
            pam_gui_timeout_secs = 15
            pam_refused_services = ["sshd", "sshd-renamed"]
            udp_port = 12345
            enable_network = false
            enable_ble = false
        "#;

        let config: TapAuthConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.pam_operation_timeout_secs, 5);
        assert_eq!(config.pam_gui_timeout_secs, 15);
        assert_eq!(
            config.pam_refused_services,
            vec!["sshd".to_string(), "sshd-renamed".to_string()]
        );
        assert_eq!(config.udp_port, 12345);
        assert!(!config.enable_network);
        assert!(!config.enable_ble);
        #[cfg(feature = "tpm")]
        {
            assert!(config.use_tpm);
            assert_eq!(config.tpm_pcr_policy, TpmPcrPolicy::Paranoid);
        }
    }

    #[test]
    fn test_parse_partial_toml() {
        // Missing fields should use defaults
        #[cfg(feature = "tpm")]
        let toml = r#"
            use_tpm = true
        "#;
        #[cfg(not(feature = "tpm"))]
        let toml = r#"
            udp_port = 36692
        "#;
        let config: TapAuthConfig = toml::from_str(toml).unwrap();
        assert_eq!(config.pam_operation_timeout_secs, 120);
        assert_eq!(config.pam_gui_timeout_secs, 30);
        // A missing list is not "refuse nothing": the built-ins are the default.
        assert_eq!(
            config.pam_refused_services,
            vec!["sshd".to_string(), "sshd-session".to_string()]
        );
        assert_eq!(config.udp_port, 36692);
        assert!(config.enable_network);
        assert!(config.enable_ble);
        #[cfg(feature = "tpm")]
        {
            assert!(config.use_tpm);
            assert_eq!(config.tpm_pcr_policy, TpmPcrPolicy::Standard); // Should default
        }
    }

    #[test]
    fn test_roundtrip() {
        let config = TapAuthConfig {
            pam_operation_timeout_secs: 10,
            pam_gui_timeout_secs: 20,
            pam_refused_services: vec!["sshd".to_string(), "sshd-renamed".to_string()],
            udp_port: 54321,
            enable_network: false,
            enable_ble: true,
            #[cfg(feature = "tpm")]
            use_tpm: true,
            #[cfg(feature = "tpm")]
            tpm_pcr_policy: TpmPcrPolicy::Paranoid,
        };

        let toml_str = toml::to_string(&config).unwrap();
        let parsed: TapAuthConfig = toml::from_str(&toml_str).unwrap();

        assert_eq!(
            parsed.pam_operation_timeout_secs,
            config.pam_operation_timeout_secs
        );
        assert_eq!(parsed.pam_gui_timeout_secs, config.pam_gui_timeout_secs);
        assert_eq!(
            parsed.pam_refused_services, config.pam_refused_services,
            "the refused-service list must survive serialization"
        );
        assert_eq!(parsed.udp_port, config.udp_port);
        assert_eq!(parsed.enable_network, config.enable_network);
        assert_eq!(parsed.enable_ble, config.enable_ble);
        #[cfg(feature = "tpm")]
        {
            assert_eq!(parsed.use_tpm, config.use_tpm);
            assert_eq!(parsed.tpm_pcr_policy, config.tpm_pcr_policy);
        }
    }

    /// Regression test: the daemon rewrites the whole config file on
    /// SaveConfig (admin IPC / GUI Settings). A PAM setting that is absent
    /// from `TapAuthConfig` would be silently deleted by that rewrite, so
    /// `pam_gui_timeout_secs` must survive a load → save cycle.
    #[test]
    fn test_save_preserves_pam_gui_timeout() {
        let toml = r#"
            pam_operation_timeout_secs = 60
            pam_gui_timeout_secs = 45
            udp_port = 40000
        "#;
        let config: TapAuthConfig = toml::from_str(toml).unwrap();

        // Simulate the daemon's SaveConfig: mutate unrelated fields and
        // re-serialize the whole struct back to TOML.
        let mut saved = config;
        saved.udp_port = 36692;
        saved.enable_ble = false;
        let rewritten = toml::to_string_pretty(&saved).unwrap();

        let reloaded: TapAuthConfig = toml::from_str(&rewritten).unwrap();
        assert_eq!(reloaded.pam_gui_timeout_secs, 45);
        assert_eq!(reloaded.pam_operation_timeout_secs, 60);
        assert_eq!(reloaded.udp_port, 36692);
        assert!(!reloaded.enable_ble);
        assert!(rewritten.contains("pam_gui_timeout_secs = 45"));
    }

    /// Regression test for the same rewrite hazard as `pam_gui_timeout_secs`.
    ///
    /// The defect this catches: the daemon's SaveConfig round-trip dropping
    /// `pam_refused_services`, so a deployment that declared its renamed
    /// `PAMServiceName` lost the refusal on the first settings change and began
    /// ringing the phone for remote logins again.
    #[test]
    fn test_save_preserves_pam_refused_services() {
        let toml = r#"
            pam_operation_timeout_secs = 60
            pam_refused_services = ["sshd", "sshd-session", "sshd-renamed"]
            udp_port = 40000
        "#;
        let config: TapAuthConfig = toml::from_str(toml).unwrap();

        // Simulate the daemon's SaveConfig: mutate unrelated fields and
        // re-serialize the whole struct back to TOML.
        let mut saved = config;
        saved.udp_port = 36692;
        saved.enable_ble = false;
        let rewritten = toml::to_string_pretty(&saved).unwrap();

        let reloaded: TapAuthConfig = toml::from_str(&rewritten).unwrap();
        assert_eq!(
            reloaded.pam_refused_services,
            vec![
                "sshd".to_string(),
                "sshd-session".to_string(),
                "sshd-renamed".to_string()
            ],
            "SaveConfig must not delete the configured refused services"
        );
        assert!(rewritten.contains("sshd-renamed"));
    }

    /// The ceiling keeps its own value and refuses the next second.
    ///
    /// The defect this catches: a bound written as `configured < MAX` (or as a
    /// separate literal that has drifted from [`MAX_PAM_TIMEOUT_SECS`]), which
    /// rejects a deadline that is exactly the permitted maximum, or a clamp that
    /// only guards one of the two fields and leaves the other unbounded.
    #[test]
    fn the_pam_deadline_ceiling_keeps_the_boundary_and_refuses_past_it() {
        for (configured, expected) in [
            (0_u64, 0_u64),
            (DEFAULT_PAM_TIMEOUT_SECS, DEFAULT_PAM_TIMEOUT_SECS),
            (MAX_PAM_TIMEOUT_SECS, MAX_PAM_TIMEOUT_SECS),
            (MAX_PAM_TIMEOUT_SECS + 1, MAX_PAM_TIMEOUT_SECS),
            (u64::MAX, MAX_PAM_TIMEOUT_SECS),
        ] {
            let toml = format!(
                "pam_operation_timeout_secs = {configured}\npam_gui_timeout_secs = {configured}"
            );
            let config: TapAuthConfig = toml::from_str(&toml).unwrap();
            assert_eq!(
                config.pam_operation_timeout_secs, expected,
                "pam_operation_timeout_secs = {configured} must parse as {expected}"
            );
            assert_eq!(
                config.pam_gui_timeout_secs, expected,
                "pam_gui_timeout_secs = {configured} must parse as {expected}"
            );
        }
    }

    /// Refusing an overlong deadline must not cost the rest of the file.
    ///
    /// The defect this catches: the ceiling implemented as a TOML parse error,
    /// which sends every other setting back to its defaults — a deployment that
    /// only got `pam_operation_timeout_secs` wrong would silently lose its
    /// `udp_port` and its transport toggles as well.
    #[test]
    fn an_overlong_pam_deadline_leaves_the_rest_of_the_file_intact() {
        let toml = r#"
            pam_operation_timeout_secs = 3600
            pam_gui_timeout_secs = 3600
            pam_refused_services = ["sshd", "sshd-renamed"]
            udp_port = 40000
            enable_network = false
            enable_ble = false
        "#;
        let config: TapAuthConfig = toml::from_str(toml).unwrap();

        assert_eq!(config.pam_operation_timeout_secs, MAX_PAM_TIMEOUT_SECS);
        assert_eq!(config.pam_gui_timeout_secs, MAX_PAM_TIMEOUT_SECS);
        assert_eq!(config.udp_port, 40000);
        assert!(!config.enable_network);
        assert!(!config.enable_ble);
        assert_eq!(
            config.pam_refused_services,
            vec!["sshd".to_string(), "sshd-renamed".to_string()]
        );
    }

    #[test]
    fn update_file_preserves_unknown_and_tpm_keys_in_all_builds() {
        let dir =
            std::env::temp_dir().join(format!("tapauth-t06-preserve-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let original = r#"
pam_operation_timeout_secs = 90
pam_refused_services = ["sshd", "custom-svc"]
udp_port = 36692
enable_network = true
enable_ble = true
use_tpm = true
tpm_pcr_policy = "paranoid"
unknown_future_key = "keep-me"
"#;
        fs::write(&path, original).unwrap();

        TapAuthConfig::update_file_at_path(&path, 41000, Some(false), Some(true)).unwrap();
        let updated_raw = fs::read_to_string(&path).unwrap();
        let table: toml::Table = toml::from_str(&updated_raw).unwrap();
        assert_eq!(
            table.get("udp_port").and_then(|v| v.as_integer()),
            Some(41000)
        );
        assert_eq!(
            table.get("enable_ble").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(table.get("use_tpm").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            table.get("tpm_pcr_policy").and_then(|v| v.as_str()),
            Some("paranoid")
        );
        assert_eq!(
            table.get("unknown_future_key").and_then(|v| v.as_str()),
            Some("keep-me")
        );
        assert_eq!(
            table
                .get("pam_operation_timeout_secs")
                .and_then(|v| v.as_integer()),
            Some(90)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_file_refuses_unparseable_config_without_overwriting() {
        let dir =
            std::env::temp_dir().join(format!("tapauth-t06-refuse-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let broken = "udp_port = [unclosed\n";
        fs::write(&path, broken).unwrap();

        let res = TapAuthConfig::update_file_at_path(&path, 41000, Some(false), Some(true));
        assert!(res.is_err(), "unparseable config must be refused");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            broken,
            "unparseable config must not be overwritten"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_file_at_path_succeeds_in_non_writable_parent_dir() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreDirPerms(std::path::PathBuf);
        impl Drop for RestoreDirPerms {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let dir =
            std::env::temp_dir().join(format!("tapauth-b1-eacces-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _guard = RestoreDirPerms(dir.clone());

        let path = dir.join("config.toml");
        fs::write(&path, "udp_port = 36692\nenable_ble = true\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        // Simulate packaged `/etc/tapauth` (non-writable directory for daemon user).
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

        let (ble, net) = TapAuthConfig::update_file_at_path(&path, 36693, Some(false), Some(true))
            .expect("in-place fallback must succeed when parent dir is not writable");
        assert!(!ble);
        assert!(net);

        let updated = fs::read_to_string(&path).unwrap();
        let parsed: toml::Table = toml::from_str(&updated).unwrap();
        assert_eq!(
            parsed.get("udp_port").and_then(|v| v.as_integer()),
            Some(36693)
        );
        assert_eq!(
            parsed.get("enable_ble").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            parsed.get("enable_network").and_then(|v| v.as_bool()),
            Some(true)
        );
    }

    #[test]
    fn empty_or_corrupt_primary_config_recovers_from_backup() {
        let dir = std::env::temp_dir().join(format!(
            "tapauth-config-backup-recovery-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let primary = dir.join("config.toml");
        let backup = dir.join("config.toml.bak");
        fs::write(
            &backup,
            "udp_port = 41234\nenable_ble = false\npam_refused_services = [\"custom-ssh\"]\n",
        )
        .unwrap();

        // Empty primary (simulating crash between truncate and write_all) recovers from backup.
        fs::write(&primary, "").unwrap();
        let recovered_empty = TapAuthConfig::load_from_path_with_backup(&primary, Some(&backup));
        assert_eq!(recovered_empty.udp_port, 41234);
        assert!(!recovered_empty.enable_ble);
        assert_eq!(
            recovered_empty.pam_refused_services,
            vec!["custom-ssh".to_string()]
        );

        // Corrupt primary also recovers from backup.
        fs::write(&primary, "udp_port = [broken").unwrap();
        let recovered_corrupt = TapAuthConfig::load_from_path_with_backup(&primary, Some(&backup));
        assert_eq!(recovered_corrupt.udp_port, 41234);
        assert!(!recovered_corrupt.enable_ble);

        // Empty primary with no backup (fresh tmpfiles install) returns defaults.
        let _ = fs::remove_file(&backup);
        fs::write(&primary, "").unwrap();
        let empty_defaulted =
            TapAuthConfig::try_load_from_path_with_backup(&primary, Some(&backup))
                .expect("empty primary with no backup must return defaults");
        assert_eq!(empty_defaulted.udp_port, DEFAULT_UDP_PORT);
        assert!(empty_defaulted.enable_ble);

        // Corrupt (non-empty) primary with no backup fails closed on try_load.
        fs::write(&primary, "use_tpm = tru").unwrap();
        assert!(matches!(
            TapAuthConfig::try_load_from_path_with_backup(&primary, Some(&backup)),
            Err(crate::config::ConfigError::InvalidConfig)
        ));

        // Missing primary file returns Ok(default) on try_load.
        let _ = fs::remove_file(&primary);
        let missing_ok = TapAuthConfig::try_load_from_path_with_backup(&primary, Some(&backup))
            .expect("missing primary config must return defaults");
        assert_eq!(missing_ok.udp_port, DEFAULT_UDP_PORT);

        let _ = fs::remove_dir_all(&dir);
    }
}
