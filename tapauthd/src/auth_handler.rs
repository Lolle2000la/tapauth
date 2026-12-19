//! Authentication request handler that creates on-demand transports and runs auth flow.

use crate::caller_context::CallerContext;
use crate::transport::{EnabledTransports, ReceiveResult, Transport, UdpTransport, NOTIFY_SETTLE};
use sha2::{Digest, Sha256};
use shared::{
    config::{ClientConfigManager, CskMetadata, PairedServer},
    crypto::{ClientSymmetricKey, CryptoError, Ed25519KeyPair},
    firewall::{FirewallGuard, Protocol as FwProtocol},
    network::get_session_timeout,
    protocol::{
        messages::*,
        packet::*,
        pb::{EncryptedPacket, PayloadType, WrapperMessage},
        ProtocolError,
    },
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Mutex};

#[cfg(feature = "ble")]
use crate::transport::BleTransport;
#[cfg(feature = "ble")]
use crate::transport::ServerVerifier;
#[cfg(feature = "ble")]
use shared::crypto::generate_current_ble_temporal_identifier_with_alg;

use shared::ipc::pb as ipc;

mod response_table;

use response_table::{
    classify_server_response, server_public_key, servers_authorized_for, ResponseError,
    ServerResponseVerdict,
};

#[derive(Debug, thiserror::Error)]
pub enum AuthHandlerError {
    #[error("Configuration error: {0}")]
    Config(#[from] shared::config::ConfigError),
    #[error("Network error: {0}")]
    Network(#[from] shared::network::NetworkError),
    #[error("Protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Authentication timeout")]
    Timeout,
    #[error("Authentication denied")]
    Denied,
    #[error("Authentication explicitly denied by user")]
    ExplicitDenial,
    #[error("No paired devices")]
    NoPairedDevices,
    #[error("Transport disabled by configuration")]
    TransportDisabled,
    #[error("BLE error: {0}")]
    BleError(String),
}

/// Type alias for transport task handles
#[cfg(feature = "ble")]
type TransportHandles = (
    tokio::task::JoinHandle<Result<(), AuthHandlerError>>,
    tokio::task::JoinHandle<Result<(), AuthHandlerError>>,
);

pub(crate) fn log_safe_username(username: &str) -> String {
    let sanitized = shared::protocol::sanitize_context_string(username, 64);
    if sanitized.is_empty() {
        "<redacted>".to_string()
    } else {
        sanitized
    }
}

pub(crate) fn clamp_pam_timeout(requested: Option<u32>, daemon_timeout_secs: u64) -> Duration {
    let daemon_max = daemon_timeout_secs.clamp(1, shared::config::MAX_PAM_TIMEOUT_SECS);
    let secs = match requested {
        None | Some(0) => daemon_max,
        Some(s) => u64::from(s).min(daemon_max),
    };
    Duration::from_secs(secs)
}

/// Parameters for awaiting authentication result
#[cfg(feature = "ble")]
struct AwaitAuthParams<'a, B: Transport, U: Transport> {
    ble_handle: tokio::task::JoinHandle<Result<(), AuthHandlerError>>,
    udp_handle: tokio::task::JoinHandle<Result<(), AuthHandlerError>>,
    cancel_rx: oneshot::Receiver<()>,
    ble_abort: tokio::task::AbortHandle,
    udp_abort: tokio::task::AbortHandle,
    ble_transport: &'a Option<Arc<B>>,
    udp_transport: &'a Arc<U>,
    deadline: tokio::time::Instant,
}

/// How long the `GrantConfirmation` task may hold the concluding transport
/// before it releases it anyway.
///
/// The three sends, the two 150 ms pauses between them and the [`NOTIFY_SETTLE`]
/// pause after the last one take ~500 ms; the rest is slack for a slow
/// controller. It is a bound, not a schedule: the task owns the transport's
/// lifetime, so a hung `notify` must not leave the GATT application and the
/// advertisement registered.
const CONFIRMATION_LIFETIME: Duration = Duration::from_secs(3);

/// Maximum number of extra `GrantConfirmation` resends triggered by
/// retransmitted `AuthGrant`/`AuthDenial` responses during [`CONFIRMATION_LIFETIME`].
const MAX_EXTRA_CONFIRMATION_RESENDS: usize = 3;

/// Which transport delivered the answer that concluded the session.
#[cfg(feature = "ble")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WinningTransport {
    Ble,
    Udp,
}

/// What the *losing* transports still have to do once a session has concluded.
///
/// Pure data so the policy can be tested without a transport. On a **grant**,
/// the transport that concluded the session is never cancelled or released from
/// here — its acknowledgement is still in flight, and
/// [`AuthSession::send_confirmation_background`] owns its teardown. On a
/// **denial**, the BLE winner still keeps its link until its denial ack is
/// sent, while UDP still multicasts `AuthenticationCancel` to dismiss any
/// other prompted phones.
#[cfg(feature = "ble")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Teardown {
    /// Multicast `AuthenticationCancel` over UDP.
    cancel_udp: bool,
    /// `send_cancel` on the BLE link before releasing it.
    cancel_ble: bool,
    /// Release the BLE link: disconnect the phone, drop the GATT application and
    /// the advertisement.
    finalize_ble: bool,
}

/// Teardown for a session that ended in a **grant**.
///
/// The winner is left alone: a UDP winner already answered over UDP, so it gets
/// no second `AuthenticationCancel`, and a BLE winner keeps its whole lifetime —
/// last notification included — in the confirmation task.
#[cfg(feature = "ble")]
fn success_teardown(winner: WinningTransport) -> Teardown {
    Teardown {
        cancel_udp: winner != WinningTransport::Udp,
        cancel_ble: winner != WinningTransport::Ble,
        finalize_ble: winner != WinningTransport::Ble,
    }
}

/// Teardown for a session that ended without a grant.
///
/// The winning transport is left alone for the same reason as in
/// [`success_teardown`] — a denial is acknowledged on the same link, and that
/// acknowledgement is still in flight. The difference is UDP: no grant was
/// delivered, so the cancel goes out whatever concluded the session, and the
/// losing BLE link is only released (it has nothing to be told).
#[cfg(feature = "ble")]
fn denial_teardown(winner: WinningTransport) -> Teardown {
    Teardown {
        cancel_udp: true,
        cancel_ble: false,
        finalize_ble: winner != WinningTransport::Ble,
    }
}

/// Immutable inputs shared by every transport task of one authentication attempt.
///
/// Grouping them keeps the per-attempt values (CSK, negotiated algorithms,
/// challenge, and the servers authorized for *this* user) in one place, so no
/// call site can accidentally fall back to the full paired-server set.
struct AuthRunParams {
    keypair: Ed25519KeyPair,
    csk: ClientSymmetricKey,
    /// The CSK's negotiated algorithm pair, read once per attempt.
    csk_meta: CskMetadata,
    challenge: [u8; 32],
    /// The account this session authenticates.
    username: String,
    /// Paired servers permitted to answer for `username`, and only those.
    allowed_servers: Arc<Vec<PairedServer>>,
}

/// What one wait for a Server response produced.
///
/// The distinction between an unheard request and a heard-but-unusable frame
/// matters for retransmission: only [`WaitOutcome::Timeout`] means the request
/// itself went unanswered, so only it may widen the interval. Any paired device
/// can put a decryptable frame on the link, and treating that as a timeout would
/// let it thin the requests aimed at the phone that is allowed to answer.
enum WaitOutcome {
    /// A response whose signature belongs to a Server authorized for this user.
    Response(WrapperMessage, String),
    /// Nothing arrived within the retry interval.
    Timeout,
    /// A decryptable frame arrived, but no Server authorized for this user signed
    /// it. The interval stays where it is, and the request that frame interrupted
    /// still gets its whole interval before the next one goes out: the frame
    /// answered nothing, so it earns neither a wider interval nor an early
    /// re-request.
    Unattributable,
}

impl WaitOutcome {
    /// Whether the request itself went unanswered, i.e. whether the next attempt
    /// should wait longer than this one did.
    fn retransmission_unanswered(&self) -> bool {
        matches!(self, Self::Timeout)
    }
}

/// How often the aggregate "dropped an unauthenticated frame" warning may fire.
///
/// Any host on the link can put a frame on the wire, so the rate of frames that
/// do not authenticate is chosen by an attacker rather than by the phone. A
/// `warn!` per drop would therefore make the log the amplification target of a
/// single unauthenticated datagram: one host could fill the journal at line
/// rate, with journald's own rate limiter as the only bound, and every line
/// would say no more than the aggregate does. Per-drop detail is logged at
/// `debug`; the aggregate is reported at `warn` at most once per this interval.
const DROP_WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Frames that were dropped instead of answered, since process start.
static DROPPED_FRAMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// When the last aggregate drop warning was emitted (`None`: never).
static DROP_WARN_AT: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

/// Record a frame the session dropped because it does not authenticate.
///
/// Dropping is not failing: a frame that does not authenticate is not a response
/// to this request, whatever host sent it, so the attempt continues waiting.
/// The aggregate `warn` is rate limited because the log would otherwise be the
/// place an unauthenticated host amplifies one datagram into unbounded output.
///
/// This is not every drop the session logs. The replay notice (`Replayed packet
/// detected from …`) beside the nonce cache stays a `warn!` per occurrence: a
/// replayed frame is one that *did* authenticate, so it is not this function's
/// class, and its rate is set by our own retransmission schedule — one datagram
/// ends a wait and one wait follows each request (200 ms … 6.4 s per attempt,
/// the retry cap), giving at most a handful of lines per second whatever rate
/// the sender uses.
/// E2E Phase 2c asserts that exact phrase, so it is also the one line an
/// aggregate limiter must not fold away.
fn drop_unauthenticated_frame(detail: &str) {
    use std::sync::atomic::Ordering;

    let dropped = DROPPED_FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
    tracing::debug!("{}; dropping it and continuing to wait", detail);

    let mut last_warn = DROP_WARN_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let due = match *last_warn {
        Some(at) => at.elapsed() >= DROP_WARN_INTERVAL,
        None => true,
    };
    if due {
        *last_warn = Some(Instant::now());
        tracing::warn!(
            "{} ({} unauthenticated frame(s) dropped so far); dropping it and continuing to wait",
            detail,
            dropped
        );
    }
}

/// Shared state for daemon - loaded once at startup
pub struct DaemonState {
    pub config_manager: Arc<ClientConfigManager>,
    pub paired_servers: Arc<HashMap<String, PairedServer>>,
    pub keypair: Option<Ed25519KeyPair>, // None if TPM unsealing failed
    pub csk: Option<ClientSymmetricKey>,
    pub hostname: String,
    pub udp_socket: Arc<tokio::net::UdpSocket>,
    pub udp_dispatcher: Arc<crate::transport::UdpDispatcher>,
    pub init_error: Option<String>, // Stores TPM or other initialization errors
    pub warned_incompatible_servers: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

impl DaemonState {
    pub fn new(udp_socket: tokio::net::UdpSocket) -> Result<Self, AuthHandlerError> {
        #[cfg(feature = "tpm")]
        shared::tpm::sweep_tpm_temp_files(&shared::config::get_config_dir());

        let config_manager = Arc::new(ClientConfigManager::new());

        // Try to load keypair - if it fails due to TPM, enter degraded mode
        let (keypair, init_error) = match config_manager.load_keypair() {
            Ok(kp) => (Some(kp), None),
            Err(e) => {
                let error_msg = format!("Failed to load keypair: {}. Please open tapauth-config GUI to regenerate keys.", e);
                tracing::error!("{}", error_msg);
                (None, Some(error_msg))
            }
        };

        let (paired_servers, init_error) = match config_manager.load_paired_servers() {
            Ok(servers) => (Arc::new(servers), init_error),
            Err(e) => {
                let error_msg = format!(
                    "Failed to load paired servers: {}. Running in degraded mode without paired devices.",
                    e
                );
                tracing::error!("{}", error_msg);
                let combined = match init_error {
                    Some(prev) => Some(format!("{}; {}", prev, error_msg)),
                    None => Some(error_msg),
                };
                (Arc::new(HashMap::new()), combined)
            }
        };

        let (csk, init_error) = match config_manager.load_csk() {
            Ok(csk) => (Some(csk), init_error),
            Err(shared::config::ConfigError::InvalidConfig)
                if paired_servers.is_empty() && !config_manager.has_csk_file() =>
            {
                tracing::debug!("No CSK present yet (no paired servers)");
                (None, init_error)
            }
            Err(e) => {
                let error_msg = format!(
                    "Failed to load CSK: {}. Please open tapauth-config GUI to configure keys.",
                    e
                );
                tracing::error!("{}", error_msg);
                let combined = match init_error {
                    Some(prev) => Some(format!("{}; {}", prev, error_msg)),
                    None => Some(error_msg),
                };
                (None, combined)
            }
        };

        let (config, init_error) = match config_manager.load_config() {
            Ok(cfg) => (cfg, init_error),
            Err(e) => {
                let error_msg = format!(
                    "Failed to load client config: {}. Using default hostname.",
                    e
                );
                tracing::error!("{}", error_msg);
                let combined = match init_error {
                    Some(prev) => Some(format!("{}; {}", prev, error_msg)),
                    None => Some(error_msg),
                };
                (shared::config::ClientConfig::default(), combined)
            }
        };
        let hostname = config.hostname;

        let udp_socket = Arc::new(udp_socket);
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));

        Ok(Self {
            config_manager,
            paired_servers,
            keypair,
            csk,
            hostname,
            udp_socket,
            udp_dispatcher,
            init_error,
            warned_incompatible_servers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
        })
    }

    pub fn is_healthy(&self) -> bool {
        self.keypair.is_some() && self.csk.is_some()
    }

    /// Get error message for degraded state
    pub fn get_init_error(&self) -> Option<&str> {
        self.init_error.as_deref()
    }

    /// Reload in-memory state from disk after admin configuration changes.
    /// Reuses the existing UDP socket (port changes require daemon restart).
    pub fn reload(&self) -> (Arc<DaemonState>, Vec<String>) {
        let mut reload_errors = Vec::new();

        let keypair = match self.config_manager.load_keypair() {
            Ok(kp) => Some(kp),
            Err(e) => {
                tracing::error!("Failed to reload keypair: {}", e);
                reload_errors.push(format!("keypair: {e}"));
                self.keypair.clone()
            }
        };

        let paired_servers = self
            .config_manager
            .load_paired_servers()
            .map(Arc::new)
            .unwrap_or_else(|e| {
                tracing::error!("Failed to reload paired servers: {}", e);
                reload_errors.push(format!("paired servers: {e}"));
                self.paired_servers.clone()
            });

        let csk = match self.config_manager.load_csk() {
            Ok(csk) => Some(csk),
            Err(shared::config::ConfigError::InvalidConfig)
                if paired_servers.is_empty() && !self.config_manager.has_csk_file() =>
            {
                tracing::debug!("No CSK present yet after reload (no paired servers)");
                None
            }
            Err(e) => {
                tracing::error!("Failed to reload CSK: {}, keeping existing value", e);
                reload_errors.push(format!("CSK: {e}"));
                self.csk.clone()
            }
        };

        let config = self.config_manager.load_config().unwrap_or_else(|e| {
            tracing::error!("Failed to reload config: {}", e);
            reload_errors.push(format!("config: {e}"));
            shared::config::ClientConfig {
                hostname: self.hostname.clone(),
            }
        });

        let init_error = if keypair.is_some()
            && reload_errors.is_empty()
            && (csk.is_some() || paired_servers.is_empty())
        {
            None
        } else {
            let mut parts = Vec::new();
            if keypair.is_none() {
                parts.push("Keypair unavailable".to_string());
            }
            if csk.is_none() && !paired_servers.is_empty() {
                parts.push("CSK unavailable".to_string());
            }
            if !reload_errors.is_empty() {
                parts.push(format!("reload errors ({})", reload_errors.join("; ")));
            }
            Some(format!(
                "{}. Use tapauth-config to inspect or regenerate keys.",
                parts.join("; ")
            ))
        };

        (
            Arc::new(DaemonState {
                config_manager: self.config_manager.clone(),
                paired_servers,
                keypair,
                csk,
                hostname: config.hostname,
                udp_socket: self.udp_socket.clone(),
                udp_dispatcher: self.udp_dispatcher.clone(),
                init_error,
                warned_incompatible_servers: self.warned_incompatible_servers.clone(),
            }),
            reload_errors,
        )
    }
}

pub(crate) type CancelRegistry = Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>;

/// Per-request authentication session
pub struct AuthSession {
    state: Arc<DaemonState>,
    username: String,
    challenge: [u8; 32],
    /// Caller-derived display context (PAM service, process, command), resolved
    /// from `SO_PEERCRED` and /proc when the request arrived.
    caller: CallerContext,
    /// Whether the PAM conversation had a terminal.
    tty_present: bool,
    /// The CSK's negotiated algorithm pair, read once for the whole attempt so
    /// every packet builder and transport call agrees on it.
    csk_meta: CskMetadata,
    /// Paired servers allowed to authenticate `username`. Every response check
    /// is made against this set, never against `state.paired_servers`.
    allowed_servers: Arc<Vec<PairedServer>>,
    /// Transports enabled for this attempt (read from config when the
    /// attempt starts)
    transports: EnabledTransports,
    cancel_registry: Option<CancelRegistry>,
    request_id: Option<String>,
}

impl AuthSession {
    pub fn new(
        state: Arc<DaemonState>,
        username: String,
        caller: CallerContext,
        tty_present: bool,
    ) -> Result<Self, std::io::Error> {
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge)
            .map_err(|e| std::io::Error::other(format!("random generation failed: {}", e)))?;

        // One read per attempt: the negotiated algorithms are client-wide, and a
        // failure here must fail the attempt rather than silently downgrade.
        let csk_meta = state
            .config_manager
            .load_csk_metadata()
            .map_err(|e| std::io::Error::other(format!("CSK metadata unreadable: {}", e)))?;

        Ok(Self {
            state,
            username,
            challenge,
            caller,
            tty_present,
            csk_meta,
            allowed_servers: Arc::new(Vec::new()),
            transports: EnabledTransports {
                network: true,
                ble: cfg!(feature = "ble"),
            },
            cancel_registry: None,
            request_id: None,
        })
    }

    /// Resolve which paired Servers may answer for this session's user, and make
    /// that the set the whole attempt verifies against.
    ///
    /// This is the only place `allowed_users` is applied to an attempt, so it is
    /// also the only place a test has to drive to prove the filter reaches the
    /// transports: the value it returns *and* the value it stores are the same
    /// filtered set, and [`Self::run_params`] hands out the stored one.
    ///
    /// SECURITY: a phone paired for another account must be unable to grant *or*
    /// deny a session for this user, so nothing below may fall back to
    /// `DaemonState::paired_servers`.
    fn authorize(
        &mut self,
        paired_servers: &HashMap<String, PairedServer>,
    ) -> Arc<Vec<PairedServer>> {
        let candidates = servers_authorized_for(paired_servers, &self.username);
        let compatible: Vec<PairedServer> = candidates
            .into_iter()
            .filter(|server| {
                if server.protocol_version == shared::protocol::messages::PROTOCOL_VERSION_V2 {
                    return true;
                }
                let should_warn = self
                    .state
                    .warned_incompatible_servers
                    .lock()
                    .map(|mut warned| warned.insert(server.public_key.clone()))
                    .unwrap_or(false);
                if should_warn {
                    tracing::warn!(
                        "Paired server '{}' ({}) uses protocol v{}, which is incompatible with v{}; please re-pair this device.",
                        server.name,
                        server.public_key,
                        server.protocol_version,
                        shared::protocol::messages::PROTOCOL_VERSION_V2
                    );
                }
                false
            })
            .collect();
        let allowed_servers = Arc::new(compatible);
        self.allowed_servers = allowed_servers.clone();
        allowed_servers
    }

    /// The response this session answers with.
    ///
    /// Every exit of [`Self::handle_authenticate`] carries the same shape — its
    /// own outcome, a `detail` line for the PAM host, and this session's
    /// challenge echoed back so the caller can match the answer to its request —
    /// so the echo is filled in once, here, instead of at each return.
    fn response(&self, outcome: ipc::PamOutcome, detail: String) -> ipc::PamAuthenticateResponse {
        ipc::PamAuthenticateResponse {
            outcome: outcome as i32,
            detail,
            challenge: self.challenge.to_vec(),
        }
    }

    /// Handle PamAuthenticateRequest - creates transports on-demand, runs auth flow
    pub async fn handle_authenticate(
        mut self,
        timeout_seconds: Option<u32>,
        request_id: Option<String>,
        cancel_registry: CancelRegistry,
    ) -> Result<ipc::PamAuthenticateResponse, AuthHandlerError> {
        // Record cancel context for targeted cancellation
        self.request_id = request_id;
        self.cancel_registry = Some(cancel_registry);

        // Read transport toggles fresh from the TOML config so that changes
        // made via the GUI/admin IPC take effect without a daemon restart.
        self.transports = EnabledTransports::from_config();
        if let Some(reason) = self.transports.refusal() {
            tracing::info!("Refusing the attempt: {}", reason);
            return Ok(self.response(ipc::PamOutcome::Ignore, reason.to_string()));
        }

        // Check if we have any paired devices first — if not, return Ignore
        // silently so PAM falls through to other methods without noisy errors.
        let paired_servers = self.state.paired_servers.clone();
        if paired_servers.is_empty() {
            return Ok(self.response(
                ipc::PamOutcome::Ignore,
                "No paired devices configured".to_string(),
            ));
        }

        // Only check if daemon is unhealthy when paired devices exist.
        // On a fresh install with no keys, paired_servers is also empty,
        // so we never reach this point to pollute logs with Error outcomes.
        if !self.state.is_healthy() {
            let error_detail = self
                .state
                .get_init_error()
                .unwrap_or("Keypair unavailable. Please run tapauth-config to regenerate keys.");

            return Ok(self.response(ipc::PamOutcome::Error, error_detail.to_string()));
        }

        // Filter servers that are allowed to authenticate this user.
        //
        // SECURITY: this filtered set — not `state.paired_servers` — must reach
        // every response check below. A phone paired for another account must be
        // unable to grant *or* deny a session for `self.username`.
        let allowed_servers = self.authorize(&paired_servers);

        if allowed_servers.is_empty() {
            tracing::warn!(
                "No paired servers authorized for user: {}",
                log_safe_username(&self.username)
            );
            return Ok(self.response(
                ipc::PamOutcome::Ignore,
                "No servers authorized for this user".to_string(),
            ));
        }

        tracing::info!(
            "{} server(s) authorized for user {}",
            allowed_servers.len(),
            log_safe_username(&self.username)
        );

        // Compute the overall attempt deadline before firewall / BlueZ setup so
        // a wedged D-Bus or iptables call cannot outlive the PAM budget.
        let daemon_timeout = shared::config::TapAuthConfig::load().pam_operation_timeout_secs;
        let timeout_duration = clamp_pam_timeout(timeout_seconds, daemon_timeout);
        let deadline = tokio::time::Instant::now() + timeout_duration;

        // Register the cancel handler before firewall / transport setup so an
        // early PamCancelRequest is never dropped while iptables or BlueZ is
        // still starting.
        let (cancel_tx, mut cancel_rx) = oneshot::channel();
        self.register_cancel_handler(cancel_tx).await;

        // Open firewall port for the duration of this authentication attempt.
        // The guard auto-closes the port when dropped (i.e. when auth finishes,
        // times out, or is cancelled), keeping the port closed when idle.
        // Only needed when the Local Network (UDP) transport is in use.
        let port = match self.state.udp_socket.local_addr() {
            Ok(addr) => addr.port(),
            Err(e) => {
                tracing::error!("Failed to get local address of UDP socket: {}", e);
                shared::config::TapAuthConfig::load().udp_port
            }
        };
        let _fw_guard = if self.transports.network {
            tokio::select! {
                biased;
                _ = &mut cancel_rx => {
                    tracing::info!(
                        "Authentication cancelled during firewall setup (user={})",
                        log_safe_username(&self.username)
                    );
                    return Ok(self.response(
                        ipc::PamOutcome::Ignore,
                        "Authentication cancelled".to_string(),
                    ));
                }
                fw_res = tokio::time::timeout_at(
                    deadline,
                    tokio::task::spawn_blocking(move || FirewallGuard::new(port, FwProtocol::Udp)),
                ) => match fw_res {
                    Ok(Ok(Ok(g))) => Some(g),
                    Ok(Ok(Err(e))) => {
                        tracing::warn!(
                            "Failed to open firewall port for auth (continuing anyway): {}",
                            e
                        );
                        None
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(
                            "Failed to join firewall port opening task (continuing anyway): {}",
                            e
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!("Timed out opening firewall port for auth");
                        return Ok(self.response(
                            ipc::PamOutcome::Timeout,
                            "Authentication timeout".to_string(),
                        ));
                    }
                }
            }
        } else {
            tracing::debug!("Local Network transport disabled - not opening firewall port");
            None
        };

        // Create the authentication request, carrying the resolved caller
        // context so the phone can show what is being approved.
        let request = create_auth_request_with_context(
            &self.challenge,
            ContextFields {
                username: &self.username,
                hostname: &self.state.hostname,
                pam_service: &self.caller.pam_service,
                process_name: &self.caller.process_name,
                command_preview: &self.caller.command_preview,
            },
            self.tty_present,
        )?;
        let mut wrapper = wrap_auth_request(request);
        // Safety: keypair is Some after health check
        let keypair = self
            .state
            .keypair
            .as_ref()
            .unwrap_or_else(|| unreachable!("keypair checked in health check"));
        sign_wrapper_message(&mut wrapper, keypair)?;

        let auth_result = self
            .try_parallel_authentication(&wrapper, deadline, cancel_rx)
            .await;

        match auth_result {
            Ok(()) => Ok(self.response(
                ipc::PamOutcome::Success,
                format!("Authenticated user {} successfully", self.username),
            )),
            Err(AuthHandlerError::ExplicitDenial) => {
                tracing::warn!(
                    "Authentication explicitly denied by user for: {}",
                    log_safe_username(&self.username)
                );
                Ok(self.response(
                    ipc::PamOutcome::Denied,
                    "Authentication explicitly denied by user".to_string(),
                ))
            }
            Err(AuthHandlerError::Timeout) => {
                tracing::warn!(
                    "Authentication timeout for user {}",
                    log_safe_username(&self.username)
                );
                Ok(self.response(
                    ipc::PamOutcome::Timeout,
                    "Authentication timeout".to_string(),
                ))
            }
            Err(e) => {
                tracing::error!("Authentication failed: {}", e);
                Ok(self.response(
                    ipc::PamOutcome::Ignore,
                    format!("Authentication failed: {}", e),
                ))
            }
        }
    }

    #[cfg(feature = "ble")]
    async fn try_parallel_authentication(
        &mut self,
        request_wrapper: &WrapperMessage,
        deadline: tokio::time::Instant,
        mut cancel_rx: oneshot::Receiver<()>,
    ) -> Result<(), AuthHandlerError> {
        let temporal_id = generate_current_ble_temporal_identifier_with_alg(
            self.state
                .csk
                .as_ref()
                .unwrap_or_else(|| unreachable!("csk checked in health check")),
            self.csk_meta.hash_algorithm,
        )?;

        tracing::info!("Starting parallel discovery over UDP and BLE");

        // Initialize transports bounded by the overall attempt deadline and cancel signal.
        let (udp_transport, ble_transport) = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                tracing::info!(
                    "Authentication cancelled during transport initialization (user={})",
                    log_safe_username(&self.username)
                );
                return Err(AuthHandlerError::Denied);
            }
            res = tokio::time::timeout_at(deadline, self.initialize_transports(temporal_id)) => {
                res.map_err(|_| AuthHandlerError::Timeout)??
            }
        };

        self.race_transports(
            &ble_transport,
            &udp_transport,
            request_wrapper,
            cancel_rx,
            deadline,
        )
        .await
    }

    #[cfg(feature = "ble")]
    async fn race_transports<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        ble_transport: &Option<Arc<B>>,
        udp_transport: &Arc<U>,
        request_wrapper: &WrapperMessage,
        cancel_rx: oneshot::Receiver<()>,
        deadline: tokio::time::Instant,
    ) -> Result<(), AuthHandlerError> {
        // Spawn authentication tasks
        let (ble_handle, udp_handle) =
            self.spawn_auth_tasks(ble_transport, udp_transport, request_wrapper);

        let ble_abort = ble_handle.abort_handle();
        let udp_abort = udp_handle.abort_handle();

        // Wait for first success, both failures, cancellation, or deadline
        self.await_auth_result(AwaitAuthParams {
            ble_handle,
            udp_handle,
            cancel_rx,
            ble_abort,
            udp_abort,
            ble_transport,
            udp_transport,
            deadline,
        })
        .await
    }

    #[cfg(feature = "ble")]
    async fn initialize_transports(
        &self,
        temporal_id: [u8; 10],
    ) -> Result<
        (
            Arc<crate::transport::UdpTransport>,
            Option<Arc<crate::transport::BleTransport>>,
        ),
        AuthHandlerError,
    > {
        let toml_config = shared::config::TapAuthConfig::load();
        let udp_transport = UdpTransport::from_dispatcher(
            self.state.udp_socket.clone(),
            toml_config.udp_port,
            &self.state.udp_dispatcher,
        );

        // Safety: csk is Some after the health check in handle_authenticate
        let csk = self
            .state
            .csk
            .clone()
            .unwrap_or_else(|| unreachable!("csk checked in health check"));

        // Skip BLE entirely when disabled by configuration
        let ble_transport = if !self.transports.ble {
            tracing::debug!("BLE transport disabled by configuration");
            None
        } else {
            // The BLE transport verifies every response it hands back, so it gets
            // the same filtered server set as the UDP path — never every pairing.
            let verifiers = ServerVerifier::from_paired_servers(&self.allowed_servers_by_key());
            match BleTransport::new(temporal_id, self.csk_meta.hash_algorithm, csk, verifiers).await
            {
                Ok(ble) => Some(Arc::new(ble)),
                Err(e) => {
                    tracing::warn!(
                        "BLE initialization failed ({}). Falling back to UDP-only.",
                        e
                    );
                    None
                }
            }
        };

        Ok((Arc::new(udp_transport), ble_transport))
    }

    /// The authorized servers keyed by public key, the shape
    /// [`ServerVerifier::from_paired_servers`] consumes (the key itself is
    /// unused: one verifier is built per value).
    #[cfg(feature = "ble")]
    fn allowed_servers_by_key(&self) -> HashMap<String, PairedServer> {
        self.allowed_servers
            .iter()
            .map(|server| (server.public_key.clone(), server.clone()))
            .collect()
    }

    async fn register_cancel_handler(&mut self, cancel_tx: oneshot::Sender<()>) {
        if let (Some(reg), Some(id)) = (self.cancel_registry.as_ref(), self.request_id.as_ref()) {
            reg.lock().await.insert(id.clone(), cancel_tx);
        }
    }

    fn create_cancel_packet(&self) -> Result<EncryptedPacket, AuthHandlerError> {
        let msg = create_auth_cancel(&self.challenge)?;
        let mut wrapper = wrap_auth_cancel(msg);
        // Safety: keypair is Some after health check in handle_authenticate
        let keypair = self
            .state
            .keypair
            .as_ref()
            .unwrap_or_else(|| unreachable!("keypair checked in health check"));
        sign_wrapper_message(&mut wrapper, keypair)?;
        Ok(create_encrypted_packet_with_csk_nonce(
            self.state
                .csk
                .as_ref()
                .unwrap_or_else(|| unreachable!("csk checked in health check")),
            self.csk_meta.symmetric_algorithm,
            self.csk_meta.hash_algorithm,
            &wrapper,
        )?)
    }

    #[cfg(feature = "ble")]
    fn spawn_auth_tasks<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        ble_transport: &Option<Arc<B>>,
        udp_transport: &Arc<U>,
        request_wrapper: &WrapperMessage,
    ) -> TransportHandles {
        let run = Arc::new(self.run_params());

        let ble_handle = if let Some(ble) = ble_transport.clone() {
            let wrapper = request_wrapper.clone();
            let run = run.clone();
            tokio::spawn(async move { Self::authenticate_with_transport(ble, &wrapper, run).await })
        } else {
            tokio::spawn(async { Err(AuthHandlerError::TransportDisabled) })
        };

        let udp_handle = if self.transports.network {
            let wrapper = request_wrapper.clone();
            let udp = udp_transport.clone();
            tokio::spawn(async move { Self::authenticate_with_transport(udp, &wrapper, run).await })
        } else {
            tokio::spawn(async { Err(AuthHandlerError::TransportDisabled) })
        };

        (ble_handle, udp_handle)
    }

    /// Snapshot the per-attempt inputs both transport tasks need.
    ///
    /// `allowed_servers` is the filtered set: the tasks never see
    /// `state.paired_servers`.
    fn run_params(&self) -> AuthRunParams {
        AuthRunParams {
            // Safety: keypair/csk are Some after the health check in handle_authenticate
            keypair: self
                .state
                .keypair
                .as_ref()
                .unwrap_or_else(|| unreachable!("keypair checked in health check"))
                .clone(),
            csk: self
                .state
                .csk
                .clone()
                .unwrap_or_else(|| unreachable!("csk checked in health check")),
            csk_meta: self.csk_meta,
            challenge: self.challenge,
            username: self.username.clone(),
            allowed_servers: self.allowed_servers.clone(),
        }
    }

    /// Wait for the first transport to finish, for both transports to fail,
    /// or for a PAM cancel.
    ///
    /// The cancel branch must stay armed across transport fallbacks: when BLE
    /// is disabled (or its task fails immediately, e.g. transport disabled by
    /// configuration) the remaining transport is awaited HERE, and a nested
    /// plain `.await` would silently drop `PamCancelRequest` until the session
    /// timed out.
    #[cfg(feature = "ble")]
    async fn await_auth_result<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        params: AwaitAuthParams<'_, B, U>,
    ) -> Result<(), AuthHandlerError> {
        let AwaitAuthParams {
            mut ble_handle,
            mut udp_handle,
            mut cancel_rx,
            ble_abort,
            udp_abort,
            ble_transport,
            udp_transport,
            deadline,
        } = params;

        // Non-terminal transport failures (disabled by configuration, timeouts,
        // panics) hand control to the remaining transport; the loop keeps the
        // cancel and deadline branches live throughout.
        let mut ble_failed = false;
        let mut udp_failed = false;
        let deadline_sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline_sleep);

        loop {
            if ble_failed && udp_failed {
                // Both transports failed with non-terminal errors and no
                // cancel arrived: the session cannot succeed.
                return Err(AuthHandlerError::Denied);
            }
            tokio::select! {
                _ = &mut deadline_sleep => {
                    if !ble_failed {
                        ble_abort.abort();
                        let _ = ble_handle.await;
                    }
                    if !udp_failed {
                        udp_abort.abort();
                        let _ = udp_handle.await;
                    }
                    if let Some(ble) = ble_transport {
                        if let Ok(cancel_packet) = self.create_cancel_packet() {
                            let _ = ble.send_cancel(&cancel_packet).await;
                        }
                        let _ = ble.finalize().await;
                    }
                    if self.transports.network {
                        if let Ok(cancel_packet) = self.create_cancel_packet() {
                            let _ = udp_transport.send_cancel(&cancel_packet).await;
                        }
                        let _ = udp_transport.finalize().await;
                    }
                    return Err(AuthHandlerError::Timeout);
                }
                result = &mut ble_handle, if !ble_failed => {
                    match result {
                        Ok(Ok(())) => {
                            tracing::info!("BLE authentication succeeded");
                            udp_abort.abort();
                            self.multicast_cancel_on_success(
                                WinningTransport::Ble,
                                ble_transport,
                                udp_transport,
                            )
                            .await;
                            return Ok(());
                        }
                        Ok(Err(AuthHandlerError::ExplicitDenial)) => {
                            tracing::warn!("BLE authentication explicitly denied by user");
                            udp_abort.abort();
                            self.cleanup_transports(
                                WinningTransport::Ble,
                                ble_transport,
                                udp_transport,
                            )
                            .await;
                            return Err(AuthHandlerError::ExplicitDenial);
                        }
                        Ok(Err(e)) => {
                            tracing::debug!("BLE authentication failed: {}", e);
                            ble_failed = true;
                        }
                        Err(_) => {
                            tracing::error!("BLE task panicked");
                            ble_failed = true;
                        }
                    }
                }
                result = &mut udp_handle, if !udp_failed => {
                    match result {
                        Ok(Ok(())) => {
                            tracing::info!("UDP authentication succeeded");
                            ble_abort.abort();
                            self.multicast_cancel_on_success(
                                WinningTransport::Udp,
                                ble_transport,
                                udp_transport,
                            )
                            .await;
                            return Ok(());
                        }
                        Ok(Err(AuthHandlerError::ExplicitDenial)) => {
                            tracing::warn!("UDP authentication explicitly denied by user");
                            ble_abort.abort();
                            self.cleanup_transports(
                                WinningTransport::Udp,
                                ble_transport,
                                udp_transport,
                            )
                            .await;
                            return Err(AuthHandlerError::ExplicitDenial);
                        }
                        Ok(Err(e)) => {
                            tracing::debug!("UDP authentication failed: {}", e);
                            udp_failed = true;
                        }
                        Err(_) => {
                            tracing::error!("UDP task panicked");
                            udp_failed = true;
                        }
                    }
                }
                _ = &mut cancel_rx => {
                    return self
                        .handle_cancellation(ble_abort, udp_abort, ble_transport, udp_transport)
                        .await;
                }
            }
        }
    }

    /// Dismiss the other transport once one of them has concluded the session.
    ///
    /// The winning transport is skipped deliberately: its peer is the Server
    /// that just authenticated this client, and a cancel there would tear down
    /// the session that is still exchanging the `GrantConfirmation` (and, on
    /// BLE, would notify the very server that won).
    ///
    /// A BLE winner is not even released here. `ble-gatt-specification.md` §2
    /// item 3 (Client Confirmation Characteristic) requires the GATT link to stay
    /// up until confirmation delivery succeeds or times out, so its whole
    /// lifetime — last notification included — belongs to the task
    /// [`Self::send_confirmation_background`] spawns; that task and nothing else
    /// calls `finalize` on it. The decision itself is the [`success_teardown`]
    /// table; this function only applies it.
    #[cfg(feature = "ble")]
    async fn multicast_cancel_on_success<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        winner: WinningTransport,
        ble_transport: &Option<Arc<B>>,
        udp_transport: &Arc<U>,
    ) {
        // Both grant paths funnel through here, so this is the one line that
        // names the transport which carried the grant. NOTE: the exact phrase and
        // `WinningTransport`'s Debug output ("Ble"/"Udp") are asserted by E2E
        // Phase 3 (BLE only) and Phase 4 (either winner), in
        // `scripts/test-e2e.sh`; keep the format specifier a `{:?}` of the
        // winner if you rename a variant.
        tracing::info!("Authentication granted over {:?}", winner);
        self.dismiss_losing_transports(success_teardown(winner), ble_transport, udp_transport)
            .await;
    }

    /// Dismiss the losing transport when the session ended without a grant.
    ///
    /// `winner` is the transport that concluded the session (the one that
    /// delivered the phone's denial). Its acknowledgement is still in flight, so
    /// its teardown belongs to [`Self::send_confirmation_background`]'s task, for
    /// the same reason as in [`Self::multicast_cancel_on_success`]. The decision
    /// is the [`denial_teardown`] table; this function only applies it.
    #[cfg(feature = "ble")]
    async fn cleanup_transports<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        winner: WinningTransport,
        ble_transport: &Option<Arc<B>>,
        udp_transport: &Arc<U>,
    ) {
        self.dismiss_losing_transports(denial_teardown(winner), ble_transport, udp_transport)
            .await;
    }

    /// Apply a [`Teardown`] decision to the transports that no longer own the
    /// session.
    #[cfg(feature = "ble")]
    async fn dismiss_losing_transports<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        teardown: Teardown,
        ble_transport: &Option<Arc<B>>,
        udp_transport: &Arc<U>,
    ) {
        if let Some(ble) = ble_transport {
            if teardown.cancel_ble || teardown.finalize_ble {
                let ble = ble.clone();
                let cancel = if teardown.cancel_ble {
                    self.create_cancel_packet().ok()
                } else {
                    None
                };
                tokio::spawn(async move {
                    if teardown.cancel_ble {
                        if let Some(ref pkt) = cancel {
                            let _ = ble.send_cancel(pkt).await;
                        }
                    }
                    if teardown.finalize_ble {
                        let _ = ble.finalize().await;
                    }
                });
            }
        }
        if teardown.cancel_udp && self.transports.network {
            if let Ok(pkt) = self.create_cancel_packet() {
                let _ = udp_transport.send_cancel(&pkt).await;
            }
        }
    }

    #[cfg(feature = "ble")]
    async fn handle_cancellation<
        B: Transport + Send + Sync + 'static,
        U: Transport + Send + Sync + 'static,
    >(
        &self,
        ble_abort: tokio::task::AbortHandle,
        udp_abort: tokio::task::AbortHandle,
        ble_transport: &Option<Arc<B>>,
        udp_transport: &Arc<U>,
    ) -> Result<(), AuthHandlerError> {
        let rid = self.request_id.as_deref().unwrap_or("-");
        tracing::info!(
            "Authentication cancelled (user={}, id={})",
            log_safe_username(&self.username),
            rid
        );

        if self.transports.network {
            // UdpTransport logs per-interface multicast failures internally, so
            // there is no error to act on here.
            tracing::info!("Multicasting AuthenticationCancel over UDP");
            if let Ok(cancel_packet) = self.create_cancel_packet() {
                let _ = udp_transport.send_cancel(&cancel_packet).await;
            }
        }

        // Abort tasks before releasing transports
        ble_abort.abort();
        udp_abort.abort();

        // Send a one-shot AuthenticationCancel on BLE before disconnecting so
        // a subscribed phone dismisses the prompt immediately instead of waiting
        // out the 5 s disconnect grace.
        if let Some(ble) = ble_transport {
            if let Ok(cancel_packet) = self.create_cancel_packet() {
                let _ = ble.send_cancel(&cancel_packet).await;
            }
            let _ = ble.finalize().await;
        }

        // Give network stack time to transmit packets
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        Err(AuthHandlerError::Denied)
    }

    #[cfg(not(feature = "ble"))]
    async fn try_parallel_authentication(
        &mut self,
        request_wrapper: &WrapperMessage,
        deadline: tokio::time::Instant,
        mut cancel_rx: oneshot::Receiver<()>,
    ) -> Result<(), AuthHandlerError> {
        let toml_config = shared::config::TapAuthConfig::load();
        let transport = UdpTransport::from_dispatcher(
            self.state.udp_socket.clone(),
            toml_config.udp_port,
            &self.state.udp_dispatcher,
        );
        let transport_arc = Arc::new(transport);
        let run = Arc::new(self.run_params());
        let result = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                let rid = self.request_id.as_deref().unwrap_or("-");
                tracing::info!(
                    "Authentication cancelled (user={}, id={})",
                    log_safe_username(&self.username),
                    rid
                );
                if self.transports.network {
                    if let Ok(cancel_packet) = self.create_cancel_packet() {
                        let _ = transport_arc.send_cancel(&cancel_packet).await;
                    }
                }
                let _ = transport_arc.finalize().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                Err(AuthHandlerError::Denied)
            }
            res = tokio::time::timeout_at(
                deadline,
                Self::authenticate_with_transport(transport_arc.clone(), request_wrapper, run),
            ) => match res {
                Ok(inner) => inner,
                Err(_) => {
                    if let Ok(cancel_packet) = self.create_cancel_packet() {
                        let _ = transport_arc.send_cancel(&cancel_packet).await;
                    }
                    let _ = transport_arc.finalize().await;
                    Err(AuthHandlerError::Timeout)
                }
            }
        };
        if result.is_ok() {
            // Same phrase as the dual-transport build's grant line in
            // `multicast_cancel_on_success` (E2E Phases 3 and 4 match it): with
            // the `ble` feature off, the network path is the only one that can
            // conclude a session.
            tracing::info!("Authentication granted over Network");
        }
        result
    }

    /// Authenticate using any Transport, encrypting with a fresh nonce and current
    /// temporal identifier on every retransmission.
    async fn authenticate_with_transport<T: Transport + Send + Sync + 'static>(
        transport: Arc<T>,
        request_wrapper: &WrapperMessage,
        run: Arc<AuthRunParams>,
    ) -> Result<(), AuthHandlerError> {
        let timeout = get_session_timeout();
        let start = Instant::now();
        // When the request on the wire may be followed by another one. Set by
        // every send, read only when a frame ends a wait early.
        let mut next_send_at: Instant;
        let mut attempt = 0u32;
        let mut nonce_cache: HashSet<[u8; 32]> = HashSet::new();

        loop {
            if start.elapsed() >= timeout {
                let _ = transport.finalize().await;
                return Err(AuthHandlerError::Timeout);
            }

            let packet = create_encrypted_packet_with_csk_nonce(
                &run.csk,
                run.csk_meta.symmetric_algorithm,
                run.csk_meta.hash_algorithm,
                request_wrapper,
            )?;

            // Send authentication request
            if let Err(e) = transport.send_request(&packet).await {
                let _ = transport.finalize().await;
                return Err(e);
            }
            let retry_interval = shared::network::get_client_retry_interval(attempt);
            next_send_at = Instant::now() + retry_interval;

            // Wait for response
            match Self::wait_for_response(&transport, retry_interval, &run, &mut nonce_cache).await
            {
                Ok(WaitOutcome::Response(wrapper, server_addr)) => {
                    // Process the authenticated response
                    match Self::process_auth_response(&wrapper, &transport, &run, server_addr).await
                    {
                        Ok(result) => return result,
                        Err(ResponseError::InvalidMessage) => {
                            // Continue waiting for valid response
                            continue;
                        }
                    }
                }
                Ok(outcome) => {
                    // Only a request nobody answered widens the interval. A frame
                    // that arrived but is unattributable must not: any device on
                    // the link can emit one, and letting it thin our requests
                    // would slow down the phone that is allowed to answer.
                    if outcome.retransmission_unanswered() {
                        attempt += 1;
                    } else {
                        // ...and it does not buy a request either. The frame
                        // ended this wait early, but the request it interrupted
                        // still owns its interval: a device that holds the CSK
                        // can emit one fresh frame after another, and re-sending
                        // per frame would hand it one client request per frame
                        // for the whole session. Nothing is lost by waiting —
                        // the verdict is unchanged and the session keeps
                        // waiting.
                        if let Some(remaining) = next_send_at.checked_duration_since(Instant::now())
                        {
                            tokio::time::sleep(remaining).await;
                        }
                    }
                }
                Err(e) => {
                    let _ = transport.finalize().await;
                    return Err(e);
                }
            }
        }
    }

    async fn wait_for_response<T: Transport + Send + Sync>(
        transport: &Arc<T>,
        retry_interval: Duration,
        run: &AuthRunParams,
        nonce_cache: &mut HashSet<[u8; 32]>,
    ) -> Result<WaitOutcome, AuthHandlerError> {
        match transport
            .receive_response(retry_interval, &run.csk_meta)
            .await
        {
            Err(e) => Err(e),
            Ok(ReceiveResult::Timeout) => Ok(WaitOutcome::Timeout),
            Ok(ReceiveResult::Response(response_packet, server_addr)) => {
                let nonce_fingerprint = Self::frame_fingerprint(&response_packet);
                // The cache records the frames this session *acted on*; it is
                // checked before the AEAD work, so a re-sent frame that already
                // authenticated is refused before it is decrypted again, and
                // inserted only once a frame has authenticated (`Ok(wrapper)`
                // below). Inserting here — ahead of the check it is paired with —
                // would let any host on the link retain up to
                // `MAX_UDP_MESSAGE_SIZE` per frame it never authenticated, for
                // the life of the session, and would buy nothing: a frame that
                // fails AEAD cannot be a re-send of an accepted one.
                if nonce_cache.contains(&nonce_fingerprint) {
                    // NOTE: This exact log phrase is asserted by E2E test Phase 2c
                    // (nonce replay check), which is why it stays a `warn!` per
                    // occurrence instead of going through
                    // `drop_unauthenticated_frame`. It is already bounded by our
                    // own schedule rather than by the sender's: one datagram ends
                    // a wait and one wait follows each request, so at most one of
                    // these can be logged per retransmission interval (200 ms at
                    // the floor, ~5 lines/s per attempt), however fast anything is
                    // replayed at us.
                    tracing::warn!("Replayed packet detected from {}, ignoring", server_addr);
                    // A replayed frame is a drop, not a silence: it must not read
                    // as "the request went unanswered" and widen the interval, or
                    // a host that captures one datagram off the wire could thin
                    // the requests aimed at the phone that may answer.
                    return Ok(WaitOutcome::Unattributable);
                }

                let wrapper = match decrypt_encrypted_packet_with_csk_nonce(
                    &run.csk,
                    run.csk_meta.symmetric_algorithm,
                    &response_packet,
                ) {
                    Ok(wrapper) => {
                        // The frame authenticated, so it is now one the session
                        // acted on and a re-send of it is a replay. This is the
                        // only insertion: nothing that failed the AEAD check is
                        // retained.
                        nonce_cache.insert(nonce_fingerprint);
                        wrapper
                    }
                    Err(e) => {
                        // Audit log: an authenticated-looking packet failed AEAD
                        // verification. That is the expected outcome for a
                        // tampered or forged datagram, and it says nothing about
                        // the attempt: a frame that does not authenticate is not
                        // a response to this request, whichever host sent it.
                        // Ending the wait here is what an attacker on the link
                        // wants — with BLE off it concludes the attempt, and with
                        // BLE up it discards the UDP reply for the rest of the
                        // session.
                        // NOTE: This exact log phrase ("Failed to decrypt response
                        // packet") is asserted by E2E test Phase 2d.
                        drop_unauthenticated_frame(&format!(
                            "Failed to decrypt response packet from {} ({} ciphertext bytes): {}",
                            server_addr,
                            response_packet.ciphertext.len(),
                            e
                        ));
                        return Ok(WaitOutcome::Unattributable);
                    }
                };
                let addr_str = server_addr.to_string();
                tracing::debug!("Received message from {}", addr_str);

                // Only an authorized Server's signature may take part in the
                // decision below.
                if Self::response_signature_authorized(&run.allowed_servers, &wrapper) {
                    // The frame passed replay, AEAD and signature checks, so this
                    // source is the one the confirmation may be unicast to. It is
                    // recorded here rather than in `receive_response`, which also
                    // sees every datagram nobody authorized.
                    transport.record_authenticated_peer(server_addr);
                    Ok(WaitOutcome::Response(wrapper, addr_str))
                } else {
                    tracing::warn!(
                        "Response from {} is not signed by a server authorized for this request; ignoring it",
                        addr_str
                    );
                    Ok(WaitOutcome::Unattributable)
                }
            }
        }
    }

    /// The replay key for one received frame: `SHA-256(temporal_identifier ++
    /// ciphertext)`, the same bytes the cache has always compared, at a fixed
    /// width.
    ///
    /// The digest is a content fingerprint for an in-memory set, not a secret and
    /// not a MAC: nothing derives a key from it, the set is never serialized or
    /// logged, it lives for one attempt and is dropped with it, and the frame it
    /// covers is one whose AEAD tag has already verified. A collision could only
    /// make a *different* authenticated frame look like a replay, which is exactly
    /// the comparison the full-frame key made, so membership means the same thing
    /// it did before (SHA-256 collision resistance aside).
    ///
    /// What it buys is the per-entry cost: 32 bytes inline in the set's bucket
    /// instead of a 24-byte `Vec` header plus a heap block of up to
    /// `shared::network::udp::MAX_UDP_MESSAGE_SIZE`. Only authenticated frames
    /// are inserted, and those always carry a [`TEMPORAL_IDENTIFIER_LEN`]-byte
    /// identifier, so framing the two fields by concatenation stays unambiguous
    /// under the digest exactly as it was under the full-frame key.
    fn frame_fingerprint(frame: &EncryptedPacket) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(frame.temporal_identifier.as_slice());
        hasher.update(frame.ciphertext.as_slice());
        let digest = hasher.finalize();
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&digest);
        fingerprint
    }

    /// Whether any Server authorized for this user signed `wrapper`.
    ///
    /// Each candidate is checked with *its own* negotiated signature algorithm,
    /// so a Server cannot claim an algorithm the pairing did not agree on.
    fn response_signature_authorized(
        allowed_servers: &[PairedServer],
        wrapper: &WrapperMessage,
    ) -> bool {
        allowed_servers.iter().any(|server| {
            server_public_key(server).is_some_and(|public_key| {
                verify_wrapper_signature(wrapper, &public_key, server.signature_algorithm as i32)
                    .is_ok()
            })
        })
    }

    async fn process_auth_response<T: Transport + Send + Sync + 'static>(
        wrapper: &WrapperMessage,
        transport: &Arc<T>,
        run: &AuthRunParams,
        server_addr: String,
    ) -> Result<Result<(), AuthHandlerError>, ResponseError> {
        match classify_server_response(&run.allowed_servers, &run.challenge, wrapper) {
            ServerResponseVerdict::Grant => {
                tracing::info!("Authentication granted by server: {}", server_addr);
                Self::send_confirmation_background(transport.clone(), run).await;
                Ok(Ok(()))
            }
            ServerResponseVerdict::Denial => {
                tracing::info!(
                    "Authentication explicitly denied by server: {}",
                    server_addr
                );
                Self::send_confirmation_background(transport.clone(), run).await;
                Ok(Err(AuthHandlerError::ExplicitDenial))
            }
            ServerResponseVerdict::Unattributed => {
                // `wait_for_response` already attributed this wrapper's signature
                // to a server authorized for this user, so anything that still
                // cannot be attributed is a response for a *different* session
                // (a replayed or injected grant) or not a decision at all.
                if wrapper.payload_type == PayloadType::AuthGrant as i32 {
                    // NOTE: This exact log phrase is asserted by E2E test Phase 2d
                    // (a captured grant from an old session must not be accepted).
                    tracing::warn!(
                        "Grant challenge verification failed; continuing to wait for valid response"
                    );
                } else if wrapper.payload_type == PayloadType::AuthDenial as i32 {
                    tracing::warn!(
                        "Denial from {} does not answer the session for user {}; continuing to wait",
                        server_addr,
                        run.username
                    );
                } else {
                    tracing::debug!("Unexpected message type, waiting for valid response");
                }
                Err(ResponseError::InvalidMessage)
            }
        }
    }

    /// Send the `GrantConfirmation` on `transport` in the background, then
    /// release `transport`.
    ///
    /// This function and the task it spawns are the **only** owners of the
    /// concluding transport's teardown: every path out of here — including the
    /// ones that cannot even build the confirmation — finalizes it exactly once,
    /// so nothing else may tear the winner down (see
    /// [`Self::multicast_cancel_on_success`]).
    ///
    /// The task notifies three times, then takes a [`NOTIFY_SETTLE`] pause, and
    /// only then finalizes. On BLE that pause is what lets the last notification
    /// reach the air: `CharacteristicNotifier::publish` returns once BlueZ has
    /// accepted the value, and `finalize` disconnects the phone in the same
    /// tick, so a release issued right after the third `send_confirmation`
    /// drops the frame instead of transmitting it — the same pause
    /// `publish_cancel` and `PairingBleSession::settle` take before their own
    /// teardown. Function-call order alone does not put the value on the air.
    ///
    /// Both conclusions go through here — a grant and an explicit denial alike —
    /// because both have an acknowledgement in flight: a denial is answered with
    /// the same confirmation frame, and the phone that denied is the one whose
    /// link must survive until it arrives.
    async fn send_confirmation_background<T: Transport + Send + Sync + 'static>(
        transport: Arc<T>,
        run: &AuthRunParams,
    ) {
        let confirmation = match create_grant_confirmation(&run.challenge) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed to create confirmation: {}", e);
                let _ = transport.finalize().await;
                return;
            }
        };

        let mut conf_wrapper = wrap_grant_confirmation(confirmation);
        if let Err(e) = sign_wrapper_message(&mut conf_wrapper, &run.keypair) {
            tracing::error!("Failed to sign confirmation: {}", e);
            let _ = transport.finalize().await;
            return;
        }

        let csk = run.csk.clone();
        let csk_meta = run.csk_meta;
        let challenge = run.challenge;
        let allowed_servers = run.allowed_servers.clone();
        let (linger_guard, mut preempt_rx) = if transport.holds_exclusive_slot() {
            let (guard, rx) = crate::transport::register_confirmation_linger();
            (Some(guard), Some(rx))
        } else {
            (None, None)
        };
        tokio::spawn(async move {
            // Stop discovery (BLE advertising) immediately so a subsequent
            // authentication attempt cannot race against a stale advertisement,
            // while keeping the existing GATT/UDP path open for confirmations.
            transport.stop_discovery().await;

            let encrypt_confirmation = || {
                create_encrypted_packet_with_csk_nonce(
                    &csk,
                    csk_meta.symmetric_algorithm,
                    csk_meta.hash_algorithm,
                    &conf_wrapper,
                )
            };
            let deadline = tokio::time::Instant::now() + CONFIRMATION_LIFETIME;
            // Best-effort: up to 3 initial sends within ~350ms, then wait within
            // `CONFIRMATION_LIFETIME` for any retransmitted `AuthGrant`/`AuthDenial`
            // (in case all 3 initial confirmations were lost) and resend up to
            // `MAX_EXTRA_CONFIRMATION_RESENDS` times unless preempted by a new session.
            let _ = tokio::time::timeout_at(deadline, async {
                if let Ok(pkt) = encrypt_confirmation() {
                    let _ = transport.send_confirmation(&pkt, &csk_meta).await;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                if let Ok(pkt) = encrypt_confirmation() {
                    let _ = transport.send_confirmation(&pkt, &csk_meta).await;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                if let Ok(pkt) = encrypt_confirmation() {
                    let _ = transport.send_confirmation(&pkt, &csk_meta).await;
                }
                // The last `notify` only means BlueZ accepted the value, not that
                // the controller transmitted it. Disconnecting now would drop it,
                // so give the link the same pause `publish_cancel` takes.
                tokio::time::sleep(NOTIFY_SETTLE).await;

                for _ in 0..MAX_EXTRA_CONFIRMATION_RESENDS {
                    let Some(remaining) =
                        deadline.checked_duration_since(tokio::time::Instant::now())
                    else {
                        break;
                    };
                    if remaining.is_zero() {
                        break;
                    }
                    let recv = match preempt_rx.as_mut() {
                        Some(rx) => {
                            if rx.try_recv().is_ok() {
                                break;
                            }
                            tokio::select! {
                                biased;
                                _ = rx => break,
                                res = transport.receive_response(remaining, &csk_meta) => res,
                            }
                        }
                        None => transport.receive_response(remaining, &csk_meta).await,
                    };
                    match recv {
                        Ok(ReceiveResult::Response(response_packet, _)) => {
                            let Ok(wrapper) = decrypt_encrypted_packet_with_csk_nonce(
                                &csk,
                                csk_meta.symmetric_algorithm,
                                &response_packet,
                            ) else {
                                continue;
                            };
                            if !Self::response_signature_authorized(&allowed_servers, &wrapper) {
                                continue;
                            }
                            if matches!(
                                classify_server_response(&allowed_servers, &challenge, &wrapper),
                                ServerResponseVerdict::Grant | ServerResponseVerdict::Denial
                            ) {
                                if let Ok(pkt) = encrypt_confirmation() {
                                    let _ = transport.send_confirmation(&pkt, &csk_meta).await;
                                }
                                tokio::time::sleep(NOTIFY_SETTLE).await;
                            }
                        }
                        Ok(ReceiveResult::Timeout) | Err(_) => break,
                    }
                }
            })
            .await;
            let _ = transport.finalize().await;
            drop(linger_guard);
        });
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
pub(crate) mod tests {
    use super::response_table::{refuse_unrecognised_payload_type, response_row, RESPONSE_ROWS};
    use super::*;
    use shared::protocol::pb::SignatureAlgorithm;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn paired_server(name: &str, keypair: &Ed25519KeyPair, allowed_users: &[&str]) -> PairedServer {
        PairedServer {
            name: name.to_string(),
            public_key: hex::encode(keypair.verifying_key_bytes()),
            allowed_users: allowed_users.iter().map(|user| user.to_string()).collect(),
            paired_at: chrono::Utc::now(),
            signature_algorithm: SignatureAlgorithm::Ed25519,
            protocol_version: shared::protocol::messages::PROTOCOL_VERSION_V2,
        }
    }

    /// The production filter: the servers that may answer for `username`.
    fn allowed_for(servers: &[PairedServer], username: &str) -> Vec<PairedServer> {
        let map: HashMap<String, PairedServer> = servers
            .iter()
            .map(|server| (server.name.clone(), server.clone()))
            .collect();
        servers_authorized_for(&map, username)
    }

    /// Two paired phones, each bound to one account.
    fn two_phones() -> (PairedServer, PairedServer, Ed25519KeyPair, Ed25519KeyPair) {
        let phone_a = Ed25519KeyPair::generate().unwrap();
        let phone_b = Ed25519KeyPair::generate().unwrap();
        (
            paired_server("phone-a", &phone_a, &["bob"]),
            paired_server("phone-b", &phone_b, &["alice"]),
            phone_a,
            phone_b,
        )
    }

    /// One correctly signed response per row of [`RESPONSE_ROWS`], answering
    /// `challenge` from `keypair`'s phone.
    ///
    /// A new row needs its case here: `every_response_table_row_is_reached_by_a_case`
    /// fails on a row this function does not cover.
    fn covering_cases(
        challenge: &[u8; 32],
        keypair: &Ed25519KeyPair,
    ) -> Vec<(PayloadType, WrapperMessage)> {
        vec![
            (
                PayloadType::AuthGrant,
                create_signed_auth_grant(*challenge, keypair).unwrap(),
            ),
            (
                PayloadType::AuthDenial,
                create_signed_auth_denial(*challenge, "user rejected", keypair).unwrap(),
            ),
        ]
    }

    /// Every row of the response table must be reachable by an input that
    /// produces exactly its verdict.
    ///
    /// The defect this catches: a row added (or re-typed) with no covering case,
    /// i.e. a payload type the table claims to answer for while nothing ever
    /// reaches it — the case the `else if` chain hid, where a new answer type
    /// silently fell through to `Unattributed` instead of naming its verdict.
    #[test]
    fn every_response_table_row_is_reached_by_a_case() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let allowed = vec![paired_server("phone", &keypair, &["bob"])];
        let challenge = [0x48u8; 32];
        let cases = covering_cases(&challenge, &keypair);

        for (index, row) in RESPONSE_ROWS.iter().enumerate() {
            let Some((_, wrapper)) = cases
                .iter()
                .find(|(payload_type, _)| *payload_type == row.payload_type)
            else {
                panic!(
                    "table row {index} ({}) has no covering case in `covering_cases`",
                    row.payload_type.as_str_name()
                );
            };

            // First match wins, so the case must land on *this* row and not on a
            // later one sharing its payload type.
            assert!(
                std::ptr::eq(
                    response_row(wrapper.payload_type).expect("a covered type has a row"),
                    row
                ),
                "`covering_cases` for {} selects a different row than the one under test",
                row.payload_type.as_str_name()
            );
            assert_eq!(
                classify_server_response(&allowed, &challenge, wrapper),
                row.verdict,
                "row {index} ({}) must produce its own verdict",
                row.payload_type.as_str_name()
            );
        }

        // ...and the converse: a case with no row would be dead, and a case for a
        // payload type the table does not answer is a missing row.
        for (payload_type, _) in &cases {
            assert!(
                response_row(*payload_type as i32).is_some(),
                "`covering_cases` builds {} but no table row answers for it",
                payload_type.as_str_name()
            );
        }
    }

    /// A payload type no row answers for is refused explicitly, and never takes
    /// the grant row's verdict.
    ///
    /// The fixture is a grant's bytes behind a type the protobuf enum does not
    /// define, re-signed over that type so the signature check is not what
    /// refuses it: the refusal must come from the dispatch, not from a verifier
    /// that happens to fail.
    ///
    /// The defect this catches: a fallback that reuses a row's verdict (an
    /// unrecognised type read as a grant, or as a denial), instead of the
    /// explicit [`refuse_unrecognised_payload_type`].
    #[test]
    fn an_unrecognised_payload_type_is_refused_and_never_grants() {
        const UNRECOGNISED: i32 = 99;

        let keypair = Ed25519KeyPair::generate().unwrap();
        let allowed = vec![paired_server("phone", &keypair, &["bob"])];
        let challenge = [0x49u8; 32];

        let mut wrapper = create_signed_auth_grant(challenge, &keypair).unwrap();
        wrapper.payload_type = UNRECOGNISED;
        sign_wrapper_message(&mut wrapper, &keypair).unwrap();

        // The frame is signed by the authorized phone over the type it declares,
        // so nothing upstream of the dispatch would drop it.
        assert!(
            AuthSession::response_signature_authorized(&allowed, &wrapper),
            "the fixture must pass the authorized-server signature filter"
        );
        assert!(
            response_row(UNRECOGNISED).is_none(),
            "no table row may answer for an unrecognised payload type"
        );

        let verdict = classify_server_response(&allowed, &challenge, &wrapper);
        assert_eq!(verdict, refuse_unrecognised_payload_type());
        assert_eq!(
            verdict,
            ServerResponseVerdict::Unattributed,
            "the unrecognised type must keep the verdict it produced before the table"
        );
        assert!(
            RESPONSE_ROWS.iter().all(|row| row.verdict != verdict),
            "an unrecognised payload type must not take any row's verdict"
        );
        assert_ne!(
            verdict,
            ServerResponseVerdict::Grant,
            "the grant arm must be unreachable for an unrecognised payload type"
        );
    }

    /// Phone B is paired for `alice`; the session authenticates `bob`, who is
    /// only allowed on phone A. Phone B's grant must not authenticate `bob`, and
    /// phone A's must.
    ///
    /// The defect this catches: response verification running against
    /// `state.paired_servers` (every paired phone) instead of the
    /// `allowed_users`-filtered set, which lets any paired device grant any
    /// account on the host.
    #[test]
    fn second_phone_cannot_grant_or_deny_for_another_user() {
        let (phone_a, phone_b, key_a, key_b) = two_phones();
        let servers = vec![phone_a, phone_b];
        let allowed = allowed_for(&servers, "bob");
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed.first().map(|s| s.name.as_str()), Some("phone-a"));

        let challenge = [0x42u8; 32];

        // Phone B signs a perfectly valid grant for this challenge.
        let grant_from_b = create_signed_auth_grant(challenge, &key_b).unwrap();
        assert_eq!(
            classify_server_response(&allowed, &challenge, &grant_from_b),
            ServerResponseVerdict::Unattributed,
            "phone B must not grant a session for bob"
        );
        assert!(
            !AuthSession::response_signature_authorized(&allowed, &grant_from_b),
            "phone B's signature must not pass the authorized-server filter"
        );

        // The same response from phone A is a grant.
        let grant_from_a = create_signed_auth_grant(challenge, &key_a).unwrap();
        assert_eq!(
            classify_server_response(&allowed, &challenge, &grant_from_a),
            ServerResponseVerdict::Grant
        );
        assert!(AuthSession::response_signature_authorized(
            &allowed,
            &grant_from_a
        ));

        // The filter is per-user, not per-key: with `alice` as the subject,
        // phone B is the authorized one and phone A is not.
        let allowed_alice = allowed_for(&servers, "alice");
        assert_eq!(
            classify_server_response(&allowed_alice, &challenge, &grant_from_b),
            ServerResponseVerdict::Grant
        );
        assert_eq!(
            classify_server_response(&allowed_alice, &challenge, &grant_from_a),
            ServerResponseVerdict::Unattributed
        );
    }

    /// A denial from a phone that is not allowed to answer for the user must not
    /// end that user's session: otherwise any paired device could veto logins
    /// for accounts it is not bound to.
    #[test]
    fn denial_from_a_disallowed_phone_cannot_deny_another_users_session() {
        let (phone_a, phone_b, key_a, key_b) = two_phones();
        let servers = vec![phone_a, phone_b];
        let allowed = allowed_for(&servers, "bob");
        let challenge = [0x43u8; 32];

        let denial_from_b = create_signed_auth_denial(challenge, "user rejected", &key_b).unwrap();
        assert_eq!(
            classify_server_response(&allowed, &challenge, &denial_from_b),
            ServerResponseVerdict::Unattributed,
            "phone B must not deny a session for bob"
        );

        let denial_from_a = create_signed_auth_denial(challenge, "user rejected", &key_a).unwrap();
        assert_eq!(
            classify_server_response(&allowed, &challenge, &denial_from_a),
            ServerResponseVerdict::Denial
        );
    }

    /// A response signed for a different session's challenge is not an answer to
    /// this one, even from an authorized phone.
    #[test]
    fn response_for_a_foreign_challenge_is_not_attributed() {
        let (phone_a, phone_b, key_a, _key_b) = two_phones();
        let servers = vec![phone_a, phone_b];
        let allowed = allowed_for(&servers, "bob");

        let this_session = [0x10u8; 32];
        let other_session = [0x11u8; 32];

        let foreign_grant = create_signed_auth_grant(other_session, &key_a).unwrap();
        assert_eq!(
            classify_server_response(&allowed, &this_session, &foreign_grant),
            ServerResponseVerdict::Unattributed
        );

        let foreign_denial =
            create_signed_auth_denial(other_session, "user rejected", &key_a).unwrap();
        assert_eq!(
            classify_server_response(&allowed, &this_session, &foreign_denial),
            ServerResponseVerdict::Unattributed
        );
    }

    /// Verification uses the algorithm negotiated at pairing time, taken from the
    /// `PairedServer`, not a hardcoded Ed25519: a server whose pairing recorded
    /// an unspecified algorithm cannot answer with an Ed25519 signature.
    #[test]
    fn declared_signature_algorithm_is_enforced_per_server() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let mut server = paired_server("phone", &keypair, &["bob"]);
        server.signature_algorithm = SignatureAlgorithm::Unspecified;

        let challenge = [0x44u8; 32];
        let grant = create_signed_auth_grant(challenge, &keypair).unwrap();
        assert_eq!(
            classify_server_response(&[server], &challenge, &grant),
            ServerResponseVerdict::Unattributed
        );
    }

    /// A non-grant/denial payload (a replayed request, a confirmation) must never
    /// be read as a decision.
    #[test]
    fn non_decision_payload_is_unattributed() {
        let (phone_a, phone_b, key_a, _key_b) = two_phones();
        let servers = vec![phone_a, phone_b];
        let allowed = allowed_for(&servers, "bob");
        let challenge = [0x45u8; 32];

        let confirmation = create_grant_confirmation(&challenge).unwrap();
        let mut wrapper = wrap_grant_confirmation(confirmation);
        sign_wrapper_message(&mut wrapper, &key_a).unwrap();

        assert_eq!(
            classify_server_response(&allowed, &challenge, &wrapper),
            ServerResponseVerdict::Unattributed
        );
        // The signature itself is valid for an authorized server, so only the
        // payload-type check stands between a confirmation and a grant.
        assert!(AuthSession::response_signature_authorized(
            &allowed, &wrapper
        ));
    }

    /// The transport tasks must be handed the authorized subset, never the full
    /// paired-server map.
    ///
    /// The defect this catches: `run_params` (or its caller) reading
    /// `state.paired_servers` again, which silently re-introduces the bypass even
    /// though `handle_authenticate` filtered correctly.
    #[tokio::test]
    async fn run_params_carries_only_the_servers_authorized_for_the_user() {
        let (phone_a, phone_b, _key_a, _key_b) = two_phones();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        paired.insert("phone-b".to_string(), phone_b);

        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        let state = Arc::new(DaemonState {
            config_manager: Arc::new(ClientConfigManager::new()),
            paired_servers: Arc::new(paired.clone()),
            keypair: Some(Ed25519KeyPair::generate().unwrap()),
            csk: Some(ClientSymmetricKey::generate().unwrap()),
            hostname: "host".to_string(),
            udp_socket,
            udp_dispatcher,
            init_error: None,
            warned_incompatible_servers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
        });

        let session = AuthSession {
            allowed_servers: Arc::new(servers_authorized_for(&paired, "bob")),
            state,
            username: "bob".to_string(),
            challenge: [0x46u8; 32],
            caller: CallerContext {
                pam_service: "sudo".to_string(),
                process_name: "sudo".to_string(),
                command_preview: "sudo -i".to_string(),
            },
            tty_present: true,
            csk_meta: CskMetadata::default(),
            transports: EnabledTransports {
                network: true,
                ble: false,
            },
            cancel_registry: None,
            request_id: None,
        };

        let run = session.run_params();
        assert_eq!(
            run.allowed_servers.len(),
            1,
            "the transport tasks must not receive every paired server"
        );
        assert_eq!(
            run.allowed_servers.first().map(|s| s.name.as_str()),
            Some("phone-a")
        );
        assert_eq!(run.username, "bob");
        assert_eq!(run.challenge, [0x46u8; 32]);
    }

    /// The same `DaemonState` every test in this module shares: healthy keys, the
    /// fixture's paired servers, and a loopback socket.
    async fn test_state(paired: HashMap<String, PairedServer>) -> DaemonState {
        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        DaemonState {
            config_manager: Arc::new(ClientConfigManager::new()),
            paired_servers: Arc::new(paired),
            keypair: Some(Ed25519KeyPair::generate().unwrap()),
            csk: Some(ClientSymmetricKey::generate().unwrap()),
            hostname: "host".to_string(),
            udp_socket,
            udp_dispatcher,
            init_error: None,
            warned_incompatible_servers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
        }
    }

    #[tokio::test]
    async fn legacy_protocol_v1_server_is_refused_and_warned_once_per_pairing() {
        let kp = Ed25519KeyPair::generate().unwrap();
        let mut legacy = paired_server("legacy-phone", &kp, &["bob"]);
        legacy.protocol_version = 1;
        let legacy_pk = legacy.public_key.clone();

        let mut paired = HashMap::new();
        paired.insert(legacy_pk.clone(), legacy);
        let state = Arc::new(test_state(paired).await);

        let mut session1 =
            AuthSession::new(state.clone(), "bob".to_string(), caller(), true).unwrap();
        let first_allowed = session1.authorize(&state.paired_servers);
        assert!(
            first_allowed.is_empty(),
            "legacy v1 pairing must be refused for v2 auth"
        );
        assert!(
            state
                .warned_incompatible_servers
                .lock()
                .unwrap()
                .contains(&legacy_pk),
            "first check must record the incompatible server key so it warns once"
        );

        let mut session2 =
            AuthSession::new(state.clone(), "bob".to_string(), caller(), true).unwrap();
        let second_allowed = session2.authorize(&state.paired_servers);
        assert!(second_allowed.is_empty());
        assert_eq!(state.warned_incompatible_servers.lock().unwrap().len(), 1);
    }

    fn caller() -> CallerContext {
        CallerContext {
            pam_service: "sudo".to_string(),
            process_name: "sudo".to_string(),
            command_preview: "sudo -i".to_string(),
        }
    }

    /// The real session — built by the production constructor and authorized by
    /// the production filter — must hand the transports only the phone paired for
    /// *this* user, and no verification may consult the other one.
    ///
    /// The defect this catches: `AuthSession` storing `state.paired_servers`
    /// instead of the `allowed_users`-filtered set (in `authorize` or in whatever
    /// `handle_authenticate` calls instead of it), which lets the second phone
    /// grant *or* deny another account's session and hands it a BLE verifier.
    #[tokio::test]
    async fn a_second_phone_never_reaches_verification_for_another_users_session() {
        let (phone_a, phone_b, key_a, key_b) = two_phones();
        // Only the BLE assertion below consumes the second phone's key.
        #[cfg(feature = "ble")]
        let other_key = phone_b.public_key.clone();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        paired.insert("phone-b".to_string(), phone_b);

        let state = Arc::new(test_state(paired.clone()).await);
        let mut session =
            AuthSession::new(state, "bob".to_string(), caller(), true).expect("session");

        // Production authorization, not a set this test assembled itself.
        session.authorize(&paired);

        assert_eq!(
            session.allowed_servers.len(),
            1,
            "the session must hold exactly the phone paired for bob"
        );
        assert_eq!(
            session.allowed_servers.first().map(|s| s.name.as_str()),
            Some("phone-a")
        );

        #[cfg(feature = "ble")]
        {
            // The BLE transport builds one verifier per entry of this map, so it
            // must carry phone-a's key and nothing else.
            let by_key = session.allowed_servers_by_key();
            assert_eq!(by_key.len(), 1);
            assert!(
                !by_key.contains_key(&other_key),
                "phone-b must not get a BLE verifier for bob's session"
            );
        }

        // What the transport tasks actually receive.
        let run = session.run_params();
        assert_eq!(run.allowed_servers.len(), 1);
        assert_eq!(run.allowed_servers[0].name, "phone-a");
        assert_eq!(run.username, "bob");

        // ...and phone-b's grant for this very challenge does not pass either
        // check the transport path makes with that set.
        let grant_from_b = create_signed_auth_grant(run.challenge, &key_b).unwrap();
        assert!(
            !AuthSession::response_signature_authorized(&run.allowed_servers, &grant_from_b),
            "phone-b's signature must not pass the filter run_params handed out"
        );
        assert_eq!(
            classify_server_response(&run.allowed_servers, &run.challenge, &grant_from_b),
            ServerResponseVerdict::Unattributed
        );

        // The allowed phone still works through the same set.
        let grant_from_a = create_signed_auth_grant(run.challenge, &key_a).unwrap();
        assert_eq!(
            classify_server_response(&run.allowed_servers, &run.challenge, &grant_from_a),
            ServerResponseVerdict::Grant
        );
    }

    /// A transport that records the order of the calls it receives.
    struct RecordingTransport {
        events: Mutex<Vec<&'static str>>,
    }

    impl Transport for RecordingTransport {
        async fn send_request(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn receive_response(
            &self,
            _timeout: Duration,
            _csk_meta: &CskMetadata,
        ) -> Result<ReceiveResult, AuthHandlerError> {
            Ok(ReceiveResult::Timeout)
        }

        async fn send_confirmation(
            &self,
            _packet: &EncryptedPacket,
            _csk_meta: &CskMetadata,
        ) -> Result<(), AuthHandlerError> {
            self.events.lock().await.push("confirmation");
            Ok(())
        }

        async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            self.events.lock().await.push("cancel");
            Ok(())
        }

        async fn finalize(&self) -> Result<(), AuthHandlerError> {
            self.events.lock().await.push("finalize");
            Ok(())
        }
    }

    /// The transport that concluded the session is released only after its last
    /// confirmation send, and only after that send has had time to reach the
    /// air.
    ///
    /// The defect this catches: any teardown ahead of the last `send`, which on
    /// BLE (`finalize` → `do_shutdown` → `device.disconnect`) disconnects the
    /// phone before the notification reaches it — the phone then retransmits its
    /// grant for 10 s and reports failure — an early return that releases it not
    /// at all, and a release issued immediately after the third `send`, which
    /// drops the frame instead of transmitting it (the elapsed-time assertion
    /// below: two 150 ms pauses plus the [`NOTIFY_SETTLE`] pause is 350 ms).
    #[tokio::test]
    async fn the_concluding_transport_is_released_only_after_its_last_confirmation() {
        let transport = Arc::new(RecordingTransport {
            events: Mutex::new(Vec::new()),
        });
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk: ClientSymmetricKey::generate().unwrap(),
            csk_meta: CskMetadata::default(),
            challenge: [0x48u8; 32],
            username: "bob".to_string(),
            allowed_servers: Arc::new(Vec::new()),
        };

        let started = Instant::now();
        AuthSession::send_confirmation_background(transport.clone(), &run).await;

        // The three sends happen in the spawned task.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if transport.events.lock().await.last() == Some(&"finalize") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the confirmation task never released the transport"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert_eq!(
            *transport.events.lock().await,
            vec!["confirmation", "confirmation", "confirmation", "finalize"],
            "the transport must outlive every confirmation send"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(350),
            "the last notification was not given time to reach the air: released after {:?}, \
             which is less than the 2 x 150 ms between the sends plus the {NOTIFY_SETTLE:?} settle",
            started.elapsed()
        );
    }

    /// The teardown table itself, for both winners and both conclusions.
    ///
    /// The defect this catches: `finalize_ble` or `cancel_ble` becoming `true`
    /// for a BLE winner (the `winner != WinningTransport::Ble` guard dropped from
    /// the caller's branch), which disconnects the phone that just granted or
    /// denied while its last notification — and, on a denial, the
    /// acknowledgement — is still in flight.
    #[cfg(feature = "ble")]
    #[test]
    fn the_winning_transport_is_never_dismissed_by_the_losing_side() {
        assert_eq!(
            success_teardown(WinningTransport::Ble),
            Teardown {
                cancel_udp: true,
                cancel_ble: false,
                finalize_ble: false,
            },
            "a BLE winner keeps its link: the confirmation task owns its teardown"
        );
        assert_eq!(
            denial_teardown(WinningTransport::Ble),
            Teardown {
                cancel_udp: true,
                cancel_ble: false,
                finalize_ble: false,
            },
            "a BLE winner keeps its link until its denial acknowledgement is out"
        );

        assert_eq!(
            success_teardown(WinningTransport::Udp),
            Teardown {
                cancel_udp: false,
                cancel_ble: true,
                finalize_ble: true,
            },
            "a granted UDP winner is not re-cancelled, and the BLE loser is cancelled and released"
        );
        assert_eq!(
            denial_teardown(WinningTransport::Udp),
            Teardown {
                cancel_udp: true,
                cancel_ble: false,
                finalize_ble: true,
            },
            "a UDP denial still cancels over UDP, and only releases the BLE loser"
        );
    }

    /// A transport that hands back one canned frame, then times out, and keeps the
    /// peer the handler asks it to record.
    struct ScriptedTransport {
        frame: Mutex<Option<(EncryptedPacket, std::net::SocketAddr)>>,
        recorded: std::sync::Mutex<Option<std::net::SocketAddr>>,
    }

    impl ScriptedTransport {
        fn new(packet: EncryptedPacket, from: std::net::SocketAddr) -> Self {
            Self {
                frame: Mutex::new(Some((packet, from))),
                recorded: std::sync::Mutex::new(None),
            }
        }

        fn script(&self, packet: EncryptedPacket, from: std::net::SocketAddr) {
            *self.frame.try_lock().unwrap() = Some((packet, from));
        }
        fn recorded(&self) -> Option<std::net::SocketAddr> {
            *self.recorded.lock().unwrap()
        }
    }

    impl Transport for ScriptedTransport {
        async fn send_request(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn receive_response(
            &self,
            _timeout: Duration,
            _csk_meta: &CskMetadata,
        ) -> Result<ReceiveResult, AuthHandlerError> {
            match self.frame.lock().await.take() {
                Some((packet, addr)) => Ok(ReceiveResult::Response(packet, addr)),
                None => Ok(ReceiveResult::Timeout),
            }
        }

        async fn send_confirmation(
            &self,
            _packet: &EncryptedPacket,
            _csk_meta: &CskMetadata,
        ) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        fn record_authenticated_peer(&self, addr: std::net::SocketAddr) {
            *self.recorded.lock().unwrap() = Some(addr);
        }
    }

    /// Only a response that passed authorization may become the peer the
    /// confirmation is unicast to.
    ///
    /// The defect this catches: recording the datagram's source before (or
    /// without) `response_signature_authorized` — moving
    /// `record_authenticated_peer` above the check, or back into the transport's
    /// receive path as it was before this fix — which lets any host on the link
    /// redirect the unicast `GrantConfirmation` and `AuthenticationCancel`.
    #[tokio::test]
    async fn only_an_authorized_response_becomes_the_recorded_peer() {
        let (phone_a, _phone_b, key_a, key_b) = two_phones();
        let csk = ClientSymmetricKey::generate().unwrap();
        let csk_meta = CskMetadata::default();
        let challenge = [0x4Au8; 32];
        let from = std::net::SocketAddr::from(([127, 0, 0, 2], 41_000));

        let encrypt = |wrapper: &WrapperMessage| {
            create_encrypted_packet_with_csk_nonce(
                &csk,
                csk_meta.symmetric_algorithm,
                csk_meta.hash_algorithm,
                wrapper,
            )
            .unwrap()
        };

        // Phone B is paired for alice and may not answer for bob.
        let foreign = create_signed_auth_grant(challenge, &key_b).unwrap();
        let transport = Arc::new(ScriptedTransport::new(encrypt(&foreign), from));
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk: csk.clone(),
            csk_meta,
            challenge,
            username: "bob".to_string(),
            allowed_servers: Arc::new(vec![phone_a]),
        };
        let mut nonce_cache = HashSet::new();

        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, WaitOutcome::Unattributable));
        assert_eq!(
            transport.recorded(),
            None,
            "an unauthorized response must not become the unicast target"
        );

        // The allowed phone's grant, from the same address, is recorded.
        let allowed = create_signed_auth_grant(challenge, &key_a).unwrap();
        transport.script(encrypt(&allowed), from);
        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, WaitOutcome::Response(_, _)));
        assert_eq!(transport.recorded(), Some(from));
    }

    /// A decryptable frame from a phone that may not answer for this user is not
    /// an unanswered request: the retransmission interval must stay where it is.
    ///
    /// The defect this catches: `wait_for_response` reporting "unattributable" as
    /// a timeout (`Ok(None)`/`WaitOutcome::Timeout`), which makes the retry loop
    /// double the interval on every frame any paired phone emits and thins the
    /// requests aimed at the phone that is allowed to grant.
    #[tokio::test]
    async fn an_unattributable_frame_does_not_advance_the_retransmission_backoff() {
        let (phone_a, phone_b, _key_a, key_b) = two_phones();
        assert!(
            !phone_b.is_user_allowed("bob"),
            "phone-b must be paired for another account for this test to mean anything"
        );
        let csk = ClientSymmetricKey::generate().unwrap();
        let csk_meta = CskMetadata::default();
        let challenge = [0x47u8; 32];

        // Phone B, which is paired for alice, signs a perfectly valid grant for
        // bob's session.
        let grant_from_b = create_signed_auth_grant(challenge, &key_b).unwrap();
        let packet = create_encrypted_packet_with_csk_nonce(
            &csk,
            csk_meta.symmetric_algorithm,
            csk_meta.hash_algorithm,
            &grant_from_b,
        )
        .unwrap();

        let transport = Arc::new(ScriptedTransport::new(
            packet,
            std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)),
        ));
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk,
            csk_meta,
            challenge,
            username: "bob".to_string(),
            // Only phone-a may answer for bob; phone-b is the interloper.
            allowed_servers: Arc::new(vec![phone_a]),
        };
        let mut nonce_cache = HashSet::new();

        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, WaitOutcome::Unattributable),
            "phone-b is paired but not allowed to answer for bob"
        );
        assert!(
            !outcome.retransmission_unanswered(),
            "an unattributable frame must not advance the backoff"
        );

        // The same wait with nothing left to deliver is a real timeout, and that
        // one does advance it.
        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, WaitOutcome::Timeout));
        assert!(outcome.retransmission_unanswered());
    }

    /// A frame that does not authenticate must not conclude the attempt, must not
    /// buy the sender a wider retransmission interval, and must not be retained.
    ///
    /// Any host on the link can put such a frame on the wire — a well-formed
    /// protobuf whose AEAD tag does not verify — so it may neither end the wait
    /// for the phone that may answer nor cost the session memory.
    ///
    /// The defects this catches: `wait_for_response` returning the decryption
    /// error (`Err(e.into())`), which ends the attempt — with BLE off the session
    /// is over, and with BLE up the UDP reply is discarded for the rest of the
    /// session, so a grant only that transport carries is never seen; and
    /// inserting the frame's fingerprint into the nonce cache ahead of the AEAD
    /// check, which lets an unauthenticated host retain up to one datagram's
    /// worth of state per frame for the life of the session.
    #[tokio::test]
    async fn a_frame_that_does_not_authenticate_does_not_conclude_the_wait() {
        let (phone_a, _phone_b, key_a, _key_b) = two_phones();
        let csk = ClientSymmetricKey::generate().unwrap();
        let csk_meta = CskMetadata::default();
        let challenge = [0x4Bu8; 32];
        let from = std::net::SocketAddr::from(([127, 0, 0, 2], 41_001));

        // Well-formed protobuf, random ciphertext and temporal identifier: no
        // AEAD tag can verify under this session's CSK.
        let garbage = EncryptedPacket {
            temporal_identifier: vec![0x11u8; 16],
            encryption_algorithm: csk_meta.symmetric_algorithm as i32,
            ciphertext: vec![0xAAu8; 32],
        };

        let transport = Arc::new(ScriptedTransport::new(garbage, from));
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk: csk.clone(),
            csk_meta,
            challenge,
            username: "bob".to_string(),
            allowed_servers: Arc::new(vec![phone_a]),
        };
        let mut nonce_cache = HashSet::new();

        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .expect("a frame that does not authenticate must not conclude the wait");
        assert!(
            matches!(outcome, WaitOutcome::Unattributable),
            "an unauthenticated frame is not a response to this request"
        );
        assert!(
            !outcome.retransmission_unanswered(),
            "a dropped frame must not advance the backoff"
        );
        assert_eq!(
            transport.recorded(),
            None,
            "a frame that does not authenticate must not become the unicast target"
        );
        assert!(
            nonce_cache.is_empty(),
            "a frame that never authenticated must not be retained"
        );

        // ...and the authorized phone's grant concludes it, and is the only thing
        // the cache holds afterwards.
        let grant = create_signed_auth_grant(challenge, &key_a).unwrap();
        let packet = create_encrypted_packet_with_csk_nonce(
            &csk,
            csk_meta.symmetric_algorithm,
            csk_meta.hash_algorithm,
            &grant,
        )
        .unwrap();
        transport.script(packet, from);
        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, WaitOutcome::Response(_, _)));
        assert_eq!(transport.recorded(), Some(from));
        assert_eq!(
            nonce_cache.len(),
            1,
            "only the frame that authenticated may be retained"
        );
    }

    /// An accepted frame is retained, a second arrival of it is refused as a
    /// replay, and a *different* frame from the same phone is not.
    ///
    /// The defects this catches: moving the nonce insertion behind the AEAD check
    /// without keeping the check ahead of it — or dropping the insertion
    /// altogether — which leaves nothing to compare against, so the same signed
    /// grant is answered and acted on again on every resend; and fingerprinting
    /// less than the whole frame, e.g. only `temporal_identifier` — the sixteen
    /// bytes every frame one phone sends within a 60 s window shares — which
    /// refuses a genuinely fresh response as a replay of an earlier one.
    #[tokio::test]
    async fn an_accepted_frame_is_retained_and_a_replay_of_it_is_refused() {
        let (phone_a, _phone_b, key_a, _key_b) = two_phones();
        let csk = ClientSymmetricKey::generate().unwrap();
        let csk_meta = CskMetadata::default();
        let challenge = [0x4Cu8; 32];
        let from = std::net::SocketAddr::from(([127, 0, 0, 2], 41_002));

        let grant = create_signed_auth_grant(challenge, &key_a).unwrap();
        let packet = create_encrypted_packet_with_csk_nonce(
            &csk,
            csk_meta.symmetric_algorithm,
            csk_meta.hash_algorithm,
            &grant,
        )
        .unwrap();

        let transport = Arc::new(ScriptedTransport::new(packet.clone(), from));
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk,
            csk_meta,
            challenge,
            username: "bob".to_string(),
            allowed_servers: Arc::new(vec![phone_a]),
        };
        let mut nonce_cache = HashSet::new();

        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(matches!(outcome, WaitOutcome::Response(_, _)));
        assert_eq!(
            nonce_cache.len(),
            1,
            "the accepted frame must be retained, or a resend cannot be told apart"
        );

        // The same authenticated frame again: refused, not acted on twice, and no
        // wider interval.
        transport.script(packet.clone(), from);
        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, WaitOutcome::Unattributable),
            "a resend of an accepted frame must not be processed a second time"
        );
        assert!(
            !outcome.retransmission_unanswered(),
            "a replayed frame is a drop, not an unanswered request"
        );
        assert_eq!(nonce_cache.len(), 1);

        // A second frame from the same phone in the same 60 s window: the same
        // `temporal_identifier` byte for byte, a different ciphertext (fresh
        // random nonce). It answers this request and is not a replay of the first,
        // so the key must cover the ciphertext as well as the identifier.
        use prost::Message as _;
        let second_grant = create_signed_auth_grant(challenge, &key_a).unwrap();
        let aad = shared::crypto::encrypted_packet_aad(
            csk_meta.symmetric_algorithm as i32,
            &packet.temporal_identifier,
        );
        let distinct_frame = EncryptedPacket {
            temporal_identifier: packet.temporal_identifier.clone(),
            encryption_algorithm: csk_meta.symmetric_algorithm as i32,
            ciphertext: shared::crypto::encrypt_with_csk_and_random_nonce(
                &run.csk,
                csk_meta.symmetric_algorithm,
                &second_grant.encode_to_vec(),
                &aad,
            )
            .unwrap(),
        };
        assert_eq!(
            distinct_frame.temporal_identifier, packet.temporal_identifier,
            "this case is only meaningful if both frames share their identifier"
        );
        assert_ne!(
            distinct_frame.ciphertext, packet.ciphertext,
            "the two frames must differ somewhere the replay key covers"
        );
        transport.script(distinct_frame, from);
        let outcome = AuthSession::wait_for_response(
            &transport,
            Duration::from_millis(1),
            &run,
            &mut nonce_cache,
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, WaitOutcome::Response(_, _)),
            "a different frame from the same phone is not a replay of the accepted one"
        );
        assert_eq!(
            nonce_cache.len(),
            2,
            "both authenticated frames must be retained, one entry each"
        );
    }

    /// A transport that answers every request with a fresh frame signed by a
    /// phone that may not answer for this user, counting the requests it is
    /// asked to send.
    struct UnattributableFlood {
        csk: ClientSymmetricKey,
        grant: WrapperMessage,
        sends: AtomicUsize,
    }

    /// How many requests the flood will answer before it gives up. Only a loop
    /// that re-sends per frame ever reaches it; it exists so such a loop fails
    /// the test instead of running to the 120 s session timeout.
    const FLOOD_CAP: usize = 64;

    impl Transport for UnattributableFlood {
        async fn send_request(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            let sent = self.sends.fetch_add(1, Ordering::SeqCst);
            if sent >= FLOOD_CAP {
                // Bound a broken loop: once the count is already fatal there is
                // no point spinning for the rest of the session timeout.
                return Err(AuthHandlerError::BleError("flood cap reached".to_string()));
            }
            Ok(())
        }

        async fn receive_response(
            &self,
            _timeout: Duration,
            csk_meta: &CskMetadata,
        ) -> Result<ReceiveResult, AuthHandlerError> {
            // A fresh nonce per frame, so the replay cache does not turn these
            // into timeouts: this is what a paired device holding the CSK can
            // put on the link.
            let packet = create_encrypted_packet_with_csk_nonce(
                &self.csk,
                csk_meta.symmetric_algorithm,
                csk_meta.hash_algorithm,
                &self.grant,
            )
            .unwrap();
            Ok(ReceiveResult::Response(
                packet,
                std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)),
            ))
        }

        async fn send_confirmation(
            &self,
            _packet: &EncryptedPacket,
            _csk_meta: &CskMetadata,
        ) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }
    }

    /// A paired device that holds the CSK must not buy one client request per
    /// frame it emits.
    ///
    /// The defect this catches: the retry loop re-sending immediately after an
    /// `Unattributable` frame instead of letting the current retransmission
    /// interval elapse, which lets such a device drive the client's request rate
    /// for the whole session timeout.
    ///
    /// The session runs on its own worker because the broken loop never awaits
    /// anything that is pending: it would starve a current-thread runtime and
    /// turn this measurement into a 120 s spin instead of a 550 ms one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unattributable_frame_does_not_buy_an_extra_request() {
        let (phone_a, _phone_b, _key_a, key_b) = two_phones();
        let csk = ClientSymmetricKey::generate().unwrap();
        let csk_meta = CskMetadata::default();
        let challenge = [0x49u8; 32];

        let grant = create_signed_auth_grant(challenge, &key_b).unwrap();
        let request = grant.clone();

        let transport = Arc::new(UnattributableFlood {
            csk: csk.clone(),
            grant,
            sends: AtomicUsize::new(0),
        });
        let run = Arc::new(AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk,
            csk_meta,
            challenge,
            username: "bob".to_string(),
            // Only phone-a may answer for bob; phone-b floods the session.
            allowed_servers: Arc::new(vec![phone_a]),
        });

        let win = transport.clone();
        let session = tokio::spawn(async move {
            AuthSession::authenticate_with_transport(win, &request, run).await
        });

        // The session itself runs until its 120 s timeout; only this window is
        // measured.
        let window = Duration::from_millis(550);
        tokio::time::sleep(window).await;
        let sends = transport.sends.load(Ordering::SeqCst);
        let still_waiting = !session.is_finished();
        session.abort();

        assert!(sends >= 1, "the loop must have sent at least one request");
        assert!(
            sends <= 3,
            "{} requests in {:?}: an unattributable frame must not buy a request \
             (200 ms retry interval, so only the sends at 0, 200 and 400 ms fit in the window)",
            sends,
            window
        );
        assert!(
            still_waiting,
            "the session concluded inside the window, so nothing was measured"
        );
    }

    #[cfg(feature = "ble")]
    struct PermitAndLateGrantTransport {
        permit: std::sync::Mutex<Option<tokio::sync::OwnedMutexGuard<()>>>,
        late_rx: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<EncryptedPacket>>>,
        finalized: std::sync::atomic::AtomicBool,
    }

    #[cfg(feature = "ble")]
    impl PermitAndLateGrantTransport {
        fn new(
            permit_mutex: Arc<tokio::sync::Mutex<()>>,
        ) -> (
            Arc<Self>,
            tokio::sync::mpsc::UnboundedSender<EncryptedPacket>,
        ) {
            let guard = permit_mutex.try_lock_owned().expect("permit must be free");
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            (
                Arc::new(Self {
                    permit: std::sync::Mutex::new(Some(guard)),
                    late_rx: Mutex::new(Some(rx)),
                    finalized: std::sync::atomic::AtomicBool::new(false),
                }),
                tx,
            )
        }
    }

    #[cfg(feature = "ble")]
    impl Transport for PermitAndLateGrantTransport {
        async fn send_request(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn receive_response(
            &self,
            timeout: Duration,
            _csk_meta: &CskMetadata,
        ) -> Result<ReceiveResult, AuthHandlerError> {
            let mut rx_guard = self.late_rx.lock().await;
            let Some(rx) = rx_guard.as_mut() else {
                tokio::time::sleep(timeout).await;
                return Ok(ReceiveResult::Timeout);
            };
            match tokio::time::timeout(timeout, rx.recv()).await {
                Ok(Some(packet)) => Ok(ReceiveResult::Response(
                    packet,
                    std::net::SocketAddr::from(([127, 0, 0, 2], 41_000)),
                )),
                _ => Ok(ReceiveResult::Timeout),
            }
        }

        async fn send_confirmation(
            &self,
            _packet: &EncryptedPacket,
            _csk_meta: &CskMetadata,
        ) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn finalize(&self) -> Result<(), AuthHandlerError> {
            self.finalized.store(true, Ordering::SeqCst);
            let _ = self.permit.lock().unwrap().take();
            Ok(())
        }
    }

    #[cfg(feature = "ble")]
    #[tokio::test]
    async fn deadline_aborts_transports_and_releases_permit_before_answering() {
        let (phone_a, _phone_b, key_a, _key_b) = two_phones();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        let state = Arc::new(test_state(paired.clone()).await);
        let csk = state.csk.clone().unwrap();
        let mut session1 =
            AuthSession::new(state.clone(), "bob".to_string(), caller(), true).unwrap();
        session1.authorize(&paired);
        let csk_meta = session1.csk_meta;
        let permit_mutex = Arc::new(tokio::sync::Mutex::new(()));
        let (ble1, late_tx1) = PermitAndLateGrantTransport::new(permit_mutex.clone());
        let (udp1, _udp_tx1) =
            PermitAndLateGrantTransport::new(Arc::new(tokio::sync::Mutex::new(())));
        let req1 = wrap_auth_request(
            create_auth_request_with_challenge("bob", "host", &[0x55u8; 32]).unwrap(),
        );
        let (_cancel_tx1, cancel_rx1) = oneshot::channel();

        let res1 = session1
            .race_transports(
                &Some(ble1.clone()),
                &udp1,
                &req1,
                cancel_rx1,
                tokio::time::Instant::now() + Duration::from_millis(20),
            )
            .await;
        assert!(matches!(res1, Err(AuthHandlerError::Timeout)));
        assert!(
            ble1.finalized.load(Ordering::SeqCst),
            "BLE transport must be finalized before Timeout returns"
        );
        assert!(
            permit_mutex.try_lock().is_ok(),
            "BLE permit must be free immediately when Timeout returns"
        );

        // Send a late grant to the expired attempt; it must not block or affect attempt 2.
        let late_grant_wrapper = create_signed_auth_grant(session1.challenge, &key_a).unwrap();
        let late_grant = create_encrypted_packet_with_csk_nonce(
            &csk,
            csk_meta.symmetric_algorithm,
            csk_meta.hash_algorithm,
            &late_grant_wrapper,
        )
        .unwrap();
        let _ = late_tx1.send(late_grant);

        let (ble2, ble_tx2) = PermitAndLateGrantTransport::new(permit_mutex.clone());
        let (udp2, _udp_tx2) =
            PermitAndLateGrantTransport::new(Arc::new(tokio::sync::Mutex::new(())));
        let mut session2 = AuthSession::new(state, "bob".to_string(), caller(), true).unwrap();
        session2.authorize(&paired);
        let grant2 = create_encrypted_packet_with_csk_nonce(
            &csk,
            csk_meta.symmetric_algorithm,
            csk_meta.hash_algorithm,
            &create_signed_auth_grant(session2.challenge, &key_a).unwrap(),
        )
        .unwrap();
        ble_tx2.send(grant2).unwrap();
        let (_cancel_tx2, cancel_rx2) = oneshot::channel();

        let res2 = session2
            .race_transports(
                &Some(ble2.clone()),
                &udp2,
                &req1,
                cancel_rx2,
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await;
        assert!(
            res2.is_ok(),
            "attempt 2 must succeed after attempt 1 timed out"
        );
    }

    #[cfg(feature = "dev-state-override")]
    pub(crate) static TEST_STATE_DIR_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    #[cfg(feature = "dev-state-override")]
    #[tokio::test]
    async fn daemon_starts_degraded_instead_of_exiting_on_corrupt_or_world_readable_state_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "tapauth-degraded-startup-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let servers_path = dir.join("paired_servers.json");
        std::fs::write(&servers_path, b"[]").unwrap();
        std::fs::set_permissions(&servers_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cfg_path = dir.join("client_config.json");
        std::fs::write(&cfg_path, b"{truncated").unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let _guard = TEST_STATE_DIR_LOCK.lock().await;
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prev = std::env::var_os("TAPAUTH_STATE_DIR");
        std::env::set_var("TAPAUTH_STATE_DIR", &dir);

        let state_res = DaemonState::new(sock);

        match prev {
            Some(v) => std::env::set_var("TAPAUTH_STATE_DIR", v),
            None => std::env::remove_var("TAPAUTH_STATE_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);

        let state = state_res.expect("corrupt/0644 state files must degrade startup, not exit");
        assert!(state.paired_servers.is_empty());
        assert!(state.get_init_error().is_some());
    }

    #[test]
    fn pam_timeout_is_clamped_to_daemon_max_and_zero_uses_daemon_default() {
        assert_eq!(clamp_pam_timeout(Some(0), 45), Duration::from_secs(45));
        assert_eq!(clamp_pam_timeout(None, 45), Duration::from_secs(45));
        assert_eq!(clamp_pam_timeout(Some(15), 45), Duration::from_secs(15));
        assert_eq!(
            clamp_pam_timeout(Some(4_000_000_000), 45),
            Duration::from_secs(45)
        );
        assert_eq!(
            clamp_pam_timeout(Some(u32::MAX), 9_999),
            Duration::from_secs(shared::config::MAX_PAM_TIMEOUT_SECS)
        );
    }

    #[cfg(feature = "ble")]
    struct ImmediateFailTransport;

    #[cfg(feature = "ble")]
    impl Transport for ImmediateFailTransport {
        async fn send_request(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Err(AuthHandlerError::TransportDisabled)
        }

        async fn receive_response(
            &self,
            _timeout: Duration,
            _csk_meta: &CskMetadata,
        ) -> Result<ReceiveResult, AuthHandlerError> {
            Err(AuthHandlerError::TransportDisabled)
        }

        async fn send_confirmation(
            &self,
            _packet: &EncryptedPacket,
            _csk_meta: &CskMetadata,
        ) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
            Ok(())
        }

        async fn finalize(&self) -> Result<(), AuthHandlerError> {
            Ok(())
        }
    }

    #[cfg(feature = "ble")]
    #[tokio::test]
    async fn deadline_returns_timeout_when_ble_already_disabled() {
        let (phone_a, _phone_b, _key_a, _key_b) = two_phones();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        let state = Arc::new(test_state(paired.clone()).await);
        let mut session = AuthSession::new(state, "bob".to_string(), caller(), true).unwrap();
        session.authorize(&paired);
        let (udp, _udp_tx) =
            PermitAndLateGrantTransport::new(Arc::new(tokio::sync::Mutex::new(())));
        let req = wrap_auth_request(
            create_auth_request_with_challenge("bob", "host", &[0x66u8; 32]).unwrap(),
        );
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let no_ble: Option<Arc<ImmediateFailTransport>> = None;

        let res = session
            .race_transports(
                &no_ble,
                &udp,
                &req,
                cancel_rx,
                tokio::time::Instant::now() + Duration::from_millis(50),
            )
            .await;
        assert!(matches!(res, Err(AuthHandlerError::Timeout)));
    }

    #[cfg(feature = "ble")]
    #[tokio::test]
    async fn deadline_returns_timeout_when_udp_already_failed() {
        let (phone_a, _phone_b, _key_a, _key_b) = two_phones();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        let state = Arc::new(test_state(paired.clone()).await);
        let mut session = AuthSession::new(state, "bob".to_string(), caller(), true).unwrap();
        session.authorize(&paired);
        let (ble, _ble_tx) =
            PermitAndLateGrantTransport::new(Arc::new(tokio::sync::Mutex::new(())));
        let udp = Arc::new(ImmediateFailTransport);
        let req = wrap_auth_request(
            create_auth_request_with_challenge("bob", "host", &[0x67u8; 32]).unwrap(),
        );
        let (_cancel_tx, cancel_rx) = oneshot::channel();

        let res = session
            .race_transports(
                &Some(ble),
                &udp,
                &req,
                cancel_rx,
                tokio::time::Instant::now() + Duration::from_millis(50),
            )
            .await;
        assert!(matches!(res, Err(AuthHandlerError::Timeout)));
    }

    #[tokio::test]
    async fn retransmissions_encrypt_with_fresh_nonces() {
        struct CapturePackets {
            sent: Mutex<Vec<Vec<u8>>>,
        }
        impl Transport for CapturePackets {
            async fn send_request(&self, packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
                self.sent.lock().await.push(packet.ciphertext.clone());
                Ok(())
            }
            async fn receive_response(
                &self,
                timeout: Duration,
                _csk_meta: &CskMetadata,
            ) -> Result<ReceiveResult, AuthHandlerError> {
                tokio::time::sleep(timeout).await;
                Ok(ReceiveResult::Timeout)
            }
            async fn send_confirmation(
                &self,
                _packet: &EncryptedPacket,
                _csk_meta: &CskMetadata,
            ) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn finalize(&self) -> Result<(), AuthHandlerError> {
                Ok(())
            }
        }

        let transport = Arc::new(CapturePackets {
            sent: Mutex::new(Vec::new()),
        });
        let run = Arc::new(AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk: ClientSymmetricKey::generate().unwrap(),
            csk_meta: CskMetadata::default(),
            challenge: [0x71u8; 32],
            username: "bob".to_string(),
            allowed_servers: Arc::new(Vec::new()),
        });
        let wrapper = wrap_auth_request(
            create_auth_request_with_challenge("bob", "host", &[0x71u8; 32]).unwrap(),
        );
        let t = transport.clone();
        let handle = tokio::spawn(async move {
            AuthSession::authenticate_with_transport(t, &wrapper, run).await
        });
        tokio::time::sleep(Duration::from_millis(350)).await;
        handle.abort();

        let sent = transport.sent.lock().await;
        assert!(
            sent.len() >= 2,
            "expected at least 2 transmissions, got {}",
            sent.len()
        );
        assert_ne!(
            sent[0], sent[1],
            "retransmitted packets must carry fresh nonces/ciphertexts"
        );
    }

    #[tokio::test]
    async fn confirmation_task_resends_confirmation_on_retransmitted_grant() {
        use std::collections::VecDeque;

        let (phone_a, _phone_b, key_a, _key_b) = two_phones();
        let challenge = [0x88u8; 32];
        let csk = ClientSymmetricKey::generate().unwrap();
        let csk_meta = CskMetadata::default();

        let grant_wrapper = create_signed_auth_grant(challenge, &key_a).unwrap();
        let retransmitted_grant = create_encrypted_packet_with_csk_nonce(
            &csk,
            csk_meta.symmetric_algorithm,
            csk_meta.hash_algorithm,
            &grant_wrapper,
        )
        .unwrap();

        struct ResendRecordingTransport {
            confirmations: AtomicUsize,
            finalized: AtomicUsize,
            incoming: Mutex<VecDeque<ReceiveResult>>,
            done: Arc<tokio::sync::Notify>,
        }
        impl Transport for ResendRecordingTransport {
            async fn send_request(
                &self,
                _packet: &EncryptedPacket,
            ) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn receive_response(
                &self,
                _timeout: Duration,
                _csk_meta: &CskMetadata,
            ) -> Result<ReceiveResult, AuthHandlerError> {
                let next = self.incoming.lock().await.pop_front();
                Ok(next.unwrap_or(ReceiveResult::Timeout))
            }
            async fn send_confirmation(
                &self,
                _packet: &EncryptedPacket,
                _csk_meta: &CskMetadata,
            ) -> Result<(), AuthHandlerError> {
                self.confirmations.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn finalize(&self) -> Result<(), AuthHandlerError> {
                self.finalized.fetch_add(1, Ordering::SeqCst);
                self.done.notify_one();
                Ok(())
            }
        }

        let done = Arc::new(tokio::sync::Notify::new());
        let transport = Arc::new(ResendRecordingTransport {
            confirmations: AtomicUsize::new(0),
            finalized: AtomicUsize::new(0),
            incoming: Mutex::new(VecDeque::from(vec![ReceiveResult::Response(
                retransmitted_grant,
                "127.0.0.1:12345".parse().unwrap(),
            )])),
            done: done.clone(),
        });
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk,
            csk_meta,
            challenge,
            username: "alice".to_string(),
            allowed_servers: Arc::new(vec![phone_a]),
        };

        AuthSession::send_confirmation_background(transport.clone(), &run).await;
        tokio::time::timeout(Duration::from_secs(2), done.notified())
            .await
            .expect("confirmation task must finish and finalize");

        assert_eq!(
            transport.confirmations.load(Ordering::SeqCst),
            4,
            "3 initial confirmations + 1 resend on retransmitted grant"
        );
        assert_eq!(transport.finalized.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn register_cancel_handler_triggers_across_all_builds() {
        let (phone_a, _phone_b, _key_a, _key_b) = two_phones();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        let state = Arc::new(test_state(paired.clone()).await);
        let mut session = AuthSession::new(state, "bob".to_string(), caller(), true).unwrap();
        session.authorize(&paired);
        let cancel_registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));
        session.request_id = Some("req-cancel-test".to_string());
        session.cancel_registry = Some(cancel_registry.clone());

        let (cancel_tx, mut cancel_rx) = oneshot::channel();
        session.register_cancel_handler(cancel_tx).await;
        let tx = cancel_registry
            .lock()
            .await
            .remove("req-cancel-test")
            .expect("cancel_tx must be registered regardless of ble feature");
        tx.send(()).unwrap();
        assert!(cancel_rx.try_recv().is_ok());
    }

    #[cfg(feature = "ble")]
    #[tokio::test]
    async fn local_cancel_sends_ble_cancel_before_finalizing() {
        struct RecordingCancelTransport {
            events: Mutex<Vec<&'static str>>,
        }
        impl Transport for RecordingCancelTransport {
            async fn send_request(
                &self,
                _packet: &EncryptedPacket,
            ) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn receive_response(
                &self,
                _timeout: Duration,
                _csk_meta: &CskMetadata,
            ) -> Result<ReceiveResult, AuthHandlerError> {
                Ok(ReceiveResult::Timeout)
            }
            async fn send_confirmation(
                &self,
                _packet: &EncryptedPacket,
                _csk_meta: &CskMetadata,
            ) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
                self.events.lock().await.push("send_cancel");
                Ok(())
            }
            async fn finalize(&self) -> Result<(), AuthHandlerError> {
                self.events.lock().await.push("finalize");
                Ok(())
            }
        }

        let (phone_a, _phone_b, _key_a, _key_b) = two_phones();
        let mut paired = HashMap::new();
        paired.insert("phone-a".to_string(), phone_a);
        let state = Arc::new(test_state(paired.clone()).await);
        let mut session = AuthSession::new(state, "bob".to_string(), caller(), true).unwrap();
        session.authorize(&paired);
        session.transports = EnabledTransports::new(false, true);

        let ble = Arc::new(RecordingCancelTransport {
            events: Mutex::new(Vec::new()),
        });
        let udp = Arc::new(RecordingCancelTransport {
            events: Mutex::new(Vec::new()),
        });
        let ble_task = tokio::spawn(async {});
        let udp_task = tokio::spawn(async {});

        let res = session
            .handle_cancellation(
                ble_task.abort_handle(),
                udp_task.abort_handle(),
                &Some(ble.clone()),
                &udp,
            )
            .await;

        assert!(matches!(res, Err(AuthHandlerError::Denied)));
        assert_eq!(*ble.events.lock().await, vec!["send_cancel", "finalize"]);
        assert!(udp.events.lock().await.is_empty());
    }

    #[tokio::test]
    async fn confirmation_task_stops_discovery_and_yields_on_preemption() {
        struct PreemptibleTransport {
            stopped_discovery: AtomicUsize,
            confirmations: AtomicUsize,
            finalized: AtomicUsize,
            done: Arc<tokio::sync::Notify>,
        }
        impl Transport for PreemptibleTransport {
            async fn send_request(
                &self,
                _packet: &EncryptedPacket,
            ) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn receive_response(
                &self,
                timeout: Duration,
                _csk_meta: &CskMetadata,
            ) -> Result<ReceiveResult, AuthHandlerError> {
                tokio::time::sleep(timeout).await;
                Ok(ReceiveResult::Timeout)
            }
            async fn send_confirmation(
                &self,
                _packet: &EncryptedPacket,
                _csk_meta: &CskMetadata,
            ) -> Result<(), AuthHandlerError> {
                self.confirmations.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn send_cancel(&self, _packet: &EncryptedPacket) -> Result<(), AuthHandlerError> {
                Ok(())
            }
            async fn stop_discovery(&self) {
                self.stopped_discovery.fetch_add(1, Ordering::SeqCst);
            }
            fn holds_exclusive_slot(&self) -> bool {
                true
            }
            async fn finalize(&self) -> Result<(), AuthHandlerError> {
                self.finalized.fetch_add(1, Ordering::SeqCst);
                self.done.notify_one();
                Ok(())
            }
        }

        let done = Arc::new(tokio::sync::Notify::new());
        let transport = Arc::new(PreemptibleTransport {
            stopped_discovery: AtomicUsize::new(0),
            confirmations: AtomicUsize::new(0),
            finalized: AtomicUsize::new(0),
            done: done.clone(),
        });
        let run = AuthRunParams {
            keypair: Ed25519KeyPair::generate().unwrap(),
            csk: ClientSymmetricKey::generate().unwrap(),
            csk_meta: CskMetadata::default(),
            challenge: [0x99u8; 32],
            username: "alice".to_string(),
            allowed_servers: Arc::new(Vec::new()),
        };

        AuthSession::send_confirmation_background(transport.clone(), &run).await;
        assert!(crate::transport::preempt_confirmation_linger());

        tokio::time::timeout(Duration::from_millis(1500), done.notified())
            .await
            .expect("preempted confirmation linger must finalize without waiting full 3s");

        assert_eq!(transport.stopped_discovery.load(Ordering::SeqCst), 1);
        assert_eq!(transport.confirmations.load(Ordering::SeqCst), 3);
        assert_eq!(transport.finalized.load(Ordering::SeqCst), 1);
        // Yield once so `drop(linger_guard)` right after `finalize()` completes.
        tokio::task::yield_now().await;
        assert!(!crate::transport::preempt_confirmation_linger());
    }
}
