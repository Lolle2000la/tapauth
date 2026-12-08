//! The privileged IPC server: shared state, the accept loop and the
//! per-connection framing.
//!
//! Everything here runs after `main`'s bootstrap has adopted (or bound) the
//! socket and dropped privileges, so a connection accepted by [`serve`] is
//! already served as `tapauthd:tapauthd`.

use crate::admin_handler;
use crate::admin_handler::PairingState;
use crate::auth_handler::{AuthSession, DaemonState};
use crate::caller_context;
use crate::DaemonError;
use bytes::BytesMut;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use prost::Message;
use shared::ipc::framing;
use shared::ipc::pb as ipc;
use std::collections::HashMap;
use std::io;
use std::io::ErrorKind;
use std::os::fd::BorrowedFd;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Mutex, RwLock};

/// Tracks recent authentication requests to prevent duplicates
#[derive(Clone)]
pub(crate) struct RecentAuthRequest {
    timestamp: Instant,
}

const MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID: usize = 4;
const MAX_CONCURRENT_ATTEMPTS_GLOBAL: usize = 16;

struct UidAttemptGuard {
    bucket_key: u32,
    active: Arc<std::sync::Mutex<HashMap<u32, usize>>>,
}

impl UidAttemptGuard {
    fn try_acquire(
        active: Arc<std::sync::Mutex<HashMap<u32, usize>>>,
        bucket_key: u32,
        per_bucket_limit: usize,
        global_limit: usize,
    ) -> Option<Self> {
        let mut guard = active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let total: usize = guard.values().sum();
        if total >= global_limit {
            return None;
        }
        let count = guard.entry(bucket_key).or_insert(0);
        if *count >= per_bucket_limit {
            return None;
        }
        *count += 1;
        drop(guard);
        Some(Self { bucket_key, active })
    }
}

impl Drop for UidAttemptGuard {
    fn drop(&mut self) {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = guard.get_mut(&self.bucket_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.bucket_key);
            }
        }
    }
}

/// Server shared state (daemon runtime + cancel registry + deduplication + pairing)
pub(crate) struct ServerState {
    pub(crate) daemon: RwLock<Arc<DaemonState>>,
    pub(crate) cancel_registry: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    pub(crate) recent_requests: Arc<Mutex<HashMap<(u32, String), RecentAuthRequest>>>,
    pub(crate) pending_pairing: Arc<Mutex<Option<PairingState>>>,
    pub(crate) mutation_lock: Arc<Mutex<()>>,
    pub(crate) active_uid_attempts: Arc<std::sync::Mutex<HashMap<u32, usize>>>,
}

/// Accept IPC connections for the lifetime of the daemon.
///
/// Each accepted stream is handed to [`handle_conn`] on its own task, so a
/// single slow client cannot stall the listener.
pub(crate) async fn serve(listener: UnixListener, server_state: Arc<ServerState>) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                tracing::debug!("Accepted connection: {:?}", addr);
                let daemon = server_state.daemon.read().await.clone();
                let server_state = server_state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(stream, daemon, server_state).await {
                        tracing::warn!("Connection error: {}", e);
                    }
                });
            }
            Err(e) => {
                tracing::error!("Accept error: {}", e);
            }
        }
    }
}

async fn handle_conn(
    mut stream: UnixStream,
    daemon: Arc<DaemonState>,
    server_state: Arc<ServerState>,
) -> Result<(), DaemonError> {
    let (caller_pid, caller_uid) = {
        let raw_fd = stream.as_raw_fd();
        let fd_arg = unsafe { BorrowedFd::borrow_raw(raw_fd) };
        match getsockopt(&fd_arg, PeerCredentials) {
            Ok(creds) => (creds.pid(), creds.uid()),
            Err(e) => {
                tracing::warn!("Failed to get peer credentials: {}", e);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer cred unavailable",
                )
                .into());
            }
        }
    };

    tracing::debug!("Connection from PID={} UID={}", caller_pid, caller_uid);

    // 3-second timeout to prevent malicious clients from holding connections open
    let req_bytes =
        match tokio::time::timeout(std::time::Duration::from_secs(3), read_framed(&mut stream))
            .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                tracing::warn!("IPC read timeout - client failed to send request within 3 seconds");
                return Err(io::Error::new(io::ErrorKind::TimedOut, "IPC read timeout").into());
            }
        };

    // Zero-length frames are used by health checks — don't loop back
    // through the IPC dispatch, just close the connection silently.
    if req_bytes.is_empty() {
        return Ok(());
    }

    // All messages arrive wrapped in IpcEnvelope for unambiguous dispatch.
    // PAM auth/cancel requests skip PolKit by design: the PAM module runs
    // *during* authentication and the subject hasn't been verified yet.
    // Access is gated by socket permissions (root:tapauthd-clients 0660).
    if let Ok(envelope) = ipc::IpcEnvelope::decode(req_bytes.as_slice()) {
        match envelope.msg {
            Some(ipc::ipc_envelope::Msg::PamAuthenticate(auth_req)) => {
                let response = handle_pam_authenticate(
                    auth_req,
                    &daemon,
                    &server_state,
                    caller_pid,
                    caller_uid,
                )
                .await;
                return write_response(&mut stream, &envelope_pam_response(response), "PAM").await;
            }
            Some(ipc::ipc_envelope::Msg::PamCancel(cancel_req)) => {
                let response = handle_pam_cancel(cancel_req, &server_state).await;
                return write_response(&mut stream, &envelope_pam_response(response), "PAM").await;
            }
            Some(ipc::ipc_envelope::Msg::AdminRequest(admin_req)) => {
                let admin_resp = admin_handler::handle_admin_request(
                    admin_req,
                    &server_state.daemon,
                    &server_state.pending_pairing,
                    &server_state.mutation_lock,
                    caller_pid,
                    caller_uid,
                )
                .await;
                return write_response(&mut stream, &envelope_admin_response(admin_resp), "Admin")
                    .await;
            }
            None => {
                tracing::debug!("Empty IpcEnvelope");
            }
            Some(ipc::ipc_envelope::Msg::PamResponse(_))
            | Some(ipc::ipc_envelope::Msg::AdminResponse(_)) => {
                tracing::warn!("Received response-type message from client — ignoring");
            }
        }
    }

    tracing::warn!("Unrecognized IPC data — not a valid IpcEnvelope");
    let response = ipc::PamAuthenticateResponse {
        outcome: ipc::PamOutcome::Error as i32,
        detail: "Unknown IPC message".to_string(),
        challenge: Vec::new(),
    };

    write_response(&mut stream, &envelope_pam_response(response), "Client").await
}

struct CancelRegistryGuard {
    request_id: String,
    registry: crate::auth_handler::CancelRegistry,
}

impl Drop for CancelRegistryGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.registry.try_lock() {
            reg.remove(&self.request_id);
        } else {
            let registry = self.registry.clone();
            let request_id = std::mem::take(&mut self.request_id);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    registry.lock().await.remove(&request_id);
                });
            }
        }
    }
}

async fn handle_pam_authenticate(
    req: ipc::PamAuthenticateRequest,
    daemon: &Arc<DaemonState>,
    server_state: &Arc<ServerState>,
    caller_pid: i32,
    caller_uid: u32,
) -> ipc::PamAuthenticateResponse {
    if caller_uid != 0 {
        let peer_matches = match nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(caller_uid))
        {
            Ok(Some(user)) => user.name == req.username,
            _ => false,
        };
        if !peer_matches {
            tracing::warn!(
                "Refusing cross-user PAM auth request from uid={} for user '{}'",
                caller_uid,
                crate::auth_handler::log_safe_username(&req.username)
            );
            return ipc::PamAuthenticateResponse {
                outcome: ipc::PamOutcome::Ignore as i32,
                detail: "No servers authorized for this user".to_string(),
                challenge: Vec::new(),
            };
        }
    }

    let bucket_key = crate::peer_identity::attempt_bucket_key(caller_pid, caller_uid);

    let Some(_uid_guard) = UidAttemptGuard::try_acquire(
        server_state.active_uid_attempts.clone(),
        bucket_key,
        MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
        MAX_CONCURRENT_ATTEMPTS_GLOBAL,
    ) else {
        tracing::warn!(
            "Attempt bucket {} (caller UID {}) exceeded concurrent authentication limit (per-bucket {}, global {})",
            bucket_key,
            caller_uid,
            MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
            MAX_CONCURRENT_ATTEMPTS_GLOBAL
        );
        return ipc::PamAuthenticateResponse {
            outcome: ipc::PamOutcome::Ignore as i32,
            detail: format!(
                "Too many concurrent authentication attempts (limit {})",
                MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID
            ),
            challenge: Vec::new(),
        };
    };

    const DEDUP_WINDOW: Duration = Duration::from_secs(1);
    let now = Instant::now();
    let dedup_key = (bucket_key, req.username.clone());
    let mut recent_requests = server_state.recent_requests.lock().await;

    recent_requests.retain(|_, entry| now.duration_since(entry.timestamp) < Duration::from_secs(2));

    let is_duplicate = recent_requests
        .get(&dedup_key)
        .map(|r| now.duration_since(r.timestamp) < DEDUP_WINDOW)
        .unwrap_or(false);

    if is_duplicate {
        let elapsed_ms = recent_requests
            .get(&dedup_key)
            .map(|r| now.duration_since(r.timestamp).as_millis())
            .unwrap_or(0);
        tracing::warn!(
            "Duplicate authentication request for user '{}' (bucket {}) within {}ms - ignoring",
            crate::auth_handler::log_safe_username(&req.username),
            bucket_key,
            elapsed_ms
        );
        return ipc::PamAuthenticateResponse {
            outcome: ipc::PamOutcome::Ignore as i32,
            detail: "Duplicate request - another authentication is in progress".to_string(),
            challenge: Vec::new(),
        };
    }

    recent_requests.insert(dedup_key, RecentAuthRequest { timestamp: now });
    drop(recent_requests);

    // Resolve the display context from the kernel's view of the caller now: the
    // process may be gone by the time the Server answers. The self-reported
    // fields of `req` are only a fallback (see `caller_context`).
    let caller = caller_context::CallerContext::resolve(caller_pid, &req);
    let tty_present = req.tty_present;

    let _cancel_guard = CancelRegistryGuard {
        request_id: req.request_id.clone(),
        registry: server_state.cancel_registry.clone(),
    };
    let timeout = Some(req.timeout_seconds);
    let response = match AuthSession::new(daemon.clone(), req.username.clone(), caller, tty_present)
    {
        Ok(sess) => match sess
            .handle_authenticate(
                timeout,
                Some(req.request_id.clone()),
                server_state.cancel_registry.clone(),
            )
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                tracing::error!("Authentication handler error: {}", e);
                ipc::PamAuthenticateResponse {
                    outcome: ipc::PamOutcome::Error as i32,
                    detail: format!("Internal error: {}", e),
                    challenge: Vec::new(),
                }
            }
        },
        Err(e) => {
            tracing::error!("Failed to create auth session: {}", e);
            ipc::PamAuthenticateResponse {
                outcome: ipc::PamOutcome::Error as i32,
                detail: format!("Internal error: {}", e),
                challenge: Vec::new(),
            }
        }
    };

    // The attempt is over, so its cancellation slot is dead weight: nothing is
    // left to cancel and no later `PamCancel` for this id can reach a live
    // handshake.
    release_cancel_entry(server_state, &req.request_id).await;

    response
}

/// Drop a concluded attempt's entry from the cancel registry.
///
/// The registry is a `request_id → cancel sender` map that lives exactly as long
/// as the attempt it names: `AuthSession::register_cancel_handler` inserts the
/// entry when the cancel handshake is armed, [`handle_pam_cancel`] removes it
/// when the caller cancels, and this removal closes the remaining exit — the
/// attempt simply finishing. Without it every completed authentication left one
/// entry behind for the daemon's lifetime.
///
/// The removal lives here rather than in `AuthSession` for three reasons. This
/// module owns [`ServerState`], so it already holds the registry for the cancel
/// path and for the `recent_requests` map, which is likewise inserted *and*
/// pruned in `handle_pam_authenticate` rather than evicted on its own; keeping
/// both maps' lifecycle in one place means neither can drift. The session cannot
/// do it without an async `Drop`, since it concludes on several `return`s and is
/// also dropped mid-flight when the attempt times out inside
/// `handle_authenticate` — exactly the case a removal placed next to the
/// registration would miss. And the id is only known here, at the call site, so
/// removing it here cannot touch a concurrent attempt's entry.
async fn release_cancel_entry(server_state: &Arc<ServerState>, request_id: &str) {
    server_state.cancel_registry.lock().await.remove(request_id);
}

async fn handle_pam_cancel(
    req: ipc::PamCancelRequest,
    server_state: &Arc<ServerState>,
) -> ipc::PamAuthenticateResponse {
    let mut reg = server_state.cancel_registry.lock().await;
    if let Some(tx) = reg.remove(&req.request_id) {
        let _ = tx.send(());
        return ipc::PamAuthenticateResponse {
            outcome: ipc::PamOutcome::Ignore as i32,
            detail: "Cancel forwarded".to_string(),
            challenge: Vec::new(),
        };
    }
    ipc::PamAuthenticateResponse {
        outcome: ipc::PamOutcome::Ignore as i32,
        detail: "No matching request to cancel".to_string(),
        challenge: Vec::new(),
    }
}

async fn write_framed<M: Message>(stream: &mut UnixStream, msg: &M) -> Result<(), DaemonError> {
    // Encode message to temporary buffer first to get length
    let msg_bytes = msg.encode_to_vec();
    // Refuse to emit a frame our own IPC clients would reject: the cap is
    // enforced on the way out as well as on the way in.
    let prefix = framing::encode_len(msg_bytes.len())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("frame too large: {e}")))?;

    let mut buf = BytesMut::with_capacity(4 + msg_bytes.len());
    // Write length prefix (u32 BE)
    buf.extend_from_slice(&prefix);
    // Write message
    buf.extend_from_slice(&msg_bytes);

    stream.write_all(&buf).await?;
    Ok(())
}

async fn write_response<M: Message>(
    stream: &mut UnixStream,
    msg: &M,
    client_label: &str,
) -> Result<(), DaemonError> {
    match write_framed(stream, msg).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if let DaemonError::Io(ref ioe) = e {
                match ioe.kind() {
                    ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::UnexpectedEof => {
                        tracing::debug!(
                            "{} client disconnected before response could be sent: {}",
                            client_label,
                            ioe
                        );
                        return Ok(());
                    }
                    _ => {}
                }
            }
            Err(e)
        }
    }
}

fn envelope_pam_response(response: ipc::PamAuthenticateResponse) -> ipc::IpcEnvelope {
    ipc::IpcEnvelope {
        msg: Some(ipc::ipc_envelope::Msg::PamResponse(response)),
    }
}

fn envelope_admin_response(response: ipc::AdminResponse) -> ipc::IpcEnvelope {
    ipc::IpcEnvelope {
        msg: Some(ipc::ipc_envelope::Msg::AdminResponse(response)),
    }
}

async fn read_framed(stream: &mut UnixStream) -> Result<Vec<u8>, DaemonError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = framing::decode_len(len_buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("frame too large: {e}")))?;

    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

// reason: test module; the crate root denies unwrap/expect/panic.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// The daemon's reader consumes exactly the bytes `shared::ipc::framing`
    /// produces, so the socket carries the shared wire format rather than a
    /// local copy of it.
    #[tokio::test]
    async fn read_framed_round_trips_a_frame_from_the_shared_encoder() {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        let body = b"tapauth-envelope".to_vec();
        let prefix = framing::encode_len(body.len()).unwrap();

        tx.write_all(&prefix).await.unwrap();
        tx.write_all(&body).await.unwrap();

        assert_eq!(read_framed(&mut rx).await.unwrap(), body);
    }

    /// One byte past the shared cap is refused on the length alone, before any
    /// body is reserved for it.
    #[tokio::test]
    async fn read_framed_rejects_a_frame_past_the_shared_cap() {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        let over = framing::MAX_FRAME_LEN + 1;
        tx.write_all(&(over as u32).to_be_bytes()).await.unwrap();

        match read_framed(&mut rx).await.unwrap_err() {
            DaemonError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidData),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// The state a PAM request is served from, with no paired device and no
    /// keys: [`handle_pam_authenticate`] then concludes at "No paired devices
    /// configured", so a test drives the whole request path without a transport.
    async fn test_server_state() -> (Arc<ServerState>, Arc<DaemonState>) {
        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        let daemon = Arc::new(DaemonState {
            config_manager: Arc::new(shared::config::ClientConfigManager::new()),
            paired_servers: Arc::new(HashMap::new()),
            keypair: None,
            csk: None,
            hostname: "host".to_string(),
            udp_socket,
            udp_dispatcher,
            init_error: None,
            warned_incompatible_servers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
        });
        let state = Arc::new(ServerState {
            daemon: RwLock::new(daemon.clone()),
            cancel_registry: Arc::new(Mutex::new(HashMap::new())),
            recent_requests: Arc::new(Mutex::new(HashMap::new())),
            pending_pairing: Arc::new(Mutex::new(None)),
            mutation_lock: Arc::new(Mutex::new(())),
            active_uid_attempts: Arc::new(std::sync::Mutex::new(HashMap::new())),
        });
        (state, daemon)
    }

    fn pam_request(request_id: &str) -> ipc::PamAuthenticateRequest {
        ipc::PamAuthenticateRequest {
            username: "bob".to_string(),
            tty_present: false,
            timeout_seconds: 1,
            request_id: request_id.to_string(),
            pam_service: "sudo".to_string(),
            process_name: "sudo".to_string(),
        }
    }

    async fn registry_ids(state: &Arc<ServerState>) -> Vec<String> {
        let mut ids: Vec<String> = state.cancel_registry.lock().await.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// A completed attempt must leave nothing behind in the cancel registry.
    ///
    /// The defect this catches: an entry is inserted when the cancel handshake is
    /// armed and removed only by an explicit cancel, so every successful or
    /// timed-out authentication leaks one entry for the daemon's lifetime.
    #[tokio::test]
    async fn a_completed_attempt_releases_its_cancel_entry() {
        let (state, daemon) = test_server_state().await;
        let (tx, _rx) = oneshot::channel();
        state
            .cancel_registry
            .lock()
            .await
            .insert("req-done".to_string(), tx);
        assert_eq!(registry_ids(&state).await, vec!["req-done".to_string()]);

        let response =
            handle_pam_authenticate(pam_request("req-done"), &daemon, &state, 1, 0).await;

        assert_eq!(
            response.outcome,
            ipc::PamOutcome::Ignore as i32,
            "this fixture concludes by refusing (no paired device): {}",
            response.detail
        );
        assert_eq!(
            registry_ids(&state).await,
            Vec::<String>::new(),
            "a concluded attempt left its cancel entry behind"
        );
    }

    /// Another attempt's slot must survive: the leaked entry is dropped by id, not
    /// by clearing the map, so a concurrent authentication stays cancellable.
    ///
    /// The defect this catches: a fix that prunes the whole registry on
    /// completion (`clear()`, or a retain the id does not narrow), which makes
    /// `PamCancel` answer "No matching request to cancel" for every attempt that
    /// is still running.
    #[tokio::test]
    async fn a_completed_attempt_leaves_a_concurrent_attempts_cancel_entry_alone() {
        let (state, daemon) = test_server_state().await;
        {
            let mut reg = state.cancel_registry.lock().await;
            let (done_tx, _done_rx) = oneshot::channel();
            let (live_tx, live_rx) = oneshot::channel();
            reg.insert("req-done".to_string(), done_tx);
            reg.insert("req-live".to_string(), live_tx);
            // Keep the live receiver out of the map's hands: an aborted attempt's
            // receiver is what a cancel must still reach.
            tokio::spawn(async move {
                let _ = live_rx.await;
            });
        }

        let response =
            handle_pam_authenticate(pam_request("req-done"), &daemon, &state, 1, 0).await;
        assert_eq!(response.outcome, ipc::PamOutcome::Ignore as i32);

        assert_eq!(
            registry_ids(&state).await,
            vec!["req-live".to_string()],
            "concluding one attempt must not drop another one's cancel slot"
        );

        let cancel = handle_pam_cancel(
            ipc::PamCancelRequest {
                reason: "tty-skip".to_string(),
                request_id: "req-live".to_string(),
            },
            &state,
        )
        .await;
        assert_eq!(cancel.detail, "Cancel forwarded");
        assert_eq!(registry_ids(&state).await, Vec::<String>::new());
    }

    /// An explicit cancel must still find and remove its entry, and fire it: the
    /// completion-side release cannot be the only removal left.
    ///
    /// The defect this catches: "fixing" the leak by deleting the cancel path's
    /// own removal (then only the completing attempt cleans up, so a cancel
    /// arriving first does nothing and still reports success), or forwarding the
    /// cancel without dropping the entry, which would answer a second cancel for
    /// the same id with a second delivery.
    #[tokio::test]
    async fn an_explicit_cancel_still_removes_its_entry_and_fires_it() {
        let (state, _daemon) = test_server_state().await;
        let (tx, rx) = oneshot::channel();
        state
            .cancel_registry
            .lock()
            .await
            .insert("req-cancel".to_string(), tx);

        let first = handle_pam_cancel(
            ipc::PamCancelRequest {
                reason: "tty-skip".to_string(),
                request_id: "req-cancel".to_string(),
            },
            &state,
        )
        .await;

        assert_eq!(first.detail, "Cancel forwarded");
        assert_eq!(
            registry_ids(&state).await,
            Vec::<String>::new(),
            "the cancelled request's entry must be gone"
        );
        assert!(
            rx.await.is_ok(),
            "the armed attempt never received the cancel"
        );

        let second = handle_pam_cancel(
            ipc::PamCancelRequest {
                reason: "tty-skip".to_string(),
                request_id: "req-cancel".to_string(),
            },
            &state,
        )
        .await;
        assert_eq!(second.detail, "No matching request to cancel");
    }

    /// The daemon cannot emit a reply its own clients refuse: a body above the
    /// shared cap is rejected and no prefix reaches the socket, so the peer is
    /// never left waiting on a body that will not come.
    #[tokio::test]
    async fn write_framed_refuses_a_reply_past_the_shared_cap() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let response = ipc::AdminResponse {
            status: ipc::AdminStatus::AdminSuccess as i32,
            error_message: "x".repeat(framing::MAX_FRAME_LEN),
            payload: None,
        };

        match write_framed(&mut tx, &response).await.unwrap_err() {
            DaemonError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidData),
            other => panic!("unexpected error: {other:?}"),
        }

        let mut buf = [0u8; 1];
        match rx.try_read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            other => panic!("daemon emitted bytes for a refused frame: {other:?}"),
        }
    }

    #[tokio::test]
    async fn per_uid_concurrent_attempt_cap_refuses_excess_and_releases_on_drop() {
        let (state, daemon) = test_server_state().await;
        let uid = 0u32;

        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID {
            held.push(
                UidAttemptGuard::try_acquire(
                    state.active_uid_attempts.clone(),
                    uid,
                    MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
                    MAX_CONCURRENT_ATTEMPTS_GLOBAL,
                )
                .expect("slots up to cap must succeed"),
            );
        }

        // Another bucket must not be starved by the first bucket hitting its per-bucket cap.
        let other_bucket_guard = UidAttemptGuard::try_acquire(
            state.active_uid_attempts.clone(),
            uid + 1,
            MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
            MAX_CONCURRENT_ATTEMPTS_GLOBAL,
        );
        assert!(
            other_bucket_guard.is_some(),
            "distinct loginuid bucket must stay independent"
        );
        drop(other_bucket_guard);

        let req = ipc::PamAuthenticateRequest {
            username: "alice".to_string(),
            pam_service: "sudo".to_string(),
            timeout_seconds: 10,
            request_id: "req-overflow".to_string(),
            process_name: "sudo".to_string(),
            tty_present: true,
        };
        let resp = handle_pam_authenticate(req, &daemon, &state, 0, 0).await;
        assert_eq!(resp.outcome, ipc::PamOutcome::Ignore as i32);
        assert!(
            resp.detail
                .contains("Too many concurrent authentication attempts"),
            "unexpected detail: {:?}",
            resp.detail
        );
        assert!(
            state.recent_requests.lock().await.is_empty(),
            "cap-rejected request must not poison recent_requests dedup"
        );

        // Dropping one slot must allow the next acquisition immediately.
        held.pop();
        assert!(
            UidAttemptGuard::try_acquire(
                state.active_uid_attempts.clone(),
                uid,
                MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
                MAX_CONCURRENT_ATTEMPTS_GLOBAL,
            )
            .is_some(),
            "releasing a slot must permit a new attempt"
        );

        // Global cap holds across distinct buckets.
        held.clear();
        let mut global_held = Vec::new();
        for i in 0..MAX_CONCURRENT_ATTEMPTS_GLOBAL {
            let bucket = 2000 + (i as u32);
            global_held.push(
                UidAttemptGuard::try_acquire(
                    state.active_uid_attempts.clone(),
                    bucket,
                    MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
                    MAX_CONCURRENT_ATTEMPTS_GLOBAL,
                )
                .expect("slots up to global ceiling must succeed"),
            );
        }
        assert!(
            UidAttemptGuard::try_acquire(
                state.active_uid_attempts.clone(),
                9999,
                MAX_CONCURRENT_ATTEMPTS_PER_LOGIN_UID,
                MAX_CONCURRENT_ATTEMPTS_GLOBAL,
            )
            .is_none(),
            "global ceiling must refuse excess attempts even for a fresh bucket"
        );
    }

    #[tokio::test]
    async fn non_root_caller_cannot_authenticate_other_username() {
        let (state, daemon) = test_server_state().await;
        let non_root_uid = nix::unistd::Uid::current().as_raw().max(1);
        let req = ipc::PamAuthenticateRequest {
            username: "root".to_string(),
            pam_service: "sudo".to_string(),
            timeout_seconds: 10,
            request_id: "req-cross-user".to_string(),
            process_name: "sudo".to_string(),
            tty_present: true,
        };
        let resp = handle_pam_authenticate(req, &daemon, &state, 0, non_root_uid).await;
        assert_eq!(resp.outcome, ipc::PamOutcome::Ignore as i32);
        assert_eq!(resp.detail, "No servers authorized for this user");
    }
}
