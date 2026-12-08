use crate::auth_handler::DaemonState;
use crate::peer_identity::{check_authorization, resolve_peer};
use shared::ipc::pb as ipc;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

use crate::transport::EnabledTransports;

mod device;
mod pairing;
mod response;

use device::{
    handle_get_config, handle_get_daemon_status, handle_get_servers, handle_recover_tpm,
    handle_remove_device, handle_rotate_csk, handle_save_config,
};
use pairing::{
    handle_cancel_pairing, handle_complete_pairing, handle_start_pairing, handle_wait_for_pairing,
};
use response::err_resp;

pub use crate::pairing::PairingState;

/// Exhaustive operation class for an admin request.
///
/// One `match` ([`classify_admin_request`], with no catch-all over `Payload`) drives both
/// `mutation_lock` acquisition and [`settle`]'s daemon reload, so locking and reloading cannot drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminOpClass {
    /// The request only reads state: no mutation lock and no daemon reload.
    Read,
    /// The request may mutate on-disk state: serialized under `mutation_lock` and reloads state.
    Mutating,
}

fn classify_admin_request(payload: Option<&ipc::admin_request::Payload>) -> AdminOpClass {
    match payload {
        Some(
            ipc::admin_request::Payload::CompletePairing(_)
            | ipc::admin_request::Payload::RemoveDevice(_)
            | ipc::admin_request::Payload::RotateCsk(_)
            | ipc::admin_request::Payload::SaveConfig(_)
            | ipc::admin_request::Payload::RecoverTpm(_),
        ) => AdminOpClass::Mutating,
        Some(
            ipc::admin_request::Payload::GetServers(_)
            | ipc::admin_request::Payload::StartPairing(_)
            | ipc::admin_request::Payload::WaitForPairing(_)
            | ipc::admin_request::Payload::CancelPairing(_)
            | ipc::admin_request::Payload::GetConfig(_)
            | ipc::admin_request::Payload::GetDaemonStatus(_),
        )
        | None => AdminOpClass::Read,
    }
}

/// Turn a dispatched request into its reply: reload the daemon when `class` is [`AdminOpClass::Mutating`],
/// and surface any reload failure instead of silently reporting `AdminSuccess`.
async fn settle<F, Fut>(
    class: AdminOpClass,
    response: ipc::AdminResponse,
    reload: F,
) -> ipc::AdminResponse
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Vec<String>>,
{
    match class {
        AdminOpClass::Read => response,
        AdminOpClass::Mutating => {
            let reload_errors = reload().await;
            if !reload_errors.is_empty() && response.status == ipc::AdminStatus::AdminSuccess as i32
            {
                return err_resp(
                    ipc::AdminStatus::AdminError,
                    format!("Daemon state reload failed: {}", reload_errors.join("; ")),
                );
            }
            response
        }
    }
}

pub async fn handle_admin_request(
    request: ipc::AdminRequest,
    daemon_lock: &RwLock<Arc<DaemonState>>,
    pairing_state: &Arc<Mutex<Option<PairingState>>>,
    mutation_lock: &Mutex<()>,
    caller_pid: i32,
    caller_uid: u32,
) -> ipc::AdminResponse {
    let identity = match resolve_peer(caller_pid, caller_uid) {
        Ok(id) => id,
        Err(e) => return err_resp(ipc::AdminStatus::AdminError, e.to_string()),
    };

    // Daemon-side PolKit authorization: the daemon calls CheckAuthorization
    // using the peer's PID/start-time as the subject.  This is the canonical
    // enforcement point — no client can bypass it by skipping their own
    // PolKit check.  The tapauthd user must be registered as an action owner
    // via org.freedesktop.policykit.owner in the policy file.
    if let Err(e) = check_authorization(&identity).await {
        tracing::warn!(
            "Unauthorized admin request from uid={} (pid={}, user={}): {}",
            identity.uid,
            identity.pid,
            identity.username,
            e
        );
        return err_resp(ipc::AdminStatus::AdminUnauthorized, e.to_string());
    }

    let username = identity.username;
    execute_authorized_admin_request(
        request,
        daemon_lock,
        pairing_state,
        mutation_lock,
        &username,
    )
    .await
}

async fn execute_authorized_admin_request(
    request: ipc::AdminRequest,
    daemon_lock: &RwLock<Arc<DaemonState>>,
    pairing_state: &Arc<Mutex<Option<PairingState>>>,
    mutation_lock: &Mutex<()>,
    username: &str,
) -> ipc::AdminResponse {
    // Serialize mutating admin operations (and their reload) with a dedicated
    // lock so concurrent RotateCsk / RemoveDevice / CompletePairing cannot
    // overwrite each other, while read-only ops and CancelPairing never wait.
    let class = classify_admin_request(request.payload.as_ref());
    let _mutation_guard = match class {
        AdminOpClass::Mutating => Some(mutation_lock.lock().await),
        AdminOpClass::Read => None,
    };

    let daemon = daemon_lock.read().await.clone();
    let response = dispatch(
        request,
        &daemon,
        daemon_lock,
        pairing_state,
        mutation_lock,
        username,
    )
    .await;

    settle(class, response, || async {
        let (new_daemon, reload_errors) = daemon.reload();
        *daemon_lock.write().await = new_daemon;
        if reload_errors.is_empty() {
            tracing::info!("Daemon state reloaded after admin operation");
        } else {
            tracing::error!(
                "Daemon state reload reported errors after admin operation: {}",
                reload_errors.join("; ")
            );
        }
        reload_errors
    })
    .await
}

/// Dispatch one authorized admin request to its handler.
///
/// There is deliberately no `Some(_)` catch-all, so a new payload variant does not compile
/// until it is handled here and classified in [`classify_admin_request`].
async fn dispatch(
    request: ipc::AdminRequest,
    daemon: &Arc<DaemonState>,
    daemon_lock: &RwLock<Arc<DaemonState>>,
    pairing_state: &Arc<Mutex<Option<PairingState>>>,
    mutation_lock: &Mutex<()>,
    username: &str,
) -> ipc::AdminResponse {
    match request.payload {
        Some(ipc::admin_request::Payload::GetServers(_)) => {
            handle_get_servers(daemon, username).await
        }
        Some(ipc::admin_request::Payload::StartPairing(_)) => {
            // The toggles are read per request, like `AuthSession::handle_authenticate`
            // does, so a change made in the GUI takes effect on the next attempt
            // without a daemon restart.
            let transports = EnabledTransports::from_config();
            handle_start_pairing(
                daemon,
                daemon_lock,
                pairing_state,
                mutation_lock,
                transports,
            )
            .await
        }
        Some(ipc::admin_request::Payload::WaitForPairing(req)) => {
            handle_wait_for_pairing(pairing_state, req).await
        }
        Some(ipc::admin_request::Payload::CompletePairing(req)) => {
            handle_complete_pairing(daemon, pairing_state, username, req).await
        }
        Some(ipc::admin_request::Payload::CancelPairing(req)) => {
            handle_cancel_pairing(pairing_state, req).await
        }
        Some(ipc::admin_request::Payload::RemoveDevice(req)) => {
            handle_remove_device(daemon, username, req).await
        }
        Some(ipc::admin_request::Payload::RotateCsk(_)) => handle_rotate_csk(daemon).await,
        Some(ipc::admin_request::Payload::SaveConfig(req)) => handle_save_config(daemon, req).await,
        Some(ipc::admin_request::Payload::RecoverTpm(_)) => handle_recover_tpm(daemon).await,
        Some(ipc::admin_request::Payload::GetConfig(_)) => handle_get_config(daemon).await,
        Some(ipc::admin_request::Payload::GetDaemonStatus(_)) => {
            handle_get_daemon_status(daemon).await
        }
        None => err_resp(ipc::AdminStatus::AdminError, "Empty admin request"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::pairing::{advertised_port, cancel_outcome, check_requested_port};
    use super::*;
    use prost::Message as _;

    /// `CancelPairing` after the worker already retired is a success, while a
    /// real failure keeps its error answer.
    ///
    /// The defect this catches: mapping every `request_cancellation` error to the
    /// success reply would report a genuine timeout as "cancelled"; mapping
    /// `Ended` back to an error makes the GUI show "Failed to cancel the pairing
    /// session" for a session that ended by itself — the race the deferred
    /// terminal phase widens, because `is_ended()` only becomes true once the
    /// teardown has finished.
    #[test]
    fn a_cancellation_that_races_teardown_is_a_success_and_a_real_failure_is_not() {
        // The worker answered the cancel.
        let answered = cancel_outcome(Ok(()));
        assert_eq!(answered.status, ipc::AdminStatus::AdminSuccess as i32);
        assert_eq!(answered.error_message, "");
        assert!(matches!(
            answered.payload,
            Some(ipc::admin_response::Payload::CancelPairing(_))
        ));

        // The worker retired between the phase check and the command.
        let raced = cancel_outcome(Err(crate::pairing::PairingError::Ended(
            "the pairing worker is gone".to_string(),
        )));
        assert_eq!(raced.status, ipc::AdminStatus::AdminSuccess as i32);
        assert_eq!(raced.error_message, "");

        // A genuine failure keeps the error answer, with the reason.
        let failed = cancel_outcome(Err(crate::pairing::PairingError::Timeout));
        assert_eq!(failed.status, ipc::AdminStatus::AdminError as i32);
        assert!(
            failed
                .error_message
                .contains("Failed to cancel the pairing session"),
            "unexpected message: {}",
            failed.error_message
        );
        assert!(
            failed.error_message.contains("Timed out"),
            "the reason must survive into the reply: {}",
            failed.error_message
        );
        assert!(failed.payload.is_none());
    }

    #[tokio::test]
    async fn completion_racing_worker_teardown_reports_published_failure_reason() {
        let (phase_tx, mut phase_rx) = tokio::sync::watch::channel(
            crate::pairing::SessionPhase::AwaitingSas("123-456".to_string()),
        );
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let _ = phase_tx.send(crate::pairing::SessionPhase::Failed(
                "Pairing aborted by the phone (USER_REJECTED_SAS)".to_string(),
            ));
        });

        let resp = pairing::resolve_ended_completion(
            &mut phase_rx,
            crate::pairing::PairingError::Ended("the pairing worker is gone".to_string()),
        )
        .await;
        assert_eq!(resp.status, ipc::AdminStatus::AdminError as i32);
        assert!(
            resp.error_message.contains("USER_REJECTED_SAS"),
            "expected published failure reason, got: {}",
            resp.error_message
        );
    }

    /// `StartPairing` must be refused when no transport can work, before anything
    /// is keyed, bound or spawned.
    ///
    /// The defects this catches: `handle_start_pairing` starting a session from a
    /// configuration with the network transport off and BLE unavailable — the
    /// worker then has no socket and no advertisement, so nothing can ever reach
    /// it, `WaitForPairing` holds the GUI until the session expires and the user is
    /// left with a QR code (and a "pairing in progress" handle) that cannot work.
    /// The reply's wording is asserted, not just its status, so a refusal that
    /// reports some other failure does not pass.
    #[tokio::test]
    async fn start_pairing_without_any_transport_is_refused() {
        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        let daemon = Arc::new(DaemonState {
            config_manager: Arc::new(shared::config::ClientConfigManager::new()),
            paired_servers: Arc::new(std::collections::HashMap::new()),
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
        let daemon_lock = RwLock::new(daemon.clone());
        let mutation_lock = Mutex::new(());
        let pairing_state: Arc<Mutex<Option<PairingState>>> = Arc::new(Mutex::new(None));

        assert_eq!(
            classify_admin_request(Some(&ipc::admin_request::Payload::StartPairing(
                ipc::StartPairingRequest {}
            ))),
            AdminOpClass::Read,
            "StartPairing must not hold mutation_lock across socket/firewall/BLE setup"
        );

        let refusal = handle_start_pairing(
            &daemon,
            &daemon_lock,
            &pairing_state,
            &mutation_lock,
            EnabledTransports::new(false, false),
        )
        .await;

        assert_eq!(
            refusal.status,
            ipc::AdminStatus::AdminError as i32,
            "a session with no transport must not be started"
        );
        assert_eq!(
            refusal.error_message, "All transports (BLE and Local Network) are disabled",
            "the refusal must name the cause the way the PAM side does"
        );
        assert!(
            refusal.payload.is_none(),
            "a refused StartPairing must not hand out a QR code or a port"
        );
        assert!(
            pairing_state.lock().await.is_none(),
            "no session may be registered for a configuration nothing can reach"
        );
    }

    /// A mutating request reloads the daemon exactly once, a read-only one never — and the two
    /// classes come from the arm that answered, through [`settle`].
    ///
    /// The defect this catches: a mutating arm written as `Handled::Read` (the old "forgot
    /// `true` in the tuple slot"), so `CompletePairing` persists the device and the daemon keeps
    /// serving the snapshot it built before the pairing, `RemoveDevice` leaves the removed server
    /// able to authenticate, and `SaveConfig`'s transport toggles never reach the next attempt —
    /// with no error anywhere. It also catches the opposite direction: a read that reloads, which
    /// dirties the in-memory snapshot for a request that changed nothing.
    #[tokio::test]
    async fn only_a_mutating_request_reloads_the_daemon() {
        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        let daemon = Arc::new(DaemonState {
            config_manager: Arc::new(shared::config::ClientConfigManager::new()),
            paired_servers: Arc::new(std::collections::HashMap::new()),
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
        let daemon_lock = RwLock::new(daemon.clone());
        let mutation_lock = Mutex::new(());
        let pairing_state: Arc<Mutex<Option<PairingState>>> = Arc::new(Mutex::new(None));
        let reloads = std::sync::atomic::AtomicUsize::new(0);
        let count_one_reload = || async {
            reloads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Vec::new()
        };

        // A read: answered from the in-memory snapshot, so nothing is reloaded.
        let read_req = ipc::AdminRequest {
            payload: Some(ipc::admin_request::Payload::GetDaemonStatus(
                ipc::GetDaemonStatusRequest {},
            )),
        };
        let read_class = classify_admin_request(read_req.payload.as_ref());
        let read = dispatch(
            read_req,
            &daemon,
            &daemon_lock,
            &pairing_state,
            &mutation_lock,
            "luca",
        )
        .await;
        let read_reply = settle(read_class, read, count_one_reload).await;
        assert_eq!(read_reply.status, ipc::AdminStatus::AdminSuccess as i32);
        assert!(
            matches!(
                read_reply.payload,
                Some(ipc::admin_response::Payload::GetDaemonStatus(_))
            ),
            "the read must be answered by its own handler"
        );
        assert_eq!(
            reloads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a read-only request must not reload the daemon"
        );

        // A mutation: with no pairing session pending the handler answers an error, and the class
        // is about what the arm does to state, not about whether it succeeded — a failed mutation
        // may still have written something.
        let mut_req = ipc::AdminRequest {
            payload: Some(ipc::admin_request::Payload::CompletePairing(
                ipc::CompletePairingRequest { port: None },
            )),
        };
        let mut_class = classify_admin_request(mut_req.payload.as_ref());
        let mutated = dispatch(
            mut_req,
            &daemon,
            &daemon_lock,
            &pairing_state,
            &mutation_lock,
            "luca",
        )
        .await;
        let mutated_reply = settle(mut_class, mutated, count_one_reload).await;
        assert_eq!(
            mutated_reply.status,
            ipc::AdminStatus::AdminError as i32,
            "there is no pairing session to complete"
        );
        assert_eq!(
            reloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a mutating request must reload the daemon exactly once"
        );
    }

    #[tokio::test]
    async fn settle_reports_error_when_reload_fails() {
        let ok = response::empty_success();
        let reply = settle(AdminOpClass::Mutating, ok, || async {
            vec!["CSK: Permission denied".to_string()]
        })
        .await;
        assert_eq!(reply.status, ipc::AdminStatus::AdminError as i32);
        assert!(
            reply.error_message.contains("CSK: Permission denied"),
            "reload failure must surface to caller: {:?}",
            reply.error_message
        );
    }

    /// A session with no UDP socket (BLE-only) reports its port as the field being
    /// **absent**, and that absence survives the wire as `None` rather than turning
    /// into `0`.
    ///
    /// The defect this catches: the `port = 0` sentinel coming back — a reply that
    /// sends `0` for a BLE-only session, or a decoder that maps absence onto `0` — so
    /// a caller cannot tell "no port" from "port 0", and the value it sends back is
    /// read as either.
    #[test]
    fn a_ble_only_session_reports_no_port_and_absence_survives_the_wire() {
        assert_eq!(
            advertised_port(0),
            None,
            "a BLE-only session must report absence, not port 0"
        );
        assert_eq!(advertised_port(41234), Some(41234));

        // The reply's field is `optional`, so absence is the field not being
        // written: it decodes back to `None`, never to `Some(0)`.
        let unset = ipc::WaitForPairingResponse {
            sas_code: "123-456".to_string(),
            port: None,
        };
        let decoded =
            ipc::WaitForPairingResponse::decode(unset.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.port, None);
        assert_eq!(decoded.sas_code, "123-456");

        // And a request's absence is accepted without being compared to anything:
        // there is no port to match against a session that has none.
        assert!(check_requested_port(None, 0).is_ok());
        assert!(
            check_requested_port(None, 41234).is_ok(),
            "an absent port names no port, so it cannot mismatch one"
        );
    }

    /// An **explicitly present** `0` and absence are two different things on the wire:
    /// `Some(0)` writes the field and decodes back to `Some(0)`, `None` writes nothing
    /// and decodes back to `None`.
    ///
    /// The defect this catches: the field reverting to a plain proto3 scalar. There
    /// `Some(0)` would encode to nothing and an explicit `0` on the wire would decode to
    /// `None`, so "an explicit zero is invalid" would silently become a second spelling
    /// of "BLE-only" and `check_requested_port`'s refusal of `Some(0)` would be
    /// unreachable — while the absence test above and every other test here stay green.
    #[test]
    fn a_present_zero_port_is_written_and_does_not_decode_as_absence() {
        // Field 2, wire type 0 (varint) is tag `0x10`; an empty `sas_code` (field 1)
        // writes nothing, so these are the whole encoding. A plain proto3 scalar omits a
        // zero, so the written zeros in these bytes are the `optional` keyword's doing.
        let present = ipc::WaitForPairingResponse {
            sas_code: String::new(),
            port: Some(0),
        };
        let present_bytes = present.encode_to_vec();
        assert_eq!(
            present_bytes,
            vec![0x10, 0x00],
            "a present zero port must be written as tag 0x10 + varint 0, not omitted"
        );
        let decoded = ipc::WaitForPairingResponse::decode(present_bytes.as_slice()).unwrap();
        assert_eq!(
            decoded.port,
            Some(0),
            "an explicit zero on the wire must decode as Some(0), never as None"
        );

        // Absence is the field not being written at all, and it decodes back to absence.
        let absent = ipc::WaitForPairingResponse {
            sas_code: String::new(),
            port: None,
        };
        let absent_bytes = absent.encode_to_vec();
        assert_eq!(
            absent_bytes,
            Vec::<u8>::new(),
            "an absent port must not be written at all"
        );
        let decoded = ipc::WaitForPairingResponse::decode(absent_bytes.as_slice()).unwrap();
        assert_eq!(decoded.port, None);
    }

    /// `Some(0)` and an out-of-range value are **invalid**, not a second spelling of
    /// "BLE-only", and a real port must still match the session's.
    ///
    /// The defect this catches: reading `0` back as absence (the sentinel returning
    /// through the value path) or `port as u16`-style truncation, which would let
    /// `65536` silently address port `0` instead of being refused.
    #[test]
    fn a_zero_or_out_of_range_pairing_port_is_refused_as_invalid() {
        let zero = check_requested_port(Some(0), 41234).unwrap_err();
        assert_eq!(zero.status, ipc::AdminStatus::AdminError as i32);
        assert!(
            zero.error_message.contains("Invalid pairing port: 0"),
            "a zero port must be named as invalid, got {:?}",
            zero.error_message
        );

        let too_big = check_requested_port(Some(u32::from(u16::MAX) + 1), 41234).unwrap_err();
        assert_eq!(too_big.status, ipc::AdminStatus::AdminError as i32);
        assert!(
            too_big
                .error_message
                .contains("Invalid pairing port: 65536"),
            "an out-of-range port must be named as invalid, got {:?}",
            too_big.error_message
        );

        assert!(
            check_requested_port(Some(41234), 41234).is_ok(),
            "the session's own port must match"
        );
        let mismatch = check_requested_port(Some(41235), 41234).unwrap_err();
        assert!(
            mismatch
                .error_message
                .contains("Port mismatch: expected 41234, got 41235"),
            "a different real port must be reported as a mismatch, got {:?}",
            mismatch.error_message
        );
    }

    #[tokio::test]
    async fn mutating_admin_requests_are_serialized_while_reads_do_not_block() {
        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        let daemon = Arc::new(DaemonState {
            config_manager: Arc::new(shared::config::ClientConfigManager::new()),
            paired_servers: Arc::new(std::collections::HashMap::new()),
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
        let daemon_lock = Arc::new(RwLock::new(daemon));
        let pairing_state: Arc<Mutex<Option<PairingState>>> = Arc::new(Mutex::new(None));
        let mutation_lock = Arc::new(Mutex::new(()));

        // Simulate an in-flight mutating admin call holding the mutation lock.
        let held = mutation_lock.lock().await;

        // A read-only request must complete immediately without waiting for the mutation lock.
        let read_req = ipc::AdminRequest {
            payload: Some(ipc::admin_request::Payload::GetDaemonStatus(
                ipc::GetDaemonStatusRequest {},
            )),
        };
        let read_resp = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            execute_authorized_admin_request(
                read_req,
                &daemon_lock,
                &pairing_state,
                &mutation_lock,
                "alice",
            ),
        )
        .await
        .expect("read-only admin request must not block on mutation_lock");
        assert_eq!(read_resp.status, ipc::AdminStatus::AdminSuccess as i32);

        // A second mutating request must wait until the first mutation releases the lock.
        let dl = daemon_lock.clone();
        let ps = pairing_state.clone();
        let ml = mutation_lock.clone();
        let mut_task = tokio::spawn(async move {
            let req = ipc::AdminRequest {
                payload: Some(ipc::admin_request::Payload::RotateCsk(
                    ipc::RotateCskRequest {},
                )),
            };
            execute_authorized_admin_request(req, &dl, &ps, &ml, "alice").await
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(
            !mut_task.is_finished(),
            "concurrent mutating admin request must wait on mutation_lock"
        );

        drop(held);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), mut_task)
            .await
            .expect("queued mutating request must finish once lock is released")
            .unwrap();
    }

    #[cfg(feature = "dev-state-override")]
    #[tokio::test]
    async fn concurrent_rotate_csk_and_complete_pairing_do_not_clobber_rotated_csk() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("tapauth-t05-serialize-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let _env_guard = crate::auth_handler::tests::TEST_STATE_DIR_LOCK.lock().await;
        let prev = std::env::var_os("TAPAUTH_STATE_DIR");
        std::env::set_var("TAPAUTH_STATE_DIR", &dir);

        let mgr = Arc::new(shared::config::ClientConfigManager::new());
        let initial_csk = shared::ClientSymmetricKey::generate().unwrap();
        mgr.save_csk(&initial_csk).unwrap();
        let kp = shared::Ed25519KeyPair::generate().unwrap();
        mgr.save_keypair(&kp).unwrap();

        let udp_socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_dispatcher = Arc::new(crate::transport::UdpDispatcher::new(udp_socket.clone()));
        let daemon = Arc::new(DaemonState {
            config_manager: mgr.clone(),
            paired_servers: Arc::new(std::collections::HashMap::new()),
            keypair: Some(kp),
            csk: Some(initial_csk.clone()),
            hostname: "host".to_string(),
            udp_socket,
            udp_dispatcher,
            init_error: None,
            warned_incompatible_servers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
        });
        let daemon_lock = Arc::new(RwLock::new(daemon));
        let pairing_state: Arc<Mutex<Option<PairingState>>> = Arc::new(Mutex::new(None));
        let mutation_lock = Arc::new(Mutex::new(()));

        let dl1 = daemon_lock.clone();
        let ps1 = pairing_state.clone();
        let ml1 = mutation_lock.clone();
        let rotate_task = tokio::spawn(async move {
            let req = ipc::AdminRequest {
                payload: Some(ipc::admin_request::Payload::RotateCsk(
                    ipc::RotateCskRequest {},
                )),
            };
            execute_authorized_admin_request(req, &dl1, &ps1, &ml1, "alice").await
        });

        let ml2 = mutation_lock.clone();
        let dl2 = daemon_lock.clone();
        let mgr2 = mgr.clone();
        let pairing_task = tokio::spawn(async move {
            let _guard = ml2.lock().await;
            let csk_inside_lock = mgr2.load_csk().unwrap();
            let server = shared::PairedServer {
                name: "pixel".to_string(),
                public_key: hex::encode([0x22u8; 32]),
                allowed_users: vec!["alice".to_string()],
                paired_at: chrono::Utc::now(),
                signature_algorithm: shared::protocol::pb::SignatureAlgorithm::Ed25519,
                protocol_version: shared::protocol::messages::PROTOCOL_VERSION_V2,
            };
            mgr2.add_paired_server(server.public_key.clone(), server)
                .unwrap();
            mgr2.save_csk(&csk_inside_lock).unwrap();
            let (reloaded, _) = dl2.read().await.reload();
            *dl2.write().await = reloaded;
            csk_inside_lock
        });

        let rotate_resp = rotate_task.await.unwrap();
        let csk_seen_by_pairing = pairing_task.await.unwrap();
        assert_eq!(rotate_resp.status, ipc::AdminStatus::AdminSuccess as i32);

        let final_csk = mgr.load_csk().unwrap();
        assert_ne!(
            final_csk.as_bytes(),
            initial_csk.as_bytes(),
            "rotated CSK must not be overwritten by pre-rotation snapshot"
        );
        assert_eq!(
            final_csk.as_bytes(),
            csk_seen_by_pairing.as_bytes(),
            "persisted CSK must match the rotated key"
        );
        assert_eq!(daemon_lock.read().await.paired_servers.len(), 1);

        match prev {
            Some(v) => std::env::set_var("TAPAUTH_STATE_DIR", v),
            None => std::env::remove_var("TAPAUTH_STATE_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
