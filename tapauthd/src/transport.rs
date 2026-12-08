// Suppress async_fn_in_trait warning since this trait is only used internally
// and we don't need to specify Send bounds explicitly
#![allow(async_fn_in_trait)]

//! Transport abstraction for authentication protocol
//!
//! This module has been reorganized into submodules for better maintainability.

mod selection;
mod types;
mod udp;

#[cfg(feature = "ble")]
mod ble;

// Re-export the Transport trait and implementations at module level
pub(crate) use selection::EnabledTransports;
pub use types::ReceiveResult;
pub use udp::{UdpDispatcher, UdpTransport};

#[cfg(feature = "ble")]
pub use ble::{BleTransport, PairingBleSession, ServerVerifier};

use crate::auth_handler::AuthHandlerError as AuthError;
use shared::config::CskMetadata;
use shared::protocol::pb::EncryptedPacket;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

/// Pause between publishing a characteristic value and tearing the link down,
/// so BlueZ can put the notification on the air before the connection drops.
///
/// It lives here rather than in the BLE module because both users of it need to
/// agree on the value: the BLE transport's own send-then-teardown paths, and the
/// authentication handler's confirmation task, which releases a transport it
/// just notified. A transport whose send is already a completed syscall (UDP)
/// only pays a harmless 50 ms before its no-op teardown.
pub(crate) const NOTIFY_SETTLE: Duration = Duration::from_millis(50);

/// Trait for authentication transport mechanisms
///
/// Implementors provide methods to send authentication requests, receive responses,
/// send confirmations, and cancel ongoing operations.
pub trait Transport: Send + Sync {
    /// Send an authentication request packet
    ///
    /// # Arguments
    /// * `packet` - The encrypted authentication request packet
    ///
    /// # Returns
    /// Ok(()) if the send was successful, Err otherwise
    fn send_request(
        &self,
        packet: &EncryptedPacket,
    ) -> impl Future<Output = Result<(), AuthError>> + Send;

    /// Try to receive a response packet with timeout
    ///
    /// # Arguments
    /// * `timeout` - Maximum time to wait for a response
    /// * `csk_meta` - The CSK's algorithm metadata; a transport that decrypts
    ///   (BLE) must pin the packet's algorithm to
    ///   [`CskMetadata::symmetric_algorithm`](shared::config::CskMetadata::symmetric_algorithm)
    ///
    /// # Returns
    /// * `ReceiveResult::Response` with packet and address if response received
    /// * `ReceiveResult::Timeout` if no response within timeout
    /// * `Err` on error
    fn receive_response(
        &self,
        timeout: Duration,
        csk_meta: &CskMetadata,
    ) -> impl Future<Output = Result<ReceiveResult, AuthError>> + Send;

    /// Record `addr` as the peer a unicast confirmation or cancel may be sent to.
    ///
    /// The authentication handler calls this only once the frame it received from
    /// `addr` has passed the replay, AEAD and signature checks, so a datagram that
    /// no authorized Server signed can never become the unicast target: recording
    /// it in [`Self::receive_response`] — which sees every datagram, authenticated
    /// or not — would let any host on the link redirect the `GrantConfirmation`
    /// and the `AuthenticationCancel` to itself.
    ///
    /// Default is a no-op: a transport that has no address (BLE) or never unicasts
    /// keeps nothing to record.
    fn record_authenticated_peer(&self, _addr: SocketAddr) {}

    /// Send a confirmation packet (GrantConfirmation)
    ///
    /// The confirmation goes only to the peer whose response won the race, not
    /// to every device on the link.
    ///
    /// # Arguments
    /// * `packet` - The encrypted confirmation packet
    /// * `csk_meta` - The CSK's algorithm metadata
    ///
    /// # Returns
    /// Ok(()) if the send was successful, Err otherwise
    fn send_confirmation(
        &self,
        packet: &EncryptedPacket,
        csk_meta: &CskMetadata,
    ) -> impl Future<Output = Result<(), AuthError>> + Send;

    /// Send a cancel packet (AuthenticationCancel)
    ///
    /// Reaches every paired device (multicast / GATT notify) plus a copy to the
    /// peer whose response won the race, if one has answered.
    ///
    /// # Arguments
    /// * `packet` - The encrypted cancel packet
    ///
    /// # Returns
    /// Ok(()) if the send was successful, Err otherwise
    fn send_cancel(
        &self,
        packet: &EncryptedPacket,
    ) -> impl Future<Output = Result<(), AuthError>> + Send;

    /// Stop advertising/discovering once a session has concluded while keeping any
    /// established link alive for confirmation delivery.
    fn stop_discovery(&self) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Whether this transport holds a process-wide exclusive slot (such as BLE's
    /// `gatt_owner`) whose post-verdict confirmation linger should yield if a new
    /// session arrives.
    fn holds_exclusive_slot(&self) -> bool {
        false
    }

    /// Finalize and tear down any transport-specific state
    ///
    /// Default is a no-op. Transports with long-lived connections (e.g., BLE)
    /// should override this to explicitly disconnect and release resources.
    fn finalize(&self) -> impl Future<Output = Result<(), AuthError>> + Send {
        async { Ok(()) }
    }
}

struct LingerEntry {
    id: u64,
    preempt: Option<tokio::sync::oneshot::Sender<()>>,
}

static CONFIRMATION_LINGER: std::sync::OnceLock<std::sync::Mutex<Option<LingerEntry>>> =
    std::sync::OnceLock::new();
static NEXT_LINGER_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn confirmation_linger_slot() -> &'static std::sync::Mutex<Option<LingerEntry>> {
    CONFIRMATION_LINGER.get_or_init(|| std::sync::Mutex::new(None))
}

/// RAII registration for a confirmation task holding an exclusive transport
/// slot (BLE `gatt_owner`) after concluding a session.
pub(crate) struct ConfirmationLingerGuard {
    id: u64,
}

impl Drop for ConfirmationLingerGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = confirmation_linger_slot().lock() {
            if matches!(guard.as_ref(), Some(entry) if entry.id == self.id) {
                *guard = None;
            }
        }
    }
}

/// Register a confirmation linger so an incoming session needing the exclusive
/// BLE GATT slot can preempt the post-burst wait instead of failing with `BLE is busy`.
pub(crate) fn register_confirmation_linger(
) -> (ConfirmationLingerGuard, tokio::sync::oneshot::Receiver<()>) {
    let id = NEXT_LINGER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = tokio::sync::oneshot::channel();
    if let Ok(mut guard) = confirmation_linger_slot().lock() {
        if let Some(mut prev) = guard.take() {
            if let Some(prev_tx) = prev.preempt.take() {
                let _ = prev_tx.send(());
            }
        }
        *guard = Some(LingerEntry {
            id,
            preempt: Some(tx),
        });
    }
    (ConfirmationLingerGuard { id }, rx)
}

/// Signal any active post-verdict confirmation linger to finish teardown early.
///
/// Returns `true` if a confirmation linger is currently active (including while
/// its `finalize()` is still running), or `false` if no confirmation task holds
/// the slot.
#[cfg(any(feature = "ble", test))]
pub(crate) fn preempt_confirmation_linger() -> bool {
    if let Ok(mut guard) = confirmation_linger_slot().lock() {
        if let Some(entry) = guard.as_mut() {
            if let Some(tx) = entry.preempt.take() {
                let _ = tx.send(());
            }
            return true;
        }
    }
    false
}
