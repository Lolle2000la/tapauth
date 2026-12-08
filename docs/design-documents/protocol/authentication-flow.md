# Authentication Flow Protocol (v2)

## 1. Overview

This document specifies the post-pairing network and BLE protocol for authenticating a user on a **Client** (Linux desktop) via a paired **Server** (Android phone). Protocol v2 preserves the low-latency parallel transport race while fixing wire evolvability, single-signature verification, AEAD header authentication, per-user server authorization, and transport reliability bugs.

The core design is a **parallel discovery model**:
* The Client simultaneously sends `EncryptedPacket(AuthenticationRequest)` over **Local IP Network (IPv4 & IPv6 Multicast)** and advertises a rotating 10-byte identifier over **Bluetooth Low Energy (BLE)**.
* The first Server that receives, decrypts, verifies, and authorizes the request prompts the user; the first valid signed response (`Grant` or `Denial`) wins the race.
* Confirmations (`GrantConfirmation`) are delivered back to the responding Server (via **UDP unicast** to its observed `peer_addr` — plus `(peer_addr.ip(), udp_port)` when ports differ — or **BLE GATT Notification + Read**), while cancellations (`AuthenticationCancel`) are multicast/unicast over UDP and notified on BLE before `finalize()` so prompted phones dismiss immediately.

```mermaid
sequenceDiagram
    participant Client (Desktop)
    participant Server A (Phone 1)
    participant Server B (Phone 2)

    par Parallel Discovery
        Client (Desktop)->>Server A (Phone 1): EncryptedPacket(AuthenticationRequest) via IP Multicast
        Client (Desktop)->>Server B (Phone 2): EncryptedPacket(AuthenticationRequest) via IP Multicast
    and
        Client (Desktop)->>Server A (Phone 1): BLE Adv (10B temporal_id) -> GATT Read
        Client (Desktop)->>Server B (Phone 2): BLE Adv (10B temporal_id) -> GATT Read
    end

    Note over Server A (Phone 1): Lookup 10B/16B temporal_id -> AEAD decrypt (with AAD) -> Verify Client Ed25519 sig -> Check nonce & +-60s timestamp
    
    alt User on Server A Approves
        Server A (Phone 1)->>Client (Desktop): EncryptedPacket(AuthenticationGrant) [UDP Unicast / BLE GATT Write]
    end
    
    Note over Client (Desktop): AEAD decrypt -> Check server in allowed_users -> Verify Server Ed25519 sig
    Client (Desktop)->>Server A (Phone 1): EncryptedPacket(GrantConfirmation) [UDP Unicast to peer_addr / BLE GATT Notify]
    Client (Desktop)->>Server B (Phone 2): EncryptedPacket(AuthenticationCancel) [IP Multicast / BLE GATT Notify]
    Note over Server B (Phone 2): Verify Client sig -> Dismiss prompt immediately
```

## 2. Technical Specifications

### 2.1. Message Encryption & Packet Structure (`EncryptedPacket`)

All post-pairing communication is wrapped in `EncryptedPacket` (`proto/auth_protocol.proto`):

* **Temporal Identifier Generation & Window Tolerance**:
    1. Both Client and Server compute the 60-second time window `floor(unix_timestamp / 60)`.
    2. The full **16-byte** identifier is `MAC(hash_alg, CSK, u64_be(window))[0..16]`, where `MAC` is HMAC-SHA256 — the only `HashAlgorithm` v2 implements — and `hash_alg` is the `HashAlgorithm` persisted for that Client (`SHA256`, legacy JSON migration default `SHA256`; runtime dispatch refuses `UNSPECIFIED`/`0` and reserved tag `2` with `UnsupportedAlgorithm` / `TapauthError::Argument`).
    3. Verification (`verify_window_tolerance`, `shared/src/crypto/temporal.rs`) accepts **`{W - 1, W, W + 1}`** in constant time (tolerating up to ±60 s of clock skew in either direction across window boundaries and rejecting `W - 2` / `W + 2`).
    4. On Android, two dedicated caches filter incoming packets in O(1) before AEAD decryption: `TemporalIdCache` (16-byte UDP IDs for `{W - 1, W, W + 1}`) and `BleTemporalIdIndex` (10-byte BLE advertisement + 16-byte GATT IDs for `{W - 1, W, W + 1}`). Both recompute lazily on 60 s window rollover (so Android Doze cannot leave them stale) and refresh/invalidate immediately on `DeviceRepository` updates.
    5. For **BLE Advertisements only**, the identifier is truncated to the first **10 bytes** (`[0..10]`) so the complete legacy advertisement fits within 31 bytes. Once connected over GATT, all `EncryptedPacket` messages use the full 16-byte `temporal_identifier`.
* **Encryption Process, Header AAD & Retransmission**:
    1. Construct the inner message (e.g., `AuthenticationRequest`) and encode it to `raw_payload`.
    2. Construct and sign `WrapperMessage` once (see §2.3), then serialize `WrapperMessage` to `plaintext`.
    3. On **every** Client transmission (initial send and each retransmission), determine `alg = CSK's SymmetricAlgorithm` (`AES_256_GCM`, the only one v2 implements) and the **current** 16-byte `temporal_identifier`, generate a fresh 12-byte CSPRNG nonce, construct the canonical **AEAD Associated Data (AAD)**:
       ```text
       aad = "tapauth-pkt-v2"
             || be32(alg as u32)
             || be16(temporal_identifier.len() as u16)
             || temporal_identifier
       ```
       compute `ciphertext = nonce || AEAD_Encrypt(CSK, nonce, plaintext, aad)`, and transmit `EncryptedPacket { temporal_identifier, encryption_algorithm: alg, ciphertext }`.
    4. On BLE retries, `BleTransport::send_request` updates the readable `CLIENT_COMMAND` GATT characteristic with the freshly encrypted packet and restarts BLE advertising if the 60 s window rolled over. `AuthenticationCancel` is constructed on demand with a fresh nonce and current temporal ID; `GrantConfirmation` likewise signs once and encrypts a fresh `EncryptedPacket` per send. By contrast, Server `AuthenticationGrant` / `AuthenticationDenial` retries encrypt once and resend verbatim over the 10 s retry window.

Binding `encryption_algorithm` and `temporal_identifier` via AAD prevents an attacker from mutating the cleartext header fields without invalidating the 16-byte authentication tag.

### 2.2. Timings, Retransmission & Duplicate Suppression

* **Client `AuthenticationRequest` Retransmission**:
    * **Strategy**: Exponential backoff: `200ms × 2^attempt`, capped at `6400ms` from the sixth interval onwards (`200ms, 400ms, 800ms, 1600ms, 3200ms, 6400ms`).
* **Server `AuthenticationGrant` / `AuthenticationDenial` Retransmission**:
    * **Strategy**: Fixed interval of **500ms** for up to **10 seconds** (max 20 attempts), stopping immediately when a valid, signature-verified `GrantConfirmation` arrives.
* **Session Timeouts**:
    * Daemon authentication session timeout: **120 seconds** (`get_session_timeout()`, bounded on PAM hosts by `pam_operation_timeout_secs` and, for sequential hosts without a TTY, `pam_gui_timeout_secs`).
* **Daemon-side duplicate suppression, concurrency caps & cancel wiring**:
    * `tapauthd` suppresses rapid duplicate PAM requests for the same `(loginuid/UID bucket, username)` within a **1-second** window (`DEDUP_WINDOW`), returning `PamOutcome::Ignore`, alongside RAII concurrency caps of **4** attempts per `loginuid`/UID bucket and **16** globally (`tapauthd/src/ipc_server.rs`).
    * The `PamCancelRequest` handler is registered **before** firewall and BlueZ/transport initialization and is active in both `ble` and UDP-only (`not(feature = "ble")`) builds, so early cancellations or timeouts are never dropped.
* **Replay caches**:
    * **Server (Android)**: `ReplayMitigationCache` enforces a ±60 s timestamp window and a 120 s challenge-nonce cache; `BleAuthRequestGate` deduplicates in-flight challenges per peer ahead of the replay cache.
    * **Client (`tapauthd`)**: Per-attempt `nonce_cache` stores `SHA-256(temporal_identifier || ciphertext)`, inserted **only after** AEAD authentication succeeds; unattributable, replayed, or undecryptable frames are ignored without widening the retransmission backoff.

### 2.3. Raw-Payload Signature Generation & Verification (`WrapperMessage`)

To achieve true wire evolvability, `WrapperMessage` **never** re-encodes a decoded protobuf struct during signature verification:

* **Structure** (`proto/auth_protocol.proto`):
  * `uint32 version = 1` (Protocol version `2`)
  * `SignatureAlgorithm signature_algorithm = 2` (e.g., `ED25519 = 1`)
  * `PayloadType payload_type = 3` (identifies inner message type `1..5`)
  * `bytes payload = 4` (raw serialized wire bytes of the inner message)
  * `bytes signature = 5`
* **Signing Input (`wrapper_signing_transcript`)**:
  ```text
  transcript = "tapauth-sig-v2"
               || be32(version)
               || be32(signature_algorithm as u32)
               || be32(payload_type as u32)
               || payload
  ```
* **Process**:
  1. Serialize the inner message (e.g., `AuthenticationRequest`) to `raw_payload`.
  2. Sign `wrapper_signing_transcript(version, sig_alg, payload_type, &raw_payload)` with the sender's private Ed25519 key.
  3. On reception:
     * Verify `wrapper.signature_algorithm` matches the peer's persisted `signature_algorithm` (preventing algorithm substitution).
     * Verify `wrapper.signature` over `wrapper_signing_transcript(..., &wrapper.payload)` **before** decoding `wrapper.payload`.
     * Decode `wrapper.payload` according to `wrapper.payload_type`. Unknown optional fields added in future protocol versions remain intact inside `wrapper.payload` during verification and are safely ignored by older decoders.
* **Mandatory Verification on ALL 5 Message Types**:
  * **Android (Server)**: The Rust boundary (`shared/src/ffi.rs` + `shared/src/ffi/ops.rs`) verifies `WrapperMessage.signature` against the paired Client's `ed25519_public_key` **inside Rust** when parsing `AuthenticationRequest`, `GrantConfirmation`, and `AuthenticationCancel` — callers in Kotlin cannot act on an unverified message.
  * **Linux (`tapauthd`, Client)**: Verifies `WrapperMessage.signature` on `AuthenticationGrant` and `AuthenticationDenial` **only** against `PairedServer` entries authorized for the target `username` (`server.is_user_allowed(&username)`). A second paired phone belonging to another user sharing `CSK` cannot grant or deny someone else's authentication.
  * `AuthenticationGrant` carries `bytes challenge = 1` signed once by `WrapperMessage.signature` (removing the redundant inner `signed_challenge`). `AuthenticationDenial` likewise carries `bytes challenge = 1` to bind denials strictly to the active session.

### 2.4. Contextual Metadata (`AuthenticationRequest` Fields 5–8)

To give users clear context on their phone (e.g., distinguishing `sudo` from lockscreen unlock or seeing the requested command), `AuthenticationRequest` includes optional signed fields:
* `string username` (max **32 UTF-8 bytes**, `Overflow::Reject`: oversized or unsanitizable usernames fail validation rather than being truncated) and `string hostname` (max **64 UTF-8 bytes**, `Overflow::Truncate`).
* `string pam_service = 5` (max **32 UTF-8 bytes**, e.g., `"sudo"`, `"polkit-1"`, `"su"`)
* `string process_name = 6` (max **32 UTF-8 bytes**, e.g., `"sudo"`, `"pkexec"`, resolved from the `SO_PEERCRED` PID via `/proc/<pid>/exe`, then the `cmdline` `argv[0]`, then `/proc/<pid>/comm`, and only then the caller's self-reported name — `exe` is EACCES for another UID's process without `CAP_SYS_PTRACE`)
* `string command_preview = 7` (max **128 UTF-8 bytes**, sanitized argv preview read from `/proc/<pid>/cmdline` via kernel-verified `SO_PEERCRED` PID, with `argv[0]` normalized to its basename). When kernel inspection identifies PolKit's agent helper, `pam_service` is forced to `"polkit-1"` and `command_preview` is cleared.
* `bool tty_present = 8`

With these strict caps, worst-case `EncryptedPacket` size is **467 bytes** (`shared/src/protocol/packet.rs:478-485`, strictly under the **512-byte** Bluetooth Core Spec GATT attribute maximum). See [`security-hardening.md`](security-hardening.md) for control-character and Bidi-override stripping rules.

### 2.5. Transport Layer Considerations

* **IP Network (UDP port `36692`, configurable)**:
  * **Requests & Cancels**: Multicast to IPv4 **`239.255.26.44`** (RFC 2365) and IPv6 **`ff12::fdec:fc27`** (RFC 10028) across suitable interfaces (plus loopback shim in E2E dev mode). On local cancellation or session timeout, `UdpTransport::send_cancel` also unicasts a copy to the recorded `last_peer_addr` if present.
  * **Grant / Denial**: Server unicasts to the request's observed source **IP address** (`senderAddress`) on the **configured UDP port** (`appConfig.udpPort`, default `36692`), because the Client transmits multicast from per-interface ephemeral sockets while listening on `udp_port`.
  * **GrantConfirmation**: Sent for **both** `AuthenticationGrant` and `AuthenticationDenial` over whichever transport (`UDP` or `BLE`) delivered the winning response. On UDP, the Client **unicasts** to the responding Server's `peer_addr` (the exact `(ip, port)` observed via `recv_from`, recorded only after replay, AEAD, and authorized-server signature checks pass), and also unicasts a copy to `(peer_addr.ip(), udp_port)` when `!peer_addr.ip().is_loopback() && peer_addr.port() != udp_port`. Both UDP and BLE run the background confirmation task under **`CONFIRMATION_LIFETIME = 3s`**: BLE advertising stops immediately (`stop_discovery`), then 3 initial freshly encrypted sends spaced **150 ms** apart run + **`NOTIFY_SETTLE = 50ms`**, followed by listening for up to **3** additional resends (`MAX_EXTRA_CONFIRMATION_RESENDS = 3`) if the Server retransmits a valid `AuthenticationGrant` / `AuthenticationDenial` (yielding early if a new BLE session preempts the linger) before calling `transport.finalize()`. On local cancellation, deadline timeout, or UDP Grant win, the daemon also sends a one-shot `AuthenticationCancel` notification on BLE before calling `ble.finalize()`.
* **Bluetooth Low Energy (BLE)**:
  * Client acts as **Peripheral / Advertiser**, Server acts as **Central / Scanner**. See [`ble-gatt-specification.md`](ble-gatt-specification.md).

### 2.6. Version Policy: v2 Only, No Runtime Fallback

There is no negotiation and no runtime fallback: every frame and every persisted pairing must be v2.

* `WrapperMessage.version` must be `PROTOCOL_VERSION_V2` (`2`); any other value is refused before the inner payload is decoded (`shared/src/protocol/messages.rs`, `verify_wrapper_signature`), and again at the UniFFI boundary on the Android side (`check_wrapper_version`, `shared/src/ffi/ops.rs`).
* A persisted `protocolVersion` other than `2` is a security failure, not a caller error: `check_protocol_version` refuses the request with `TapauthError::Security` (`unsupported protocol version N (this build speaks only v2)`) instead of falling back to the old framing (`check_protocol_version`, `shared/src/ffi/ops.rs`). Pairing frames carry `version: 2` as well, and a frame with any other version is rejected on decode (`validate_envelope`, `shared/src/protocol/pairing/wire.rs`).
* Devices paired by a pre-v2 build therefore cannot authenticate: their stored record loads with `protocolVersion = 1` and the AES-256-GCM/SHA-256/Ed25519 defaults, and it **must be re-paired** — there is deliberately no compatibility path that would let it fall back to v1 crypto (`shared/src/ffi/ops.rs:222-227`, `tapauthd/src/auth_handler.rs:549-572`, `server-android/app/src/main/java/dev/rourunisen/tapauth/data/DeviceRepository.kt:186,210`).
* Future optional additions (new fields on `AuthenticationRequest`, new UI hints, new context metadata) still require **no protocol version bump**: they are signed inside `WrapperMessage.payload`, so an older v2 Client simply omits them while a newer Server displays them when present (and vice versa).
