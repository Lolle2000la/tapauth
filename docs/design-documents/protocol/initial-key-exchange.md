# Initial Key Exchange Protocol (v2 — Unified UDP + BLE)

## Overview

This document specifies Protocol v2 for pairing a **Client** (Linux desktop) with a **Server** (Android phone). The protocol securely provisions the Client's long-term `CSK`, mutually exchanges and authenticates both devices' static Ed25519 identity keys, negotiates cryptographic algorithms, and prevents Man-in-the-Middle (MITM) and Unknown Key-Share (UKS) attacks using a QR code commitment plus a transcript-bound Short Authentication String (SAS).

Pairing runs over the exact same two transports as authentication — **UDP** and **Bluetooth Low Energy (BLE)** — using one unified protobuf state machine (`PairingPacket` in [`proto/auth_protocol.proto`](../../../proto/auth_protocol.proto)). Only devices that have scanned the QR code can discover the Client over BLE or locate its ephemeral UDP socket, preventing unsolicited pairing spam.

***

## Cryptography and Keys

* **Cryptographic Primitives**: Defined in [`cryptography-specification.md`](cryptography-specification.md).
* **QR Code Commitment**: The Client encodes a random 16-byte `session_id` (`sid`), a one-time 32-byte optical pre-shared key ($`\text{PSK}_{\text{QR}}`$, `k`), and its ephemeral X25519 public key ($`X_C`$, `pk`) into the QR URL.
* **Transcript-Bound Ephemeral Keys ($`K_{\text{c2s}}, K_{\text{s2c}}`$):** Derived via two-stage HKDF-SHA256 from the optical pre-shared key $`\text{PSK}_{\text{QR}}`$, the X25519 shared secret $`Z = \text{X25519}(x, Y)`$, and the full SHA-256 handshake transcript hash $`H`$.
* **Static Identity Proof**: Both sides exchange their long-term Ed25519 public keys ($`Ed_C, Ed_S`$) and sign the handshake transcript $`H`$ to prove possession before trusting the peer key.
* **Client Symmetric Key (`CSK`)**: The Client's long-term key (and its associated `SymmetricAlgorithm` and `HashAlgorithm`), provisioned inside an AEAD-encrypted payload together with `username` and `client_hostname`.

***

## Pairing Protocol Visualization

```mermaid
sequenceDiagram
    actor User
    participant Client as Client (Desktop)
    participant Server as Server (Phone)

    User->>Client: Initiate pairing (StartPairing)
    Client->>Client: Generate ephemeral X25519 (X_C), random sid (16B), and optical PSK_QR (32B)
    Client->>Client: Bind ephemeral UDP socket [::]:0 & start BLE pairing adv
    Client-->>User: Display QR Code (v=2, sid, pk=X_C, k=PSK_QR, optional p/ip4/ip6)

    User->>Server: Scan QR Code
    Server->>Server: Generate ephemeral X25519 (X_S)
    Note over Server: Derive 10B BLE adv ID from (sid, pk)

    par UDP + BLE Transport Race
        Server->>Client: UDP PairingInit (retransmit 500ms)
    and
        Note over Server: After 250ms head-start if udpAvailable, hardware ScanFilter matches adv ID
        Server->>Client: BLE GATT connect -> PairingInit
    end

    Client->>Client: Intersect supported algorithms, compute transcript hash H
    Client->>Client: Derive stage1, PRK, K_c2s, K_s2c, SAS, sign ("tapauth-pair-client-sig-v2" || H) with Ed_C
    Client->>Server: Send PairingResponse (locked onto winning transport)

    Server->>Server: Verify response.client_x25519_public_key == qr.pk (constant-time)
    Server->>Server: Compute H, verify client_signature under Ed_C, derive stage1, PRK, K_c2s, K_s2c, SAS

    Client-->>User: Display SAS (e.g., "123-456")
    Server-->>User: Display SAS (e.g., "123-456")

    User->>User: Visually confirm SAS matches
    User->>Client: Confirm SAS (CompletePairing)
    User->>Server: Confirm SAS

    Note over Server: Over UDP, send PairingKeepalive every 1000ms while waiting
    Client->>Server: PairingConfirmClient (AEAD(K_c2s, "tapauth-pair-v2-provision" || H, {CSK, username, hostname}))
    Server->>Server: Decrypt provision payload under K_c2s, sign ("tapauth-pair-server-sig-v2" || H || CSK) with Ed_S
    Server->>Client: PairingConfirmServer (AEAD(K_s2c, "tapauth-pair-v2-complete" || H, {server_signature}))
    Client->>Client: Decrypt & verify server_signature under Ed_S and persist PairedServer + CSK
    Client->>Server: PairingConfirmClient retry (every 500ms while the proof is unverified)
    Server->>Client: PairingConfirmServer (same cached bytes, during the 1.25s linger)
    Note over Server: conclude() — the only terminal transition — Drop is the backstop

    Note over Client,Server: Discard X_C/X_S priv keys, PSK_QR, stage1, PRK at derivation; discard K_c2s, K_s2c, H on conclude().
```

***

## Pairing Protocol Steps

### Step 1: Client Presents QR Code & Starts Dual-Transport Listeners

When the user triggers pairing (`StartPairing` IPC — classified `AdminOpClass::Read` so socket, firewall, and BLE setup never hold `mutation_lock`, acquiring `mutation_lock` only transiently on a fresh install to generate the persistent `Ed_C` keypair; at most one pairing session may be active at a time, bounded by `SESSION_DEADLINE = 120s`, `FIREWALL_SETUP_TIMEOUT = 10s`, `BLE_SETUP_TIMEOUT = 10s`, `TEARDOWN_BUDGET = 2s` per step, `CANCEL_TEARDOWN_TIMEOUT = 5s`, and `SESSION_REPLY_TIMEOUT = 135s`; production builds abort `StartPairing` if opening the firewall port fails or times out, while `dev-firewall-bypass` continues without a rule):

1. The Client generates a cryptographically random 16-byte `session_id` (`sid`), a random non-zero 32-byte one-time optical pairing PSK (`k`, $`\text{PSK}_{\text{QR}}`$), and an ephemeral X25519 keypair $`(x_C, X_C)`$. (The Client's long-term `CSK` is generated upon first completion if none exists yet.)
2. **UDP Listener** (if `enable_network` is true):
   * The daemon binds an ephemeral dual-stack UDP socket (`[::]:0`, `IPV6_V6ONLY = false`, without `SO_REUSEPORT`) and opens a UDP firewall rule via `FirewallGuard::new(port, Protocol::Udp)`.
   * Using an ephemeral pairing socket prevents datagram contention with `daemon.udp_socket` (`udp_port`) if an authentication attempt runs concurrently, and keeps the pairing socket isolated.
   * **Loopback / Emulator NAT**: Unlike the multicast auth socket, the UDP pairing socket does **not** filter out packets sourced from `127.0.0.1` (`is_local_ip`), allowing Android emulator QEMU SLIRP NAT (`10.0.2.2:<port>` $`\to`$ `127.0.0.1:<slirp_ephemeral>`) to work without port redirection, while still rejecting exact self-port echoes.
3. **BLE Discovery Advertisement** (if `enable_ble` is true):
   * The Client computes a 10-byte pairing advertisement identifier:
     $`\text{pairing\_adv\_id} = \text{SHA-256}(\texttt{"tapauth-ble-pair-v2"} \parallel \text{session\_id} \parallel X_C)[0..10]`$
   * The Client advertises `pairing_adv_id` in `ServiceData(SERVICE_UUID)` (3B Flags + 28B ServiceData = 31 bytes exact legacy BLE budget; see [`ble-gatt-specification.md`](ble-gatt-specification.md)).
   * Unpaired nearby phones that did not scan the QR code cannot recognize `pairing_adv_id` and silently ignore the advertisement — eliminating unsolicited pairing spam.
   * The daemon keeps the **same static 4-characteristic GATT service** registered (with `PAIRING_CHAR_UUID`), avoiding Android `BD_ADDR` GATT handle cache staleness immediately after pairing.
4. **QR Code URL**:
   ```text
   tapauth://pair?v=2&sid=<32 hex>&pk=<64 hex>&k=<64 hex>[&p=<udp_port>][&ip4=<ipv4>][&ip6=<ipv6>]
   ```
   * `v=2`: Protocol v2 pairing version; every other version is refused.
   * `sid`: 16-byte random session identifier, written as exactly 32 hex characters.
   * `pk`: Client's 32-byte ephemeral X25519 public key $`X_C`$, written as exactly 64 hex characters and never the all-zero key.
   * `k`: One-time 32-byte optical pre-shared key ($`\text{PSK}_{\text{QR}}`$), written as exactly 64 hex characters and never all-zero. Carried strictly out-of-band in the QR code (never transmitted over UDP/BLE or included in `pairing_adv_id`), providing post-quantum HNDL confidentiality for the handshake and provisioned `CSK`.
   * `p`, `ip4`, `ip6`: **optional** — the ephemeral UDP pairing port and the Client's IPv4/IPv6 addresses, present only when a UDP pairing socket exists; a BLE-only session omits all three and the Server must proceed without them when BLE is available. A present `p` is ASCII digits in `1..=65535` (`0` is not an endpoint).
   * The whole URL (at most 262 bytes with all components present, encoding to QR Version 12-M) is capped at 512 bytes (`MAX_PAIRING_URL_LEN`, `shared/src/models.rs`), every query key may appear at most once, and values are percent-encoded by the generator and percent-decoded by the parser under mirrored rules — `generate_pairing_url_v2` and `PairingInfo::parse` in `shared/src/models.rs`, with `PairingUrl.parse` in Kotlin and `shared/testdata/pairing_url_vectors.json` pinning the two together.

### Step 2: Server Initiates Unified UDP + BLE Transport Race (`PairingInit`)

Upon scanning the QR code, the Server (Android):
1. Parses `v`, `sid`, `pk` ($`X_C`$), `k` ($`\text{PSK}_{\text{QR}}`$), and optional `p` / `ip4` / `ip6`.
2. Generates its own ephemeral X25519 keypair $`(x_S, X_S)`$.
3. Constructs a single `PairingPacket { version: 2, session_id, msg: PairingInit(...) }` containing:
   * `server_x25519_public_key` ($`X_S`$)
   * `server_ed25519_public_key` ($`Ed_S`$, the phone's long-term signing key)
   * `server_device_name` (the phone's display name, and part of the transcript: **required and non-blank** — a name that is empty, whitespace-only, or made only of zero-width/format code points is refused with `PairingAbort(PROTOCOL_ERROR)` rather than stored, see the pre-validation in Step 3 — and at most 64 UTF-8 bytes, which the Server enforces by cutting its own name on a character boundary before sending)
   * `supported_symmetric_algorithms`, `supported_hash_algorithms`, `supported_signature_algorithms` — the algorithms this build implements, taken from `SUPPORTED_*` in `shared/src/protocol/pairing/negotiation.rs` in list order (preferred first). Today that is one element each — `[AES_256_GCM]`, `[SHA256]`, `[ED25519]` — because v2 ships one active primitive per slot; a later release appends the new id (next free tag, never `2` on `SymmetricAlgorithm`/`HashAlgorithm`) first in that slice and keeps the baseline, so a Client that implements only the baseline still finds a match. The protocol version is not negotiated: only v2 is accepted (see [`authentication-flow.md`](authentication-flow.md) §2.6).
4. Races the transports:
   * **UDP**: If IP & port are present, sends `PairingInit` every **500ms** (up to 15s) until `PairingResponse` arrives.
   * **BLE**: Computes `pairing_adv_id` from `(sid, pk)` and (after a **250ms** head start for LAN UDP, or immediately if no IP/UDP is available) runs a foreground hardware-filtered `ScanFilter` matching the exact 10-byte `pairing_adv_id`, connects GATT, requests `MTU 517`, subscribes to notifications on `PAIRING_CHAR_UUID`, and writes `PairingInit`.
   * Whichever transport delivers a valid `PairingResponse` first wins and locks the transport for Steps 3–6; the other transport attempt is cancelled.

### Step 3: Client Algorithm Negotiation, Transcript Hash & Signed `PairingResponse`

Upon receiving `PairingInit` matching `session_id`:

**Two refusals are decided before anything below runs**, because everything below is one-way: from step 2 onwards $`H`$, $`K_{\text{c2s}}`$/$`K_{\text{s2c}}`$ and the SAS exist, and every frame the Client sends — a refusal included — would then be tagged under them.

* **Blank device name.** `server_device_name` must name the phone: a name that is empty, whitespace-only, or built only from zero-width/format code points is refused with `PairingAbort(PROTOCOL_ERROR)` (`Session::on_init` in `tapauthd/src/pairing.rs`, which applies the same normalization rules as the display sanitizer). No $`H`$, no keys, no negotiated algorithms and no session state are produced for that init, and nothing is persisted.
* **Over-long peer name.** A `server_device_name` longer than 64 UTF-8 bytes is refused as `ProtocolError` (`ClientPairingState::handle_init`) instead of being truncated: the field is spliced into $`H`$ exactly as received, so silently shortening it would let two peers hash different bytes for the same handshake. `ServerPairingSession::verify_response` applies the identical rule to `response.client_device_name`, so the bound holds symmetrically. Only names *we* build are truncated (the Client cuts its own name, the Server its own, to 64 bytes on a character boundary).

The abort of a refusal decided at that point is **sent without a MAC** (`auth_tag` empty): no $`K_{\text{dir}}`$ exists yet, so there is nothing to sign it with. That is the reason the decision belongs here and not after step 2 — a `PROTOCOL_ERROR` raised later could only be tagged under a key the phone never derived, which the phone's `verify_abort` reports as an invalid signature and (per Step 4) ignores. A tag-less abort is unauthenticated by construction and is likewise ignored, so the abort is informational for a peer that is misbehaving, and the Server's own deadline remains the backstop.

1. The Client intersects each `supported_*` list from `PairingInit` with its own supported algorithms (filtering unknown wire IDs while keeping raw wire IDs in $`H`$; when `daemon.paired_servers` is non-empty, `csk_meta.json`'s `SymmetricAlgorithm` and `HashAlgorithm` — or the baseline if `csk_meta.json` is absent — are **strictly required** so all paired Servers remain compatible with multicast packets). If any intersection is empty or the pinned suite is missing, the Client sends `PairingAbort(UNSUPPORTED_ALGORITHM)` and aborts.
2. The Client computes the canonical **Handshake Transcript Hash** $`H`$ over all security-relevant parameters (`version`, `session_id`, $`X_C`$, $`X_S`$, $`Ed_C`$, $`Ed_S`$, verbatim peer device names / truncated own names, the full raw `supported_*` lists, and the selected algorithms — see [`cryptography-specification.md`](cryptography-specification.md)).
3. The Client signs `"tapauth-pair-client-sig-v2" || H` using its static Ed25519 private key ($`Ed_{C,\text{priv}}`$) to prove possession of $`Ed_C`$ and bind it to the transcript.
4. The Client computes $`Z = \text{X25519}(x_C, X_S)`$ (aborting on all-zero low-order output) and derives:
   * $`\text{stage1} = \text{HKDF-Extract}_{\text{SHA256}}(\text{salt} = \text{PSK}_{\text{QR}},\; \text{IKM} = Z)`$
   * $`\text{PRK} = \text{HKDF-Extract}_{\text{SHA256}}(\text{salt} = \text{stage1},\; \text{IKM} = H)`$
   * $`K_{\text{c2s}} = \text{HKDF-Expand}(\text{PRK},\; \texttt{"tapauth-pair-v2-c2s"},\; 32)`$
   * $`K_{\text{s2c}} = \text{HKDF-Expand}(\text{PRK},\; \texttt{"tapauth-pair-v2-s2c"},\; 32)`$
   * $`\text{SAS\_bytes} = \text{HKDF-Expand}(\text{PRK},\; \texttt{"tapauth-pair-v2-sas"},\; 8)`$
5. The Client sends `PairingResponse` on the winning transport (and caches it on the locked transport for both UDP and BLE so duplicate identical `PairingInit` retries — updating `peer_addr` over UDP — or `PairingKeepalive` frames receive the cached `PairingResponse`).

### Step 4: Server QR Key Verification, Signature Check & Mutual SAS Comparison

Before displaying the SAS to the user, the Server **must**:
1. Perform a **constant-time equality check**: `response.client_x25519_public_key == qr.pk` (`ServerPairingSession::verify_response`, `shared/src/protocol/pairing/server.rs`). An active attacker cannot substitute $`X_C`$ even before SAS verification.
2. Verify the selected algorithms are in its own supported sets.
3. Compute $`H`$ from its own view of the handshake fields and verify `response.client_signature` over `"tapauth-pair-client-sig-v2" || H` using `response.client_ed25519_public_key`.
4. Compute $`Z = \text{X25519}(x_S, X_C)`$ (rejecting all-zero output), $`\text{stage1}`$, $`\text{PRK}`$, $`K_{\text{c2s}}`$, $`K_{\text{s2c}}`$, and the 6-digit SAS, where $`n = \text{u64::from\_be\_bytes}(\text{SAS\_bytes}) \bmod 1{,}000{,}000`$:
   $`\text{SAS} = \text{format!}(\texttt{"\{:03\}-\{:03\}"},\; n / 1000,\; n \bmod 1000)`$
   i.e. the zero-padded three-digit halves joined by a hyphen (`format!("{:03}-{:03}", …)` in `shared/src/crypto/kdf.rs`, the string both sides display unchanged — `"123-456"`).

A failing check does **not** produce a `PairingAbort`. The Server logs the rejection (`PairingResponse rejected: …`) and **silently drops the packet**, then keeps listening for an acceptable `PairingResponse` on either transport until its own 30 s response deadline expires (`server-android/app/src/main/java/dev/rourunisen/tapauth/network/PairingSession.kt:82-84`, `:496-552`, `:599-618`; the Rust entry point returns `ProtocolError::ChallengeMismatch` / `ProtocolError::UnsupportedAlgorithm` / `ProtocolError::InvalidMessageFormat` — the last one for a `client_device_name` over 64 UTF-8 bytes, which is refused rather than truncated — for the caller to swallow). This is deliberate: the pairing UDP port and the BLE characteristic are reachable by anyone on the link, so one spoofed packet must not be able to abort a pairing that is in progress. Only an *authenticated* `PairingAbort` (MAC'd under $`K_{\text{dir}}`$, see below) or the deadline ends the session early, and the Server's own abort reasons are limited to `USER_REJECTED_SAS` and `SESSION_EXPIRED` (`PairingSession.kt:359`, `:646`). Tag 2 (`KEY_MISMATCH`) is `reserved` in [`proto/auth_protocol.proto`](../../../proto/auth_protocol.proto), and `PROTOCOL_ERROR` is never emitted for an unverifiable response — neither side learns why the packet was ignored.

Because **both** $`K_{\text{c2s}}/K_{\text{s2c}}`$ and $`\text{SAS}`$ are derived from the two-stage $`\text{HKDF-Extract}`$ over $`\text{PSK}_{\text{QR}}`$, $`Z`$, and $`H`$, tampering with **any** field — $`X_C, X_S, Ed_C, Ed_S`$, device names, or negotiated algorithms — or scanning a mismatched $`\text{PSK}_{\text{QR}}`$ produces a completely different $`\text{PRK}`$ and causes an overwhelming SAS mismatch (1 in $`10^6`$) plus AEAD decryption failure.

**The user MUST visually confirm that the SAS displayed on both screens is identical before confirming.**
* If the user cancels/rejects on either screen, that side sends an authenticated `PairingAbort(USER_REJECTED_SAS)` (`auth_tag = HMAC-SHA256(K_dir, "tapauth-pair-v2-abort" || H || be32(reason))`), via `CancelPairing` IPC from the GUI on Linux or directly from the Phone.

### Step 5: Authenticated Provisioning (`PairingConfirmClient`)

Once the user approves the SAS on the Desktop (`CompletePairing` IPC):
1. The Client constructs `PairingProvisionPayload { csk, username, client_hostname }` (so `username` and `client_hostname` are **authenticated and encrypted**, never sent in cleartext).
2. The Client encrypts `PairingProvisionPayload` using **AEAD** under $`K_{\text{c2s}}`$ with a random 12-byte nonce and:
   $`\text{AAD} = \texttt{"tapauth-pair-v2-provision"} \parallel H`$
3. On both UDP (to the latest `peer_addr`) and BLE (via `PAIRING_CHAR_UUID` notification), the Client sends `PairingConfirmClient` and retransmits every **500ms** until `PairingConfirmServer` (or `PairingAbort`) arrives or the session expires. Meanwhile, once the Phone has entered the awaiting-confirm state (180 s SAS approval timeout; stashing an early `PairingConfirmClient` until approval), it sends `PairingKeepalive` every **1000ms** over UDP so home NATs and QEMU SLIRP's ~4-second UDP NAT mapping do not expire during human SAS inspection.

### Step 6: Mutual Confirmation & Persistence (`PairingConfirmServer`)

Once the user confirms the SAS on the Phone **and** `PairingConfirmClient` arrives:
1. The Server decrypts `PairingConfirmClient.encrypted_payload` under $`K_{\text{c2s}}`$ with $`\text{AAD} = \texttt{"tapauth-pair-v2-provision"} \parallel H`$, extracting `csk`, `username`, and `client_hostname`.
2. The Server signs `"tapauth-pair-server-sig-v2" || H || csk` with its static Ed25519 private key ($`Ed_{S,\text{priv}}`$), proving possession of $`Ed_S`$ and confirming exact receipt of `csk`.
3. The Server encrypts `PairingCompletePayload { server_signature }` under $`K_{\text{s2c}}`$ with $`\text{AAD} = \texttt{"tapauth-pair-v2-complete"} \parallel H`$, persists `(Ed_C, client_hostname, csk, selected_symmetric_algorithm, selected_hash_algorithm, selected_signature_algorithm, allowed_users += username)`, and sends `PairingConfirmServer` (3 times at `0ms, 100ms, 250ms` over UDP, or once via GATT Write on `PAIRING_CHAR_UUID` over BLE) — always the **same cached frame**, never re-encrypted. The Server then keeps the session and the link open for a **1.25 s linger** (200 ms receive slices) in which every retransmitted `PairingConfirmClient` is decrypted again and answered with those same `PairingConfirmServer` bytes: the Client retries every **500 ms** until the proof verifies, so a burst lost in full would otherwise leave the Phone paired and the Client timing out.
4. The Client decrypts `PairingConfirmServer` under $`K_{\text{s2c}}`$ with $`\text{AAD} = \texttt{"tapauth-pair-v2-complete"} \parallel H`$, verifies `server_signature` under $`Ed_S`$, persists `PairedServer` (including `Ed_S`, `selected_signature_algorithm`, `allowed_users += username`) and the active CSK algorithm metadata, and closes the pairing socket / stops BLE pairing advertisement.
5. The session keys are **not** dropped by the completion proof. $`Z`$, $`\text{stage1}`$, and $`\text{PRK}`$ do not outlive the derivation ($`Z`$ and $`\text{stage1}`$ are dropped/zeroized as soon as the keys are derived, $`\text{PRK}`$ lives in a zeroizing buffer inside it) and each side takes its ephemeral X25519 secret and $`\text{PSK}_{\text{QR}}`$ at the same point, but $`K_{\text{c2s}}, K_{\text{s2c}}`$ and $`H`$ stay live until `conclude()`: the Client concludes once `verify_confirm_server` returns `Ok`, the Phone when its linger is over (or on an abort), so a retransmitted `PairingConfirmClient` can still be decrypted while the Client may be retrying. Releasing the session object also concludes it (`Drop`).

`create_confirm_server` is therefore **not** a terminal transition: it records that the proof went out, which refuses a second proof and a late `create_init` (`ProtocolError::ConfirmationAlreadySent`), while `process_confirm_client` stays valid and idempotent — that is what lets the Phone answer the Client's retransmissions after the burst. `conclude()` is the only transition that ends a session: afterwards every entry point fails with `ProtocolError::SessionConcluded` (including desktop-only `verify_confirm_server`, which reports the conclusion rather than a missing key so the failure is not mistaken for a tampered message). Across the Android UniFFI boundary (`shared/src/ffi.rs`), `ffi::PairingSession::create_abort` and `Drop` both invoke `conclude()` as well (while on the desktop, `Session::on_cancel` calls `state.conclude()` explicitly).
