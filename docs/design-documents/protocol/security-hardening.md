# Security Hardening Guidelines (v2)

Beyond the core cryptographic primitives, TapAuth v2 enforces mandatory authorization, signature, sanitization, and rate-limiting invariants on both Client and Server.

## 1. Secure Key Storage

The cryptographic private keys are the foundation of the system's security. They **must never** be stored in plaintext, and shared symmetric keys should be protected at rest as well.

* **Server (Android)**: Private key material **must not** be written in clear. Because Android Keystore lacks an Ed25519 signing key type:
    * The long-term Ed25519 private key (`Ed_S`) is generated in-app, encrypted with an AES-256-GCM key held in the **Android Keystore** (`tapauth_keypair_encryption_key`, `setUserAuthenticationRequired(false)`), with ciphertext + IV kept in app-private preferences (`server-android/app/src/main/java/dev/rourunisen/tapauth/data/KeypairRepository.kt`). Loading is **fail-closed**: `loadKeypair()` returns `null` only when all three preference keys are absent (fresh install), and throws `KeypairLoadException` on partial prefs, decode failure, or Keystore decrypt failure without wiping preferences or regenerating `Ed_S`.
    * Per-client `CSK`s and pairing algorithm metadata are kept in app-private preferences (`tapauth_devices`, `DeviceRepository.kt`). Note: unless additionally wrapped by a Keystore key, `CSK` relies on the Android OS app sandbox and file-based encryption.
    * Cloud backup and device-transfer of `tapauth_devices.xml`, `tapauth_server_keypair.xml`, and `database` are disabled (`android:allowBackup="false"`, `backup_rules.xml`, `data_extraction_rules.xml`). `AppScreenSaver` keeps pairing URL secrets in an in-memory map rather than Android's saved-instance-state `Bundle` and clears prior tokens whenever a new pairing screen is saved; `PairingProvision` redacts `csk` in `toString()` and zeroizes transient buffers in `finally`.
* **Client (Linux)**:
    * **Preferred Method: TPM (Trusted Platform Module)**: Seals **only** the Client Ed25519 identity keypair (`client_key.pub` / `client_key.priv`) to TPM 2.0 SRK `0x81000001` as a `keyedseal` object (`tpm2_create -G keyedseal -g sha384`) under `standard` (`sha256:7,14`) or `paranoid` (`sha256:0,2,7,14`) PCR policy (`shared/src/tpm.rs`). Transient IPC files (`client_key.tmp_in`, `client_key.tmp_out`, `client_key.ctx`) are pre-created with mode `0600`, removed by an RAII `TempFileGuard` on every exit/panic path, and swept on daemon startup; unsealed key bytes are held in `Zeroizing` buffers. When `use_tpm = true`, `load_keypair`/`save_keypair` enforce strict TPM-only mode and `TapAuthConfig::try_load()` fails closed on corrupt/unreadable `config.toml` rather than downgrading to plaintext. The `CSK` (`client_symmetric_key`) is always stored as a `0600` daemon-protected file.
    * **Fallback Method: Daemon-Protected File**: Stored in `/var/lib/tapauth/` (mode `0700`, `tapauthd:tapauthd`) with files mode `0600` (`0400` accepted on read), owned `tapauthd:tapauthd` (reads also accept `root`). Secret/state writes use `write_atomic` (`O_CREAT|O_EXCL`, `0600`, `fsync`, `chown`, atomic `rename`); config writes falling back to in-place update inside a non-writable `/etc/tapauth` snapshot prior contents to `0600` `/var/lib/tapauth/config.toml.bak` first and abort without truncating if the backup write fails.
    * **Unprivileged GUI & Daemon IPC**: `client-config-gui` never touches keys or secrets; all privileged state mutations cross the admin Unix socket to `tapauthd` under PolKit `CheckAuthorization` (`unix-process` subject via `SO_PEERCRED`, falling back to `uid == 0` when D-Bus/PolKit is unavailable). On the PAM socket, `tapauthd` refuses cross-user requests from non-root callers (`PamOutcome::Ignore`), caps concurrent attempts (`4` per `loginuid`/UID bucket, `16` globally), cleans up `cancel_registry` via `CancelRegistryGuard`, and enforces a symmetric `10 MiB` (`MAX_FRAME_LEN`) IPC framing cap with a 3 s read timeout.

## 2. Mandatory Authorization & Signature Invariants

### 2.1 Per-User Paired Server Authorization (`allowed_users`)
All paired Servers for a given Linux Client share that Client's `CSK`. Consequently, possession of `CSK` alone does **not** grant authority to approve authentication for every local Linux user:
* `tapauthd` **must** filter `paired_servers` by `server.is_user_allowed(&target_username)` (and `protocol_version == PROTOCOL_VERSION_V2`) in `AuthSession::authorize` into `allowed_servers` **before** passing the candidate key set into response verification.
* `AuthSession::response_signature_authorized` and `AuthSession::process_auth_response` (`classify_server_response`) **must** verify `WrapperMessage.signature` strictly against `allowed_servers` (and check that `wrapper.signature_algorithm` matches `server.signature_algorithm`).
* If Phone A is paired only for user `"bob"` and Phone B is paired for `"alice"`, Phone A cannot approve or deny an authentication attempt for `"alice"` even though Phone A can decrypt the multicast `EncryptedPacket`.

### 2.2 Mandatory Signature Verification Across ALL Message Types
* On Android, **all** incoming `WrapperMessage` envelopes — `AuthenticationRequest`, `GrantConfirmation`, and `AuthenticationCancel` — **must** have their Ed25519 signature verified inside the Rust boundary (`shared/src/ffi.rs`, with the verification logic in `shared/src/ffi/ops.rs`) against the paired Client's `ed25519_public_key` before Kotlin acts on the parsed message.
* Acting on an unverified `GrantConfirmation` or `AuthenticationCancel` (even when `CSK` AEAD decryption succeeded) is forbidden: doing so would let another device holding `CSK` cancel prompts or halt retransmissions.

### 2.3 QR Key Commitment, Optical PSK & Post-Quantum Threat Model
* During pairing, Android **must** enforce `PairingResponse.client_x25519_public_key == qr.pk` in constant time before deriving SAS, and both sides must mix the 256-bit optical QR PSK (`k`, $`\text{PSK}_{\text{QR}}`$) with the X25519 shared secret $`Z`$ and handshake transcript $`H`$ via two-stage HKDF-Extract before AEAD provisioning (on the Server, `PairingResponse.client_signature` is verified before X25519 DH / key derivation; see [`initial-key-exchange.md`](initial-key-exchange.md) and [`cryptography-specification.md`](cryptography-specification.md)).
* `k` is an ephemeral secret on par with $`x_C`$: Android **must** redact `k` before logging scanned QR strings (`PairingUrl.redactForLog`, `PairingUrl.toString`), and both sides zeroize `k` immediately upon key derivation (with `conclude()` / `Drop` as backstop).
* **Post-quantum confidentiality**: Because $`\text{PSK}_{\text{QR}}`$ never crosses the radio/network wire and `CSK` is provisioned inside $`K_{\text{c2s}}`$, an external quantum attacker capturing pairing and post-pairing traffic gains no advantage from breaking X25519 against $`\text{AES-256-GCM}(\text{CSK})`$. Under TapAuth's trust model (paired devices are non-malicious), `Ed25519` signatures remain inside the `AES-256-GCM`-encrypted channel rather than exposed in cleartext.
* `username` and `client_hostname` must be transmitted inside `PairingConfirmClient.encrypted_payload` (AEAD-encrypted under $`K_{\text{c2s}}`$ with $`\text{AAD} = \texttt{"tapauth-pair-v2-provision"} \parallel H`$), never in unauthenticated plaintext.

## 3. Contextual Request Metadata Sanitization & Spoof Resistance

When `AuthenticationRequest` includes optional context (`pam_service`, `process_name`, `command_preview`, `tty_present`):
1. **Kernel-Verified Caller Inspection**: `tapauthd` uses `SO_PEERCRED` (`caller_pid`, `caller_uid`) on the PAM Unix socket and asks the kernel for the process name in this order: `/proc/<pid>/exe`, the `cmdline` `argv[0]`, then `/proc/<pid>/comm`, and only then the caller's self-reported name. `/proc/<pid>/exe` is EACCES for another UID's process in the shipped unit (no `CAP_SYS_PTRACE`), so that is the normal path and is logged at `debug`; `cmdline` and `comm` are world-readable and still answer. The kernel's view alone also decides whether the caller is PolKit's agent helper.
2. **Strict Byte Caps**: `username <= 32B` (`Overflow::Reject`, failing validation rather than truncating), `hostname <= 64B`, `pam_service <= 32B`, `process_name <= 32B`, `command_preview <= 128B` (UTF-8 char-boundary truncated) so `EncryptedPacket` stays $`\le 467\text{ B}`$ (below the 512-byte BLE GATT attribute limit).
3. **Sanitization Against UI Spoofing**: Both `tapauthd` (before signing) and Android (before display) apply the same canonical rules, pinned against each other by `shared/testdata/context_sanitizer_vectors.json`: ANSI CSI/OSC sequences are removed as a unit **first** (an unterminated one to end of input; a lone `ESC` is just a forbidden character); then each code point is either a whitespace code point (becomes one ASCII space, runs collapsed, both ends trimmed) or a forbidden code point (controls `0x00..=0x1F` and `0x7F..=0x9F`, bidi controls `U+061C`, `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060..=U+2064`, `U+2066..=U+2069`, `U+FEFF`) which is dropped, everything else kept. Whitespace is tested **before** the forbidden set, so `\t` and `\n` separate words instead of vanishing.
4. **Visual Separation**: Primary security fields (`username` @ `hostname`) remain visually distinct from informational `command_preview` so a command argument cannot mimic another username or hostname.

## 4. Post-Authentication Rate Limiting

To mitigate DoS and notification fatigue from a malfunctioning or compromised peer:
* **Strategy**: Per-Client identifier (Ed25519 public key) escalating backoff with deduplication and burst allowance.
* **De-duplication**: Identical request challenges/payloads within 2 seconds return the prior decision without touching backoff state.
* **Burst Allowance**: Up to 3 requests in 2 seconds (accommodates simultaneous UDP + BLE + retransmission).
* **Escalation**: 1s initial cooldown, doubling on rejected bursts up to a 5s maximum backoff; reset via `resetClient()` on UDP (`AuthenticationService`) on `GrantConfirmation`, verified `AuthenticationCancel`, explicit `AuthenticationDenial`, or session timeout (BLE lets the cooldown expire naturally or clears it in periodic 5-minute `cleanup()`).

## 5. Pre-Authentication DoS Mitigation

* **Temporal ID Caches**: `TemporalIdCache` pre-computes valid 16-byte UDP identifiers and `BleTemporalIdIndex` pre-computes valid 10-byte BLE advertisement + 16-byte GATT identifiers, each across `{W - 1, W, W + 1}` 60-second time windows (`Algorithm`-matched per paired Client), updated lazily on window rollover and refreshed/invalidated immediately on pairing list updates.
* Incoming packets whose `temporal_identifier` is absent from the cache are dropped in $`O(1)`$ without performing AEAD decryption or signature checks.
