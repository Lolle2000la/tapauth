# Changelog

All notable changes to TapAuth are documented in this file.

## [2.0.0] - Protocol v2

### Breaking Changes
- **Clean-break Protocol v2**: Protocol v1 frames (`WrapperMessage.version != 2`) and v1 pairing records (`protocol_version != 2`) are refused with no runtime fallback. **All existing pairings must be removed and re-paired** after upgrading both the desktop packages and the Android companion app.
- **TCP pairing removed**: Pairing now runs over unified ephemeral UDP + BLE GATT simultaneously; the legacy TCP pairing listener has been removed.
- **Socket access (`tapauthd-clients`)**: Distribution packages create the `tapauthd-clients` group via `systemd-sysusers`; users running `tapauth-config` or unprivileged screen lockers must add their user (`sudo usermod -aG tapauthd-clients "$USER"`) and log out/in.

### Security & Protocol
- **Hybrid post-quantum pairing confidentiality**: Added a 256-bit one-time optical QR PSK (`k=`) mixed into a two-stage HKDF (`PSK_QR` -> `Z` -> `H`) alongside X25519 key agreement and SAS verification.
- **Mandatory AEAD AAD & envelope signing**: Bound cleartext `EncryptedPacket` headers into `"tapauth-pkt-v2"` AAD and enforced Ed25519 signature verification over the full `WrapperMessage` before inner payload decoding.
- **Cross-user authorization & IPC hardening**: Enforced per-server `allowed_users` across grant, denial, cancel, BLE verifiers, and retransmission; capped concurrent PAM attempts by `loginuid` with a global ceiling; rejected non-root cross-user PAM requests; sanitized caller context and journal log outputs; and moved Android's JNI boundary to UniFFI with `Zeroizing` key buffers and `toString()`/`Debug` redaction.
- **Binary version reporting**: Added `--version` / `-V` to `tapauthd`, `tapauth-config`, and `tapauth-ipc-cli`.
