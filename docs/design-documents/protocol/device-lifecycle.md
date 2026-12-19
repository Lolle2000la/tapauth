# Device Lifecycle Management (v2)

This document outlines the procedures for managing the lifecycle of paired devices, focusing on revocation (un-pairing), key rotation, and per-device cryptographic algorithm state.

## Device Revocation (Un-pairing)

### Guiding Principles

* **User-Initiated**: Revocation must be initiated by the user on a device they physically control.
* **Local Action**: Un-pairing is a local operation deleting the cryptographic keys and user authorizations associated with the peer. No network "revocation message" is required.

### Revocation Flow

#### From the Server (Phone)

1. The Server application displays all paired Clients.
2. The user selects a Client (or user-scoped permission) to remove, or removes the entire paired device directly (`removePairedDevice` in `DeviceRepository.kt`).
3. Upon confirmation of per-user removal, the Server drops the user from `allowedUsers`; when the last user is removed (or on whole-device deletion), it deletes the `PairedDevice` entry — including `Client_Pub` ($Ed_C$), the shared `CSK`, its negotiated `symmetricAlgorithm` / `hashAlgorithm` / `signatureAlgorithm` / `protocolVersion`, and refreshes/invalidates its cached temporal identifiers.

#### From the Client (Desktop)

1. The Client GUI (`client-config-gui`) lists all paired Servers retrieved from `tapauthd` over admin IPC (`GetServers`).
2. The user selects a Server to remove; the GUI sends `RemoveDevice` (authorized via PolKit on `tapauthd`).
3. `remove_user_from_pairing` drops the calling user from `PairedServer::allowed_users`, deleting the Server entry (`Server_Pub` $Ed_S$, `signature_algorithm`, `protocol_version`) only when `allowed_users` becomes empty. When removing the last Server leaves `paired_servers` empty, `clear_csk_metadata_if_unpaired` also deletes `csk_meta.json` so no algorithm suite remains pinned (while preserving the Client's `CSK`).

## Client Key Rotation & Algorithm Upgrades

* **Procedure**: User triggers `RotateCsk` from the GUI (authorized by PolKit in `tapauthd`; serialized under `mutation_lock` as `AdminOpClass::Mutating`, with `DaemonState::reload()` errors surfaced to the caller).
* **Effect**:
  1. Clears `paired_servers.json` **first** and aborts without replacing the `CSK` if deletion fails, preventing orphaned pairings with a mismatched key (`rotate_csk`, `shared/src/config.rs`).
  2. **Removes** the Client's `CskMetadata` — the negotiated `symmetric_algorithm` / `hash_algorithm` pair described the Servers just discarded, so `csk_meta.json` is deleted (`clear_csk_metadata`) rather than reset to the baseline or upgraded in place: after a rotation nothing is pinned, and the next pairing negotiates and records a suite from scratch.
  3. Generates a fresh 32-byte `CSK` (`generate_and_save_csk`, same file); the algorithm pair is written back by the first pairing that follows, not by the rotation.
* **Recovery**: The user re-pairs any Servers they wish to continue using, provisioning the new `CSK` and negotiated algorithms cleanly via the v2 pairing handshake (with Android checking `SharedPreferences.Editor.commit()` durability before sending `PairingConfirmServer`).

## TPM Recovery (`RecoverTpm`)

* **Procedure**: When TPM unsealing fails (e.g., after PCR-changing firmware/Secure Boot updates), the user can trigger `RecoverTpm` (`recover_from_tpm_failure`, serialized under `mutation_lock` as `AdminOpClass::Mutating`).
* **Effect**: Deletes the sealed/plaintext `Ed_C` key files (`client_key.pub`, `client_key.priv`, `client_key`), clears `paired_servers.json`, generates and seals a fresh `Ed_C` keypair, rotates the `CSK` (also clearing `csk_meta.json`), and reloads `DaemonState`.
