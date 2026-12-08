# BLE GATT Service Specification (v2)

This document specifies the Bluetooth Low Energy (BLE) advertisement format and GATT (Generic Attribute Profile) service for both **Authentication** and **Pairing** in TapAuth v2.

* **Service UUID**: `b4ad84c0-2adb-4876-8315-b39d983b2bde`

## 1. Legacy 31-Byte Advertisement Budget

Every TapAuth BLE advertisement uses the **exact 31-byte legacy BLE advertising budget** so all Linux controllers and BlueZ versions advertise reliably without requiring BLE 5.0 Extended Advertising:

| AD Structure | Byte Breakdown | Bytes |
| :--- | :--- | :--- |
| Flags (`0x01`) | `len(1) + type(1) + flags(1)` (set by BlueZ `discoverable: true`) | **3** |
| Service Data 128-bit UUID (`0x21`) | `len(1) + type(1) + UUID(16) + payload(10)` | **28** |
| Local Name | Empty (`local_name: Some("")`) | **0** |
| **Total** | | **31** (exact maximum; `service_uuids` must NOT be set) |

### Service Data Payload (10 Bytes)

The 10-byte `ServiceData[SERVICE_UUID]` value distinguishes the mode without revealing static device identity:

1. **Authentication Discovery**:
   * **Value**: First **10 bytes** of `MAC(hash_alg, CSK, u64_be(window))`, where `window = floor(unix_time / 60)` — the same identifier as [`authentication-flow.md`](authentication-flow.md) §2.1, truncated to the first **10 bytes** for the advertisement. `MAC` is HMAC-SHA256, the `HashAlgorithm::SHA256` of the negotiated id — the only hash v2 implements, and the `hash_alg` tag stays in place so a future value reuses this derivation unchanged.
   * Matched by paired Servers' background scanner against their cached `{W - 1, W, W + 1}` 10-byte temporal ID table (`BleTemporalIdIndex`), with `BleTransport::send_request` updating `gatt.command_value` on every retransmission (fresh CSK nonce + current temporal ID) and restarting advertising whenever the 60-second window rolls over.
2. **Pairing Discovery**:
   * **Value**: $`\text{pairing\_adv\_id} = \text{SHA-256}(\texttt{"tapauth-ble-pair-v2"} \parallel \text{session\_id} \parallel X_C)[0..10]`$
   * Advertised only while a QR-initiated pairing session is open.
   * Only the Server that just scanned the QR code knows `(sid, pk)` and configures an exact 10-byte hardware `ScanFilter` (`mask = 0xFF * 10`). Other phones see an unrecognized 10-byte value and ignore it completely (zero unsolicited pairing spam).

Once a GATT connection is established, all encrypted messages use standard `EncryptedPacket` with full **16-byte** `temporal_identifier`, and all pairing messages use `PairingPacket` with full 16-byte `session_id`.

## 2. Static 4-Characteristic GATT Service

The daemon exposes a **single static GATT service layout** under `SERVICE_UUID` (`b4ad84c0-2adb-4876-8315-b39d983b2bde`) containing all four characteristics (both authentication and pairing) whenever GATT is registered. Keeping the attribute table invariant ensures Android's per-`BD_ADDR` GATT cache is never stale when transitioning from Pairing directly into Authentication.

1. **Client Command Characteristic**
   * **UUID**: `caf54438-9d78-4697-8886-0a4cfa87ba8d`
   * **Properties**: `READ | NOTIFY`
   * **Purpose**: Delivers `EncryptedPacket(AuthenticationRequest)` (initially read by the Server upon connecting) and **real-time `EncryptedPacket(AuthenticationCancel)`** via GATT **Notification** (as well as updated value for fallback read). Subscribing to notifications eliminates the 5-second disconnect grace delay when another transport or local password cancels a session.

2. **Server Response Characteristic**
   * **UUID**: `ca6238be-c194-49b7-855b-58f41d3da626`
   * **Properties**: `WRITE` (Write With Response, acknowledged)
   * **Purpose**: The Server writes `EncryptedPacket(AuthenticationGrant)` or `EncryptedPacket(AuthenticationDenial)` to the Client, retransmitting every 500ms until confirmed or timed out.

3. **Client Confirmation Characteristic**
   * **UUID**: `ace3e9ad-5f0d-48bf-825a-5b7f4dc49cdf`
   * **Properties**: `READ | NOTIFY`
   * **Purpose**: The Client writes and **immediately notifies** `EncryptedPacket(GrantConfirmation)` after verifying the Server's grant or explicit denial and authorizing `allowed_users`. Supporting `NOTIFY` lets the Server receive confirmation without waiting purely on `READ` polling, while Android's `retransmitWithConfirmationCheck` still waits 500 ms before inspecting the notification deferred (15 ms wait) or falling back to `READ` across its 10 s retry window. On Linux, `send_confirmation_background` stops BLE advertising immediately (`stop_discovery`), then runs under **`CONFIRMATION_LIFETIME = 3s`**: it sends 3 initial freshly encrypted `GrantConfirmation` notifications (`0 ms`, `150 ms`, `300 ms`) + `NOTIFY_SETTLE = 50ms`, then listens for up to `MAX_EXTRA_CONFIRMATION_RESENDS = 3` retransmitted valid `AuthGrant`/`AuthDenial` frames (yielding immediately after the initial burst if a new BLE session preempts the linger) and resends a freshly encrypted confirmation (+ `NOTIFY_SETTLE`) before calling `finalize()` — never invoking `send_cancel` on the winning BLE transport.

4. **Pairing Channel Characteristic**
   * **UUID**: `d9e8f1a2-3b4c-4d5e-8f60-7a8b9c0d1e2f`
   * **Properties**: `WRITE | NOTIFY | READ`
   * **Purpose**: Unified bidirectional channel for v2 `PairingPacket` frames:
     * **Phone $\to$ Desktop**: Server writes `PairingInit`, `PairingConfirmServer`, or `PairingAbort` via `WRITE` (Write With Response).
     * **Desktop $\to$ Phone**: Client pushes `PairingResponse`, `PairingConfirmClient`, or `PairingAbort` via GATT **Notification** (plus updates readable value as fallback).

## 3. Transport & Android/BlueZ Implementation Rules

1. **MTU 517 Negotiation**: Immediately after `STATE_CONNECTED`, the Server (Android) **must** call `gatt.requestMtu(517)` and wait for `onMtuChanged` *before* calling `gatt.discoverServices()`. Since both `EncryptedPacket` ($\le 467\text{ B}$) and `PairingPacket` ($\le 300\text{ B}$) fit under 512 bytes, negotiating MTU 517 ensures single-PDU reads, single-PDU writes, and **untruncated GATT notifications** (ATT notifications cannot be long-fragmented when payload exceeds `MTU - 3`).
2. **Event-Driven Async Reception & Linux Service Bounds**: On Linux (`tapauthd/src/transport/ble.rs`), incoming writes from BlueZ D-Bus handlers **must** push directly into an async `tokio::sync::mpsc` channel (bounded at `BLE_WRITE_QUEUE_CAP = 64` frames, dropping excess with rate-limited warnings and rejecting frames `> 512` bytes with `ReqError::InvalidValueLength`) rather than polling a mutex queue on a 20ms sleep timer. Process-wide `gatt_owner` ensures only one mode (`GattMode::Authentication` or `GattMode::Pairing`) publishes `SERVICE_UUID` at a time (`"BLE is busy"` falls back to UDP); `BleTransport::receive_response` verifies response signatures against authorized `server_verifiers` at the transport layer; `publish_cancel` and `PairingBleSession::settle` sleep `NOTIFY_SETTLE = 50ms`, and `send_cancel` / `finalize` serialize shutdown (`TAPAUTH_BLE_GRACE_MS` default `300ms`, `finalize` bounded at `2s`).
3. **Serialized Single In-Flight GATT Operation & Watchdogs**: Android's `BluetoothGatt` drops concurrent operations (`readCharacteristic`, `writeCharacteristic`, `writeDescriptor`, `requestMtu`, `discoverServices`). All GATT operations on Android **must** execute sequentially through a serialized coroutine channel/mutex awaiting each callback (`onMtuChanged`, `onServicesDiscovered`, `onDescriptorWrite`, `onCharacteristicRead`, `onCharacteristicWrite`) under `GATT_OPERATION_TIMEOUT_MS = 5s` (`WRITE_TIMEOUT_MS`/`READ_TIMEOUT_MS = 5s` in `BlePairingClient`), with `MAX_IN_FLIGHT_BLE_COMMANDS = 16`. A `CONNECT_GATT_WATCHDOG_MS = 15s` timer guards `connectGatt`: on expiry it removes the device, calls `disconnectGatt`, clears `connectionDevices`, marks and forgets the handle in `BleGattConnectionRegistry` (weak-referenced tombstones preventing late coroutines from recreating state), and calls `gatt.close()`.
4. **Connection Lifecycle**:
   * **Authentication**: The Phone subscribes the CCCD (`0x2902`) on **Client Command** (`caf54438…`) and **Client Confirmation** (`ace3e9ad…`) only, right after `discoverServices()` and before it reads the request; the Pairing Channel is deliberately **not** subscribed on an authentication link, because nothing on that link reads or writes it. The Desktop subscribes nothing — it is the GATT server, so it only answers the Phone's `StartNotify` and notifies on those two characteristics. The link is held open until `GrantConfirmation` is notified/read (bounded on Linux by `CONFIRMATION_LIFETIME = 3s`, while Android retries up to `10s`). If the BLE link drops while a prompt is pending, the Phone keeps its claim on the challenge for a **5-second** grace and then, if the device has not reconnected, cancels the unanswered prompt (a verified `AuthenticationCancel` cancels it immediately instead). The 5 s bounds only how long an unanswered prompt and the BLE transport's claim are kept once the link is dead — it is not a bound on the reconnect: the Phone reconnects when its `SCAN_MODE_LOW_POWER` scan (512 ms window / 5 s interval) next reports the Client's advertisement, and the foreground-service hop plus the connect/discovery/MTU/CCCD/read sequence put the worst case beyond 5 s, so no constant can promise it. A prompt cancelled this way therefore does not conclude the challenge: the claim stays held as *released for a retry*, and a later retransmission of the same challenge from the same peer raises a fresh prompt (spending the shared post-authentication rate limiter, exactly as a first arrival does) instead of being classified `Replay` and disconnecting the link. Only a verified `AuthenticationCancel` — or the daemon's own cancel of that challenge — concludes a challenge outright: a prompt that *was* answered but whose grant or denial never reached the Client (the write fails on the handle the link died under) is released for a retry exactly like an unanswered one, because a retransmission is proof the Client did not get the verdict. A reconnect inside the grace is a duplicate in flight, and an answer already built is re-delivered on the new handle.
   * **Pairing**: The Phone opens its **own** connection to the same four-characteristic table (`BlePairingClient`), subscribes the CCCD on `PAIRING_CHAR_UUID` right after `discoverServices()`, then writes `PairingInit` there (polling `readCharacteristic` every `500ms` via `PairingReadFallback` when notifications have not arrived). The GATT link stays open across user SAS review until `PairingConfirmServer` completes or `PairingAbort` / timeout occurs — and for a further ~1.25 s after the proof, because the Phone lingers to answer a retransmitted `PairingConfirmClient` with the same cached frame before it concludes the session.

## 4. BLE Security Best Practices

* Prefer **LE Secure Connections** when platform APIs permit, while relying unconditionally on application-layer AEAD + Ed25519 signatures (`EncryptedPacket` / `PairingPacket`) since neither Android nor Linux BlueZ exposes strict LE-SC enforcement across all adapters without OS pairing dialogs.
