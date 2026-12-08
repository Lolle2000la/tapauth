# Language used

## Terminology

* Client: The software or device that is requesting authentication from the server.
* Server: The software or device that is providing authentication services to the client. A single network may have multiple servers and a single server may serve multiple clients.
* User: The person who is using the client and/or server software or device.
* Authentication request: A message sent by the client to the server, requesting authentication.
* Authentication grant: A signed message sent by the server to the client granting authentication, used to unlock a PAM session (`sudo`, `su`, login, lockscreen, or PolKit).
* Authentication denial: A signed message sent by the server to the client when the user explicitly declines the prompt (`PAM_PERM_DENIED`).
* Grant confirmation: A signed acknowledgement sent by the client back to the server after verifying an `AuthenticationGrant` or `AuthenticationDenial`, stopping server retransmissions.
* Authentication cancel: A signed message sent by the client when an authentication attempt is superseded, cancelled locally, or times out, dismissing the prompt on the server.
* CSK (Client Symmetric Key): A 32-byte client-wide symmetric key provisioned during pairing and shared across all paired servers for broadcast/advertisement encryption and temporal identifier MACs.
* Temporal Identifier: A rotating 16-byte (UDP/GATT packet) or 10-byte (BLE advertisement) HMAC tag derived from the `CSK` and 60-second time window, used for O(1) pre-decryption filtering.
* WrapperMessage: The signed protobuf envelope carrying the protocol version, signature algorithm, payload type, and inner authentication message.
* EncryptedPacket: The outer AEAD-encrypted wire envelope carrying `encryption_algorithm`, `temporal_identifier`, and `12-byte nonce || ciphertext || 16-byte tag`.
* SAS (Short Authentication String): A 6-digit (`000-000`) verification code derived from the pairing transcript and shared secret for out-of-band user comparison.