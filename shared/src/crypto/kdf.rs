use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::CryptoError;
use crate::protocol::pb::{HashAlgorithm, SignatureAlgorithm, SymmetricAlgorithm};

type HmacSha256 = Hmac<Sha256>;

/// Context string prefixed to the pairing transcript hash
/// (cryptography-specification.md §2.2).
const PAIRING_TRANSCRIPT_PREFIX: &[u8] = b"tapauth-pair-transcript-v2";

/// HKDF `info` strings for the directional pairing keys and the SAS
/// (cryptography-specification.md §2.2 steps 2-4).
const HKDF_INFO_C2S: &[u8] = b"tapauth-pair-v2-c2s";
const HKDF_INFO_S2C: &[u8] = b"tapauth-pair-v2-s2c";
const HKDF_INFO_SAS: &[u8] = b"tapauth-pair-v2-sas";

/// Context string prefixed to the pairing abort MAC
/// (initial-key-exchange.md Step 4, proto `PairingAbort.auth_tag`).
const PAIRING_ABORT_PREFIX: &[u8] = b"tapauth-pair-v2-abort";

/// Every security-relevant pairing handshake parameter that is committed into
/// the transcript hash `H` (cryptography-specification.md §2.2).
#[derive(Debug, Clone, Copy)]
pub struct PairingTranscript<'a> {
    pub version: u32,
    /// Raw 16-byte QR `sid`, written to the transcript with no length prefix.
    pub session_id: &'a [u8; 16],
    pub client_x25519_public_key: &'a [u8; 32],
    pub server_x25519_public_key: &'a [u8; 32],
    pub client_ed25519_public_key: &'a [u8; 32],
    pub server_ed25519_public_key: &'a [u8; 32],
    pub client_device_name: &'a str,
    pub server_device_name: &'a str,
    /// The peer's `supported_symmetric_algorithms` **as raw wire ids**, not as this
    /// build's decoded variants.
    ///
    /// That is the whole point: a peer may advertise an id this build cannot name,
    /// and `H` must still cover the bytes it sent. Decoding first would make the
    /// transcript — and so the derived keys and the SAS — a function of what the
    /// *receiver* could name, and two peers holding the same wire bytes would derive
    /// different values (cryptography-specification.md §1 rule 4).
    pub supported_symmetric: &'a [i32],
    /// Raw wire ids, as [`PairingTranscript::supported_symmetric`].
    pub supported_hash: &'a [i32],
    /// Raw wire ids, as [`PairingTranscript::supported_symmetric`].
    pub supported_signature: &'a [i32],
    pub selected_symmetric: SymmetricAlgorithm,
    pub selected_hash: HashAlgorithm,
    pub selected_signature: SignatureAlgorithm,
}

/// Append `be32(len) || bytes` for a UTF-8 device name.
fn push_length_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Append `be32(n) || [be32(id), ...]` for an algorithm list.
///
/// The ids are the raw wire values, so an id this build cannot name still contributes
/// its bytes to `H` instead of being dropped with the decoder.
fn push_algorithm_list(out: &mut Vec<u8>, algorithms: &[i32]) {
    out.extend_from_slice(&(algorithms.len() as u32).to_be_bytes());
    for algorithm in algorithms {
        out.extend_from_slice(&algorithm.to_be_bytes());
    }
}

/// Compute the canonical pairing transcript hash `H`:
///
/// ```text
/// SHA-256("tapauth-pair-transcript-v2" || be32(version) || session_id(16)
///         || X_C(32) || X_S(32) || Ed_C(32) || Ed_S(32)
///         || be32(len) || client_device_name || be32(len) || server_device_name
///         || be32(n) || [be32(alg)…]   (supported symmetric)
///         || be32(n) || [be32(alg)…]   (supported hash)
///         || be32(n) || [be32(alg)…]   (supported signature)
///         || be32(selected_symmetric) || be32(selected_hash) || be32(selected_signature))
/// ```
///
/// The device-name lengths are UTF-8 **byte** lengths, matching the contract in
/// cryptography-specification.md §2.2.
///
/// The three `supported_*` lists are framed exactly as their wire form is: the raw
/// advertised ids, in the order they arrived, whatever this build can name. The three
/// `selected_*` fields, by contrast, are the typed values the receiver validated, so
/// an unnameable selection cannot reach this function at all.
pub fn compute_pairing_transcript_hash(t: &PairingTranscript<'_>) -> [u8; 32] {
    let mut out = Vec::with_capacity(256);

    out.extend_from_slice(PAIRING_TRANSCRIPT_PREFIX);
    out.extend_from_slice(&t.version.to_be_bytes());
    out.extend_from_slice(t.session_id);
    out.extend_from_slice(t.client_x25519_public_key);
    out.extend_from_slice(t.server_x25519_public_key);
    out.extend_from_slice(t.client_ed25519_public_key);
    out.extend_from_slice(t.server_ed25519_public_key);
    push_length_prefixed_bytes(&mut out, t.client_device_name.as_bytes());
    push_length_prefixed_bytes(&mut out, t.server_device_name.as_bytes());
    push_algorithm_list(&mut out, t.supported_symmetric);
    push_algorithm_list(&mut out, t.supported_hash);
    push_algorithm_list(&mut out, t.supported_signature);
    out.extend_from_slice(&i32::from(t.selected_symmetric).to_be_bytes());
    out.extend_from_slice(&i32::from(t.selected_hash).to_be_bytes());
    out.extend_from_slice(&i32::from(t.selected_signature).to_be_bytes());

    let digest = Sha256::digest(&out);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    hash
}

/// Ephemeral pairing session material derived from the X25519 shared secret `Z`
/// and the transcript hash `H` (cryptography-specification.md §2.2).
pub struct PairingSessionKeys {
    /// Encrypts Client -> Server pairing messages (and the Client `PairingAbort` MAC).
    pub k_c2s: Zeroizing<[u8; 32]>,
    /// Encrypts Server -> Client pairing messages (and the Server `PairingAbort` MAC).
    pub k_s2c: Zeroizing<[u8; 32]>,
    /// Short Authentication String in display form, exactly `"123-456"`.
    pub sas: String,
}

/// Derive `K_c2s`, `K_s2c` and the SAS from the X25519 shared secret `Z`,
/// the optical 256-bit QR pre-shared key `PSK_QR`, and the transcript hash `H`:
///
/// 1. reject an all-zero `shared_secret` or all-zero `pairing_psk`
///    (constant-time compare) with [`CryptoError::InvalidKeyLength`];
/// 2. `stage1 = HKDF-Extract(salt = PSK_QR, IKM = Z)`;
/// 3. `PRK = HKDF-Extract(salt = stage1, IKM = H)`;
/// 4. expand the three `info` strings from `PRK`.
///
/// The intermediate `stage1`, `PRK`, and both expanded directional keys live in
/// [`Zeroizing`] buffers so every copy this function owns is cleared on return
/// (cryptography-specification.md §4).
pub fn derive_pairing_keys_and_sas(
    shared_secret: &[u8; 32],
    pairing_psk: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<PairingSessionKeys, CryptoError> {
    // Constant-time: never branch on the secret's bytes.
    let secret_is_zero: bool = shared_secret.ct_eq(&[0u8; 32]).into();
    let psk_is_zero: bool = pairing_psk.ct_eq(&[0u8; 32]).into();
    if secret_is_zero || psk_is_zero {
        return Err(CryptoError::InvalidKeyLength);
    }

    let (mut raw_stage1, _) = Hkdf::<Sha256>::extract(Some(pairing_psk), shared_secret);
    let mut stage1 = Zeroizing::new([0u8; 32]);
    stage1.copy_from_slice(raw_stage1.as_slice());
    // The library's own return buffer is not zeroized on drop; clear it here so
    // no copy outlives the derivation.
    raw_stage1.as_mut_slice().zeroize();

    let (mut extracted_prk, _) = Hkdf::<Sha256>::extract(Some(&*stage1), transcript_hash);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(extracted_prk.as_slice());
    extracted_prk.as_mut_slice().zeroize();

    let hk = Hkdf::<Sha256>::from_prk(&*prk).map_err(|_| CryptoError::KeyDerivationFailed)?;

    // Expanded straight into the `Zeroizing` buffers that are returned, so the
    // directional keys never exist as an un-zeroized stack copy.
    let mut k_c2s = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_C2S, &mut *k_c2s)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut k_s2c = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_S2C, &mut *k_s2c)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut sas_bytes = [0u8; 8];
    hk.expand(HKDF_INFO_SAS, &mut sas_bytes)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let sas_number = u64::from_be_bytes(sas_bytes) % 1_000_000;
    sas_bytes.zeroize();
    let sas = format!("{:03}-{:03}", sas_number / 1000, sas_number % 1000);

    Ok(PairingSessionKeys { k_c2s, k_s2c, sas })
}

/// Compute the pairing abort authentication tag:
///
/// ```text
/// HMAC-SHA256(key = k_dir, msg = "tapauth-pair-v2-abort" || H || be32(reason))
/// ```
///
/// Returns the full 32-byte MAC (proto comment on `PairingAbort.auth_tag`).
pub fn compute_pairing_abort_tag(
    k_dir: &[u8; 32],
    transcript_hash: &[u8; 32],
    reason: i32,
) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(k_dir) else {
        // HMAC accepts keys of any length, so this is unreachable; returning a
        // zero tag keeps the function infallible without panicking.
        return [0u8; 32];
    };
    mac.update(PAIRING_ABORT_PREFIX);
    mac.update(transcript_hash);
    mac.update(&reason.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// Verify a pairing abort authentication tag in constant time.
///
/// Returns `false` for a tag that is not exactly 32 bytes.
pub fn verify_pairing_abort_tag(
    k_dir: &[u8; 32],
    transcript_hash: &[u8; 32],
    reason: i32,
    tag: &[u8],
) -> bool {
    if tag.len() != 32 {
        return false;
    }
    let expected = compute_pairing_abort_tag(k_dir, transcript_hash, reason);
    expected.ct_eq(tag).into()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn session_id() -> [u8; 16] {
        [0x5Au8; 16]
    }

    fn base_transcript<'a>(
        session_id: &'a [u8; 16],
        cx25519: &'a [u8; 32],
        sx25519: &'a [u8; 32],
        ced25519: &'a [u8; 32],
        sed25519: &'a [u8; 32],
        deprecated_names: &'a (&'a str, &'a str),
        supported: &'a (Vec<i32>, Vec<i32>, Vec<i32>),
    ) -> PairingTranscript<'a> {
        PairingTranscript {
            version: 2,
            session_id,
            client_x25519_public_key: cx25519,
            server_x25519_public_key: sx25519,
            client_ed25519_public_key: ced25519,
            server_ed25519_public_key: sed25519,
            client_device_name: deprecated_names.0,
            server_device_name: deprecated_names.1,
            supported_symmetric: &supported.0,
            supported_hash: &supported.1,
            supported_signature: &supported.2,
            selected_symmetric: SymmetricAlgorithm::Aes256Gcm,
            selected_hash: HashAlgorithm::Sha256,
            selected_signature: SignatureAlgorithm::Ed25519,
        }
    }

    /// The transcript hash must be deterministic and cover every field.
    ///
    /// Each mutation below must change the hash; the defect this catches is any
    /// field silently left out of `H` (which would let an attacker vary it —
    /// e.g. a device name or a supported-algorithm list — without changing the
    /// SAS or the derived keys).
    #[test]
    fn test_transcript_hash_covers_every_field() {
        let sid = session_id();
        let cx = [1u8; 32];
        let sx = [2u8; 32];
        let ced = [3u8; 32];
        let sed = [4u8; 32];
        let names = ("desktop", "phone");
        // Raw wire ids, not variants: `0` is `*_UNSPECIFIED` on the wire.
        let supported = (
            vec![
                SymmetricAlgorithm::Aes256Gcm as i32,
                SymmetricAlgorithm::Unspecified as i32,
            ],
            vec![
                HashAlgorithm::Sha256 as i32,
                HashAlgorithm::Unspecified as i32,
            ],
            vec![SignatureAlgorithm::Ed25519 as i32],
        );

        let base = base_transcript(&sid, &cx, &sx, &ced, &sed, &names, &supported);
        let base_hash = compute_pairing_transcript_hash(&base);
        assert_eq!(
            base_hash,
            compute_pairing_transcript_hash(&base),
            "transcript hash must be deterministic"
        );

        // Version.
        let mut variant = base;
        variant.version = 3;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        // Session id.
        let mut other_sid = sid;
        other_sid[0] ^= 0xFF;
        let mut variant = base;
        variant.session_id = &other_sid;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        // Each key.
        for mutation in 0..4 {
            let mut other_cx = cx;
            let mut other_sx = sx;
            let mut other_ced = ced;
            let mut other_sed = sed;
            match mutation {
                0 => other_cx[0] ^= 0x01,
                1 => other_sx[0] ^= 0x01,
                2 => other_ced[0] ^= 0x01,
                _ => other_sed[0] ^= 0x01,
            }
            let mut variant = base;
            variant.client_x25519_public_key = &other_cx;
            variant.server_x25519_public_key = &other_sx;
            variant.client_ed25519_public_key = &other_ced;
            variant.server_ed25519_public_key = &other_sed;
            assert_ne!(
                base_hash,
                compute_pairing_transcript_hash(&variant),
                "key mutation {} must change the transcript hash",
                mutation
            );
        }

        // Each device name (including its length prefix).
        let other_names = ("desktop2", "phone");
        let mut variant = base;
        variant.client_device_name = other_names.0;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        let other_names = ("desktop", "phone2");
        let mut variant = base;
        variant.server_device_name = other_names.1;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        // Supported list length.
        let shrunk = (
            vec![SymmetricAlgorithm::Aes256Gcm as i32],
            supported.1.clone(),
            supported.2.clone(),
        );
        let mut variant = base;
        variant.supported_symmetric = &shrunk.0;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        // Supported list member (same length, different order/content).
        let reordered = (
            vec![
                SymmetricAlgorithm::Unspecified as i32,
                SymmetricAlgorithm::Aes256Gcm as i32,
            ],
            supported.1.clone(),
            supported.2.clone(),
        );
        let mut variant = base;
        variant.supported_symmetric = &reordered.0;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        let hash_lists = (
            supported.0.clone(),
            vec![
                HashAlgorithm::Unspecified as i32,
                HashAlgorithm::Sha256 as i32,
            ],
            supported.2.clone(),
        );
        let mut variant = base;
        variant.supported_hash = &hash_lists.1;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        let sig_lists = (
            supported.0.clone(),
            supported.1.clone(),
            vec![
                SignatureAlgorithm::Ed25519 as i32,
                SignatureAlgorithm::Ed25519 as i32,
            ],
        );
        let mut variant = base;
        variant.supported_signature = &sig_lists.2;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        // Each selected algorithm.
        let mut variant = base;
        variant.selected_symmetric = SymmetricAlgorithm::Unspecified;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        let mut variant = base;
        variant.selected_hash = HashAlgorithm::Unspecified;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));

        let mut variant = base;
        variant.selected_signature = SignatureAlgorithm::Unspecified;
        assert_ne!(base_hash, compute_pairing_transcript_hash(&variant));
    }

    /// The transcript must frame the device name with its byte length: two names
    /// that concatenate identically must not hash identically.
    /// The defect this catches: names joined without a length prefix, which
    /// lets a peer move bytes between the two fields.
    #[test]
    fn test_transcript_name_length_framing() {
        let sid = session_id();
        let cx = [1u8; 32];
        let sx = [2u8; 32];
        let ced = [3u8; 32];
        let sed = [4u8; 32];
        let supported = (
            vec![SymmetricAlgorithm::Aes256Gcm as i32],
            vec![HashAlgorithm::Sha256 as i32],
            vec![SignatureAlgorithm::Ed25519 as i32],
        );

        let names_a = ("ab", "c");
        let names_b = ("a", "bc");
        let hash_a = compute_pairing_transcript_hash(&base_transcript(
            &sid, &cx, &sx, &ced, &sed, &names_a, &supported,
        ));
        let hash_b = compute_pairing_transcript_hash(&base_transcript(
            &sid, &cx, &sx, &ced, &sed, &names_b, &supported,
        ));
        assert_ne!(hash_a, hash_b);
    }

    /// The transcript hash byte layout is frozen: this fixture hashes to a value
    /// derived from the documented layout (cryptography-specification.md §2.2)
    /// independently of this crate — prefix, be32 version, the raw 16 session-id
    /// bytes with **no** length prefix, the four 32-byte keys, the
    /// length-prefixed device names, the three length-prefixed algorithm lists
    /// and the three selected algorithms.
    /// The defect this catches: any change to the framing — a length prefix
    /// added to the session id, fields reordered, a truncation introduced by the
    /// narrower session-id type — which would silently break pairing with an
    /// already-shipped peer.
    #[test]
    fn test_transcript_hash_matches_frozen_layout() {
        let sid = session_id();
        let cx = [0x11u8; 32];
        let sx = [0x22u8; 32];
        let ced = [0x33u8; 32];
        let sed = [0x44u8; 32];
        let names = ("desktop", "phone");
        let supported = (
            vec![SymmetricAlgorithm::Aes256Gcm as i32],
            vec![HashAlgorithm::Sha256 as i32],
            vec![SignatureAlgorithm::Ed25519 as i32],
        );

        let hash = compute_pairing_transcript_hash(&base_transcript(
            &sid, &cx, &sx, &ced, &sed, &names, &supported,
        ));
        assert_eq!(
            hex::encode(hash),
            "1c5efee87cc5739f352383b6a47c0e74a0632b4e29c643f5cb347cde363f96f8"
        );
    }

    /// An all-zero X25519 output is a low-order point and must be rejected.
    /// The defect this catches: deriving keys from an attacker-forced zero
    /// shared secret.
    #[test]
    fn test_zero_shared_secret_rejected() {
        let pairing_psk = [0x99u8; 32];
        let transcript_hash = [0x33u8; 32];
        assert!(matches!(
            derive_pairing_keys_and_sas(&[0u8; 32], &pairing_psk, &transcript_hash),
            Err(CryptoError::InvalidKeyLength)
        ));
    }

    /// An all-zero optical QR PSK must also be rejected.
    #[test]
    fn test_zero_pairing_psk_rejected() {
        let shared_secret = [0x42u8; 32];
        let transcript_hash = [0x33u8; 32];
        assert!(matches!(
            derive_pairing_keys_and_sas(&shared_secret, &[0u8; 32], &transcript_hash),
            Err(CryptoError::InvalidKeyLength)
        ));
    }

    /// The two directional keys must differ and be derived from both the secret,
    /// the optical PSK, and the transcript hash; the SAS must be hyphenated 3+3 digits.
    #[test]
    fn test_pairing_keys_and_sas() {
        let shared_secret = [0x42u8; 32];
        let pairing_psk = [0x99u8; 32];
        let transcript_hash = [0x77u8; 32];

        let keys =
            derive_pairing_keys_and_sas(&shared_secret, &pairing_psk, &transcript_hash).unwrap();
        assert_ne!(*keys.k_c2s, *keys.k_s2c, "directional keys must differ");
        assert_ne!(*keys.k_c2s, [0u8; 32]);
        assert_ne!(*keys.k_s2c, [0u8; 32]);

        // SAS display form: NNN-NNN.
        let bytes = keys.sas.as_bytes();
        assert_eq!(
            bytes.len(),
            7,
            "SAS is exactly 7 characters: {:?}",
            keys.sas
        );
        assert_eq!(bytes[3], b'-');
        for (index, byte) in bytes.iter().enumerate() {
            if index == 3 {
                continue;
            }
            assert!(
                byte.is_ascii_digit(),
                "SAS digit expected in {:?}",
                keys.sas
            );
        }

        // Deterministic for identical inputs.
        let again =
            derive_pairing_keys_and_sas(&shared_secret, &pairing_psk, &transcript_hash).unwrap();
        assert_eq!(*keys.k_c2s, *again.k_c2s);
        assert_eq!(*keys.k_s2c, *again.k_s2c);
        assert_eq!(keys.sas, again.sas);
    }

    /// Flipping 1 bit in `pairing_psk` (with identical X25519 secret and
    /// transcript hash) must change the keys and the SAS.
    #[test]
    fn test_pairing_keys_depend_on_pairing_psk() {
        let shared_secret = [0x42u8; 32];
        let transcript_hash = [0x77u8; 32];
        let psk_a = [0x99u8; 32];
        let mut psk_b = psk_a;
        psk_b[0] ^= 0x01;

        let first = derive_pairing_keys_and_sas(&shared_secret, &psk_a, &transcript_hash).unwrap();
        let second = derive_pairing_keys_and_sas(&shared_secret, &psk_b, &transcript_hash).unwrap();

        assert_ne!(*first.k_c2s, *second.k_c2s);
        assert_ne!(*first.k_s2c, *second.k_s2c);

        let mut saw_different_sas = false;
        for byte in 0x01u8..=0xFF {
            let mut candidate = psk_a;
            candidate[0] ^= byte;
            if derive_pairing_keys_and_sas(&shared_secret, &candidate, &transcript_hash)
                .unwrap()
                .sas
                != first.sas
            {
                saw_different_sas = true;
                break;
            }
        }
        assert!(saw_different_sas, "the SAS must depend on pairing_psk");
    }

    /// Flipping 1 bit in `shared_secret` (with identical `pairing_psk` and
    /// transcript hash) must change the keys and the SAS.
    #[test]
    fn test_pairing_keys_depend_on_shared_secret() {
        let psk = [0x99u8; 32];
        let transcript_hash = [0x77u8; 32];
        let secret_a = [0x42u8; 32];
        let mut secret_b = secret_a;
        secret_b[0] ^= 0x01;

        let first = derive_pairing_keys_and_sas(&secret_a, &psk, &transcript_hash).unwrap();
        let second = derive_pairing_keys_and_sas(&secret_b, &psk, &transcript_hash).unwrap();

        assert_ne!(*first.k_c2s, *second.k_c2s);
        assert_ne!(*first.k_s2c, *second.k_s2c);

        let mut saw_different_sas = false;
        for byte in 0x01u8..=0xFF {
            let mut candidate = secret_a;
            candidate[0] ^= byte;
            if derive_pairing_keys_and_sas(&candidate, &psk, &transcript_hash)
                .unwrap()
                .sas
                != first.sas
            {
                saw_different_sas = true;
                break;
            }
        }
        assert!(saw_different_sas, "the SAS must depend on shared_secret");
    }

    /// A different transcript hash (i.e. any transcript tampering) must change
    /// both the keys and the SAS.
    #[test]
    fn test_pairing_keys_depend_on_transcript_hash() {
        let shared_secret = [0x42u8; 32];
        let pairing_psk = [0x99u8; 32];
        let first =
            derive_pairing_keys_and_sas(&shared_secret, &pairing_psk, &[0x77u8; 32]).unwrap();
        let second =
            derive_pairing_keys_and_sas(&shared_secret, &pairing_psk, &[0x78u8; 32]).unwrap();

        assert_ne!(*first.k_c2s, *second.k_c2s);
        assert_ne!(*first.k_s2c, *second.k_s2c);

        // The SAS is 6 decimal digits, so a *specific* transcript pair may
        // collide by chance (1 in 10^6). Assert the property instead: some
        // transcript whose hash differs also yields a different SAS.
        let base_hash = transcript_hash_for_fill(0x11);
        let base_sas = derive_pairing_keys_and_sas(&shared_secret, &pairing_psk, &base_hash)
            .unwrap()
            .sas;
        let mut saw_different_sas = false;
        for fill in 0x12u8..=0xFF {
            let hash = transcript_hash_for_fill(fill);
            assert_ne!(base_hash, hash, "fixture transcripts must differ");
            if derive_pairing_keys_and_sas(&shared_secret, &pairing_psk, &hash)
                .unwrap()
                .sas
                != base_sas
            {
                saw_different_sas = true;
                break;
            }
        }
        assert!(saw_different_sas, "the SAS must track the transcript hash");
    }

    /// The derivation must be *exactly* two-stage RFC 5869 HKDF-SHA256
    /// (`stage1 = Extract(PSK_QR, Z)`, `PRK = Extract(stage1, H)`), so
    /// this test recomputes both stages and all three expansions with `hmac`
    /// directly and compares byte for byte.
    #[test]
    fn test_pairing_keys_match_rfc5869_by_hand() {
        let z = [0x5Au8; 32];
        let pairing_psk = [0xA5u8; 32];
        let transcript_hash = [0xC3u8; 32];

        // stage1 = HMAC-SHA256(key = salt = PSK_QR, msg = IKM = Z)
        let mut extract1 = HmacSha256::new_from_slice(&pairing_psk).unwrap();
        extract1.update(&z);
        let stage1 = extract1.finalize().into_bytes();

        // PRK = HMAC-SHA256(key = salt = stage1, msg = IKM = H)
        let mut extract2 = HmacSha256::new_from_slice(&stage1).unwrap();
        extract2.update(&transcript_hash);
        let prk = extract2.finalize().into_bytes();

        // K(i) = HMAC-SHA256(PRK, K(i-1) || info || i), for output <= 32 bytes
        // only one block is needed.
        let expand = |info: &[u8]| {
            let mut mac = HmacSha256::new_from_slice(&prk).unwrap();
            mac.update(info);
            mac.update(&[0x01]);
            mac.finalize().into_bytes()
        };

        let k_c2s = expand(HKDF_INFO_C2S);
        let k_s2c = expand(HKDF_INFO_S2C);
        let sas_bytes = expand(HKDF_INFO_SAS);

        let derived = derive_pairing_keys_and_sas(&z, &pairing_psk, &transcript_hash).unwrap();
        assert_eq!(*derived.k_c2s, *k_c2s.as_slice(), "K_c2s must be RFC 5869");
        assert_eq!(*derived.k_s2c, *k_s2c.as_slice(), "K_s2c must be RFC 5869");

        let sas_number =
            u64::from_be_bytes(sas_bytes.get(..8).unwrap().try_into().unwrap()) % 1_000_000;
        assert_eq!(
            derived.sas,
            format!("{:03}-{:03}", sas_number / 1000, sas_number % 1000)
        );
    }

    /// Build a transcript whose fields are all derived from `fill`.
    fn transcript_hash_for_fill(fill: u8) -> [u8; 32] {
        // Raw wire ids: the transcript commits to the bytes that go on the wire,
        // not to the variants this build decodes them into.
        const SUPPORTED_SYMMETRIC: [i32; 1] = [SymmetricAlgorithm::Aes256Gcm as i32];
        const SUPPORTED_HASH: [i32; 1] = [HashAlgorithm::Sha256 as i32];
        const SUPPORTED_SIGNATURE: [i32; 1] = [SignatureAlgorithm::Ed25519 as i32];

        let session_id = [fill; 16];
        let key = [fill; 32];

        compute_pairing_transcript_hash(&PairingTranscript {
            version: 2,
            session_id: &session_id,
            client_x25519_public_key: &key,
            server_x25519_public_key: &key,
            client_ed25519_public_key: &key,
            server_ed25519_public_key: &key,
            client_device_name: "desktop",
            server_device_name: "phone",
            supported_symmetric: &SUPPORTED_SYMMETRIC,
            supported_hash: &SUPPORTED_HASH,
            supported_signature: &SUPPORTED_SIGNATURE,
            selected_symmetric: SymmetricAlgorithm::Aes256Gcm,
            selected_hash: HashAlgorithm::Sha256,
            selected_signature: SignatureAlgorithm::Ed25519,
        })
    }

    /// The abort tag authenticates the direction key, the transcript hash and
    /// the reason. Any mismatch must be rejected.
    /// The defect this catches: an unauthenticated (or reason-independent) abort
    /// that a LAN/BLE observer could forge to cancel a pairing.
    #[test]
    fn test_pairing_abort_tag() {
        let k_dir = [0x01u8; 32];
        let transcript_hash = [0x02u8; 32];
        let reason = 1; // USER_REJECTED_SAS

        let tag = compute_pairing_abort_tag(&k_dir, &transcript_hash, reason);
        assert_eq!(tag.len(), 32);
        assert!(verify_pairing_abort_tag(
            &k_dir,
            &transcript_hash,
            reason,
            &tag
        ));

        // Wrong tag bytes.
        let mut wrong = tag;
        wrong[31] ^= 0x01;
        assert!(!verify_pairing_abort_tag(
            &k_dir,
            &transcript_hash,
            reason,
            &wrong
        ));

        // Wrong reason.
        assert!(!verify_pairing_abort_tag(
            &k_dir,
            &transcript_hash,
            reason + 1,
            &tag
        ));

        // Wrong directional key.
        let mut other_key = k_dir;
        other_key[0] ^= 0xFF;
        assert!(!verify_pairing_abort_tag(
            &other_key,
            &transcript_hash,
            reason,
            &tag
        ));

        // Wrong transcript hash.
        let mut other_hash = transcript_hash;
        other_hash[0] ^= 0xFF;
        assert!(!verify_pairing_abort_tag(&k_dir, &other_hash, reason, &tag));

        // A tag that is not 32 bytes is rejected without panicking.
        assert!(!verify_pairing_abort_tag(
            &k_dir,
            &transcript_hash,
            reason,
            &tag[..31]
        ));
        assert!(!verify_pairing_abort_tag(
            &k_dir,
            &transcript_hash,
            reason,
            &[]
        ));
    }
}
