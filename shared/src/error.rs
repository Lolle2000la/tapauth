//! Unified error types for TapAuth shared library.
//!
//! Provides conversion from internal errors (crypto, I/O, protobuf) to
//! typed errors consumed by the daemon and the UniFFI boundary (`shared/src/ffi.rs`).

use thiserror::Error;

use crate::crypto::CryptoError;

/// Central error type for TapAuth operations.
#[derive(Error, Debug)]
pub enum TapAuthError {
    /// Invalid input parameters (length, range, type mismatch)
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// I/O error
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Protobuf decode error
    #[error("protobuf decode error: {0}")]
    ProtoDecode(#[from] prost::DecodeError),

    /// AEAD authentication tag verification failed
    #[error("AEAD bad tag (decryption failed)")]
    AeadBadTag,

    /// General cryptographic error (key derivation, signing, verification)
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Internal state error or invariant violation
    #[error("internal state error: {0}")]
    State(String),
}

impl From<crate::crypto::CryptoError> for TapAuthError {
    fn from(err: crate::crypto::CryptoError) -> Self {
        match err {
            CryptoError::InvalidKeyLength => TapAuthError::InvalidInput(format!("crypto: {}", err)),
            CryptoError::DecryptionFailed => TapAuthError::AeadBadTag,
            CryptoError::InvalidSignature => {
                // Signature verification failures return `false` / `ProtocolError`; this
                // variant covers internal signing/verification errors.
                TapAuthError::Crypto("signature verification internal error".to_string())
            }
            CryptoError::KeyDerivationFailed => TapAuthError::Crypto("KDF failed".to_string()),
            CryptoError::EncryptionFailed => TapAuthError::Crypto("encryption failed".to_string()),
            CryptoError::RandomGenerationFailed => {
                TapAuthError::Crypto("random generation failed".to_string())
            }
            CryptoError::SystemTimeError => TapAuthError::State("system time error".to_string()),
            // v2: an unspecified/unknown negotiated algorithm, or an AEAD call
            // that dropped its mandatory associated data.
            CryptoError::UnsupportedAlgorithm => {
                TapAuthError::InvalidInput(format!("crypto: {}", err))
            }
            CryptoError::InvalidAad => TapAuthError::InvalidInput(format!("crypto: {}", err)),
        }
    }
}
