pub mod algorithms;
pub mod messages;
pub mod packet;
pub mod pairing;

#[cfg(feature = "fuzz-api")]
pub use messages::is_forbidden_context_char_for_fuzz;
pub use messages::sanitize_context_string;
pub use messages::ProtocolError;

// Re-export protobuf types
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/tapauth.protocol.rs"));
}
