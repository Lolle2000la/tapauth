pub mod algorithms;
pub mod messages;
pub mod packet;
pub mod pairing;

pub use messages::ProtocolError;

// Re-export protobuf types
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/tapauth.protocol.rs"));
}
