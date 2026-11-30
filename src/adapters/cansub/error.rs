//! Error types for the CSS Electronics CANsub adapter.
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Clone)]
pub enum Error {
    #[error("Invalid device address: {0}")]
    InvalidAddress(String),
    #[error("Unsupported API version: {0}")]
    UnsupportedApiVersion(String),
    /// The channel is in use by another client (or does not exist).
    #[error("Channel {channel} cannot be opened (state: {state})")]
    ChannelUnavailable { channel: u8, state: String },
    #[error("{method} {path} failed with HTTP status {status}")]
    Http {
        method: &'static str,
        path: String,
        status: u16,
    },
    #[error("Invalid response to {0}")]
    InvalidResponse(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("WebSocket error: {0}")]
    WebSocket(String),
    /// Each adapter opens one device channel, which is bus 0.
    #[error("Unsupported bus {0}")]
    UnsupportedBus(u8),
    #[error("Unsupported CAN frame type")]
    UnsupportedFrame,
    /// A CAN-FD frame with bitrate switching was sent, but no data bitrate was configured.
    #[error("Missing CAN-FD data bitrate configuration")]
    MissingDataBitrate,
}
