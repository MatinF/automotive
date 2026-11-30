use super::CansubAdapter;
use crate::adapters::default_bitrate;
use crate::can::bitrate::{BitrateBuilder, BitrateConfig, BitrateError};

/// Configuration for one channel of a CSS Electronics CANsub.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CansubConfig {
    /// Device hostname (`<id>-usb.local` or `<id>-eth.local`) or IPv4
    /// address, optionally followed by `:port`.
    pub address: String,
    /// Device channel, starting at 1 for CAN1.
    pub channel: u8,
    pub bitrate: BitrateConfig,
}

impl CansubConfig {
    /// Create a configuration with the required bus timing.
    pub fn new(address: impl Into<String>, channel: u8, bitrate: BitrateConfig) -> Self {
        Self {
            address: address.into(),
            channel,
            bitrate,
        }
    }

    /// Build a configuration using the CANsub's bit timing capabilities.
    /// Omitting bus timing uses 500 kbit/s nominal and 2 Mbit/s data, both with
    /// an 80% sample point.
    pub fn builder(address: impl Into<String>, channel: u8) -> CansubConfigBuilder {
        CansubConfigBuilder {
            address: address.into(),
            channel,
            bitrate: None,
        }
    }
}

/// Builder for a CANsub channel configuration.
#[derive(Debug, Clone)]
#[must_use]
pub struct CansubConfigBuilder {
    address: String,
    channel: u8,
    bitrate: Option<BitrateBuilder>,
}

impl CansubConfigBuilder {
    /// Configure bus timing using the CANsub's timing capabilities, starting
    /// without preset timing. Setting only a nominal bitrate selects classic CAN.
    pub fn bitrate(mut self, configure: impl FnOnce(BitrateBuilder) -> BitrateBuilder) -> Self {
        let bitrate = self
            .bitrate
            .unwrap_or_else(BitrateBuilder::new::<CansubAdapter>);
        self.bitrate = Some(configure(bitrate));
        self
    }

    /// Calculate bus timing and build the channel configuration.
    pub fn build(self) -> Result<CansubConfig, BitrateError> {
        let bitrate = self
            .bitrate
            .unwrap_or_else(|| default_bitrate(BitrateBuilder::new::<CansubAdapter>()));
        Ok(CansubConfig::new(
            self.address,
            self.channel,
            bitrate.build()?,
        ))
    }
}
