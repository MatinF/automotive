//! Driver for the CSS Electronics CANsub.2 and CANsub.4 CAN interfaces.
//!
//! The CANsub connects over USB or Ethernet as a network device. This adapter
//! configures a channel through the device REST API and exchanges frames over
//! the channel WebSocket, both over TLS verified against the CANsub root
//! certificate. Connecting by IP address verifies the certificate chain but
//! not the hostname. No vendor driver or library is required.
//!
//! Each adapter opens one device channel, which is bus 0 in [`Frame::bus`].
//! The device reports transmit acknowledgements, which are returned as loopback
//! frames.

mod api;
mod config;
mod error;
mod protocol;

pub use config::{CansubConfig, CansubConfigBuilder};
pub use error::Error;

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tracing::{info, warn};
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::CloseFrame;
use tungstenite::Message;

use crate::can::bitrate::{AdapterTimingConst, BitTiming, BitTimingConst};
use crate::can::{AsyncCanAdapter, CanAdapter, Frame};
use crate::Result;

const API_VERSION: &str = "05.00";
const CLOCK_HZ: u32 = 80_000_000;
/// Wait after a receive that found no data. The channel socket is
/// non-blocking: a timed-out blocking read can lose data on Windows.
const RX_IDLE_WAIT: Duration = Duration::from_millis(1);
/// Messages read per call, so a busy bus cannot starve transmission.
const RX_MAX_MESSAGES: usize = 16;
/// Time allowed for queued frames to be sent when closing, before the device
/// is asked to discard them.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

/// The CANsub uses a Bosch M_CAN controller with an 80 MHz clock.
const CANSUB_TIMING_CONST: AdapterTimingConst = AdapterTimingConst {
    nominal: BitTimingConst {
        clock_hz: CLOCK_HZ,
        tseg1_min: 1,
        tseg1_max: 1 << 8,
        tseg2_min: 1,
        tseg2_max: 1 << 7,
        sjw_max: 1 << 7,
        brp_min: 1,
        brp_max: 1 << 9,
        brp_inc: 1,
    },
    data: Some(BitTimingConst {
        clock_hz: CLOCK_HZ,
        tseg1_min: 1,
        tseg1_max: 1 << 5,
        tseg2_min: 1,
        tseg2_max: 1 << 4,
        sjw_max: 1 << 4,
        brp_min: 1,
        brp_max: 1 << 5,
        brp_inc: 1,
    }),
};

fn timing_json(timing: &BitTiming) -> Value {
    json!({
        "brp": timing.brp,
        "seg1": timing.tseg1,
        "seg2": timing.tseg2,
        "sjw": timing.sjw,
    })
}

fn would_block(error: &tungstenite::Error) -> bool {
    matches!(error, tungstenite::Error::Io(error) if error.kind() == std::io::ErrorKind::WouldBlock)
}

fn ws_error(error: tungstenite::Error) -> crate::Error {
    match error {
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            crate::Error::Disconnected
        }
        tungstenite::Error::Io(error) => error.into(),
        error => Error::WebSocket(error.to_string()).into(),
    }
}

/// Blocking implementation of one CANsub channel.
pub struct CansubAdapter {
    device: api::Device,
    websocket: api::WebSocket,
    channel: u8,
    decoder: protocol::Decoder,
    /// Whether a configured data bitrate permits bitrate switching.
    use_brs: bool,
}

impl CansubAdapter {
    /// Open the configured channel and wrap it in an [`AsyncCanAdapter`].
    pub fn new_async(config: CansubConfig) -> Result<AsyncCanAdapter> {
        let cansub = CansubAdapter::new(config)?;
        Ok(AsyncCanAdapter::new(cansub))
    }

    /// Configure and open the channel. Fails if another client has the channel open.
    pub fn new(config: CansubConfig) -> Result<CansubAdapter> {
        let device = api::Device::new(&config.address)?;
        let channel = config.channel;
        let ch = format!("/can/{channel}");

        let version = device.request("GET", "/version", None)?;
        if version.as_ref().and_then(Value::as_str) != Some(API_VERSION) {
            return Err(Error::UnsupportedApiVersion(format!("{version:?}")).into());
        }

        let status = device.request("GET", &ch, None)?;
        let state = status
            .as_ref()
            .and_then(|status| status["state"].as_str())
            .unwrap_or_default();
        if state != "stopped" {
            return Err(Error::ChannelUnavailable {
                channel,
                state: state.to_string(),
            }
            .into());
        }

        // Replace filters and periodic transmissions left by a previous client.
        for id in id_list(&device, &format!("{ch}/filter"))? {
            device.request("DELETE", &format!("{ch}/filter/{id}"), None)?;
        }
        for extended in [false, true] {
            let filter = json!({"is_extended": extended, "is_range": false, "f1": 0, "f2": 0});
            device.request("POST", &format!("{ch}/filter"), Some(&filter))?;
        }
        for id in id_list(&device, &format!("{ch}/transmit"))? {
            device.request("DELETE", &format!("{ch}/transmit/{id}"), None)?;
        }

        let timing = config.bitrate;
        // The device requires a data phase timing. Classic CAN uses the
        // device default (1 Mbit/s).
        let timing_data = match &timing.data {
            Some(data) => timing_json(data),
            None => json!({"brp": 4, "seg1": 15, "seg2": 4, "sjw": 4}),
        };
        let phy = json!({
            "listen_only": false,
            "auto_reset": true,
            "error_frames": false,
            "tx_ack_frames": true,
            "timing": timing_json(&timing.nominal),
            "timing_data": timing_data,
        });
        device.request("PUT", &format!("{ch}/phy"), Some(&phy))?;

        let websocket = device.websocket(channel)?;
        websocket.get_ref().sock.set_nonblocking(true)?;
        info!("Connected to CANsub {} channel {channel}", config.address);

        Ok(CansubAdapter {
            device,
            websocket,
            channel,
            decoder: protocol::Decoder::default(),
            use_brs: timing.data.is_some(),
        })
    }

    /// Send a WebSocket close, which makes the device transmit the queued
    /// frames and close the channel. Queued frames are discarded if this takes
    /// longer than [`CLOSE_TIMEOUT`].
    fn close(&mut self) {
        // A close that would block is buffered and flushed by the reads below.
        let _ = self.websocket.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: Default::default(),
        }));
        let mut deadline = Instant::now() + CLOSE_TIMEOUT;
        let mut discarded = false;
        loop {
            match self.websocket.read() {
                Ok(_) => {}
                Err(error) if would_block(&error) => std::thread::sleep(RX_IDLE_WAIT),
                Err(_) => return,
            }
            if Instant::now() > deadline {
                if discarded {
                    warn!("CANsub channel {} did not confirm the close", self.channel);
                    return;
                }
                warn!(
                    "Discarding queued frames on CANsub channel {}",
                    self.channel
                );
                let _ = self
                    .device
                    .request("DELETE", &format!("/can/{}/ws", self.channel), None);
                discarded = true;
                deadline = Instant::now() + CLOSE_TIMEOUT;
            }
        }
    }
}

fn id_list(device: &api::Device, path: &str) -> Result<Vec<u64>> {
    device
        .request("GET", path, None)?
        .as_ref()
        .and_then(Value::as_array)
        .map(|ids| ids.iter().filter_map(Value::as_u64).collect())
        .ok_or_else(|| Error::InvalidResponse(format!("GET {path}")).into())
}

impl CanAdapter for CansubAdapter {
    fn default_brs(&self) -> bool {
        self.use_brs
    }

    fn send(&mut self, frames: &mut VecDeque<Frame>) -> Result<()> {
        while !frames.is_empty() {
            let mut payload = Vec::new();
            let mut count = 0;
            for frame in frames.iter() {
                if payload.len() >= protocol::MAX_BATCH_SIZE {
                    break;
                }
                protocol::encode_frame(frame, self.use_brs, &mut payload)?;
                count += 1;
            }

            let message = Message::Binary(protocol::hdlc_encode(&payload).into());
            let result = self
                .websocket
                .write(message)
                .and_then(|()| self.websocket.flush());
            match result {
                Ok(()) => {}
                // No space right now: leave frames queued and retry next call.
                Err(tungstenite::Error::WriteBufferFull(_)) => break,
                // The message is buffered and flushed by a later call.
                Err(error) if would_block(&error) => {
                    frames.drain(..count);
                    break;
                }
                Err(error) => return Err(ws_error(error)),
            }
            frames.drain(..count);
        }
        Ok(())
    }

    fn recv(&mut self) -> Result<Vec<Frame>> {
        // Continue a send that would have blocked.
        match self.websocket.flush() {
            Ok(()) => {}
            Err(error) if would_block(&error) => {}
            Err(error) => return Err(ws_error(error)),
        }
        let mut frames = Vec::new();
        for _ in 0..RX_MAX_MESSAGES {
            match self.websocket.read() {
                Ok(Message::Binary(data)) => self.decoder.decode(&data, &mut frames),
                // The device only closes in response to a client close.
                Ok(Message::Close(_)) => return Err(crate::Error::Disconnected),
                Ok(_) => {}
                Err(error) if would_block(&error) => {
                    if frames.is_empty() {
                        std::thread::sleep(RX_IDLE_WAIT);
                    }
                    break;
                }
                Err(error) => return Err(ws_error(error)),
            }
        }
        Ok(frames)
    }

    fn timing_const() -> AdapterTimingConst
    where
        Self: Sized,
    {
        CANSUB_TIMING_CONST
    }
}

impl Drop for CansubAdapter {
    fn drop(&mut self) {
        self.close();
    }
}
