//! CANsub WebSocket frame format: HDLC framing with byte stuffing and a CRC32,
//! carrying one or more serialized CAN frames.
use crate::adapters::cansub::Error;
use crate::can::{Frame, FrameContent, Identifier, DLC_TO_LEN};

const BOUNDARY: u8 = 0x7e;
const ESCAPE: u8 = 0x7d;

const FLAG_FDF: u8 = 0x80;
const FLAG_RTR_BRS: u8 = 0x40;
const FLAG_ESI: u8 = 0x20;
const FLAG_TX: u8 = 0x10;
const FLAG_ERROR_MASK: u8 = 0xe0;
const FLAG_ERROR: u8 = 0x20;
const ID_EXTENDED: u32 = 0x8000_0000;

/// Timestamp (6 bytes) and flags (1 byte).
const HEADER_SIZE: usize = 7;
/// Payload size at which a batch is closed, keeping an HDLC frame within one
/// Ethernet frame.
pub const MAX_BATCH_SIZE: usize = 1200;

/// IEEE 802.3 CRC32 (as used by zlib).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Serialize a frame for transmission and append it to `out`.
/// The device sets the timestamp, so it is sent as zero.
pub fn encode_frame(frame: &Frame, brs_supported: bool, out: &mut Vec<u8>) -> crate::Result<()> {
    if frame.bus != 0 {
        return Err(Error::UnsupportedBus(frame.bus).into());
    }
    let dlc = frame.dlc().ok_or(Error::UnsupportedFrame)?;
    let (id, flags) = match frame.content() {
        FrameContent::Classic { id, .. } => (id, dlc),
        FrameContent::Fd { id, brs, esi, .. } => {
            if *brs && !brs_supported {
                return Err(Error::MissingDataBitrate.into());
            }
            let mut flags = FLAG_FDF | dlc;
            if *brs {
                flags |= FLAG_RTR_BRS;
            }
            if *esi {
                flags |= FLAG_ESI;
            }
            (id, flags)
        }
        FrameContent::Remote { id, .. } => (id, FLAG_RTR_BRS | dlc),
        FrameContent::Error(_) => return Err(Error::UnsupportedFrame.into()),
    };

    out.extend_from_slice(&[0; 6]);
    out.push(flags);
    match id {
        Identifier::Standard(id) => out.extend_from_slice(&(id.as_raw() as u16).to_be_bytes()),
        Identifier::Extended(id) => {
            out.extend_from_slice(&(id.as_raw() | ID_EXTENDED).to_be_bytes())
        }
    }
    out.extend_from_slice(frame.data());
    Ok(())
}

/// Wrap serialized frames in an HDLC frame: boundary, stuffed payload and
/// big-endian CRC32, boundary.
pub fn hdlc_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    out.push(BOUNDARY);
    for &byte in payload.iter().chain(&crc32(payload).to_be_bytes()) {
        if byte == BOUNDARY || byte == ESCAPE {
            out.push(ESCAPE);
            out.push(byte ^ 0x20);
        } else {
            out.push(byte);
        }
    }
    out.push(BOUNDARY);
    out
}

/// Incremental decoder for the device-to-client byte stream. HDLC frames may
/// span several WebSocket messages.
#[derive(Default)]
pub struct Decoder {
    buffer: Vec<u8>,
}

impl Decoder {
    /// Decode all complete HDLC frames. Frames with an invalid CRC are skipped,
    /// as are error frames and incomplete records.
    pub fn decode(&mut self, data: &[u8], frames: &mut Vec<Frame>) {
        self.buffer.extend_from_slice(data);
        let mut consumed = 0;
        loop {
            let rest = &self.buffer[consumed..];
            let Some(start) = rest.iter().position(|&b| b == BOUNDARY) else {
                // Without a start boundary, the bytes cannot belong to a frame.
                consumed = self.buffer.len();
                break;
            };
            let Some(len) = rest[start + 1..].iter().position(|&b| b == BOUNDARY) else {
                consumed += start;
                break;
            };
            if let Some(payload) = unstuff(&rest[start + 1..start + 1 + len]) {
                decode_records(&payload, frames);
            }
            consumed += start + len + 2;
        }
        self.buffer.drain(..consumed);
    }
}

/// Remove the byte stuffing and check the CRC, returning the payload.
fn unstuff(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut bytes = body.iter();
    while let Some(&byte) = bytes.next() {
        out.push(if byte == ESCAPE {
            bytes.next()? ^ 0x20
        } else {
            byte
        });
    }
    let crc_start = out.len().checked_sub(4)?;
    let crc = u32::from_be_bytes(out[crc_start..].try_into().unwrap());
    out.truncate(crc_start);
    (crc32(&out) == crc).then_some(out)
}

fn decode_records(mut data: &[u8], frames: &mut Vec<Frame>) {
    while !data.is_empty() {
        let Some((size, frame)) = decode_record(data) else {
            tracing::warn!("Dropping malformed CANsub frame record");
            return;
        };
        frames.extend(frame);
        data = &data[size..];
    }
}

/// Decode one record, returning its size and the frame (`None` for error frames).
fn decode_record(data: &[u8]) -> Option<(usize, Option<Frame>)> {
    let flags = *data.get(HEADER_SIZE - 1)?;
    if flags & FLAG_ERROR_MASK == FLAG_ERROR {
        return Some((HEADER_SIZE, None));
    }

    let fd = flags & FLAG_FDF != 0;
    let dlc = flags & 0x0f;
    let extended = data.get(HEADER_SIZE)? & 0x80 != 0;
    let (id, offset) = if extended {
        let raw = u32::from_be_bytes(data.get(HEADER_SIZE..HEADER_SIZE + 4)?.try_into().ok()?);
        (
            Identifier::extended(raw & 0x1fff_ffff).ok()?,
            HEADER_SIZE + 4,
        )
    } else {
        let raw = u16::from_be_bytes(data.get(HEADER_SIZE..HEADER_SIZE + 2)?.try_into().ok()?);
        (
            Identifier::standard(raw as u32 & 0x7ff).ok()?,
            HEADER_SIZE + 2,
        )
    };

    let remote = !fd && flags & FLAG_RTR_BRS != 0;
    let len = match (remote, fd) {
        (true, _) => 0,
        (false, true) => DLC_TO_LEN[dlc as usize],
        (false, false) => (dlc as usize).min(8),
    };
    let payload = data.get(offset..offset + len)?;

    let mut frame = if remote {
        Frame::remote(0, id, dlc).ok()?
    } else {
        Frame::builder(id)
            .data(payload)
            .fd(fd)
            .brs(fd && flags & FLAG_RTR_BRS != 0)
            .esi(fd && flags & FLAG_ESI != 0)
            .build()
            .ok()?
    };
    // Transmit acknowledgements confirm frames sent by this client.
    frame.loopback = flags & FLAG_TX != 0;
    Some((offset + len, Some(frame)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors from the CANsub WebSocket API documentation.

    fn decode(chunks: &[&[u8]]) -> Vec<Frame> {
        let mut decoder = Decoder::default();
        let mut frames = Vec::new();
        for chunk in chunks {
            decoder.decode(chunk, &mut frames);
        }
        frames
    }

    fn classic(id: u32, data: &[u8]) -> Frame {
        Frame::builder(Identifier::standard(id).unwrap())
            .data(data)
            .build()
            .unwrap()
    }

    #[test]
    fn decodes_extended_id() {
        // TV-02
        let frames = decode(&[&[
            0x7e, 0x39, 0x5d, 0x18, 0x27, 0xc0, 0x00, 0x01, 0x9f, 0xff, 0xff, 0xff, 0x00, 0x82,
            0x83, 0x9f, 0x92, 0x7e,
        ]]);
        let expected = Frame::builder(Identifier::extended(0x1fff_ffff).unwrap())
            .data(&[0])
            .build()
            .unwrap();
        assert_eq!(frames, vec![expected]);
    }

    #[test]
    fn decodes_tx_acknowledgement_as_loopback() {
        // TV-08
        let frames = decode(&[&[
            0x7e, 0, 0, 0, 0, 0, 0, 0x11, 0x00, 0x01, 0x00, 0x12, 0x34, 0x69, 0xcd, 0x7e,
        ]]);
        let mut expected = classic(0x001, &[0]);
        expected.loopback = true;
        assert_eq!(frames, vec![expected]);
    }

    #[test]
    fn decodes_frame_split_across_messages() {
        // TV-10
        let frames = decode(&[
            &[0x7e],
            &[0, 0, 0, 0, 0, 0],
            &[0x01],
            &[0x00, 0x01],
            &[0x00],
            &[0x42, 0x2d, 0x3e, 0x52],
            &[0x7e],
        ]);
        assert_eq!(frames, vec![classic(0x001, &[0])]);
    }

    #[test]
    fn skips_garbage_and_invalid_crc() {
        // TV-13 followed by TV-15
        let frames = decode(&[
            &[
                0x01, 0x02, 0x03, 0x04, 0x05, 0x7e, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x01, 0x00, 0x42,
                0x2d, 0x3e, 0x52, 0x7e,
            ],
            &[
                0x7e, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x01, 0x01, 0x35, 0x2a, 0x0e, 0xc4, 0x7e, 0x7e,
                0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x7e, 0x7e, 0, 0,
                0, 0, 0, 0, 0x01, 0x00, 0x03, 0x03, 0xe9, 0x12, 0x0d, 0x6a, 0x7e,
            ],
        ]);
        assert_eq!(
            frames,
            vec![
                classic(0x001, &[0]),
                classic(0x001, &[1]),
                classic(0x003, &[3])
            ]
        );
    }

    #[test]
    fn keeps_frames_before_truncated_record() {
        // TV-18
        let frames = decode(&[&[
            0x7e, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0, 0x02, 0x00, 0x02,
            0x02, 0xbe, 0xc0, 0x22, 0x71, 0x7e, 0x7e, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x03, 0x03,
            0xe9, 0x12, 0x0d, 0x6a, 0x7e,
        ]]);
        assert_eq!(frames, vec![classic(0x001, &[1]), classic(0x003, &[3])]);
    }

    #[test]
    fn skips_error_frames() {
        // TV-20
        let frames = decode(&[&[
            0x7e, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0x01, 0x00, 0xee, 0xd4,
            0x28, 0x4e, 0x7e,
        ]]);
        assert_eq!(frames, vec![classic(0x001, &[0])]);
    }

    #[test]
    fn checksum_bytes_are_stuffed() {
        // TV-17
        let frames = decode(&[&[
            0x7e, 0, 0, 0, 0, 0x2a, 0xd1, 0x01, 0x00, 0x01, 0x01, 0x27, 0x88, 0x7d, 0x5e, 0x7d,
            0x5d, 0x7e,
        ]]);
        assert_eq!(frames, vec![classic(0x001, &[1])]);
    }

    fn encode(frame: &Frame) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_frame(frame, true, &mut payload).unwrap();
        hdlc_encode(&payload)
    }

    #[test]
    fn encodes_remote_frame() {
        // TV-03
        let frame = Frame::remote(0, Identifier::standard(0x001).unwrap(), 8).unwrap();
        assert_eq!(
            encode(&frame),
            [0x7e, 0, 0, 0, 0, 0, 0, 0x48, 0x00, 0x01, 0xef, 0x87, 0xf8, 0x40, 0x7e]
        );
    }

    #[test]
    fn encodes_fd_frame_with_brs() {
        // TV-05
        let frame = Frame::builder(Identifier::standard(0x001).unwrap())
            .data(&[0])
            .fd(true)
            .brs(true)
            .build()
            .unwrap();
        assert_eq!(
            encode(&frame),
            [0x7e, 0, 0, 0, 0, 0, 0, 0xc1, 0x00, 0x01, 0x00, 0x34, 0x60, 0xd0, 0x54, 0x7e]
        );
    }

    #[test]
    fn encodes_reserved_bytes_stuffed() {
        // TV-16
        let frame = classic(0x001, &[0x7e, 0x7e, 0x7e, 0x7e, 0x7d, 0x7d, 0x7d, 0x7d]);
        let encoded = encode(&frame);
        assert_eq!(
            encoded,
            [
                0x7e, 0, 0, 0, 0, 0, 0, 0x08, 0x00, 0x01, 0x7d, 0x5e, 0x7d, 0x5e, 0x7d, 0x5e, 0x7d,
                0x5e, 0x7d, 0x5d, 0x7d, 0x5d, 0x7d, 0x5d, 0x7d, 0x5d, 0x67, 0x49, 0x97, 0x08, 0x7e
            ]
        );
        assert_eq!(decode(&[&encoded]), vec![frame]);
    }

    #[test]
    fn brs_requires_data_bitrate() {
        let frame = Frame::builder(Identifier::standard(0x001).unwrap())
            .fd(true)
            .brs(true)
            .build()
            .unwrap();
        assert!(encode_frame(&frame, false, &mut Vec::new()).is_err());
    }
}
