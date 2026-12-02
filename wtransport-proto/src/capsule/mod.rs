use crate::bytes::BufferReader;
use crate::bytes::BytesReader;
use crate::varint::VarInt;

/// An HTTP3 [`Capsule`] type.
#[derive(Copy, Clone, Debug)]
pub enum CapsuleKind {
    /// Close WebTransport Capsule type.
    CloseWebTransportSession,
}

impl CapsuleKind {
    const fn parse(id: VarInt) -> Option<Self> {
        match id {
            capsule_types::CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION => {
                Some(CapsuleKind::CloseWebTransportSession)
            }
            _ => None,
        }
    }

    /// The longest payload a capsule of this kind may have.
    const fn max_payload_len(self) -> usize {
        match self {
            CapsuleKind::CloseWebTransportSession => close_wt_session::MAX_PAYLOAD_LEN,
        }
    }
}

/// An HTTP3 Capsule.
#[derive(Debug)]
pub struct Capsule {
    kind: CapsuleKind,
    payload: Vec<u8>,
}

impl Capsule {
    /// The [`CapsuleKind`] of this capsule.
    pub fn kind(&self) -> CapsuleKind {
        self.kind
    }

    /// Returns the payload of this `Capsule`.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Error capsule parsing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The payload of a known capsule is longer than its kind allows.
    #[error("cannot parse capsule as its payload is longer than its type allows")]
    PayloadTooBig,
}

/// Parses capsules out of the byte stream that the payloads of the DATA frames of a
/// stream make up (RFC 9297 §3.2), in pieces of any size as they arrive: a capsule may
/// span DATA frames, and a DATA frame may hold several capsules.
///
/// A capsule of unknown type is skipped as its bytes arrive, without being buffered, so its
/// size is not limited. The payload of a known capsule is buffered, up to the longest its
/// kind allows.
#[derive(Debug, Default)]
pub struct CapsuleDecoder {
    /// The capsule type, then the payload length.
    header: [u8; 2 * VarInt::MAX_SIZE],
    header_len: usize,
    /// The payload of a known capsule.
    payload: Vec<u8>,
    /// How much of the payload of an unknown capsule has been skipped.
    skipped: u64,
}

impl CapsuleDecoder {
    /// Consumes bytes from the start of `bytes` until a known capsule is complete, and
    /// returns it, leaving in `bytes` what follows it. Returns [`None`] once all of `bytes`
    /// is consumed without completing one.
    ///
    /// Nothing is left of the capsule being parsed after an [`Err`].
    pub fn decode(&mut self, bytes: &mut &[u8]) -> Result<Option<Capsule>, ParseError> {
        loop {
            let Some((kind_id, length)) = self.fill_header(bytes) else {
                return Ok(None);
            };
            let length = length.into_inner();

            match CapsuleKind::parse(kind_id) {
                Some(kind) => {
                    // Compared before narrowing, which on a 32-bit target would truncate a
                    // large length to a small one that passes the limit.
                    if length > kind.max_payload_len() as u64 {
                        self.reset();
                        return Err(ParseError::PayloadTooBig);
                    }

                    let missing = length as usize - self.payload.len();
                    let (taken, rest) = bytes.split_at(missing.min(bytes.len()));
                    self.payload.extend_from_slice(taken);
                    *bytes = rest;

                    if self.payload.len() < length as usize {
                        return Ok(None);
                    }

                    let payload = std::mem::take(&mut self.payload);
                    self.reset();
                    return Ok(Some(Capsule { kind, payload }));
                }
                None => {
                    let missing = length - self.skipped;
                    let skip = missing.min(bytes.len() as u64) as usize;
                    *bytes = &bytes[skip..];
                    self.skipped += skip as u64;

                    if self.skipped < length {
                        return Ok(None);
                    }

                    self.reset();
                }
            }
        }
    }

    /// Whether the bytes consumed so far end part way through a capsule. A stream that
    /// ends there truncates the capsule, which makes it malformed (RFC 9297 §3.3).
    pub fn is_mid_capsule(&self) -> bool {
        self.header_len > 0
    }

    /// Moves bytes from `bytes` into the header until it holds the capsule type and the
    /// payload length, and returns them, or [`None`] if `bytes` runs out first.
    fn fill_header(&mut self, bytes: &mut &[u8]) -> Option<(VarInt, VarInt)> {
        loop {
            // Each varint's first byte gives its size.
            let end = match self.header_len {
                0 => 1,
                len => {
                    let kind_end = VarInt::parse_size(self.header[0]);

                    if len <= kind_end {
                        kind_end + 1
                    } else {
                        kind_end + VarInt::parse_size(self.header[kind_end])
                    }
                }
            };

            if self.header_len == end {
                break;
            }

            if bytes.is_empty() {
                return None;
            }

            let (taken, rest) = bytes.split_at((end - self.header_len).min(bytes.len()));
            self.header[self.header_len..self.header_len + taken.len()].copy_from_slice(taken);
            self.header_len += taken.len();
            *bytes = rest;
        }

        let mut header = BufferReader::new(&self.header[..self.header_len]);
        let kind_id = header.get_varint().expect("Header is complete");
        let length = header.get_varint().expect("Header is complete");

        Some((kind_id, length))
    }

    /// Forgets the capsule being parsed, which is over: complete or failed.
    fn reset(&mut self) {
        self.header_len = 0;
        self.payload = Vec::new();
        self.skipped = 0;
    }
}

mod capsule_types {
    use crate::varint::VarInt;

    pub const CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION: VarInt = VarInt::from_u32(0x2843);
}

/// Capsules types implementations.
pub mod capsules {
    pub use super::close_wt_session::CloseWebTransportSession;
}

mod close_wt_session;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::BytesWriter;

    fn capsule(kind: VarInt, payload: &[u8]) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.put_varint(kind).unwrap();
        buffer
            .put_varint(VarInt::try_from(payload.len() as u64).unwrap())
            .unwrap();
        buffer.put_bytes(payload).unwrap();
        buffer
    }

    fn close_capsule(code: u32, reason: &str) -> Vec<u8> {
        capsule(
            capsule_types::CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION,
            &[&code.to_be_bytes(), reason.as_bytes()].concat(),
        )
    }

    /// `DRAIN_WEBTRANSPORT_SESSION`, a capsule this crate does not know.
    fn drain_capsule() -> Vec<u8> {
        capsule(VarInt::from_u32(0x78ae), &[])
    }

    fn assert_close(capsule: Capsule, code: u32, reason: &str) {
        let close = capsules::CloseWebTransportSession::with_capsule(&capsule).unwrap();
        assert_eq!(close.error_code(), VarInt::from_u32(code));
        assert_eq!(close.reason(), reason.as_bytes());
    }

    #[test]
    fn capsule_close_wt_session() {
        let mut decoder = CapsuleDecoder::default();
        let mut bytes: &[u8] = &[104, 67, 4, 0, 0, 0, 0];

        let capsule = decoder.decode(&mut bytes).unwrap().unwrap();
        assert!(bytes.is_empty());
        assert!(!decoder.is_mid_capsule());
        assert_close(capsule, 0, "");
    }

    #[test]
    fn capsule_split_at_every_offset() {
        let data = close_capsule(42, "ledger locked");

        for split in 1..data.len() {
            let mut decoder = CapsuleDecoder::default();
            let (mut first, mut second) = data.split_at(split);

            assert!(decoder.decode(&mut first).unwrap().is_none());
            assert!(first.is_empty());
            assert!(decoder.is_mid_capsule());

            let capsule = decoder.decode(&mut second).unwrap().unwrap();
            assert!(second.is_empty());
            assert!(!decoder.is_mid_capsule());
            assert_close(capsule, 42, "ledger locked");
        }
    }

    #[test]
    fn capsule_one_byte_at_a_time() {
        let data = [drain_capsule(), close_capsule(7, "bye")].concat();
        let mut decoder = CapsuleDecoder::default();
        let mut capsules = Vec::new();

        for byte in data.chunks(1) {
            let mut byte = byte;
            if let Some(capsule) = decoder.decode(&mut byte).unwrap() {
                capsules.push(capsule);
            }
            assert!(byte.is_empty());
        }

        let [capsule] = capsules.try_into().unwrap();
        assert_close(capsule, 7, "bye");
    }

    #[test]
    fn capsules_in_one_piece() {
        let data = [
            drain_capsule(),
            capsule(VarInt::from_u32(0x29), b"grease"),
            close_capsule(42, "ledger locked"),
            b"after".to_vec(),
        ]
        .concat();
        let mut bytes = data.as_slice();
        let mut decoder = CapsuleDecoder::default();

        let capsule = decoder.decode(&mut bytes).unwrap().unwrap();
        assert_close(capsule, 42, "ledger locked");
        assert_eq!(bytes, b"after");
    }

    #[test]
    fn unknown_capsule_skipped_unbuffered() {
        let payload = vec![0xab; 1 << 20];
        let data = [
            capsule(VarInt::from_u32(0x29), &payload),
            close_capsule(1, ""),
        ]
        .concat();
        let mut decoder = CapsuleDecoder::default();
        let mut capsules = Vec::new();

        for mut piece in data.chunks(1000) {
            if let Some(capsule) = decoder.decode(&mut piece).unwrap() {
                capsules.push(capsule);
            }
            assert_eq!(decoder.payload.capacity(), 0);
        }

        let [capsule] = capsules.try_into().unwrap();
        assert_close(capsule, 1, "");
    }

    #[test]
    fn close_capsule_longest() {
        let reason = "r".repeat(1024);
        let mut bytes = &close_capsule(42, &reason)[..];

        let capsule = CapsuleDecoder::default()
            .decode(&mut bytes)
            .unwrap()
            .unwrap();
        assert_close(capsule, 42, &reason);
    }

    #[test]
    fn close_capsule_with_a_reason_that_is_not_utf8() {
        let reason = b"caf\xe9 \x1b[31m";
        let data = capsule(
            capsule_types::CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION,
            &[&42u32.to_be_bytes()[..], reason].concat(),
        );

        let capsule = CapsuleDecoder::default()
            .decode(&mut data.as_slice())
            .unwrap()
            .unwrap();
        let close = capsules::CloseWebTransportSession::with_capsule(&capsule).unwrap();
        assert_eq!(close.error_code(), VarInt::from_u32(42));
        assert_eq!(close.reason(), reason);
    }

    #[test]
    fn close_capsule_too_long() {
        // Refused from its header, before any of its payload has arrived.
        let mut data = close_capsule(42, &"r".repeat(1025));
        data.truncate(4);
        let mut bytes = data.as_slice();
        let mut decoder = CapsuleDecoder::default();

        assert!(matches!(
            decoder.decode(&mut bytes),
            Err(ParseError::PayloadTooBig)
        ));
        assert!(!decoder.is_mid_capsule());
    }

    #[test]
    fn capsule_length_beyond_u32() {
        // Truncated to 32 bits the length is 4, which the payload that follows satisfies.
        let mut data = Vec::new();
        data.put_varint(capsule_types::CAPSULE_TYPE_CLOSE_WEBTRANSPORT_SESSION)
            .unwrap();
        data.put_varint(VarInt::try_from((1u64 << 32) + 4).unwrap())
            .unwrap();
        data.put_bytes(&[0; 4]).unwrap();

        assert!(matches!(
            CapsuleDecoder::default().decode(&mut data.as_slice()),
            Err(ParseError::PayloadTooBig)
        ));
    }
}
