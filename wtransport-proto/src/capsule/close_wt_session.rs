use crate::capsule::Capsule;
use crate::capsule::CapsuleKind;
use crate::error::ErrorCode;
use crate::varint::VarInt;

/// The longest the reason in a `CLOSE_WEBTRANSPORT_SESSION` capsule may be.
const MAX_REASON_LEN: usize = 1024;

/// The longest the payload of a `CLOSE_WEBTRANSPORT_SESSION` capsule may be: a 32-bit error
/// code, then the reason.
pub(super) const MAX_PAYLOAD_LEN: usize = 4 + MAX_REASON_LEN;

/// Capsules for WebTransport session termination.
#[derive(Debug)]
pub struct CloseWebTransportSession {
    error_code: u32,
    reason: Vec<u8>,
}

impl CloseWebTransportSession {
    /// Parses from [`Capsule`].
    ///
    /// # Panics
    ///
    /// Panics if `capsule` is not
    /// [`CloseWebTransportSession`](CapsuleKind::CloseWebTransportSession) type.
    pub fn with_capsule(capsule: &Capsule) -> Result<Self, ErrorCode> {
        assert!(matches!(
            capsule.kind(),
            CapsuleKind::CloseWebTransportSession
        ));

        let payload = capsule.payload();

        if payload.len() < 4 || payload.len() > MAX_PAYLOAD_LEN {
            return Err(ErrorCode::Datagram);
        }

        let error_code =
            u32::from_be_bytes(payload[..4].try_into().expect("4B to u32 should succeed"));
        let reason = payload[4..].to_vec();

        Ok(Self { error_code, reason })
    }

    /// Returns the error code sent over this capsule.
    pub fn error_code(&self) -> VarInt {
        VarInt::from_u32(self.error_code)
    }

    /// Returns the reason sent over this capsule, as it was sent: the draft calls for UTF-8, but
    /// a reason that is not still closes the session.
    pub fn reason(&self) -> &[u8] {
        &self.reason
    }
}
