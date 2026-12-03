use crate::varint::VarInt;
use std::fmt::Debug;
use std::fmt::Display;
use std::fmt::Formatter;

/// HTTP3 protocol errors.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ErrorCode {
    /// `H3_DATAGRAM_ERROR`.
    Datagram,

    /// `H3_NO_ERROR`.
    NoError,

    /// `H3_STREAM_CREATION_ERROR`.
    StreamCreation,

    /// `H3_CLOSED_CRITICAL_STREAM`.
    ClosedCriticalStream,

    /// `H3_FRAME_UNEXPECTED`.
    FrameUnexpected,

    /// `H3_FRAME_ERROR`.
    Frame,

    /// `H3_EXCESSIVE_LOAD`.
    ExcessiveLoad,

    /// `H3_ID_ERROR`.
    Id,

    /// `H3_SETTINGS_ERROR`.
    Settings,

    /// `H3_MISSING_SETTINGS`.
    MissingSettings,

    /// `H3_REQUEST_REJECTED`.
    RequestRejected,

    /// `H3_MESSAGE_ERROR`.
    Message,

    /// `QPACK_DECOMPRESSION_FAILED`.
    Decompression,

    /// `WEBTRANSPORT_BUFFERED_STREAM_REJECTED`.
    BufferedStreamRejected,

    /// `WEBTRANSPORT_SESSION_GONE`.
    SessionGone,

    /// `WT_REQUIREMENTS_NOT_MET`.
    RequirementsNotMet,
}

impl ErrorCode {
    /// Returns the integer representation (code) of the error.
    pub fn to_code(self) -> VarInt {
        match self {
            ErrorCode::Datagram => h3_error_codes::H3_DATAGRAM_ERROR,
            ErrorCode::NoError => h3_error_codes::H3_NO_ERROR,
            ErrorCode::StreamCreation => h3_error_codes::H3_STREAM_CREATION_ERROR,
            ErrorCode::ClosedCriticalStream => h3_error_codes::H3_CLOSED_CRITICAL_STREAM,
            ErrorCode::FrameUnexpected => h3_error_codes::H3_FRAME_UNEXPECTED,
            ErrorCode::Frame => h3_error_codes::H3_FRAME_ERROR,
            ErrorCode::ExcessiveLoad => h3_error_codes::H3_EXCESSIVE_LOAD,
            ErrorCode::Id => h3_error_codes::H3_ID_ERROR,
            ErrorCode::Settings => h3_error_codes::H3_SETTINGS_ERROR,
            ErrorCode::MissingSettings => h3_error_codes::H3_MISSING_SETTINGS,
            ErrorCode::RequestRejected => h3_error_codes::H3_REQUEST_REJECTED,
            ErrorCode::Message => h3_error_codes::H3_MESSAGE_ERROR,
            ErrorCode::Decompression => qpack_error_codes::QPACK_DECOMPRESSION_FAILED,
            ErrorCode::BufferedStreamRejected => {
                wt_error_codes::WEBTRANSPORT_BUFFERED_STREAM_REJECTED
            }
            ErrorCode::SessionGone => wt_error_codes::WEBTRANSPORT_SESSION_GONE,
            ErrorCode::RequirementsNotMet => wt_error_codes::WT_REQUIREMENTS_NOT_MET,
        }
    }
}

impl Debug for ErrorCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code: {})", self, self.to_code())
    }
}

impl Display for ErrorCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorCode::Datagram => write!(f, "DatagramError"),
            ErrorCode::NoError => write!(f, "NoError"),
            ErrorCode::StreamCreation => write!(f, "StreamCreationError"),
            ErrorCode::ClosedCriticalStream => write!(f, "ClosedCriticalStreamError"),
            ErrorCode::FrameUnexpected => write!(f, "FrameUnexpectedError"),
            ErrorCode::Frame => write!(f, "FrameError"),
            ErrorCode::ExcessiveLoad => write!(f, "ExcessiveLoad"),
            ErrorCode::Id => write!(f, "IdError"),
            ErrorCode::Settings => write!(f, "SettingsError"),
            ErrorCode::MissingSettings => write!(f, "MissingSettingsError"),
            ErrorCode::RequestRejected => write!(f, "RequestRejectedError"),
            ErrorCode::Message => write!(f, "MessageError"),
            ErrorCode::Decompression => write!(f, "DecompressionError"),
            ErrorCode::BufferedStreamRejected => write!(f, "BufferedStreamRejected"),
            ErrorCode::SessionGone => write!(f, "SessionGone"),
            ErrorCode::RequirementsNotMet => write!(f, "RequirementsNotMet"),
        }
    }
}

impl std::error::Error for ErrorCode {}

const WT_APPLICATION_ERROR_FIRST: u64 = 0x52e4_a40f_a8db;

/// The HTTP/3 error code of WebTransport application error code [`u32::MAX`].
const WT_APPLICATION_ERROR_LAST: u64 = 0x52e5_ac98_3162;

/// The HTTP/3 error code that WebTransport application error code `code` goes on the wire as,
/// when a stream is reset or stopped with it.
///
/// draft-ietf-webtrans-http3 gives a stream's application error code 32 bits, and carries code
/// `n` as HTTP/3 error code `0x52e4a40fa8db + n + n / 0x1e`. The codes run from
/// `0x52e4a40fa8db`, for 0, to `0x52e5ac983162`, for [`u32::MAX`], and step over the reserved
/// codepoints of the form `0x1f * N + 0x21` (RFC 9114 §8.1) in that range.
/// [`http_code_to_webtransport_code`] reverses it.
pub const fn webtransport_code_to_http_code(code: u32) -> VarInt {
    let code = code as u64;
    match VarInt::try_from_u64(WT_APPLICATION_ERROR_FIRST + code + code / 0x1e) {
        Ok(http_code) => http_code,
        Err(_) => panic!("every WebTransport application error code maps to a varint"),
    }
}

/// The WebTransport application error code that HTTP/3 error code `code` carries, as
/// [`webtransport_code_to_http_code`] maps it, or [`None`] if it carries none: if it is outside
/// `0x52e4a40fa8db..=0x52e5ac983162`, or one of the reserved codepoints in that range.
pub fn http_code_to_webtransport_code(code: VarInt) -> Option<u32> {
    let code = code.into_inner();
    if !(WT_APPLICATION_ERROR_FIRST..=WT_APPLICATION_ERROR_LAST).contains(&code)
        || (code - 0x21).is_multiple_of(0x1f)
    {
        return None;
    }

    let shifted = code - WT_APPLICATION_ERROR_FIRST;
    u32::try_from(shifted - shifted / 0x1f).ok()
}

mod h3_error_codes {
    use crate::varint::VarInt;

    pub const H3_DATAGRAM_ERROR: VarInt = VarInt::from_u32(0x33);
    pub const H3_NO_ERROR: VarInt = VarInt::from_u32(0x0100);
    pub const H3_STREAM_CREATION_ERROR: VarInt = VarInt::from_u32(0x0103);
    pub const H3_CLOSED_CRITICAL_STREAM: VarInt = VarInt::from_u32(0x0104);
    pub const H3_FRAME_UNEXPECTED: VarInt = VarInt::from_u32(0x0105);
    pub const H3_FRAME_ERROR: VarInt = VarInt::from_u32(0x0106);
    pub const H3_EXCESSIVE_LOAD: VarInt = VarInt::from_u32(0x0107);
    pub const H3_ID_ERROR: VarInt = VarInt::from_u32(0x0108);
    pub const H3_SETTINGS_ERROR: VarInt = VarInt::from_u32(0x0109);
    pub const H3_MISSING_SETTINGS: VarInt = VarInt::from_u32(0x010a);
    pub const H3_REQUEST_REJECTED: VarInt = VarInt::from_u32(0x010b);
    pub const H3_MESSAGE_ERROR: VarInt = VarInt::from_u32(0x010e);
}

mod qpack_error_codes {
    use crate::varint::VarInt;

    pub const QPACK_DECOMPRESSION_FAILED: VarInt = VarInt::from_u32(0x0200);
}

mod wt_error_codes {
    use crate::varint::VarInt;

    pub const WEBTRANSPORT_BUFFERED_STREAM_REJECTED: VarInt = VarInt::from_u32(0x3994_bd84);
    pub const WEBTRANSPORT_SESSION_GONE: VarInt = VarInt::from_u32(0x170d_7b68);
    pub const WT_REQUIREMENTS_NOT_MET: VarInt = VarInt::from_u32(0x212c_0d48);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: u64 = 0x52e4_a40f_a8db;
    const LAST: u64 = 0x52e5_ac98_3162;

    fn http_code(code: u64) -> VarInt {
        VarInt::try_from_u64(code).unwrap()
    }

    fn is_reserved(code: u64) -> bool {
        code >= 0x21 && (code - 0x21).is_multiple_of(0x1f)
    }

    #[test]
    fn boundaries_map_as_the_draft_gives_them() {
        for (code, expected) in [
            (0, FIRST),
            (0x1d, 0x52e4_a40f_a8f8),
            // 0x52e4a40fa8f9 is reserved, so 0x1e takes the codepoint after it.
            (0x1e, 0x52e4_a40f_a8fa),
            (0x1f, 0x52e4_a40f_a8fb),
            (u32::MAX, LAST),
        ] {
            assert_eq!(
                webtransport_code_to_http_code(code),
                http_code(expected),
                "{code:#x}"
            );
            assert_eq!(
                http_code_to_webtransport_code(http_code(expected)),
                Some(code),
                "{expected:#x}"
            );
        }
    }

    #[test]
    fn codes_round_trip() {
        let spread = (0..=u32::MAX)
            .step_by(65_521)
            .chain((0..10_000).flat_map(|n: u32| [n, u32::MAX - n]))
            .chain(
                (1..=u32::MAX / 0x1e)
                    .step_by(4_099)
                    .flat_map(|q| [q * 0x1e - 1, q * 0x1e]),
            );

        for code in spread {
            let wire = webtransport_code_to_http_code(code);
            assert!(!is_reserved(wire.into_inner()), "{code:#x} -> {wire}");
            assert_eq!(
                http_code_to_webtransport_code(wire),
                Some(code),
                "{code:#x} -> {wire}"
            );
        }
    }

    /// Across stretches of the range, each codepoint that is not reserved carries the code after
    /// the one the previous such codepoint carries: the mapping leaves no code out.
    #[test]
    fn every_codepoint_that_is_not_reserved_carries_the_next_code() {
        let middle = webtransport_code_to_http_code(0x8000_0000).into_inner();
        for (start, end) in [
            (FIRST, FIRST + 5_000),
            (middle - 2_500, middle + 2_500),
            (LAST - 5_000, LAST),
        ] {
            let mut previous = None;
            for code in start..=end {
                let decoded = http_code_to_webtransport_code(http_code(code));
                if is_reserved(code) {
                    assert_eq!(decoded, None, "{code:#x}");
                    continue;
                }

                let decoded = decoded.unwrap_or_else(|| panic!("{code:#x} carries no code"));
                assert_eq!(webtransport_code_to_http_code(decoded), http_code(code));
                if let Some(previous) = previous {
                    assert_eq!(decoded, previous + 1, "{code:#x}");
                }
                previous = Some(decoded);
            }
        }
    }

    #[test]
    fn reserved_codepoints_carry_no_code() {
        let first_reserved = 0x52e4_a40f_a8f9;
        let last_reserved = 0x52e5_ac98_3152;

        let reserved = (first_reserved..=last_reserved).step_by(0x1f * 9_973);
        for code in reserved.chain([first_reserved, last_reserved]) {
            assert!(is_reserved(code), "{code:#x}");
            assert_eq!(
                http_code_to_webtransport_code(http_code(code)),
                None,
                "{code:#x}"
            );
        }
    }

    #[test]
    fn codes_outside_the_range_carry_no_code() {
        let h3_codes = [
            ErrorCode::NoError,
            ErrorCode::RequestRejected,
            ErrorCode::BufferedStreamRejected,
            ErrorCode::SessionGone,
            ErrorCode::RequirementsNotMet,
        ]
        .map(|code| code.to_code().into_inner());

        for code in [0, 5, FIRST - 1, LAST + 1, VarInt::MAX.into_inner()]
            .into_iter()
            .chain(h3_codes)
        {
            assert_eq!(
                http_code_to_webtransport_code(http_code(code)),
                None,
                "{code:#x}"
            );
        }
    }
}
