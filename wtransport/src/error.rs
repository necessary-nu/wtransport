use crate::driver::utils::varint_q2w;
use crate::driver::DriverError;
use crate::VarInt;
use std::borrow::Cow;
use std::fmt::Display;
use std::fmt::Write;
use std::net::SocketAddr;
use wtransport_proto::error::http_code_to_webtransport_code;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::headers::InvalidHeader;
use wtransport_proto::ids::StatusCode;

/// An enumeration representing various errors that can occur during a WebTransport connection.
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
pub enum ConnectionError {
    /// The connection was aborted by the peer (protocol level).
    #[error("connection aborted by peer: {0}")]
    ConnectionClosed(ConnectionClose),

    /// The connection was closed by the peer (application level), or the peer closed the
    /// WebTransport session: with a `CLOSE_WEBTRANSPORT_SESSION` capsule, whose code and reason
    /// this carries, or by ending its CONNECT stream, which is code 0 with no reason.
    #[error("connection closed by peer: {0}")]
    ApplicationClosed(ApplicationClose),

    /// The peer aborted the WebTransport session with this HTTP/3 error code, rather than
    /// closing it with a code and reason of its own
    /// ([`ApplicationClosed`](Self::ApplicationClosed)): it reset its CONNECT stream, which
    /// draft-ietf-webtrans-http3 lets either side do to end a session, or, as a client that
    /// cancels its request does (RFC 9114 §4.1.1), stopped this side's half of the CONNECT
    /// stream before a server had answered the request. This side then closed the connection
    /// with `H3_NO_ERROR`.
    #[error("session reset by peer with HTTP/3 error code {:#x}", .0.into_inner())]
    SessionReset(VarInt),

    /// The connection was closed by this side, and not because of anything the peer did: by
    /// the application, with [`Connection::close`](crate::Connection::close) or
    /// [`Endpoint::close`](crate::Endpoint::close), or because the task that serves it ended.
    #[error("connection locally closed")]
    LocallyClosed,

    /// This side closed the connection, with this error code ([`H3Error::code`]), because of
    /// what the peer sent: it broke HTTP/3 or WebTransport, or its SETTINGS do not support
    /// WebTransport.
    #[error("connection locally aborted: {0}")]
    LocalH3Error(H3Error),

    /// The connection timed out.
    #[error("connection timed out")]
    TimedOut,

    /// The connection was closed because a QUIC protocol error.
    #[error("QUIC protocol error: {0}")]
    QuicProto(QuicProtoError),

    /// The connection could not be created because not enough of the CID space is available
    ///
    /// Try using longer connection IDs.
    #[error("CIDs exhausted")]
    CidsExhausted,
}

impl ConnectionError {
    pub(crate) fn with_driver_error(
        driver_error: DriverError,
        quic_connection: &quinn::Connection,
    ) -> Self {
        match driver_error {
            DriverError::Proto(error_code) => Self::local_h3_error(error_code),
            DriverError::ApplicationClosed(close) => Self::ApplicationClosed(close),
            DriverError::SessionReset(code) => Self::SessionReset(code),
            DriverError::NotConnected => Self::no_connect(quic_connection),
            DriverError::Abandoned => Self::LocallyClosed,
        }
    }

    pub(crate) fn no_connect(quic_connection: &quinn::Connection) -> Self {
        match quic_connection.close_reason() {
            Some(reason) => reason.into(),
            None => {
                // Connection still alive but driver reported NotConnected.
                // This race condition can occur when driver threads are processing
                // incoming streams while connection cleanup is triggered.
                ConnectionError::LocallyClosed
            }
        }
    }

    pub(crate) fn local_h3_error(error_code: ErrorCode) -> Self {
        ConnectionError::LocalH3Error(H3Error { code: error_code })
    }
}

/// An enumeration representing various errors that can occur during a WebTransport client connecting.
#[derive(thiserror::Error, Debug)]
pub enum ConnectingError {
    /// URL provided for connection is not valid.
    ///
    /// The message says what is wrong with the URL and never quotes it, so a token in its
    /// query or userinfo stays out of it.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    /// Failure during DNS resolution.
    #[error("cannot resolve domain: {0}")]
    DnsLookup(std::io::Error),

    /// Cannot find any DNS.
    #[error("cannot resolve domain")]
    DnsNotFound,

    /// Connection error during handshaking.
    #[error(transparent)]
    ConnectionError(ConnectionError),

    /// The server rejected the session request: it answered with a status that is not a
    /// success, or refused the request stream without answering.
    #[error("server rejected WebTransport session request: {0}")]
    SessionRejected(SessionRejection),

    /// The session request is too large to send, and was not sent.
    ///
    /// A request larger than this crate sends or reads ([`HeadersTooLarge::SectionLimit`]) is
    /// refused before the server name is resolved. One larger than the server's
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` ([`HeadersTooLarge::PeerLimit`]), or, for a
    /// server that advertises none, one whose HEADERS frame is too large for it
    /// ([`HeadersTooLarge::FrameLimit`]), is refused once the server's SETTINGS have arrived,
    /// and the connection is then closed with `H3_NO_ERROR`.
    #[error("session request too large: {0}")]
    RequestTooLarge(HeadersTooLarge),

    /// An additional header cannot go in the session request, for this reason, and the
    /// request was not sent.
    ///
    /// [`ConnectRequestBuilder::add_header`](crate::endpoint::ConnectRequestBuilder::add_header)
    /// refuses such a header as it is added, so options it built do not get here.
    #[error("session request header refused: {0}")]
    InvalidHeader(InvalidHeader),

    /// The endpoint can no longer create new connections
    ///
    /// Indicates that a necessary component of the endpoint has been dropped or otherwise disabled.
    #[error("endpoint stopping")]
    EndpointStopping,

    /// The connection could not be created because not enough of the CID space is available
    ///
    /// Try using longer connection IDs
    #[error("CIDs exhausted")]
    CidsExhausted,

    /// The server name supplied was malformed
    #[error("invalid server name: {0}")]
    InvalidServerName(String),

    /// The remote [`SocketAddr`] supplied was malformed.
    ///
    /// Examples include attempting to connect to port 0, or using an inappropriate address family.
    #[error("invalid remote address: {0}")]
    InvalidRemoteAddress(SocketAddr),

    /// The client's QUIC configuration cannot open a connection, for the reason given, such as
    /// a QUIC version that is not among those its endpoint configuration supports.
    ///
    /// Only a configuration changed through the `quinn` feature, with `quic_config_mut`,
    /// `quic_endpoint_config_mut` or `build_with_quic_config`, gets here.
    #[error("invalid QUIC configuration: {0}")]
    InvalidQuicConfig(String),
}

impl ConnectingError {
    pub(crate) fn with_connect_error(error: quinn::ConnectError) -> Self {
        match error {
            quinn::ConnectError::EndpointStopping => ConnectingError::EndpointStopping,
            quinn::ConnectError::CidsExhausted => ConnectingError::CidsExhausted,
            quinn::ConnectError::InvalidServerName(name) => {
                ConnectingError::InvalidServerName(name)
            }
            quinn::ConnectError::InvalidRemoteAddress(socket_addr) => {
                ConnectingError::InvalidRemoteAddress(socket_addr)
            }
            error @ (quinn::ConnectError::NoDefaultClientConfig
            | quinn::ConnectError::UnsupportedVersion) => {
                ConnectingError::InvalidQuicConfig(error.to_string())
            }
        }
    }
}

/// How a server rejected a session request, in
/// [`ConnectingError::SessionRejected`].
#[derive(thiserror::Error, Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum SessionRejection {
    /// The server answered with this status, which is not a success (`2xx`).
    ///
    /// A server built on this crate answers `403`, `404` or `429` when the application calls
    /// [`forbidden`](crate::endpoint::SessionRequest::forbidden),
    /// [`not_found`](crate::endpoint::SessionRequest::not_found) or
    /// [`too_many_requests`](crate::endpoint::SessionRequest::too_many_requests).
    #[error("status {0}")]
    Status(StatusCode),

    /// The server refused the request stream without answering: it reset its response, or
    /// stopped the request, with this HTTP/3 error code. A stop with `H3_NO_ERROR` is not a
    /// refusal, as a server may stop reading the request and still answer it (RFC 9114
    /// §4.1.1): the client then goes on waiting for the response.
    ///
    /// A server built on this crate refuses a request it does not process, such as a second
    /// session request on a connection, with `H3_REQUEST_REJECTED` (`0x10b`), and a malformed
    /// one with `H3_MESSAGE_ERROR` (`0x10e`).
    #[error("request refused with HTTP/3 error code {:#x}", .0.into_inner())]
    Refused(VarInt),

    /// The server ended its response without answering, and without an error code.
    #[error("response ended without a status")]
    Unanswered,
}

/// An error accepting a session request with
/// [`SessionRequest::accept`](crate::endpoint::SessionRequest::accept) or
/// [`SessionRequest::accept_with_headers`](crate::endpoint::SessionRequest::accept_with_headers).
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum AcceptError {
    /// The response is too large to send. No response was sent: the server closed the
    /// connection with `H3_INTERNAL_ERROR`, so the client is not left waiting for one.
    #[error("session response too large: {0}")]
    ResponseTooLarge(HeadersTooLarge),

    /// A header given for the response cannot go in it, for this reason: a pseudo-header
    /// field ([`InvalidHeader::PseudoHeader`]), such as those of [`Headers`] taken from a
    /// request or a response, or a `te` field ([`InvalidHeader::ConnectionSpecific`]), which
    /// a request may carry but a response may not. No response was sent: the server closed
    /// the connection with `H3_INTERNAL_ERROR`, as for
    /// [`ResponseTooLarge`](Self::ResponseTooLarge).
    ///
    /// [`Headers`]: crate::proto::headers::Headers
    #[error("session response header refused: {0}")]
    InvalidHeader(InvalidHeader),

    /// The connection failed or timed out.
    #[error(transparent)]
    ConnectionError(ConnectionError),
}

impl From<ConnectionError> for AcceptError {
    fn from(error: ConnectionError) -> Self {
        AcceptError::ConnectionError(error)
    }
}

/// Why a request or response is too large to send.
///
/// Field sections are counted as RFC 9114 §4.2.2 counts them: for each field, the length of
/// its name and of its value, plus 32.
#[derive(thiserror::Error, Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeadersTooLarge {
    /// The field section is larger than
    /// [`MAX_FIELD_SECTION_SIZE`](crate::proto::headers::MAX_FIELD_SECTION_SIZE), the most
    /// that this crate sends or accepts.
    #[error("{size}-byte field section exceeds this crate's limit of {limit} bytes")]
    SectionLimit {
        /// The size of the field section.
        size: usize,
        /// The limit it exceeds.
        limit: usize,
    },

    /// The peer advertised no `SETTINGS_MAX_FIELD_SECTION_SIZE`, and the HEADERS frame that
    /// carries the field section has a payload larger than 4,096 bytes: releases of this crate
    /// that advertise none read no larger frame, and close the connection on one.
    ///
    /// A peer that advertises a limit is sent any field section within it
    /// ([`Self::PeerLimit`]) and this crate's own ([`Self::SectionLimit`]), whatever the size of
    /// its frame.
    #[error(
        "{size}-byte HEADERS frame exceeds the {limit} bytes sent to a peer that advertises no \
         field section limit"
    )]
    FrameLimit {
        /// The size of the frame's payload.
        size: usize,
        /// The limit it exceeds.
        limit: usize,
    },

    /// The field section is larger than the `SETTINGS_MAX_FIELD_SECTION_SIZE` the peer
    /// advertised (RFC 9114 §4.2.2).
    #[error("{size}-byte field section exceeds the peer's limit of {limit} bytes")]
    PeerLimit {
        /// The size of the field section.
        size: usize,
        /// The limit the peer advertised.
        limit: u64,
    },
}

/// Error indicating that a stream has been already finished or reset.
#[derive(thiserror::Error, Debug)]
#[error("closed stream")]
pub struct ClosedStream;

/// The error code a peer reset or stopped a stream with, in [`StreamReadError::Reset`] and
/// [`StreamWriteError::Stopped`].
///
/// WebTransport gives an application's stream error code 32 bits and carries it as an HTTP/3
/// error code of a range of its own (draft-ietf-webtrans-http3):
/// [`SendStream::reset`](crate::stream::SendStream::reset) and
/// [`RecvStream::stop`](crate::stream::RecvStream::stop) put their code on the wire that way,
/// and a code read from that range is decoded to [`Application`](Self::Application). A browser
/// maps its codes the same way, so it reads the code a wtransport peer gave, and the code a
/// script gives arrives here as itself.
///
/// Any other code is [`Http3`](Self::Http3), as it is on the wire. That is what a receiver sees
/// for the HTTP/3 error codes this crate itself puts on streams, such as
/// `WEBTRANSPORT_SESSION_GONE` (`0x170d7b68`) for the reply half of a bidirectional stream
/// that it dropped before its application accepted it, `WEBTRANSPORT_BUFFERED_STREAM_REJECTED`
/// (`0x3994bd84`) for a stream of another session, and the `H3_*` codes; and for every code of
/// a peer that does not map its codes but puts the code its application gives on the wire as
/// it is: its `reset(7)` arrives as `Http3(7)`. Such a peer reads the code 7 given here as
/// `0x52e4a40fa8e2`, the number it has on the wire, so two ends read each other's application
/// codes only if both map them.
///
/// [`proto::error::webtransport_code_to_http_code`](crate::proto::error::webtransport_code_to_http_code)
/// gives the number an application code has on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamErrorCode {
    /// A WebTransport application error code.
    Application(u32),

    /// An HTTP/3 error code that carries no WebTransport application error code, as it is on
    /// the wire.
    Http3(VarInt),
}

impl StreamErrorCode {
    /// Decodes the code a stream was reset or stopped with, as it is on the wire.
    pub(crate) fn from_http3(code: VarInt) -> Self {
        match http_code_to_webtransport_code(code) {
            Some(code) => Self::Application(code),
            None => Self::Http3(code),
        }
    }

    /// The WebTransport application error code, if this is one.
    pub fn application(&self) -> Option<u32> {
        match self {
            Self::Application(code) => Some(*code),
            Self::Http3(_) => None,
        }
    }
}

impl Display for StreamErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Application(code) => write!(f, "application error code {code}"),
            Self::Http3(code) => write!(f, "HTTP/3 error code {:#x}", code.into_inner()),
        }
    }
}

/// An error that arise from writing to a stream.
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
pub enum StreamWriteError {
    /// Connection has been dropped.
    ///
    /// The [`AsyncWrite`](tokio::io::AsyncWrite) implementations of
    /// [`SendStream`](crate::stream::SendStream) and [`BiStream`](crate::stream::BiStream)
    /// report it as an [`std::io::Error`] of kind
    /// [`NotConnected`](std::io::ErrorKind::NotConnected), whose
    /// [inner error](std::io::Error::get_ref) is this variant.
    #[error("not connected")]
    NotConnected,

    /// The stream was already finished or reset locally.
    ///
    /// The [`AsyncWrite`](tokio::io::AsyncWrite) implementations report it as an
    /// [`std::io::Error`] of kind [`InvalidInput`](std::io::ErrorKind::InvalidInput), whose
    /// inner error is this variant.
    #[error("stream closed")]
    Closed,

    /// The peer is no longer accepting data on this stream, and stopped it with this code.
    ///
    /// The [`AsyncWrite`](tokio::io::AsyncWrite) implementations report it as an
    /// [`std::io::Error`] of kind [`ConnectionReset`](std::io::ErrorKind::ConnectionReset),
    /// whose inner error is this variant.
    #[error("stream stopped with {0}")]
    Stopped(StreamErrorCode),

    /// QUIC protocol error.
    #[error("QUIC protocol error")]
    QuicProto,
}

/// An error that arise from reading from a stream.
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
pub enum StreamReadError {
    /// Connection has been dropped.
    ///
    /// The [`AsyncRead`](tokio::io::AsyncRead) implementations of
    /// [`RecvStream`](crate::stream::RecvStream) and [`BiStream`](crate::stream::BiStream)
    /// report it as an [`std::io::Error`] of kind
    /// [`NotConnected`](std::io::ErrorKind::NotConnected), whose
    /// [inner error](std::io::Error::get_ref) is this variant.
    #[error("not connected")]
    NotConnected,

    /// The peer abandoned transmitting data on this stream, with this error code.
    ///
    /// [`StreamErrorCode::Application`] of
    /// [`RESET_ON_DROP_CODE`](crate::stream::RESET_ON_DROP_CODE) means that the peer let go of
    /// the stream before finishing it, as a wtransport peer does by dropping its
    /// [`SendStream`](crate::stream::SendStream), and a browser does for a stream a script
    /// aborts without a code: the data read so far is incomplete.
    ///
    /// The [`AsyncRead`](tokio::io::AsyncRead) implementations report it as an
    /// [`std::io::Error`] of kind [`ConnectionReset`](std::io::ErrorKind::ConnectionReset),
    /// whose inner error is this variant.
    #[error("stream reset with {0}")]
    Reset(StreamErrorCode),

    /// QUIC protocol error.
    #[error("QUIC protocol error")]
    QuicProto,
}

/// An error that arise from reading from a stream.
#[derive(thiserror::Error, Debug, Clone)]
pub enum StreamReadExactError {
    /// The stream finished before all bytes were read.
    #[error("stream finished too early ({0} bytes read)")]
    FinishedEarly(usize),

    /// A read error occurred.
    #[error(transparent)]
    Read(StreamReadError),
}

/// An error that arise from sending a datagram.
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
pub enum SendDatagramError {
    /// Connection has been dropped.
    #[error("not connected")]
    NotConnected,

    /// The peer does not support receiving datagram frames.
    #[error("peer does not support datagrams")]
    UnsupportedByPeer,

    /// Datagrams are disabled locally, by a QUIC transport configuration whose
    /// `datagram_receive_buffer_size` is `None`.
    #[error("datagrams disabled locally")]
    Disabled,

    /// The datagram is larger than the connection can currently accommodate.
    #[error("datagram payload too large")]
    TooLarge,
}

/// An error that arise when opening a new stream.
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
pub enum StreamOpeningError {
    /// Connection has been dropped.
    #[error("not connected")]
    NotConnected,

    /// The peer refused the stream, stopping it during initialization.
    #[error("opening stream refused")]
    Refused,
}

/// Reason given by an application for closing the connection
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ApplicationClose {
    code: VarInt,
    reason: Box<[u8]>,
}

impl Display for ApplicationClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.reason.is_empty() {
            self.code.fmt(f)?;
        } else {
            write_peer_reason(f, &self.reason)?;
            f.write_str(" (code ")?;
            self.code.fmt(f)?;
            f.write_str(")")?;
        }
        Ok(())
    }
}

impl ApplicationClose {
    /// Creates a new application close reason.
    pub(crate) fn new(code: VarInt, reason: Box<[u8]>) -> Self {
        Self { code, reason }
    }

    /// Application-specific code for close operation.
    pub fn code(&self) -> VarInt {
        self.code
    }

    /// Data containing the reason for closing operation, as the peer sent it, which need not be
    /// UTF-8.
    pub fn reason(&self) -> &[u8] {
        &self.reason
    }
}

/// Reason given by the transport for closing the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionClose(quinn::ConnectionClose);

impl Display for ConnectionClose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.error_code.fmt(f)?;
        if !self.0.reason.is_empty() {
            f.write_str(": ")?;
            write_peer_reason(f, &self.0.reason)?;
        }
        Ok(())
    }
}

/// Writes a reason the peer chose or could influence, escaping every character that could change
/// how the text around it reads once it is in a log or on a terminal: control characters, such as
/// newlines and the escape that starts a terminal escape sequence, line and paragraph
/// separators, and bidirectional formatting characters.
fn write_peer_reason(f: &mut std::fmt::Formatter<'_>, reason: &[u8]) -> std::fmt::Result {
    for c in String::from_utf8_lossy(reason).chars() {
        let disruptive = c.is_control()
            || matches!(
                c,
                '\u{2028}'
                    | '\u{2029}'
                    | '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            );

        if disruptive {
            write!(f, "{}", c.escape_default())?;
        } else {
            f.write_char(c)?;
        }
    }
    Ok(())
}

/// A struct representing an error in the HTTP3 layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3Error {
    code: ErrorCode,
}

impl H3Error {
    /// The error code this side closed the connection with.
    /// [`to_code`](ErrorCode::to_code) gives the number it has on the wire.
    pub fn code(&self) -> ErrorCode {
        self.code
    }
}

impl Display for H3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.code.fmt(f)
    }
}

impl From<quinn::ConnectionError> for ConnectionError {
    fn from(error: quinn::ConnectionError) -> Self {
        match error {
            quinn::ConnectionError::VersionMismatch => ConnectionError::QuicProto(QuicProtoError {
                code: None,
                reason: Cow::Borrowed("QUIC protocol version mismatched"),
            }),
            quinn::ConnectionError::TransportError(e) => {
                ConnectionError::QuicProto(QuicProtoError {
                    code: VarInt::try_from_u64(e.code.into()).ok(),
                    reason: Cow::Owned(e.reason),
                })
            }
            quinn::ConnectionError::ConnectionClosed(close) => {
                ConnectionError::ConnectionClosed(ConnectionClose(close))
            }
            quinn::ConnectionError::ApplicationClosed(close) => {
                ConnectionError::ApplicationClosed(ApplicationClose {
                    code: varint_q2w(close.error_code),
                    reason: close.reason.to_vec().into_boxed_slice(),
                })
            }
            quinn::ConnectionError::Reset => ConnectionError::QuicProto(QuicProtoError {
                code: None,
                reason: Cow::Borrowed("connection has been reset"),
            }),
            quinn::ConnectionError::TimedOut => ConnectionError::TimedOut,
            quinn::ConnectionError::LocallyClosed => ConnectionError::LocallyClosed,
            quinn::ConnectionError::CidsExhausted => ConnectionError::CidsExhausted,
        }
    }
}

/// A complete specification of an error over QUIC protocol.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct QuicProtoError {
    code: Option<VarInt>,
    reason: Cow<'static, str>,
}

impl Display for QuicProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_peer_reason(f, self.reason.as_bytes())?;
        if let Some(code) = self.code {
            write!(f, " (code: {code})")?;
        }
        Ok(())
    }
}

/// Error returned by [`Connection::export_keying_material`](crate::Connection::export_keying_material).
///
/// This error occurs if the requested output length is too large.
#[derive(Debug, thiserror::Error, Clone, Eq, PartialEq)]
#[error("cannot derive keying material as requested output length is too large")]
pub struct ExportKeyingMaterialError;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    const DISRUPTIVE_REASON: &[u8] =
        b"bye\r\n\x1b[2Jfake log line\xc2\x9b\xe2\x80\xae\xe2\x80\xa8!";
    const ESCAPED_REASON: &str = r"bye\r\n\u{1b}[2Jfake log line\u{9b}\u{202e}\u{2028}!";

    #[test]
    fn application_close_escapes_reason() {
        let close = ApplicationClose::new(VarInt::from_u32(7), DISRUPTIVE_REASON.into());
        let rendered = close.to_string();

        assert_eq!(rendered, format!("{ESCAPED_REASON} (code 7)"));
        assert!(!rendered.chars().any(char::is_control));
    }

    #[test]
    fn connection_close_escapes_reason() {
        let close = ConnectionClose(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::APPLICATION_ERROR,
            frame_type: None,
            reason: Bytes::from_static(DISRUPTIVE_REASON),
        });
        let rendered = close.to_string();

        assert!(rendered.ends_with(&format!(": {ESCAPED_REASON}")));
        assert!(!rendered.chars().any(char::is_control));
    }

    #[test]
    fn quic_proto_error_escapes_reason() {
        let reason = std::str::from_utf8(DISRUPTIVE_REASON).unwrap().to_owned();

        let error = QuicProtoError {
            code: Some(VarInt::from_u32(10)),
            reason: Cow::Owned(reason.clone()),
        };
        let rendered = error.to_string();
        assert_eq!(rendered, format!("{ESCAPED_REASON} (code: 10)"));
        assert!(!rendered.chars().any(char::is_control));

        let error = QuicProtoError {
            code: None,
            reason: Cow::Owned(reason),
        };
        assert_eq!(error.to_string(), ESCAPED_REASON);
    }

    /// Renders `reason` through each Display that writes a peer's reason, without what each
    /// adds around it.
    fn render_reason_everywhere(reason: &str) -> [String; 3] {
        let application = ApplicationClose::new(VarInt::from_u32(7), reason.as_bytes().into())
            .to_string()
            .strip_suffix(" (code 7)")
            .unwrap()
            .to_owned();
        let connection = ConnectionClose(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::APPLICATION_ERROR,
            frame_type: None,
            reason: Bytes::copy_from_slice(reason.as_bytes()),
        })
        .to_string()
        .split_once(": ")
        .unwrap()
        .1
        .to_owned();
        let quic_proto = QuicProtoError {
            code: None,
            reason: Cow::Owned(reason.to_owned()),
        }
        .to_string();

        [application, connection, quic_proto]
    }

    #[test]
    fn every_line_separator_and_bidirectional_formatting_character_is_escaped() {
        let escaped = ['\u{2028}', '\u{2029}', '\u{061c}', '\u{200e}', '\u{200f}']
            .into_iter()
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}');

        for c in escaped {
            let expected = format!("a\\u{{{:x}}}b", u32::from(c));
            for rendered in render_reason_everywhere(&format!("a{c}b")) {
                assert_eq!(rendered, expected, "U+{:04X}", u32::from(c));
            }
        }

        // Their neighbours, which change nothing about how the text around them reads.
        for c in ['\u{061b}', '\u{200d}', '\u{2027}', '\u{202f}', '\u{206a}'] {
            for rendered in render_reason_everywhere(&format!("a{c}b")) {
                assert_eq!(rendered, format!("a{c}b"), "U+{:04X}", u32::from(c));
            }
        }
    }

    #[test]
    fn quic_configuration_errors_are_errors() {
        for error in [
            quinn::ConnectError::UnsupportedVersion,
            quinn::ConnectError::NoDefaultClientConfig,
        ] {
            let message = error.to_string();
            assert!(matches!(
                ConnectingError::with_connect_error(error),
                ConnectingError::InvalidQuicConfig(reason) if reason == message
            ));
        }
    }

    #[test]
    fn local_h3_error_gives_its_code() {
        let ConnectionError::LocalH3Error(error) =
            ConnectionError::local_h3_error(ErrorCode::Message)
        else {
            unreachable!()
        };

        assert_eq!(error.code(), ErrorCode::Message);
        assert_eq!(error.code().to_code(), VarInt::from_u32(0x10e));
    }

    #[test]
    fn stream_error_codes_decode_only_the_webtransport_range() {
        for (wire, expected) in [
            (0x52e4_a40f_a8db, StreamErrorCode::Application(0)),
            (0x52e4_a40f_a8fa, StreamErrorCode::Application(0x1e)),
            (0x52e5_ac98_3162, StreamErrorCode::Application(u32::MAX)),
            (7, StreamErrorCode::Http3(VarInt::from_u32(7))),
            (
                0x52e4_a40f_a8f9,
                StreamErrorCode::Http3(VarInt::try_from_u64(0x52e4_a40f_a8f9).unwrap()),
            ),
            (
                0x52e5_ac98_3163,
                StreamErrorCode::Http3(VarInt::try_from_u64(0x52e5_ac98_3163).unwrap()),
            ),
        ] {
            let code = StreamErrorCode::from_http3(VarInt::try_from_u64(wire).unwrap());
            assert_eq!(code, expected, "{wire:#x}");
        }
    }

    #[test]
    fn stream_error_code_says_which_kind_of_code_it_is() {
        let application = StreamErrorCode::Application(42);
        let http3 = StreamErrorCode::Http3(VarInt::from_u32(0x10c));

        assert_eq!(application.application(), Some(42));
        assert_eq!(http3.application(), None);
        assert_eq!(application.to_string(), "application error code 42");
        assert_eq!(http3.to_string(), "HTTP/3 error code 0x10c");
        assert_eq!(
            StreamReadError::Reset(application).to_string(),
            "stream reset with application error code 42"
        );
        assert_eq!(
            StreamWriteError::Stopped(http3).to_string(),
            "stream stopped with HTTP/3 error code 0x10c"
        );
    }

    #[test]
    fn printable_reason_is_unchanged() {
        let reason = "don't \"panic\" \\ café, cafe\u{301}, 日本";
        let close = ApplicationClose::new(VarInt::from_u32(7), reason.as_bytes().into());

        assert_eq!(close.to_string(), format!("{reason} (code 7)"));
    }
}
