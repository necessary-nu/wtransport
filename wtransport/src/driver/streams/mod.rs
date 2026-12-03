use crate::driver::utils::streamid_q2w;
use crate::driver::utils::varint_q2w;
use crate::driver::utils::varint_w2q;
use crate::error::ClosedStream;
use crate::error::StreamErrorCode;
use crate::error::StreamReadError;
use crate::error::StreamReadExactError;
use crate::error::StreamWriteError;
use crate::stream::RESET_ON_DROP_CODE;
use crate::SessionId;
use crate::StreamId;
use crate::VarInt;
use std::future::poll_fn;
use std::future::Future;
use std::pin::pin;
use std::pin::Pin;
use std::task::ready;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use tokio::io::ReadBuf;
use wtransport_proto::error::webtransport_code_to_http_code;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::Frame;
use wtransport_proto::session::SessionRequest;
use wtransport_proto::stream as stream_proto;
use wtransport_proto::stream::Stream as StreamProto;
use wtransport_proto::stream_header::StreamHeader;
use wtransport_proto::stream_header::StreamKind;

pub type ProtoReadError = wtransport_proto::stream::IoReadError;
pub type ProtoWriteError = wtransport_proto::stream::IoWriteError;

#[derive(Debug)]
pub struct AlreadyStop;

#[derive(Debug)]
pub struct QuicSendStream {
    stream: quinn::SendStream,
    reset_on_drop: Option<VarInt>,
}

impl QuicSendStream {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            reset_on_drop: None,
        }
    }

    /// Sets the code dropping this handle resets the stream with, or, with [`None`], that
    /// dropping it does not reset it. quinn then finishes the stream when it is dropped, so a
    /// peer cannot tell a writer that gave up part way through a message from one that sent all
    /// of it.
    #[inline(always)]
    pub fn set_reset_on_drop_code(&mut self, code: Option<VarInt>) {
        self.reset_on_drop = code;
    }

    /// Sets whether dropping this handle resets the stream with application error code
    /// [`RESET_ON_DROP_CODE`] (see [`set_reset_on_drop_code`](Self::set_reset_on_drop_code)).
    #[inline(always)]
    pub fn set_reset_on_drop(&mut self, reset_on_drop: bool) {
        self.set_reset_on_drop_code(
            reset_on_drop.then_some(webtransport_code_to_http_code(RESET_ON_DROP_CODE)),
        );
    }

    #[inline(always)]
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, StreamWriteError> {
        let written = self.stream.write(buf).await?;
        Ok(written)
    }

    #[inline(always)]
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), StreamWriteError> {
        self.stream.write_all(buf).await?;
        Ok(())
    }

    #[inline(always)]
    pub async fn finish(&mut self) -> Result<(), StreamWriteError> {
        self.queue_finish();
        self.finished().await
    }

    /// Ends the stream after the data written so far, without waiting for the peer.
    #[inline(always)]
    pub fn queue_finish(&mut self) {
        let _ = self.stream.finish();
    }

    /// Waits until the peer has acknowledged every byte of a finished stream.
    pub async fn finished(&mut self) -> Result<(), StreamWriteError> {
        let result = self.stopped().await;
        if matches!(result, StreamWriteError::Closed) {
            Ok(())
        } else {
            Err(result)
        }
    }

    #[inline(always)]
    pub fn set_priority(&self, priority: i32) -> Result<(), ClosedStream> {
        self.stream.set_priority(priority).map_err(|_| ClosedStream)
    }

    #[inline(always)]
    pub fn priority(&self) -> Result<i32, ClosedStream> {
        self.stream.priority().map_err(|_| ClosedStream)
    }

    /// The code the peer stopped the stream with, if it has, without waiting.
    pub fn stop_code(&self) -> Option<VarInt> {
        let mut context = Context::from_waker(Waker::noop());
        match pin!(self.stream.stopped()).poll(&mut context) {
            Poll::Ready(Ok(Some(code))) => Some(varint_q2w(code)),
            _ => None,
        }
    }

    pub async fn stopped(&mut self) -> StreamWriteError {
        match self.stream.stopped().await {
            Ok(None) => StreamWriteError::Closed,
            Ok(Some(code)) => {
                StreamWriteError::Stopped(StreamErrorCode::from_http3(varint_q2w(code)))
            }
            Err(quinn::StoppedError::ConnectionLost(_)) => StreamWriteError::NotConnected,
            Err(quinn::StoppedError::ZeroRttRejected) => StreamWriteError::QuicProto,
        }
    }

    #[inline(always)]
    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        self.stream
            .reset(varint_w2q(error_code))
            .map_err(|_| ClosedStream)
    }

    #[inline(always)]
    pub fn id(&self) -> StreamId {
        streamid_q2w(self.stream.id())
    }

    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream(&self) -> &quinn::SendStream {
        &self.stream
    }

    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream_mut(&mut self) -> &mut quinn::SendStream {
        &mut self.stream
    }
}

impl wtransport_proto::bytes::AsyncWrite for QuicSendStream {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, buf)
    }
}

impl tokio::io::AsyncWrite for QuicSendStream {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        quinn::SendStream::poll_write(Pin::new(&mut self.stream), cx, buf).map_err(write_io_error)
    }

    #[inline(always)]
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }

    #[inline(always)]
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.stream), cx)
    }
}

impl Drop for QuicSendStream {
    fn drop(&mut self) {
        if let Some(code) = self.reset_on_drop {
            let _ = self.stream.reset(varint_w2q(code));
        }
    }
}

#[derive(Debug)]
pub struct QuicRecvStream {
    stream: quinn::RecvStream,
    /// The error the first failed read reported. quinn reports a reset by the peer to a single
    /// read and a clean end of the stream to every read after it, so every later read reports
    /// this error instead: a reader that retries never takes a truncated message for a whole one.
    error: Option<quinn::ReadError>,
    /// The code dropping this handle stops the stream with, if it has not been stopped yet.
    /// Without one, quinn's own drop stops the stream with 0.
    stop_on_drop: Option<VarInt>,
}

impl QuicRecvStream {
    fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            error: None,
            stop_on_drop: None,
        }
    }

    /// Sets whether dropping this handle stops the stream with application error code
    /// [`RESET_ON_DROP_CODE`], rather than with HTTP/3 error code 0 as quinn does.
    #[inline(always)]
    pub fn set_stop_on_drop(&mut self, stop_on_drop: bool) {
        self.stop_on_drop =
            stop_on_drop.then_some(webtransport_code_to_http_code(RESET_ON_DROP_CODE));
    }

    /// Reads into `buf` as [`quinn::RecvStream::poll_read_buf`] does, except that once a read has
    /// failed every later read fails with the same error.
    fn poll_read_buf(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<(), quinn::ReadError>> {
        if let Some(error) = &self.error {
            return Poll::Ready(Err(error.clone()));
        }

        let result = ready!(self.stream.poll_read_buf(cx, buf));
        if let Err(error) = &result {
            self.error = Some(error.clone());
        }
        Poll::Ready(result)
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, StreamReadError> {
        let mut buf = ReadBuf::new(buf);
        poll_fn(|cx| self.poll_read_buf(cx, &mut buf)).await?;

        match buf.filled().len() {
            0 if buf.capacity() != 0 => Ok(None),
            read => Ok(Some(read)),
        }
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), StreamReadExactError> {
        let mut buf = ReadBuf::new(buf);
        poll_fn(|cx| {
            while buf.remaining() > 0 {
                let remaining = buf.remaining();
                if let Err(error) = ready!(self.poll_read_buf(cx, &mut buf)) {
                    return Poll::Ready(Err(StreamReadExactError::Read(error.into())));
                }
                if buf.remaining() == remaining {
                    return Poll::Ready(Err(StreamReadExactError::FinishedEarly(
                        buf.filled().len(),
                    )));
                }
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    /// The code the peer reset the stream with, if a read has failed for that.
    pub fn reset_code(&self) -> Option<VarInt> {
        match &self.error {
            Some(quinn::ReadError::Reset(code)) => Some(varint_q2w(*code)),
            _ => None,
        }
    }

    #[inline(always)]
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), AlreadyStop> {
        self.stop_on_drop = None;
        self.stream
            .stop(varint_w2q(error_code))
            .map_err(|_| AlreadyStop)
    }

    #[inline(always)]
    pub fn id(&self) -> StreamId {
        streamid_q2w(self.stream.id())
    }

    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream(&self) -> &quinn::RecvStream {
        &self.stream
    }

    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream_mut(&mut self) -> &mut quinn::RecvStream {
        &mut self.stream
    }
}

impl wtransport_proto::bytes::AsyncRead for QuicRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut buffer = ReadBuf::new(buf);
        ready!(self.poll_read_buf(cx, &mut buffer))?;
        Poll::Ready(Ok(buffer.filled().len()))
    }
}

impl tokio::io::AsyncRead for QuicRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.poll_read_buf(cx, buf)).map_err(read_io_error)?;
        Poll::Ready(Ok(()))
    }
}

impl Drop for QuicRecvStream {
    fn drop(&mut self) {
        // quinn refuses to stop a stream whose end or reset has been read, so this stops only
        // one that quinn's own drop would stop.
        if let Some(code) = self.stop_on_drop {
            let _ = self.stream.stop(varint_w2q(code));
        }
    }
}

#[derive(Debug)]
pub struct Stream<S, P> {
    stream: S,
    proto: P,
}

pub mod biremote {
    use super::*;

    pub type StreamBiRemoteQuic =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::biremote::StreamBiRemoteQuic>;

    pub type StreamBiRemoteH3 =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::biremote::StreamBiRemoteH3>;

    pub type StreamBiRemoteWT =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::biremote::StreamBiRemoteWT>;

    impl StreamBiRemoteQuic {
        /// Accepts a bidirectional stream, whose reply half, until it is given another code or
        /// none, is reset with `WEBTRANSPORT_SESSION_GONE` when it is dropped: a request that
        /// nobody read never gets a reply that ends cleanly, empty or cut short.
        pub async fn accept_bi(quic_connection: &quinn::Connection) -> Option<Self> {
            let stream = quic_connection.accept_bi().await.ok()?;
            let mut send = QuicSendStream::new(stream.0);
            send.set_reset_on_drop_code(Some(ErrorCode::SessionGone.to_code()));

            Some(Self {
                stream: (send, QuicRecvStream::new(stream.1)),
                proto: StreamProto::accept_bi(),
            })
        }

        pub fn upgrade(self) -> StreamBiRemoteH3 {
            StreamBiRemoteH3 {
                stream: self.stream,
                proto: self.proto.upgrade(),
            }
        }

        #[inline(always)]
        pub fn id(&self) -> StreamId {
            self.stream.0.id()
        }
    }

    impl StreamBiRemoteH3 {
        pub async fn read_frame<'a>(&mut self) -> Result<Frame<'a>, ProtoReadError> {
            self.proto.read_frame_async(&mut self.stream.1).await
        }

        pub fn stop(&mut self, error_code: VarInt) -> Result<(), AlreadyStop> {
            self.stream.1.stop(error_code)
        }

        pub fn reset(&mut self, error_code: VarInt) {
            let _ = self.stream.0.reset(error_code);
        }

        pub fn upgrade(self, session_id: SessionId) -> StreamBiRemoteWT {
            StreamBiRemoteWT {
                stream: self.stream,
                proto: self.proto.upgrade(session_id),
            }
        }

        pub fn id(&self) -> StreamId {
            self.stream.0.id()
        }

        /// The stream as a CONNECT stream, which dropping finishes: its end, clean, is how the
        /// session ends when nothing else ends it first.
        pub fn into_session(mut self, session_request: SessionRequest) -> session::StreamSession {
            self.stream.0.set_reset_on_drop_code(None);

            session::StreamSession {
                stream: self.stream,
                proto: self.proto.into_session(session_request),
            }
        }
    }

    impl StreamBiRemoteWT {
        #[inline(always)]
        pub fn session_id(&self) -> SessionId {
            self.proto.session_id()
        }

        #[inline(always)]
        pub fn id(&self) -> StreamId {
            self.stream.0.id()
        }

        #[inline(always)]
        pub fn into_stream(self) -> (QuicSendStream, QuicRecvStream) {
            self.stream
        }
    }
}

pub mod bilocal {
    use super::*;

    pub type StreamBiLocalQuic =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::bilocal::StreamBiLocalQuic>;

    pub type StreamBiLocalH3 =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::bilocal::StreamBiLocalH3>;

    pub type StreamBiLocalWT =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::bilocal::StreamBiLocalWT>;

    impl StreamBiLocalQuic {
        pub async fn open_bi(quic_connection: &quinn::Connection) -> Option<Self> {
            let stream = quic_connection.open_bi().await.ok()?;
            Some(Self {
                stream: (QuicSendStream::new(stream.0), QuicRecvStream::new(stream.1)),
                proto: StreamProto::open_bi(),
            })
        }

        pub fn upgrade(self) -> StreamBiLocalH3 {
            StreamBiLocalH3 {
                stream: self.stream,
                proto: self.proto.upgrade(),
            }
        }

        /// Makes dropping the stream, from now on, reset its sending side and stop its
        /// receiving side with application error code [`RESET_ON_DROP_CODE`] (see
        /// [`QuicSendStream::set_reset_on_drop`] and [`QuicRecvStream::set_stop_on_drop`]).
        pub fn reset_on_drop(mut self) -> Self {
            self.stream.0.set_reset_on_drop(true);
            self.stream.1.set_stop_on_drop(true);
            self
        }
    }

    impl StreamBiLocalH3 {
        pub async fn upgrade(
            mut self,
            session_id: SessionId,
        ) -> Result<StreamBiLocalWT, ProtoWriteError> {
            let proto = self
                .proto
                .upgrade_async(session_id, &mut self.stream.0)
                .await?;

            Ok(StreamBiLocalWT {
                stream: self.stream,
                proto,
            })
        }

        pub fn into_session(self, session_request: SessionRequest) -> session::StreamSession {
            session::StreamSession {
                stream: self.stream,
                proto: self.proto.into_session(session_request),
            }
        }
    }

    impl StreamBiLocalWT {
        pub fn into_stream(self) -> (QuicSendStream, QuicRecvStream) {
            self.stream
        }
    }
}

pub mod uniremote {
    use super::*;

    pub type StreamUniRemoteQuic =
        Stream<QuicRecvStream, stream_proto::uniremote::StreamUniRemoteQuic>;

    pub type StreamUniRemoteH3 = Stream<QuicRecvStream, stream_proto::uniremote::StreamUniRemoteH3>;

    pub type StreamUniRemoteWT = Stream<QuicRecvStream, stream_proto::uniremote::StreamUniRemoteWT>;

    impl StreamUniRemoteQuic {
        pub async fn accept_uni(quic_connection: &quinn::Connection) -> Option<Self> {
            let stream = quic_connection.accept_uni().await.ok()?;
            Some(Self {
                stream: QuicRecvStream::new(stream),
                proto: StreamProto::accept_uni(),
            })
        }

        /// Reads the stream type, returning [`None`] if it is unknown.
        ///
        /// An unknown stream type is not an error (RFC 9114 §6.2): the stream is stopped
        /// with `H3_STREAM_CREATION_ERROR` and otherwise ignored.
        pub async fn upgrade(mut self) -> Result<Option<StreamUniRemoteH3>, ProtoReadError> {
            match self.proto.upgrade_async(&mut self.stream).await {
                Ok(proto) => Ok(Some(StreamUniRemoteH3 {
                    stream: self.stream,
                    proto,
                })),
                // How wtransport-proto reports an unknown stream type. Push streams count
                // as unknown too: wtransport never allows pushes, so a compliant peer sends
                // none, and ignoring one is as safe as ignoring any other stream.
                Err(ProtoReadError::H3(ErrorCode::StreamCreation)) => {
                    let _ = self.stream.stop(ErrorCode::StreamCreation.to_code());
                    Ok(None)
                }
                Err(error) => Err(error),
            }
        }

        #[inline(always)]
        pub fn id(&self) -> StreamId {
            self.stream.id()
        }
    }

    impl StreamUniRemoteH3 {
        pub async fn read_frame<'a>(&mut self) -> Result<Frame<'a>, ProtoReadError> {
            self.proto.read_frame_async(&mut self.stream).await
        }

        pub fn kind(&self) -> StreamKind {
            self.proto.kind()
        }

        pub fn upgrade(self) -> StreamUniRemoteWT {
            StreamUniRemoteWT {
                stream: self.stream,
                proto: self.proto.upgrade(),
            }
        }

        pub fn stream_mut(&mut self) -> &mut QuicRecvStream {
            &mut self.stream
        }
    }

    impl StreamUniRemoteWT {
        #[inline(always)]
        pub fn session_id(&self) -> SessionId {
            self.proto.session_id()
        }

        #[inline(always)]
        pub fn id(&self) -> StreamId {
            self.stream.id()
        }

        #[inline(always)]
        pub fn into_stream(self) -> QuicRecvStream {
            self.stream
        }
    }
}

pub mod unilocal {
    use super::*;

    pub type StreamUniLocalQuic =
        Stream<QuicSendStream, stream_proto::unilocal::StreamUniLocalQuic>;

    pub type StreamUniLocalH3 = Stream<QuicSendStream, stream_proto::unilocal::StreamUniLocalH3>;

    pub type StreamUniLocalWT = Stream<QuicSendStream, stream_proto::unilocal::StreamUniLocalWT>;

    impl StreamUniLocalQuic {
        pub async fn open_uni(quic_connection: &quinn::Connection) -> Option<Self> {
            let stream = quic_connection.open_uni().await.ok()?;
            Some(Self {
                stream: QuicSendStream::new(stream),
                proto: StreamProto::open_uni(),
            })
        }

        /// Makes dropping the stream, from now on, reset it (see
        /// [`QuicSendStream::set_reset_on_drop`]).
        pub fn reset_on_drop(mut self) -> Self {
            self.stream.set_reset_on_drop(true);
            self
        }

        pub async fn upgrade(
            mut self,
            stream_header: StreamHeader,
        ) -> Result<StreamUniLocalH3, ProtoWriteError> {
            let proto = self
                .proto
                .upgrade_async(stream_header, &mut self.stream)
                .await?;

            Ok(StreamUniLocalH3 {
                stream: self.stream,
                proto,
            })
        }
    }

    impl StreamUniLocalH3 {
        pub async fn write_frame(&mut self, frame: Frame<'_>) -> Result<(), ProtoWriteError> {
            self.proto.write_frame_async(frame, &mut self.stream).await
        }

        pub fn kind(&self) -> StreamKind {
            self.proto.kind()
        }

        pub async fn stopped(&mut self) -> StreamWriteError {
            self.stream.stopped().await
        }

        pub fn upgrade(self) -> StreamUniLocalWT {
            StreamUniLocalWT {
                stream: self.stream,
                proto: self.proto.upgrade(),
            }
        }
    }

    impl StreamUniLocalWT {
        pub fn into_stream(self) -> QuicSendStream {
            self.stream
        }
    }
}

pub mod session {
    use super::*;

    pub type StreamSession =
        Stream<(QuicSendStream, QuicRecvStream), stream_proto::session::StreamSession>;

    impl StreamSession {
        pub async fn read_frame<'a>(&mut self) -> Result<Frame<'a>, ProtoReadError> {
            self.proto.read_frame_async(&mut self.stream.1).await
        }

        pub async fn write_frame(&mut self, frame: Frame<'_>) -> Result<(), ProtoWriteError> {
            self.proto
                .write_frame_async(frame, &mut self.stream.0)
                .await
        }

        pub fn stop(&mut self, error_code: VarInt) -> Result<(), AlreadyStop> {
            self.stream.1.stop(error_code)
        }

        pub fn id(&self) -> StreamId {
            self.stream.0.id()
        }

        pub fn session_id(&self) -> SessionId {
            SessionId::try_from_session_stream(self.id()).expect("Session stream must be valid")
        }

        pub fn request(&self) -> &SessionRequest {
            self.proto.request()
        }

        pub async fn finish(&mut self) {
            let _ = self.stream.0.finish().await;
        }

        pub fn reset(&mut self, error_code: VarInt) {
            let _ = self.stream.0.reset(error_code);
        }

        /// Waits until the peer stops the sending half, and returns the code it stopped it
        /// with; or `None` once that half is closed, or the connection lost, without a stop.
        /// The future borrows nothing, so the receiving half can be read while it waits.
        pub fn stopped(&self) -> impl Future<Output = Option<VarInt>> + Send + 'static {
            let stopped = self.stream.0.stream.stopped();
            async move { stopped.await.ok().flatten().map(varint_q2w) }
        }

        /// The code the peer refused the stream with, if it has, without waiting: the one it
        /// reset the receiving half with, as a failed read found, or else the one it stopped
        /// the sending half with.
        pub fn refusal_code(&self) -> Option<VarInt> {
            self.stream
                .1
                .reset_code()
                .or_else(|| self.stream.0.stop_code())
        }
    }
}

impl From<quinn::WriteError> for StreamWriteError {
    fn from(error: quinn::WriteError) -> Self {
        match error {
            quinn::WriteError::Stopped(code) => {
                StreamWriteError::Stopped(StreamErrorCode::from_http3(varint_q2w(code)))
            }
            quinn::WriteError::ConnectionLost(_) => StreamWriteError::NotConnected,
            // quinn reports a lost connection ahead of this, so it always means that this side
            // finished or reset the stream.
            quinn::WriteError::ClosedStream => StreamWriteError::Closed,
            quinn::WriteError::ZeroRttRejected => StreamWriteError::QuicProto,
        }
    }
}

impl From<quinn::ReadError> for StreamReadError {
    fn from(error: quinn::ReadError) -> Self {
        match error {
            quinn::ReadError::Reset(code) => {
                StreamReadError::Reset(StreamErrorCode::from_http3(varint_q2w(code)))
            }
            quinn::ReadError::ConnectionLost(_) | quinn::ReadError::ClosedStream => {
                StreamReadError::NotConnected
            }
            quinn::ReadError::IllegalOrderedRead => StreamReadError::QuicProto,
            quinn::ReadError::ZeroRttRejected => StreamReadError::QuicProto,
        }
    }
}

/// The error a read through [`AsyncRead`](tokio::io::AsyncRead) fails with for `error`: of the
/// kind quinn gives it, carrying the [`StreamReadError`] that the stream's own reads give, so
/// that both report a reset's code decoded.
fn read_io_error(error: quinn::ReadError) -> std::io::Error {
    let kind = std::io::Error::from(error.clone()).kind();
    std::io::Error::new(kind, StreamReadError::from(error))
}

/// The error a write through [`AsyncWrite`](tokio::io::AsyncWrite) fails with for `error`, as
/// [`read_io_error`] gives a read's. A write to a stream that this side has finished or reset is
/// [`InvalidInput`](std::io::ErrorKind::InvalidInput), not quinn's `NotConnected`, which would
/// make it look like a lost connection.
fn write_io_error(error: quinn::WriteError) -> std::io::Error {
    let kind = match error {
        quinn::WriteError::ClosedStream => std::io::ErrorKind::InvalidInput,
        _ => std::io::Error::from(error.clone()).kind(),
    };
    std::io::Error::new(kind, StreamWriteError::from(error))
}

pub mod connect;
pub mod qpack;
pub mod settings;

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::biremote::StreamBiRemoteQuic;
    use crate::driver::utils::varint_w2q;
    use crate::stream::SendStream;
    use crate::stream::RESET_ON_DROP_CODE;
    use crate::test_utils::quic_connection_pair;
    use crate::SessionId;
    use crate::StreamId;
    use crate::VarInt;
    use std::time::Duration;
    use wtransport_proto::error::webtransport_code_to_http_code;
    use wtransport_proto::error::ErrorCode;
    use wtransport_proto::session::SessionRequest;

    /// Has the client of a new connection send a request on a bidirectional stream, lets the
    /// server accept it and do `handle` with it, and returns how the client then reads the
    /// reply: its bytes, or the code it was reset with.
    async fn reply_after(
        handle: impl FnOnce(StreamBiRemoteQuic),
    ) -> Result<Vec<u8>, quinn::VarInt> {
        let (server, client) = quic_connection_pair(quinn::TransportConfig::default()).await;

        tokio::time::timeout(Duration::from_secs(2), async {
            let (mut request, mut reply) = client.open_bi().await.unwrap();
            request.write_all(b"POST DEBIT 100.00").await.unwrap();
            request.finish().unwrap();

            handle(StreamBiRemoteQuic::accept_bi(&server).await.unwrap());

            match reply.read_to_end(usize::MAX).await {
                Ok(reply) => Ok(reply),
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => Err(code),
                Err(error) => panic!("the connection stays open: {error}"),
            }
        })
        .await
        .expect("the reply ends")
    }

    fn session_id() -> SessionId {
        SessionId::try_from_session_stream(StreamId::new(VarInt::from_u32(0))).unwrap()
    }

    #[tokio::test]
    async fn reply_half_the_driver_drops_is_reset_with_session_gone() {
        let session_gone = Err(varint_w2q(ErrorCode::SessionGone.to_code()));

        assert_eq!(reply_after(drop).await, session_gone);
        assert_eq!(
            reply_after(|stream| drop(stream.upgrade())).await,
            session_gone
        );

        let as_webtransport = |stream: StreamBiRemoteQuic| {
            drop(stream.upgrade().upgrade(session_id()));
        };
        assert_eq!(reply_after(as_webtransport).await, session_gone);
    }

    #[tokio::test]
    async fn reply_half_the_application_drops_is_reset_with_its_code() {
        let accepted = |stream: StreamBiRemoteQuic| {
            let (send, _recv) = stream.upgrade().upgrade(session_id()).into_stream();
            drop(SendStream::new(send));
        };

        assert_eq!(
            reply_after(accepted).await,
            Err(varint_w2q(webtransport_code_to_http_code(
                RESET_ON_DROP_CODE
            )))
        );
    }

    #[tokio::test]
    async fn connect_stream_dropped_ends_cleanly() {
        let session = |stream: StreamBiRemoteQuic| {
            let request = SessionRequest::new("https://localhost/").unwrap();
            drop(stream.upgrade().into_session(request));
        };

        assert_eq!(reply_after(session).await, Ok(Vec::new()));
    }
}
