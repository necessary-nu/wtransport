use crate::driver::streams::bilocal::StreamBiLocalQuic;
use crate::driver::streams::unilocal::StreamUniLocalQuic;
use crate::driver::streams::ProtoWriteError;
use crate::driver::streams::QuicRecvStream;
use crate::driver::streams::QuicSendStream;
use crate::error::ClosedStream;
use crate::error::StreamOpeningError;
use crate::error::StreamReadError;
use crate::error::StreamReadExactError;
use crate::error::StreamWriteError;
use crate::SessionId;
use crate::StreamId;
use std::future::Future;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use tokio::io::ReadBuf;
use wtransport_proto::error::webtransport_code_to_http_code;
use wtransport_proto::stream_header::StreamHeader;

/// The application error code a [`SendStream`] is reset with when it is dropped before it is
/// finished, and a [`RecvStream`] stopped with when it is dropped before a read has returned
/// its end or the peer's reset.
///
/// A receiver that reads [`StreamReadError::Reset`] carrying
/// [`StreamErrorCode::Application`](crate::error::StreamErrorCode::Application) of this code
/// knows that the peer let go of the stream before finishing it: the data read so far is
/// incomplete, however whole a message it looks, and is not to be acted on as one. A peer can
/// also [reset](SendStream::reset) a stream with this code on purpose, and a browser does for a
/// stream a script aborts without a code.
///
/// It goes on the wire as `0x52e4a40fa8db`, the HTTP/3 error code of WebTransport application
/// error code 0 (`WT_APPLICATION_ERROR_FIRST` in draft-ietf-webtrans-http3), which a browser or
/// another WebTransport implementation reads as code 0 too.
///
/// ```no_run
/// use wtransport::error::StreamErrorCode;
/// use wtransport::error::StreamReadError;
/// use wtransport::stream::RESET_ON_DROP_CODE;
/// use wtransport::RecvStream;
///
/// # async fn run(mut stream: RecvStream) -> anyhow::Result<()> {
/// let mut message = Vec::new();
/// let mut buffer = [0; 1024];
/// loop {
///     match stream.read(&mut buffer).await {
///         Ok(Some(read)) => message.extend_from_slice(&buffer[..read]),
///         Ok(None) => break,
///         Err(StreamReadError::Reset(StreamErrorCode::Application(RESET_ON_DROP_CODE))) => {
///             anyhow::bail!("the sender gave up after {} bytes", message.len());
///         }
///         Err(error) => return Err(error.into()),
///     }
/// }
/// // `message` is whole.
/// # Ok(())
/// # }
/// ```
pub const RESET_ON_DROP_CODE: u32 = 0;

/// A stream that can only be used to send data.
///
/// # Ending the stream
///
/// Call [`finish`](Self::finish) once the whole message has been written: the peer then reads
/// every byte and a clean end of the stream.
///
/// A `SendStream` dropped before that is [reset](Self::reset), discarding any data not yet
/// delivered, and the peer reads [`StreamReadError::Reset`] instead of a clean end. A writer that
/// is cancelled part way through a message (a timeout, an aborted task, an early return through
/// `?`) therefore cannot pass a truncated message off as a complete one, provided that its
/// stream is then dropped or reset, not written to again or finished (see
/// [Cancel safety](Self#cancel-safety)).
///
/// That reset carries application error code [`RESET_ON_DROP_CODE`], 0: a wtransport peer reads
/// [`StreamReadError::Reset`] carrying
/// [`StreamErrorCode::Application`](crate::error::StreamErrorCode::Application) of it, and a
/// browser or another WebTransport implementation a stream error with code 0.
///
/// Dropping does nothing more once a [`finish`](Self::finish) future has been polled, the stream
/// has been shut down through [`AsyncWrite::poll_shutdown`](tokio::io::AsyncWrite::poll_shutdown)
/// (as [`AsyncWriteExt::shutdown`](tokio::io::AsyncWriteExt::shutdown) does), it has been
/// [reset](Self::reset), or the underlying QUIC stream has been reached through
/// `quic_stream_mut`.
///
/// A [`BiStream`] ends its sending side the same way.
///
/// # Waiting on the peer
///
/// [`write`](Self::write), [`write_all`](Self::write_all) and [`finish`](Self::finish) wait on
/// the peer for as long as it withholds what they wait for, and so do writes through
/// [`AsyncWrite`](tokio::io::AsyncWrite). A write waits while the peer's flow-control credit,
/// or this side's send window of data the peer has not yet acknowledged, leaves no room: a peer
/// that does not read the stream grants no more credit once its receive window is full.
/// `finish` waits for the peer to acknowledge every byte. The connection's idle timeout does
/// not end the wait while the peer keeps the connection alive: any packet from the peer
/// restarts it, including its acknowledgement of a keep-alive that this side sends. Only that
/// credit or acknowledgement, the peer's [stop](RecvStream::stop) or the end of the connection
/// ends the wait.
///
/// A deadline, such as [`tokio::time::timeout`], bounds the wait. What dropping the stream then
/// does depends on how far the writer got:
///
/// - If the deadline came before `finish` was first polled, dropping the stream resets it with
///   [`RESET_ON_DROP_CODE`] and discards the data buffered here: the peer reads whatever part
///   of the message reached it, then [`StreamReadError::Reset`] and never a clean end.
/// - If it cut `finish` short, the stream is already finished and dropping it does nothing
///   more. The QUIC layer keeps the data it has buffered, and keeps sending it until the peer
///   acknowledges it or the connection ends, so the peer may yet read the whole message and a
///   clean end. [Reset](Self::reset) the stream to discard that data instead; a peer that has
///   already read the whole stream keeps it.
///
/// ```no_run
/// use std::time::Duration;
/// use wtransport::SendStream;
///
/// # async fn run(mut stream: SendStream, reply: &[u8]) -> anyhow::Result<()> {
/// let sent = tokio::time::timeout(Duration::from_secs(10), async {
///     stream.write_all(reply).await?;
///     stream.finish().await
/// })
/// .await;
///
/// match sent {
///     Ok(result) => result?,
///     Err(_elapsed) => {
///         // `finish` may have been reached, so dropping the stream would not stop the reply.
///         let _ = stream.reset(1);
///         anyhow::bail!("the peer took more than 10 s to take the reply");
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// # Cancel safety
///
/// [`write`](Self::write) is cancel safe: if its future is dropped before it completes, it has
/// written nothing. [`write_all`](Self::write_all) is not: a future dropped part way may have
/// written any prefix of the buffer, and nothing says how long a prefix. Writing the message
/// again would send that prefix twice, and finishing the stream would end it cleanly after a
/// truncated message. A stream whose `write_all` was cancelled should be [reset](Self::reset)
/// or dropped, which resets it, and not reused. The same holds through
/// [`AsyncWriteExt`](tokio::io::AsyncWriteExt): its `write` is cancel safe and its `write_all`
/// is not.
///
/// [`finish`](Self::finish) finishes the stream when its future is first polled, whether or not
/// the future is then dropped, and calling it again waits for the peer's acknowledgement anew.
///
/// # Writing through `AsyncWrite`
///
/// The [`AsyncWrite`](tokio::io::AsyncWrite) implementation, which [`BiStream`] shares, fails
/// with an [`std::io::Error`] of one of these kinds:
///
/// - [`InvalidInput`](std::io::ErrorKind::InvalidInput) once this side has finished, shut down
///   or [reset](Self::reset) the stream. Its [inner error](std::io::Error::get_ref) is
///   [`StreamWriteError::Closed`]: the write came too late, which says nothing of the peer or
///   the connection.
/// - [`ConnectionReset`](std::io::ErrorKind::ConnectionReset) once the peer has stopped the
///   stream. Its inner error is [`StreamWriteError::Stopped`], with the peer's code as
///   [`write`](Self::write) reports it.
/// - [`NotConnected`](std::io::ErrorKind::NotConnected) only if the connection is lost. Its
///   inner error is [`StreamWriteError::NotConnected`].
///
/// [`poll_shutdown`](tokio::io::AsyncWrite::poll_shutdown) finishes the stream without waiting
/// for the peer. It succeeds again on a stream that is already finished, and fails with
/// `InvalidInput` and [`StreamWriteError::Closed`] on one that has been reset. Its success
/// reports neither the peer's stop nor a lost connection: [`finish`](Self::finish) waits for
/// the peer to acknowledge the data, and reports both.
/// [`poll_flush`](tokio::io::AsyncWrite::poll_flush) has nothing to do, as a write hands its
/// data to the QUIC layer at once, and always succeeds.
#[derive(Debug)]
pub struct SendStream {
    stream: QuicSendStream,
    reset: bool,
}

impl SendStream {
    #[inline(always)]
    pub(crate) fn new(mut stream: QuicSendStream) -> Self {
        stream.set_reset_on_drop(true);
        Self {
            stream,
            reset: false,
        }
    }

    /// Writes bytes to the stream.
    ///
    /// On success, returns the number of bytes written.
    /// Congestion and flow control may cause this to be shorter than `buf.len()`,
    /// indicating that only a prefix of `buf` was written. While flow control leaves no room
    /// for any of it, this waits for as long as the peer withholds credit (see
    /// [Waiting on the peer](Self#waiting-on-the-peer)).
    ///
    /// Returns [`StreamWriteError::Closed`] once the stream has been [finished](Self::finish) or
    /// [reset](Self::reset), [`StreamWriteError::Stopped`] once the peer has stopped it, and
    /// [`StreamWriteError::NotConnected`] only if the connection is lost.
    ///
    /// This method is cancel safe (see [Cancel safety](Self#cancel-safety)).
    #[inline(always)]
    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, StreamWriteError> {
        self.stream.write(buf).await
    }

    /// Convenience method to write an entire buffer to the stream.
    ///
    /// Waits for as long as the peer withholds the credit for the whole buffer (see
    /// [Waiting on the peer](Self#waiting-on-the-peer)).
    ///
    /// Fails as [`write`](Self::write) does: with [`StreamWriteError::Closed`] once the stream has
    /// been finished or reset, [`StreamWriteError::Stopped`] once the peer has stopped it, and
    /// [`StreamWriteError::NotConnected`] only if the connection is lost.
    ///
    /// This method is not cancel safe: reset or drop a stream whose `write_all` was cancelled
    /// rather than reuse it (see [Cancel safety](Self#cancel-safety)).
    #[inline(always)]
    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), StreamWriteError> {
        self.stream.write_all(buf).await
    }

    /// Shuts down the send stream gracefully, then waits for the peer to acknowledge it.
    ///
    /// The stream is finished when the returned future is first polled: from then on the peer
    /// reads every byte written so far and then a clean end of the stream, no new data may be
    /// written, and dropping this `SendStream` no longer resets it. Dropping the future after
    /// that first poll does not undo the finish.
    ///
    /// A future that is never polled changes nothing: the stream stays open and is still reset
    /// when dropped (see [Ending the stream](Self#ending-the-stream)). This keeps
    /// `stream.finish()` harmless in a disabled branch of a `tokio::select!` loop, whose future
    /// the macro builds on every pass without polling it.
    ///
    /// The future completes once the peer has acknowledged all sent data, retransmitting data as
    /// needed, and waits for as long as the peer withholds that acknowledgement (see
    /// [Waiting on the peer](Self#waiting-on-the-peer)).
    /// [`AsyncWriteExt::shutdown`](tokio::io::AsyncWriteExt::shutdown) finishes the stream in the
    /// same way but does not wait for that acknowledgement.
    ///
    /// Returns [`StreamWriteError::Stopped`] if the peer stops the stream before acknowledging
    /// all of its data, and [`StreamWriteError::NotConnected`] if the connection is lost first.
    /// Returns [`StreamWriteError::Closed`] at once if the stream has been [reset](Self::reset):
    /// the peer reads that reset, never a clean end, unless the stream was finished before it
    /// was reset and the peer read all of it before the reset arrived.
    pub async fn finish(&mut self) -> Result<(), StreamWriteError> {
        if self.reset {
            return Err(StreamWriteError::Closed);
        }
        self.stream.queue_finish();
        self.stream.set_reset_on_drop(false);
        self.stream.finished().await
    }

    /// Returns the [`StreamId`] associated.
    #[inline(always)]
    pub fn id(&self) -> StreamId {
        self.stream.id()
    }

    /// Sets the priority of the send stream.
    ///
    /// Every send stream has an initial priority of 0. Locally buffered data from streams with
    /// higher priority will be transmitted before data from streams with lower priority. Changing
    /// the priority of a stream with pending data may only take effect after that data has been
    /// transmitted. Using many different priority levels per connection may have a negative
    /// impact on performance.
    ///
    /// Returns [`ClosedStream`], and changes nothing, once the QUIC layer has released the
    /// stream, which happens when [`priority`](Self::priority) says.
    #[inline(always)]
    pub fn set_priority(&self, priority: i32) -> Result<(), ClosedStream> {
        self.stream.set_priority(priority)
    }

    /// Gets the priority of the send stream.
    ///
    /// Returns [`ClosedStream`] once the QUIC layer has released the stream. When that happens
    /// is up to the peer: a [finished](Self::finish) stream is released when the peer has
    /// acknowledged all of its data, and a [reset](Self::reset) stream when the peer has
    /// acknowledged the reset.
    #[inline(always)]
    pub fn priority(&self) -> Result<i32, ClosedStream> {
        self.stream.priority()
    }

    /// Closes the send stream immediately.
    ///
    /// No new data can be written after calling this method. Locally buffered data is dropped, and
    /// previously transmitted data will no longer be retransmitted if lost. If an attempt has
    /// already been made to finish the stream, the peer may still receive all written data.
    ///
    /// `error_code` is a WebTransport application error code. It goes on the wire as the HTTP/3
    /// error code that draft-ietf-webtrans-http3 maps it to, so a wtransport peer reads
    /// [`StreamReadError::Reset`] carrying
    /// [`StreamErrorCode::Application`](crate::error::StreamErrorCode::Application) of
    /// `error_code`, and a browser reads `error_code` too. Dropping an unfinished stream resets
    /// it too, with [`RESET_ON_DROP_CODE`] (see [Ending the stream](Self#ending-the-stream));
    /// after this method has been called dropping does nothing more.
    ///
    /// Once the stream has been reset, [`finish`](Self::finish) and [`stopped`](Self::stopped)
    /// return [`StreamWriteError::Closed`] at once, and shutting it down through
    /// [`AsyncWrite`](Self#writing-through-asyncwrite) fails with that error. They do not know
    /// about a reset made directly on the QUIC stream reached through `quic_stream_mut`.
    ///
    /// If called more than once, subsequent calls will result in [`ClosedStream`] error.
    pub fn reset(&mut self, error_code: u32) -> Result<(), ClosedStream> {
        self.stream.set_reset_on_drop(false);
        self.stream
            .reset(webtransport_code_to_http_code(error_code))?;
        self.reset = true;
        Ok(())
    }

    /// Passively waits for the send stream to be stopped for any reason.
    ///
    /// Returns [`StreamWriteError::Stopped`] with the peer's error code once the peer stops the
    /// stream (see [`StreamErrorCode`](crate::error::StreamErrorCode)), and
    /// [`StreamWriteError::NotConnected`] if the connection is lost.
    ///
    /// Once the stream has been [finished](Self::finish), returns [`StreamWriteError::Closed`]
    /// when the peer has acknowledged all of its data. Once it has been [reset](Self::reset),
    /// returns [`StreamWriteError::Closed`] at once.
    pub async fn stopped(&mut self) -> StreamWriteError {
        if self.reset {
            return StreamWriteError::Closed;
        }
        self.stream.stopped().await
    }

    /// Returns a reference to the underlying QUIC stream.
    ///
    /// Error codes there are the numbers on the wire, not mapped: a peer's
    /// [`stop`](RecvStream::stop) with application error code `n` arrives there as the HTTP/3
    /// error code that
    /// [`webtransport_code_to_http_code`](crate::proto::error::webtransport_code_to_http_code)
    /// gives for `n`.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream(&self) -> &quinn::SendStream {
        self.stream.quic_stream()
    }

    /// Returns a mutable reference to the underlying QUIC stream.
    ///
    /// Calling this hands the end of the stream over to the caller: from then on dropping this
    /// `SendStream` no longer resets the stream, and it ends as a dropped [`quinn::SendStream`]
    /// does, which is with a clean finish unless it was reset. Finish or reset it through the
    /// returned reference if a cancelled writer must not look like a complete one.
    ///
    /// Error codes there are the numbers on the wire, not mapped: reset the stream with the
    /// code [`webtransport_code_to_http_code`](crate::proto::error::webtransport_code_to_http_code)
    /// gives for an application error code, for the peer to read that application code, and
    /// read the peer's stop code with
    /// [`http_code_to_webtransport_code`](crate::proto::error::http_code_to_webtransport_code).
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream_mut(&mut self) -> &mut quinn::SendStream {
        self.stream.set_reset_on_drop(false);
        self.stream.quic_stream_mut()
    }
}

/// A stream that can only be used to receive data.
///
/// # Errors are final
///
/// Once a read through [`read`](Self::read), [`read_exact`](Self::read_exact) or
/// [`AsyncRead`](tokio::io::AsyncRead) has failed with a [`StreamReadError`] (which `read_exact`
/// wraps in [`StreamReadExactError::Read`]), every later read through any of them fails with the
/// same error. A stream the peer [reset](SendStream::reset) part way through a message therefore
/// never reads as cleanly finished, however often a reader retries. Reads made directly on the
/// QUIC stream reached through `quic_stream_mut` are not covered: quinn reports a reset to one
/// read and a clean end of the stream to the reads after it.
///
/// # Cancel safety
///
/// [`read`](Self::read) is cancel safe: if its future is dropped before it completes, it has
/// taken nothing from the stream, so a deadline such as [`tokio::time::timeout`] on a read
/// loses no data. [`read_exact`](Self::read_exact) is not: a future dropped part way may have
/// taken bytes from the stream into the buffer, and nothing says how many. The next read starts
/// after them, part way through whatever they belonged to. A stream whose `read_exact` was
/// cancelled should be [stopped](Self::stop) or dropped, which stops it, and not reused. The
/// same holds through [`AsyncReadExt`](tokio::io::AsyncReadExt): its `read` is cancel safe and
/// its `read_exact` is not.
///
/// # Reading through `AsyncRead`
///
/// The [`AsyncRead`](tokio::io::AsyncRead) implementation, which [`BiStream`] shares, fails with
/// an [`std::io::Error`] whose [inner error](std::io::Error::get_ref) is the
/// [`StreamReadError`] that [`read`](Self::read) reports:
///
/// - [`ConnectionReset`](std::io::ErrorKind::ConnectionReset) once the peer has reset the
///   stream, with [`StreamReadError::Reset`] and the peer's code.
/// - [`NotConnected`](std::io::ErrorKind::NotConnected) if the connection is lost, with
///   [`StreamReadError::NotConnected`].
///
/// # Dropping
///
/// A `RecvStream` dropped before a read has returned the end of the stream, or the peer's
/// reset, [stops](Self::stop) it with application error code [`RESET_ON_DROP_CODE`], 0, even
/// if every byte has arrived. The peer's writes then fail with [`StreamWriteError::Stopped`]
/// carrying [`StreamErrorCode::Application`](crate::error::StreamErrorCode::Application) of that
/// code, and so may its [`finish`](SendStream::finish), if the stop reaches it before the
/// acknowledgement of its last bytes. Read a message to its end before dropping its stream, for
/// the sender to see it delivered.
#[derive(Debug)]
pub struct RecvStream(QuicRecvStream);

impl RecvStream {
    #[inline(always)]
    pub(crate) fn new(mut stream: QuicRecvStream) -> Self {
        stream.set_stop_on_drop(true);
        Self(stream)
    }

    /// Read data contiguously from the stream.
    ///
    /// On success, returns the number of bytes read into `buf`, or `None` once the peer has
    /// finished the stream and every byte has been read. A failed read is final (see
    /// [Errors are final](Self#errors-are-final)).
    ///
    /// This method is cancel safe (see [Cancel safety](Self#cancel-safety)).
    #[inline(always)]
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, StreamReadError> {
        self.0.read(buf).await
    }

    /// Reads an exact number of bytes contiguously from the stream.
    ///
    /// If the stream terminates before the entire length has been read, it
    /// returns [`StreamReadExactError::FinishedEarly`]. A failed read is final (see
    /// [Errors are final](Self#errors-are-final)).
    ///
    /// This method is not cancel safe: stop or drop a stream whose `read_exact` was cancelled
    /// rather than reuse it (see [Cancel safety](Self#cancel-safety)).
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), StreamReadExactError> {
        self.0.read_exact(buf).await
    }

    /// Stops accepting data on the stream.
    ///
    /// Discards unread data and notifies the peer to stop transmitting.
    ///
    /// `error_code` is a WebTransport application error code. It goes on the wire as the HTTP/3
    /// error code that draft-ietf-webtrans-http3 maps it to, so a wtransport peer's writes fail
    /// with [`StreamWriteError::Stopped`] carrying
    /// [`StreamErrorCode::Application`](crate::error::StreamErrorCode::Application) of
    /// `error_code`, and a browser reads `error_code` too.
    pub fn stop(mut self, error_code: u32) {
        let _ = self.0.stop(webtransport_code_to_http_code(error_code));
    }

    /// Returns the [`StreamId`] associated.
    #[inline(always)]
    pub fn id(&self) -> StreamId {
        self.0.id()
    }

    /// Returns a reference to the underlying QUIC stream.
    ///
    /// Error codes there are the numbers on the wire, not mapped: a peer's
    /// [`reset`](SendStream::reset) with application error code `n` arrives there as the
    /// HTTP/3 error code that
    /// [`webtransport_code_to_http_code`](crate::proto::error::webtransport_code_to_http_code)
    /// gives for `n`.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream(&self) -> &quinn::RecvStream {
        self.0.quic_stream()
    }

    /// Returns a mutable reference to the underlying QUIC stream.
    ///
    /// Error codes there are the numbers on the wire, not mapped: stop the stream with the code
    /// [`webtransport_code_to_http_code`](crate::proto::error::webtransport_code_to_http_code)
    /// gives for an application error code, for the peer to read that application code, and
    /// read the peer's reset code with
    /// [`http_code_to_webtransport_code`](crate::proto::error::http_code_to_webtransport_code).
    /// Dropping this `RecvStream` stops the stream with [`RESET_ON_DROP_CODE`] unless it has been
    /// stopped, or its end or reset read, here or through the returned reference (see
    /// [Dropping](Self#dropping)).
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_stream_mut(&mut self) -> &mut quinn::RecvStream {
        self.0.quic_stream_mut()
    }
}

/// A bidirectional stream composed of [`SendStream`] and [`RecvStream`].
///
/// `BiStream` is a utility particularly useful in situations where a generic
/// function or method expects a single object that must implement both
/// [`AsyncRead`](tokio::io::AsyncRead) and [`AsyncWrite`](tokio::io::AsyncWrite).
///
/// Its sending side ends as a [`SendStream`] does: unless that side has been shut down through
/// [`AsyncWrite`](tokio::io::AsyncWrite) or [finished](SendStream::finish), dropping the
/// `BiStream` resets it (see [Ending the stream](SendStream#ending-the-stream)), and stops its
/// receiving side as dropping a [`RecvStream`] does (see [Dropping](RecvStream#dropping)).
/// Writing to it fails as writing to a `SendStream` does (see
/// [Writing through `AsyncWrite`](SendStream#writing-through-asyncwrite)), reading from it as
/// reading from a `RecvStream` does (see
/// [Reading through `AsyncRead`](RecvStream#reading-through-asyncread)), and its reads and
/// writes are as cancel safe as its halves' are (see
/// [`SendStream`'s cancel safety](SendStream#cancel-safety) and
/// [`RecvStream`'s](RecvStream#cancel-safety)).
///
/// # Examples
///
/// ```
/// use tokio::io::AsyncRead;
/// use tokio::io::AsyncWrite;
/// use wtransport::stream::BiStream;
///
/// async fn do_operation<T>(io: T)
/// where
///     T: AsyncRead + AsyncWrite,
/// {
///     // ...
/// }
///
/// # use wtransport::Connection;
/// # async fn run(connection: Connection) {
/// let bi_stream = BiStream::join(connection.accept_bi().await.unwrap());
/// do_operation(bi_stream).await;
/// # }
/// ```
#[derive(Debug)]
pub struct BiStream((SendStream, RecvStream));

impl BiStream {
    /// Joins a sending stream and a receiving stream into a single `BiStream` object.
    pub fn join(s: (SendStream, RecvStream)) -> Self {
        Self(s)
    }

    /// Splits the bidirectional stream into its sending and receiving stream handles.
    pub fn split(self) -> (SendStream, RecvStream) {
        self.0
    }

    /// Returns a reference to the inner [`SendStream`].
    pub fn send(&self) -> &SendStream {
        &self.0 .0
    }

    /// Returns a mutable reference to the inner [`SendStream`].
    pub fn send_mut(&mut self) -> &mut SendStream {
        &mut self.0 .0
    }

    /// Returns a reference to the inner [`RecvStream`].
    pub fn recv(&self) -> &RecvStream {
        &self.0 .1
    }

    /// Returns a mutable reference to the inner [`RecvStream`].
    pub fn recv_mut(&mut self) -> &mut RecvStream {
        &mut self.0 .1
    }
}

impl From<(SendStream, RecvStream)> for BiStream {
    fn from(value: (SendStream, RecvStream)) -> Self {
        Self::join(value)
    }
}

impl From<BiStream> for (SendStream, RecvStream) {
    fn from(value: BiStream) -> Self {
        value.split()
    }
}

impl tokio::io::AsyncWrite for SendStream {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, buf)
    }

    #[inline(always)]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.reset {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                StreamWriteError::Closed,
            )));
        }
        this.stream.set_reset_on_drop(false);
        // quinn refuses to finish only a stream that this side has already finished or reset,
        // and this handle has not reset it.
        this.stream.queue_finish();
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for RecvStream {
    #[inline(always)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}

impl tokio::io::AsyncWrite for BiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0 .0), cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0 .0), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0 .0), cx)
    }
}

impl tokio::io::AsyncRead for BiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0 .1), cx, buf)
    }
}

type DynFutureUniStream = dyn Future<Output = Result<SendStream, StreamOpeningError>> + Send + Sync;

/// [`Future`] for an in-progress opening unidirectional stream.
///
/// The QUIC stream is already open when this future is created. Dropping the future before it
/// completes resets that stream with [`RESET_ON_DROP_CODE`], as dropping an unfinished
/// [`SendStream`] does, so the peer never reads a cleanly ended stream that the application did
/// not finish.
///
/// See [`Connection::open_uni`](crate::Connection::open_uni).
pub struct OpeningUniStream(Pin<Box<DynFutureUniStream>>);

impl OpeningUniStream {
    pub(crate) fn new(session_id: SessionId, quic_stream: StreamUniLocalQuic) -> Self {
        let quic_stream = quic_stream.reset_on_drop();
        Self(Box::pin(async move {
            match quic_stream
                .upgrade(StreamHeader::new_webtransport(session_id))
                .await
            {
                Ok(stream) => Ok(SendStream::new(stream.upgrade().into_stream())),
                Err(ProtoWriteError::NotConnected) => Err(StreamOpeningError::NotConnected),
                Err(ProtoWriteError::Stopped) => Err(StreamOpeningError::Refused),
            }
        }))
    }
}

impl Future for OpeningUniStream {
    type Output = Result<SendStream, StreamOpeningError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Future::poll(self.0.as_mut(), cx)
    }
}

type DynFutureBiStream =
    dyn Future<Output = Result<(SendStream, RecvStream), StreamOpeningError>> + Send + Sync;

/// [`Future`] for an in-progress opening bidirectional stream.
///
/// The QUIC stream is already open when this future is created. Dropping the future before it
/// completes resets the sending side of that stream with [`RESET_ON_DROP_CODE`], as dropping an
/// unfinished [`SendStream`] does, and stops its receiving side with that code, as dropping a
/// [`RecvStream`] does.
///
/// See [`Connection::open_bi`](crate::Connection::open_bi).
pub struct OpeningBiStream(Pin<Box<DynFutureBiStream>>);

impl OpeningBiStream {
    pub(crate) fn new(session_id: SessionId, quic_stream: StreamBiLocalQuic) -> Self {
        let quic_stream = quic_stream.reset_on_drop();
        Self(Box::pin(async move {
            match quic_stream.upgrade().upgrade(session_id).await {
                Ok(stream) => {
                    let stream = stream.into_stream();
                    Ok((SendStream::new(stream.0), RecvStream::new(stream.1)))
                }
                Err(ProtoWriteError::NotConnected) => Err(StreamOpeningError::NotConnected),
                Err(ProtoWriteError::Stopped) => Err(StreamOpeningError::Refused),
            }
        }))
    }
}

impl Future for OpeningBiStream {
    type Output = Result<(SendStream, RecvStream), StreamOpeningError>;

    #[inline(always)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Future::poll(self.0.as_mut(), cx)
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::endpoint::endpoint_side::Server;
    use crate::error::StreamErrorCode;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::quic_connection_pair;
    use crate::test_utils::send_session_request;
    use crate::test_utils::session_pair;
    use crate::tls::Identity;
    use crate::Connection;
    use crate::Endpoint;
    use crate::VarInt;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use wtransport_proto::frame::Frame;

    const MESSAGE: &[u8] = b"DEBIT 100.00;CREDIT 100.00;";

    /// The first half of [`MESSAGE`]: on its own it leaves the books unbalanced.
    const TRUNCATED: &[u8] = b"DEBIT 100.00;";

    async fn within<F: Future>(future: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(2), future)
            .await
            .expect("completes in time")
    }

    /// Polls `future` exactly once, then drops it.
    async fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    async fn open_uni(connection: &Connection) -> SendStream {
        within(connection.open_uni()).await.unwrap().await.unwrap()
    }

    async fn open_bi(connection: &Connection) -> BiStream {
        BiStream::join(within(connection.open_bi()).await.unwrap().await.unwrap())
    }

    /// Reads `stream` until it ends, returning the bytes read and how the stream ended.
    async fn read_to_end(stream: &mut RecvStream) -> (Vec<u8>, Result<(), StreamReadError>) {
        within(async {
            let mut received = Vec::new();
            let mut buffer = [0; 64];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(Some(read)) => received.extend_from_slice(&buffer[..read]),
                    Ok(None) => return (received, Ok(())),
                    Err(error) => return (received, Err(error)),
                }
            }
        })
        .await
    }

    fn reset_on_drop() -> StreamReadError {
        StreamReadError::Reset(StreamErrorCode::Application(RESET_ON_DROP_CODE))
    }

    /// `WT_APPLICATION_ERROR_FIRST`, the HTTP/3 error code of application error code 0.
    const FIRST: u64 = 0x52e4_a40f_a8db;

    /// Application error codes at the edges of the mapping, each with the HTTP/3 error code
    /// draft-ietf-webtrans-http3 maps it to.
    const MAPPED: [(u32, u64); 5] = [
        (0, FIRST),
        (7, FIRST + 7),
        (0x1d, FIRST + 0x1d),
        // FIRST + 0x1e is reserved.
        (0x1e, FIRST + 0x1f),
        (u32::MAX, 0x52e5_ac98_3162),
    ];

    /// HTTP/3 error codes that carry no application error code: below the range, reserved
    /// codepoints in it, `H3_REQUEST_CANCELLED`, `WEBTRANSPORT_SESSION_GONE`, and past it.
    const UNMAPPED: [u64; 7] = [
        0,
        5,
        FIRST + 0x1e,
        0x52e5_ac98_3152,
        0x10c,
        0x170d_7b68,
        0x52e5_ac98_3163,
    ];

    fn quinn_code(code: u64) -> quinn::VarInt {
        quinn::VarInt::from_u64(code).unwrap()
    }

    #[tokio::test]
    async fn send_stream_dropped_part_way_through_a_message_is_reset() {
        let (server, client) = session_pair(None, None).await;

        let sender = tokio::spawn({
            let client = client.clone();
            async move {
                let mut stream = open_uni(&client).await;
                stream.write_all(TRUNCATED).await.unwrap();
                std::future::pending::<()>().await;
                stream.write_all(&MESSAGE[TRUNCATED.len()..]).await.unwrap();
                stream.finish().await.unwrap();
            }
        });

        let mut stream = within(server.accept_uni()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(stream.read_exact(&mut received)).await.unwrap();
        assert_eq!(received, TRUNCATED);

        sender.abort();
        assert!(sender.await.unwrap_err().is_cancelled());

        assert_eq!(
            read_to_end(&mut stream).await,
            (Vec::new(), Err(reset_on_drop()))
        );
    }

    #[tokio::test]
    async fn send_stream_dropped_unfinished_is_reset_with_webtransport_error_code_0() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(TRUNCATED).await.unwrap();

        let mut received_stream = within(server.accept_uni()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(received_stream.read_exact(&mut received))
            .await
            .unwrap();
        drop(stream);

        assert_eq!(
            read_to_end(&mut received_stream).await,
            (
                Vec::new(),
                Err(StreamReadError::Reset(StreamErrorCode::Application(0)))
            )
        );
    }

    #[tokio::test]
    async fn finished_send_stream_ends_cleanly() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(MESSAGE).await.unwrap();
        within(stream.finish()).await.unwrap();
        drop(stream);

        let mut stream = within(server.accept_uni()).await.unwrap();
        assert_eq!(read_to_end(&mut stream).await, (MESSAGE.to_vec(), Ok(())));
    }

    #[tokio::test]
    async fn send_stream_is_finished_when_finish_is_first_polled() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(MESSAGE).await.unwrap();
        let _ = poll_once(stream.finish()).await;

        let mut received = within(server.accept_uni()).await.unwrap();
        assert_eq!(read_to_end(&mut received).await, (MESSAGE.to_vec(), Ok(())));
        drop(stream);
    }

    #[tokio::test]
    async fn finish_future_never_polled_changes_nothing() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(TRUNCATED).await.unwrap();

        let mut received_stream = within(server.accept_uni()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(received_stream.read_exact(&mut received))
            .await
            .unwrap();

        drop(stream.finish());
        drop(stream);

        assert_eq!(
            read_to_end(&mut received_stream).await,
            (Vec::new(), Err(reset_on_drop()))
        );
    }

    #[tokio::test]
    async fn finish_in_a_disabled_select_branch_does_not_end_the_stream() {
        let (server, client) = session_pair(None, None).await;

        let (chunks, mut queue) = tokio::sync::mpsc::channel(2);
        chunks.send(&MESSAGE[..5]).await.unwrap();
        chunks.send(&MESSAGE[5..]).await.unwrap();
        drop(chunks);

        let mut stream = open_uni(&client).await;
        let mut done = false;
        let sent = within(async {
            loop {
                tokio::select! {
                    chunk = queue.recv(), if !done => match chunk {
                        Some(chunk) => stream.write_all(chunk).await?,
                        None => done = true,
                    },
                    result = stream.finish(), if done => return result,
                }
            }
        })
        .await;
        assert_eq!(sent, Ok(()));
        drop(stream);

        let mut stream = within(server.accept_uni()).await.unwrap();
        assert_eq!(read_to_end(&mut stream).await, (MESSAGE.to_vec(), Ok(())));
    }

    #[tokio::test]
    async fn finish_and_stopped_after_reset_report_closed_at_once() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(TRUNCATED).await.unwrap();

        let mut received_stream = within(server.accept_uni()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(received_stream.read_exact(&mut received))
            .await
            .unwrap();

        stream.reset(7).unwrap();
        assert_eq!(
            poll_once(stream.finish()).await,
            Poll::Ready(Err(StreamWriteError::Closed))
        );
        assert_eq!(
            poll_once(stream.stopped()).await,
            Poll::Ready(StreamWriteError::Closed)
        );
        assert_eq!(
            read_to_end(&mut received_stream).await,
            (
                Vec::new(),
                Err(StreamReadError::Reset(StreamErrorCode::Application(7)))
            )
        );

        within(async {
            while stream.priority().is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert_eq!(
            poll_once(stream.finish()).await,
            Poll::Ready(Err(StreamWriteError::Closed))
        );
        assert_eq!(
            poll_once(stream.stopped()).await,
            Poll::Ready(StreamWriteError::Closed)
        );
    }

    #[tokio::test]
    async fn write_after_finish_or_reset_reports_closed() {
        let (_server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(MESSAGE).await.unwrap();
        let _ = poll_once(stream.finish()).await;
        assert_eq!(
            within(stream.write(b";")).await,
            Err(StreamWriteError::Closed)
        );
        assert_eq!(
            within(stream.write_all(b";")).await,
            Err(StreamWriteError::Closed)
        );
        within(stream.finish()).await.unwrap();
        assert_eq!(
            within(stream.write_all(b";")).await,
            Err(StreamWriteError::Closed)
        );

        let mut stream = open_uni(&client).await;
        stream.write_all(TRUNCATED).await.unwrap();
        stream.reset(1).unwrap();
        assert_eq!(
            within(stream.write(b";")).await,
            Err(StreamWriteError::Closed)
        );
        assert_eq!(
            within(stream.write_all(b";")).await,
            Err(StreamWriteError::Closed)
        );

        assert!(poll_once(client.closed()).await.is_pending());
    }

    #[tokio::test]
    async fn write_to_a_peer_that_does_not_read_outlasts_the_idle_timeout() {
        let idle_timeout = Duration::from_millis(500);
        let transport = |keep_alive_interval| {
            let mut transport = quinn::TransportConfig::default();
            transport.max_idle_timeout(Some(idle_timeout.try_into().unwrap()));
            transport.keep_alive_interval(keep_alive_interval);
            transport.stream_receive_window(quinn::VarInt::from_u32(1000));
            transport
        };
        // Only the writer sends keep-alives: the peer's QUIC layer acknowledges them unprompted.
        let (server, client) = session_pair(
            Some(transport(Some(Duration::from_millis(50)))),
            Some(transport(None)),
        )
        .await;

        let (_request, mut reply_unread) = open_bi(&client).await.split();
        let (mut reply, _) = within(server.accept_bi()).await.unwrap();
        let message = [b'7'; 4000];
        let written = tokio::time::timeout(idle_timeout * 2, reply.write_all(&message)).await;
        assert!(written.is_err(), "{written:?}");
        assert!(poll_once(server.closed()).await.is_pending());
        assert!(poll_once(client.closed()).await.is_pending());

        drop(reply);
        let (received, end) = read_to_end(&mut reply_unread).await;
        assert!(received.len() < message.len(), "{}", received.len());
        assert!(message.starts_with(&received));
        assert_eq!(end, Err(reset_on_drop()));
    }

    #[tokio::test]
    async fn reply_the_peer_stops_fails_only_its_stream() {
        let (server, client) = session_pair(None, None).await;
        let stopped = StreamWriteError::Stopped(StreamErrorCode::Application(9));

        let (_request, client_recv) = open_bi(&client).await.split();
        let (mut reply, _) = within(server.accept_bi()).await.unwrap();
        client_recv.stop(9);

        assert_eq!(within(reply.stopped()).await, stopped);
        assert_eq!(within(reply.write_all(MESSAGE)).await, Err(stopped.clone()));
        assert_eq!(within(reply.finish()).await, Err(stopped));

        let (mut request, _) = open_bi(&client).await.split();
        request.write_all(MESSAGE).await.unwrap();
        within(request.finish()).await.unwrap();
        let (_, mut received) = within(server.accept_bi()).await.unwrap();
        assert_eq!(read_to_end(&mut received).await, (MESSAGE.to_vec(), Ok(())));
        assert!(poll_once(server.closed()).await.is_pending());
        assert!(poll_once(client.closed()).await.is_pending());
    }

    /// Opens a stream from `client` to `server`, writes [`TRUNCATED`] to it and resets it with
    /// `code` once the server has read those bytes, returning both ends.
    async fn reset_after_truncated(
        server: &Connection,
        client: &Connection,
        code: u32,
    ) -> (SendStream, RecvStream) {
        let mut sender = open_uni(client).await;
        sender.write_all(TRUNCATED).await.unwrap();

        let mut receiver = within(server.accept_uni()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(receiver.read_exact(&mut received)).await.unwrap();

        sender.reset(code).unwrap();
        (sender, receiver)
    }

    /// Asserts that `error` is the one a read through [`AsyncRead`](tokio::io::AsyncRead)
    /// reports for `expected`, which a read through [`RecvStream::read`] reports: of `kind`, with
    /// `expected` as its inner error.
    #[track_caller]
    fn assert_read_io_error(
        error: &std::io::Error,
        kind: std::io::ErrorKind,
        expected: &StreamReadError,
    ) {
        assert_eq!(error.kind(), kind, "{error:?}");
        assert_eq!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<StreamReadError>()),
            Some(expected),
            "{error:?}"
        );
    }

    /// Asserts that `error` is the one a write through [`AsyncWrite`](tokio::io::AsyncWrite)
    /// reports for `expected`, which a write through [`SendStream::write`] reports: of `kind`,
    /// with `expected` as its inner error.
    #[track_caller]
    fn assert_write_io_error(
        error: &std::io::Error,
        kind: std::io::ErrorKind,
        expected: &StreamWriteError,
    ) {
        assert_eq!(error.kind(), kind, "{error:?}");
        assert_eq!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<StreamWriteError>()),
            Some(expected),
            "{error:?}"
        );
    }

    /// Asserts, twice over, that every way of reading `stream` reports a reset with `code`.
    async fn assert_reads_report_reset(stream: &mut RecvStream, code: StreamErrorCode) {
        let reset = StreamReadError::Reset(code);
        let mut buffer = [0; 8];
        for _ in 0..2 {
            assert_eq!(within(stream.read(&mut buffer)).await, Err(reset.clone()));

            match within(stream.read_exact(&mut buffer)).await {
                Err(StreamReadExactError::Read(error)) => assert_eq!(error, reset),
                other => panic!("read_exact after a reset: {other:?}"),
            }

            let error = within(AsyncReadExt::read(stream, &mut buffer))
                .await
                .unwrap_err();
            assert_read_io_error(&error, std::io::ErrorKind::ConnectionReset, &reset);

            let error = within(AsyncReadExt::read_to_end(stream, &mut Vec::new()))
                .await
                .unwrap_err();
            assert_read_io_error(&error, std::io::ErrorKind::ConnectionReset, &reset);
        }
    }

    #[tokio::test]
    async fn read_after_a_reset_reports_the_reset_again() {
        let (server, client) = session_pair(None, None).await;
        let code = StreamErrorCode::Application(9);
        let reset = StreamReadError::Reset(code);
        let mut buffer = [0; 8];

        let (_sender, mut receiver) = reset_after_truncated(&server, &client, 9).await;
        assert_eq!(within(receiver.read(&mut buffer)).await, Err(reset.clone()));
        assert_reads_report_reset(&mut receiver, code).await;

        let (_sender, mut receiver) = reset_after_truncated(&server, &client, 9).await;
        match within(receiver.read_exact(&mut buffer)).await {
            Err(StreamReadExactError::Read(error)) => assert_eq!(error, reset),
            other => panic!("read_exact of a reset stream: {other:?}"),
        }
        assert_reads_report_reset(&mut receiver, code).await;

        let (_sender, mut receiver) = reset_after_truncated(&server, &client, 9).await;
        let error = within(AsyncReadExt::read(&mut receiver, &mut buffer))
            .await
            .unwrap_err();
        assert_read_io_error(&error, std::io::ErrorKind::ConnectionReset, &reset);
        assert_reads_report_reset(&mut receiver, code).await;
    }

    #[tokio::test]
    async fn send_stream_shut_down_through_async_write_ends_cleanly() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        AsyncWriteExt::write_all(&mut stream, MESSAGE)
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        let mut stream = within(server.accept_uni()).await.unwrap();
        assert_eq!(read_to_end(&mut stream).await, (MESSAGE.to_vec(), Ok(())));
    }

    /// Asserts that `error` is the one a write through [`AsyncWrite`](tokio::io::AsyncWrite)
    /// reports on a stream this side has finished or reset.
    #[track_caller]
    fn assert_closed(error: std::io::Error) {
        assert_write_io_error(
            &error,
            std::io::ErrorKind::InvalidInput,
            &StreamWriteError::Closed,
        );
    }

    /// Asserts that every way of writing to `stream` through
    /// [`AsyncWrite`](tokio::io::AsyncWrite) reports a stream this side has closed.
    async fn assert_async_writes_report_closed<W>(stream: &mut W)
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        assert_closed(within(stream.write(b";")).await.unwrap_err());
        assert_closed(within(stream.write_all(b";")).await.unwrap_err());
        assert_closed(
            within(stream.write_vectored(&[std::io::IoSlice::new(b";")]))
                .await
                .unwrap_err(),
        );
    }

    #[tokio::test]
    async fn async_write_after_finish_or_reset_reports_closed() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.write_all(MESSAGE).await.unwrap();
        let _ = poll_once(stream.finish()).await;
        assert_async_writes_report_closed(&mut stream).await;
        within(stream.shutdown()).await.unwrap();
        within(stream.finish()).await.unwrap();
        assert_async_writes_report_closed(&mut stream).await;
        within(stream.shutdown()).await.unwrap();

        let mut stream = open_bi(&client).await;
        AsyncWriteExt::write_all(&mut stream, MESSAGE)
            .await
            .unwrap();
        within(stream.shutdown()).await.unwrap();
        assert_async_writes_report_closed(&mut stream).await;
        assert_async_writes_report_closed(stream.send_mut()).await;
        within(stream.shutdown()).await.unwrap();

        let mut stream = open_uni(&client).await;
        stream.write_all(TRUNCATED).await.unwrap();
        stream.reset(1).unwrap();
        assert_async_writes_report_closed(&mut stream).await;
        assert_closed(within(stream.shutdown()).await.unwrap_err());
        assert_closed(within(stream.shutdown()).await.unwrap_err());

        let mut stream = open_bi(&client).await;
        AsyncWriteExt::write_all(&mut stream, TRUNCATED)
            .await
            .unwrap();
        stream.send_mut().reset(1).unwrap();
        assert_async_writes_report_closed(&mut stream).await;
        assert_closed(within(stream.shutdown()).await.unwrap_err());

        let mut stream = open_uni(&client).await;
        stream.write_all(TRUNCATED).await.unwrap();
        let _ = poll_once(stream.finish()).await;
        stream.reset(1).unwrap();
        assert_async_writes_report_closed(&mut stream).await;
        assert_closed(within(stream.shutdown()).await.unwrap_err());

        assert!(poll_once(server.closed()).await.is_pending());
        assert!(poll_once(client.closed()).await.is_pending());
    }

    #[tokio::test]
    async fn async_read_and_write_once_the_connection_is_lost_report_not_connected() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_bi(&client).await;
        AsyncWriteExt::write_all(&mut stream, TRUNCATED)
            .await
            .unwrap();
        let _server_streams = within(server.accept_bi()).await.unwrap();
        client.close(VarInt::from_u32(0), b"");

        let error = within(AsyncWriteExt::write(&mut stream, b";"))
            .await
            .unwrap_err();
        assert_write_io_error(
            &error,
            std::io::ErrorKind::NotConnected,
            &StreamWriteError::NotConnected,
        );

        let error = within(AsyncReadExt::read(&mut stream, &mut [0; 8]))
            .await
            .unwrap_err();
        assert_read_io_error(
            &error,
            std::io::ErrorKind::NotConnected,
            &StreamReadError::NotConnected,
        );
    }

    #[tokio::test]
    async fn async_write_to_a_stream_the_peer_stopped_reports_connection_reset() {
        let (server, client) = session_pair(None, None).await;
        let stopped = StreamWriteError::Stopped(StreamErrorCode::Application(9));

        let mut request = open_bi(&client).await;
        AsyncWriteExt::write_all(&mut request, TRUNCATED)
            .await
            .unwrap();
        let (_reply, server_recv) = within(server.accept_bi()).await.unwrap();
        server_recv.stop(9);
        assert_eq!(within(request.send_mut().stopped()).await, stopped);

        let error = within(AsyncWriteExt::write(&mut request, b";"))
            .await
            .unwrap_err();
        assert_write_io_error(&error, std::io::ErrorKind::ConnectionReset, &stopped);

        let error = within(AsyncWriteExt::write_all(request.send_mut(), b";"))
            .await
            .unwrap_err();
        assert_write_io_error(&error, std::io::ErrorKind::ConnectionReset, &stopped);
    }

    #[tokio::test]
    async fn bi_stream_ends_its_sending_side_as_a_send_stream_does() {
        let (server, client) = session_pair(None, None).await;

        let mut request = open_bi(&client).await;
        AsyncWriteExt::write_all(&mut request, b"BALANCE?")
            .await
            .unwrap();
        request.shutdown().await.unwrap();

        let mut reply = BiStream::join(within(server.accept_bi()).await.unwrap());
        assert_eq!(
            read_to_end(reply.recv_mut()).await,
            (b"BALANCE?".to_vec(), Ok(()))
        );
        AsyncWriteExt::write_all(&mut reply, MESSAGE).await.unwrap();
        reply.shutdown().await.unwrap();
        drop(reply);

        assert_eq!(
            read_to_end(request.recv_mut()).await,
            (MESSAGE.to_vec(), Ok(()))
        );

        let mut request = open_bi(&client).await;
        request.send_mut().write_all(b"BALANCE?").await.unwrap();
        within(request.send_mut().finish()).await.unwrap();

        let (mut reply, mut server_recv) = within(server.accept_bi()).await.unwrap();
        assert_eq!(
            read_to_end(&mut server_recv).await,
            (b"BALANCE?".to_vec(), Ok(()))
        );
        reply.write_all(TRUNCATED).await.unwrap();
        drop(reply);

        let (received, end) = read_to_end(request.recv_mut()).await;
        assert!(TRUNCATED.starts_with(&received), "{received:?}");
        assert_eq!(end, Err(reset_on_drop()));

        let mut request = open_bi(&client).await;
        AsyncWriteExt::write_all(&mut request, TRUNCATED)
            .await
            .unwrap();

        let (_reply, mut server_recv) = within(server.accept_bi()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(server_recv.read_exact(&mut received)).await.unwrap();
        assert_eq!(received, TRUNCATED);
        drop(request);

        assert_eq!(
            read_to_end(&mut server_recv).await,
            (Vec::new(), Err(reset_on_drop()))
        );
    }

    #[tokio::test]
    async fn opening_stream_dropped_before_it_completes_is_reset() {
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(quinn::VarInt::from_u32(0));
        let (connection, peer) = quic_connection_pair(transport).await;

        let session_id =
            SessionId::try_from_session_stream(StreamId::new(VarInt::from_u32(0))).unwrap();
        let reset = Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(
            quinn_code(FIRST),
        )));
        let stopped = Ok(Some(quinn_code(FIRST)));

        let opening = OpeningUniStream::new(
            session_id,
            within(StreamUniLocalQuic::open_uni(&connection))
                .await
                .unwrap(),
        );
        drop(opening);
        let mut stream = within(peer.accept_uni()).await.unwrap();
        assert_eq!(within(stream.read_to_end(64)).await, reset);

        let mut opening = OpeningUniStream::new(
            session_id,
            within(StreamUniLocalQuic::open_uni(&connection))
                .await
                .unwrap(),
        );
        assert!(poll_once(&mut opening).await.is_pending());
        drop(opening);
        let mut stream = within(peer.accept_uni()).await.unwrap();
        assert_eq!(within(stream.read_to_end(64)).await, reset);

        let opening = OpeningBiStream::new(
            session_id,
            within(StreamBiLocalQuic::open_bi(&connection))
                .await
                .unwrap(),
        );
        drop(opening);
        let (reply, mut stream) = within(peer.accept_bi()).await.unwrap();
        assert_eq!(within(stream.read_to_end(64)).await, reset);
        assert_eq!(within(reply.stopped()).await, stopped);

        let mut opening = OpeningBiStream::new(
            session_id,
            within(StreamBiLocalQuic::open_bi(&connection))
                .await
                .unwrap(),
        );
        assert!(poll_once(&mut opening).await.is_pending());
        drop(opening);
        let (reply, mut stream) = within(peer.accept_bi()).await.unwrap();
        assert_eq!(within(stream.read_to_end(64)).await, reset);
        assert_eq!(within(reply.stopped()).await, stopped);
    }

    #[tokio::test]
    async fn priority_of_a_released_stream_is_an_error() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.set_priority(7).unwrap();
        assert_eq!(stream.priority().unwrap(), 7);

        stream.write_all(MESSAGE).await.unwrap();
        within(stream.finish()).await.unwrap();
        assert!(stream.priority().is_err());
        assert!(stream.set_priority(1).is_err());

        let mut stream = within(server.accept_uni()).await.unwrap();
        assert_eq!(read_to_end(&mut stream).await, (MESSAGE.to_vec(), Ok(())));
    }

    #[cfg(feature = "quinn")]
    #[tokio::test]
    async fn send_stream_reached_through_quinn_ends_as_quinn_ends_it() {
        let (server, client) = session_pair(None, None).await;

        let mut stream = open_uni(&client).await;
        stream.quic_stream_mut().write_all(MESSAGE).await.unwrap();
        drop(stream);

        let mut stream = within(server.accept_uni()).await.unwrap();
        assert_eq!(read_to_end(&mut stream).await, (MESSAGE.to_vec(), Ok(())));
    }

    /// A session that a server endpoint of this crate accepted from a plain QUIC client, which
    /// puts stream error codes on the wire, and reads them from it, as the numbers they are.
    struct RawPeer {
        _server: Endpoint<Server>,
        _client: quinn::Endpoint,
        /// The server's side of the session.
        session: Connection,
        /// The client's side of the QUIC connection.
        connection: quinn::Connection,
        /// The client's control stream and CONNECT stream: ending either ends the session.
        _client_streams: (quinn::SendStream, quinn::SendStream, quinn::RecvStream),
        /// The server's control stream, once accepted: stopping it ends the connection.
        server_streams: Vec<quinn::RecvStream>,
    }

    impl RawPeer {
        async fn new() -> Self {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let client = plain_quic_client(identity.certificate_chain(), Default::default());
            let server = Endpoint::server(
                ServerConfig::builder()
                    .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                    .with_identity(identity)
                    .unwrap()
                    .build(),
            )
            .unwrap();
            let address = server.local_addr().unwrap();

            let (session, (connection, control, (request, response))) =
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(
                        async {
                            let incoming = server.accept().await.unwrap();
                            incoming.await.unwrap().accept().await.unwrap()
                        },
                        async {
                            let connecting = client.connect(address, "localhost").unwrap();
                            let connection = connecting.await.unwrap();
                            let control = open_client_control_stream(&connection).await;
                            let request =
                                send_session_request(&connection, "https://localhost/").await;
                            (connection, control, request)
                        },
                    )
                })
                .await
                .expect("the session is established");

            Self {
                _server: server,
                _client: client,
                session,
                connection,
                _client_streams: (control, request, response),
                server_streams: Vec::new(),
            }
        }

        /// Opens a WebTransport unidirectional stream to the server, and writes its header and
        /// `payload` on it.
        async fn open_uni(&self, payload: &[u8]) -> quinn::SendStream {
            let mut buffer = Vec::new();
            StreamHeader::new_webtransport(self.session.session_id())
                .write(&mut buffer)
                .unwrap();
            buffer.extend_from_slice(payload);

            let mut stream = within(self.connection.open_uni()).await.unwrap();
            within(stream.write_all(&buffer)).await.unwrap();
            stream
        }

        /// Opens a WebTransport bidirectional stream to the server, and writes the frame that
        /// starts it and `payload` on it.
        async fn open_bi(&self, payload: &[u8]) -> (quinn::SendStream, quinn::RecvStream) {
            let mut buffer = Vec::new();
            Frame::new_webtransport(self.session.session_id())
                .write(&mut buffer)
                .unwrap();
            buffer.extend_from_slice(payload);

            let (mut send, recv) = within(self.connection.open_bi()).await.unwrap();
            within(send.write_all(&buffer)).await.unwrap();
            (send, recv)
        }

        /// Accepts the next WebTransport unidirectional stream that the server opened, and
        /// reads its header, keeping any other stream the server opened.
        async fn accept_uni(&mut self) -> quinn::RecvStream {
            let mut header = Vec::new();
            StreamHeader::new_webtransport(self.session.session_id())
                .write(&mut header)
                .unwrap();

            loop {
                let mut stream = within(self.connection.accept_uni()).await.unwrap();
                let mut first = [0; 1];
                within(stream.read_exact(&mut first)).await.unwrap();
                if first[0] != header[0] {
                    self.server_streams.push(stream);
                    continue;
                }

                let mut rest = vec![0; header.len() - 1];
                within(stream.read_exact(&mut rest)).await.unwrap();
                assert_eq!(rest, header[1..]);
                return stream;
            }
        }
    }

    #[tokio::test]
    async fn reset_and_stop_put_application_codes_on_the_wire_as_webtransport_maps_them() {
        let mut peer = RawPeer::new().await;

        for (code, wire) in MAPPED {
            let mut sending = open_uni(&peer.session).await;
            let mut receiving = peer.accept_uni().await;
            sending.reset(code).unwrap();
            assert_eq!(
                within(receiving.read_to_end(64)).await,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(
                    quinn_code(wire)
                ))),
                "reset({code:#x})"
            );

            let sending = peer.open_uni(b"").await;
            let receiving = within(peer.session.accept_uni()).await.unwrap();
            receiving.stop(code);
            assert_eq!(
                within(sending.stopped()).await,
                Ok(Some(quinn_code(wire))),
                "stop({code:#x})"
            );
        }
    }

    #[tokio::test]
    async fn application_codes_read_back_as_given_between_two_endpoints() {
        let (server, client) = session_pair(None, None).await;

        for (code, _) in MAPPED {
            let code_read = StreamErrorCode::Application(code);

            let (_sender, mut receiver) = reset_after_truncated(&server, &client, code).await;
            assert_eq!(
                read_to_end(&mut receiver).await,
                (Vec::new(), Err(StreamReadError::Reset(code_read))),
                "reset({code:#x})"
            );

            let (mut request, _reply) = open_bi(&client).await.split();
            request.write_all(TRUNCATED).await.unwrap();
            let (_server_send, server_recv) = within(server.accept_bi()).await.unwrap();
            server_recv.stop(code);
            assert_eq!(
                within(request.stopped()).await,
                StreamWriteError::Stopped(code_read),
                "stop({code:#x})"
            );
        }
    }

    #[tokio::test]
    async fn codes_on_the_wire_read_as_application_codes_only_in_the_webtransport_range() {
        let mut peer = RawPeer::new().await;

        let mapped = MAPPED.map(|(code, wire)| (wire, StreamErrorCode::Application(code)));
        let unmapped = UNMAPPED.map(|wire| {
            let code = VarInt::try_from_u64(wire).unwrap();
            (wire, StreamErrorCode::Http3(code))
        });

        for (wire, code) in mapped.into_iter().chain(unmapped) {
            let mut sending = peer.open_uni(TRUNCATED).await;
            let mut receiving = within(peer.session.accept_uni()).await.unwrap();
            let mut received = [0; TRUNCATED.len()];
            within(receiving.read_exact(&mut received)).await.unwrap();
            sending.reset(quinn_code(wire)).unwrap();
            assert_reads_report_reset(&mut receiving, code).await;

            let mut sending = open_uni(&peer.session).await;
            let mut receiving = peer.accept_uni().await;
            receiving.stop(quinn_code(wire)).unwrap();
            let stopped = StreamWriteError::Stopped(code);
            assert_eq!(within(sending.stopped()).await, stopped, "{wire:#x}");
            assert_eq!(
                within(sending.write(b";")).await,
                Err(stopped.clone()),
                "{wire:#x}"
            );
            let error = within(AsyncWriteExt::write(&mut sending, b";"))
                .await
                .unwrap_err();
            assert_write_io_error(&error, std::io::ErrorKind::ConnectionReset, &stopped);
        }
    }

    #[tokio::test]
    async fn recv_stream_dropped_before_its_end_stops_the_stream_with_application_code_0() {
        let (server, client) = session_pair(None, None).await;
        let stopped = StreamWriteError::Stopped(StreamErrorCode::Application(RESET_ON_DROP_CODE));

        let mut sender = open_uni(&client).await;
        sender.write_all(TRUNCATED).await.unwrap();
        drop(within(server.accept_uni()).await.unwrap());
        assert_eq!(within(sender.stopped()).await, stopped);
        assert_eq!(within(sender.write_all(b";")).await, Err(stopped.clone()));

        let (mut request, _reply) = open_bi(&client).await.split();
        request.write_all(MESSAGE).await.unwrap();
        let (_server_send, mut server_recv) = within(server.accept_bi()).await.unwrap();
        let mut received = [0; TRUNCATED.len()];
        within(server_recv.read_exact(&mut received)).await.unwrap();
        drop(server_recv);
        assert_eq!(within(request.stopped()).await, stopped);

        let peer = RawPeer::new().await;
        let on_the_wire = Ok(Some(quinn_code(FIRST)));

        let sending = peer.open_uni(TRUNCATED).await;
        drop(within(peer.session.accept_uni()).await.unwrap());
        assert_eq!(within(sending.stopped()).await, on_the_wire);

        let (sending, _reply) = peer.open_bi(TRUNCATED).await;
        let stream = BiStream::join(within(peer.session.accept_bi()).await.unwrap());
        drop(stream);
        assert_eq!(within(sending.stopped()).await, on_the_wire);
    }
}
