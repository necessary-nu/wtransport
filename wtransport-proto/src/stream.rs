use crate::bytes::BufferReader;
use crate::bytes::BufferWriter;
use crate::bytes::BytesReader;
use crate::bytes::BytesWriter;
use crate::bytes::EndOfBuffer;
use crate::error::ErrorCode;
use crate::frame;
use crate::frame::Frame;
use crate::frame::FrameKind;
use crate::ids::SessionId;
use crate::session::SessionRequest;
use crate::stream_header;
use crate::stream_header::StreamHeader;
use crate::stream_header::StreamKind;

#[cfg(feature = "async")]
use crate::bytes::AsyncRead;

#[cfg(feature = "async")]
use crate::bytes::AsyncWrite;

#[cfg(feature = "async")]
use crate::bytes;

/// An error during stream I/O read operation.
#[cfg(feature = "async")]
#[cfg_attr(docsrs, doc(cfg(feature = "async")))]
#[derive(Debug, thiserror::Error)]
pub enum IoReadError {
    /// Error on HTTP3 protocol.
    #[error(transparent)]
    H3(ErrorCode),

    /// Error due to I/O operation.
    #[error(transparent)]
    IO(bytes::IoReadError),
}

/// An error during stream I/O write operation.
#[cfg(feature = "async")]
pub type IoWriteError = bytes::IoWriteError;

/// A QUIC/HTTP3/WebTransport stream.
#[derive(Debug)]
pub struct Stream<K, S> {
    kind: K,
    stage: S,
}

/// Bidirectional remote stream implementations.
pub mod biremote {
    use super::*;
    use types::*;

    /// QUIC bidirectional remote stream.
    pub type StreamBiRemoteQuic = Stream<BiRemote, Quic>;

    /// HTTP3 bidirectional remote stream.
    pub type StreamBiRemoteH3 = Stream<BiRemote, H3>;

    /// WebTransport bidirectional remote stream.
    pub type StreamBiRemoteWT = Stream<BiRemote, WT>;

    impl StreamBiRemoteQuic {
        /// Creates a new remote-initialized bidirectional stream.
        pub fn accept_bi() -> Self {
            Self {
                kind: BiRemote::default(),
                stage: Quic,
            }
        }

        /// Upgrades to an HTTP3 stream.
        pub fn upgrade(self) -> StreamBiRemoteH3 {
            StreamBiRemoteH3 {
                kind: self.kind,
                stage: H3::new(None),
            }
        }
    }

    impl StreamBiRemoteH3 {
        /// See [`Frame::read`].
        pub fn read_frame<'a, R>(
            &mut self,
            bytes_reader: &mut R,
        ) -> Result<Option<Frame<'a>>, ErrorCode>
        where
            R: BytesReader<'a>,
        {
            loop {
                match Frame::read(bytes_reader) {
                    Ok(Some(frame)) => {
                        return Ok(Some(self.validate_frame(frame)?));
                    }
                    Ok(None) => {
                        return Ok(None);
                    }
                    Err(frame::ParseError::UnknownFrame) => {
                        // A WebTransport frame after it is no longer first.
                        self.stage.set_first_frame();
                        continue;
                    }
                    Err(frame::ParseError::InvalidSessionId) => {
                        return Err(ErrorCode::Id);
                    }
                    Err(frame::ParseError::PayloadTooBig) => {
                        return Err(ErrorCode::ExcessiveLoad);
                    }
                }
            }
        }

        /// See [`Frame::read_async`].
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn read_frame_async<'a, R>(
            &mut self,
            reader: &mut R,
        ) -> Result<Frame<'a>, IoReadError>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            loop {
                match self.stage.frame_reader.read_async(reader).await {
                    Ok(frame) => {
                        return self.validate_frame(frame).map_err(IoReadError::H3);
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::UnknownFrame)) => {
                        // A WebTransport frame after it is no longer first.
                        self.stage.set_first_frame();
                        continue;
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::InvalidSessionId)) => {
                        return Err(IoReadError::H3(ErrorCode::Id));
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::PayloadTooBig)) => {
                        return Err(IoReadError::H3(ErrorCode::ExcessiveLoad));
                    }
                    Err(frame::IoReadError::IO(io_error)) => {
                        if matches!(io_error, bytes::IoReadError::UnexpectedFin) {
                            return Err(IoReadError::H3(ErrorCode::Frame));
                        }

                        return Err(IoReadError::IO(io_error));
                    }
                }
            }
        }

        /// See [`Frame::read_from_buffer`].
        pub fn read_frame_from_buffer<'a>(
            &mut self,
            buffer_reader: &mut BufferReader<'a>,
        ) -> Result<Option<Frame<'a>>, ErrorCode> {
            let mut buffer_reader_child = buffer_reader.child();

            match self.read_frame(&mut *buffer_reader_child)? {
                Some(frame) => {
                    buffer_reader_child.commit();
                    Ok(Some(frame))
                }
                None => Ok(None),
            }
        }

        /// See [`Frame::write`].
        pub fn write_frame<W>(&self, frame: Frame, bytes_writer: &mut W) -> Result<(), EndOfBuffer>
        where
            W: BytesWriter,
        {
            frame.write(bytes_writer)
        }

        /// See [`Frame::write_async`].
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn write_frame_async<W>(
            &self,
            frame: Frame<'_>,
            writer: &mut W,
        ) -> Result<(), IoWriteError>
        where
            W: AsyncWrite + Unpin + ?Sized,
        {
            frame.write_async(writer).await
        }

        /// See [`Frame::write_to_buffer`].
        pub fn write_frame_to_buffer(
            &self,
            frame: Frame,
            buffer_writer: &mut BufferWriter,
        ) -> Result<(), EndOfBuffer> {
            frame.write_to_buffer(buffer_writer)
        }

        /// Upgrades to a WebTransport stream.
        ///
        /// **Note**: upgrade should be performed only when [`FrameKind::WebTransport`] is
        /// received as first frame on this HTTP3 stream.
        pub fn upgrade(self, session_id: SessionId) -> StreamBiRemoteWT {
            StreamBiRemoteWT {
                kind: self.kind,
                stage: WT::new(session_id),
            }
        }

        /// Converts the stream into a `StreamSession`.
        pub fn into_session(self, session_request: SessionRequest) -> session::StreamSession {
            session::StreamSession {
                kind: Bi,
                stage: Session::new(session_request),
            }
        }

        fn validate_frame<'a>(&mut self, frame: Frame<'a>) -> Result<Frame<'a>, ErrorCode> {
            let first_frame_done = self.stage.set_first_frame();

            match frame.kind() {
                FrameKind::Data => Ok(frame),
                FrameKind::Headers => Ok(frame),
                FrameKind::Settings => Err(ErrorCode::FrameUnexpected),
                FrameKind::WebTransport => {
                    if !first_frame_done {
                        Ok(frame)
                    } else {
                        Err(ErrorCode::Frame)
                    }
                }
                FrameKind::Exercise(_) => Ok(frame),
            }
        }
    }

    impl StreamBiRemoteWT {
        /// Returns the [`SessionId`] associated with this stream.
        #[inline(always)]
        pub fn session_id(&self) -> SessionId {
            self.stage.session_id()
        }
    }
}

/// Bidirectional local stream implementations.
pub mod bilocal {
    use super::*;
    use types::*;

    /// QUIC bidirectional local stream.
    pub type StreamBiLocalQuic = Stream<BiLocal, Quic>;

    /// HTTP3 bidirectional local stream.
    pub type StreamBiLocalH3 = Stream<BiLocal, H3>;

    /// WebTransport bidirectional local stream.
    pub type StreamBiLocalWT = Stream<BiLocal, WT>;

    impl StreamBiLocalQuic {
        /// Creates a new locally-initialized bidirectional stream.
        pub fn open_bi() -> Self {
            Self {
                kind: BiLocal::default(),
                stage: Quic,
            }
        }

        /// Upgrades to an HTTP3 stream.
        pub fn upgrade(self) -> StreamBiLocalH3 {
            StreamBiLocalH3 {
                kind: self.kind,
                stage: H3::new(None),
            }
        }
    }

    impl StreamBiLocalH3 {
        /// See [`Frame::read`].
        pub fn read_frame<'a, R>(
            &self,
            bytes_reader: &mut R,
        ) -> Result<Option<Frame<'a>>, ErrorCode>
        where
            R: BytesReader<'a>,
        {
            loop {
                match Frame::read(bytes_reader) {
                    Ok(Some(frame)) => {
                        return Ok(Some(self.validate_frame(frame)?));
                    }
                    Ok(None) => {
                        return Ok(None);
                    }
                    Err(frame::ParseError::UnknownFrame) => {
                        continue;
                    }
                    Err(frame::ParseError::InvalidSessionId) => {
                        return Err(ErrorCode::Id);
                    }
                    Err(frame::ParseError::PayloadTooBig) => {
                        return Err(ErrorCode::ExcessiveLoad);
                    }
                }
            }
        }

        /// See [`Frame::read_async`].
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn read_frame_async<'a, R>(
            &mut self,
            reader: &mut R,
        ) -> Result<Frame<'a>, IoReadError>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            loop {
                match self.stage.frame_reader.read_async(reader).await {
                    Ok(frame) => {
                        return self.validate_frame(frame).map_err(IoReadError::H3);
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::UnknownFrame)) => {
                        continue;
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::InvalidSessionId)) => {
                        return Err(IoReadError::H3(ErrorCode::Id));
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::PayloadTooBig)) => {
                        return Err(IoReadError::H3(ErrorCode::ExcessiveLoad));
                    }
                    Err(frame::IoReadError::IO(io_error)) => {
                        if matches!(io_error, bytes::IoReadError::UnexpectedFin) {
                            return Err(IoReadError::H3(ErrorCode::Frame));
                        }

                        return Err(IoReadError::IO(io_error));
                    }
                }
            }
        }

        /// See [`Frame::read_from_buffer`].
        pub fn read_frame_from_buffer<'a>(
            &self,
            buffer_reader: &mut BufferReader<'a>,
        ) -> Result<Option<Frame<'a>>, ErrorCode> {
            let mut buffer_reader_child = buffer_reader.child();

            match self.read_frame(&mut *buffer_reader_child)? {
                Some(frame) => {
                    buffer_reader_child.commit();
                    Ok(Some(frame))
                }
                None => Ok(None),
            }
        }

        /// See [`Frame::write`].
        ///
        /// # Panics
        ///
        /// Panics if [`FrameKind::WebTransport`] (use `upgrade` for that).
        pub fn write_frame<W>(
            &mut self,
            frame: Frame,
            bytes_writer: &mut W,
        ) -> Result<(), EndOfBuffer>
        where
            W: BytesWriter,
        {
            assert!(!matches!(frame.kind(), FrameKind::WebTransport));
            frame.write(bytes_writer)?;
            self.stage.set_first_frame();
            Ok(())
        }

        /// See [`Frame::write_async`].
        ///
        /// # Panics
        ///
        /// Panics if [`FrameKind::WebTransport`] (use `upgrade` for that).
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn write_frame_async<W>(
            &mut self,
            frame: Frame<'_>,
            writer: &mut W,
        ) -> Result<(), IoWriteError>
        where
            W: AsyncWrite + Unpin + ?Sized,
        {
            assert!(!matches!(frame.kind(), FrameKind::WebTransport));
            frame.write_async(writer).await?;
            self.stage.set_first_frame();
            Ok(())
        }

        /// See [`Frame::write_to_buffer`].
        ///
        /// # Panics
        ///
        /// Panics if [`FrameKind::WebTransport`] (use `upgrade` for that).
        pub fn write_frame_to_buffer(
            &mut self,
            frame: Frame,
            buffer_writer: &mut BufferWriter,
        ) -> Result<(), EndOfBuffer> {
            assert!(!matches!(frame.kind(), FrameKind::WebTransport));
            frame.write_to_buffer(buffer_writer)?;
            self.stage.set_first_frame();
            Ok(())
        }

        /// Upgrades to a WebTransport stream.
        ///
        /// # Panics
        ///
        /// * Panics if any other I/O operation has been performed on this stream before upgrade.
        /// * Panics if `bytes_writer` does not have enough capacity. See [`Self::upgrade_size`].
        pub fn upgrade<W>(mut self, session_id: SessionId, bytes_writer: &mut W) -> StreamBiLocalWT
        where
            W: BytesWriter,
        {
            assert!(!self.stage.set_first_frame());

            Frame::new_webtransport(session_id)
                .write(bytes_writer)
                .expect("Upgrade failed because buffer too short");

            StreamBiLocalWT {
                kind: self.kind,
                stage: WT::new(session_id),
            }
        }

        /// Upgrades to a WebTransport stream.
        ///
        /// # Panics
        ///
        /// * Panics if any other I/O operation has been performed on this stream before upgrade.
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn upgrade_async<W>(
            mut self,
            session_id: SessionId,
            writer: &mut W,
        ) -> Result<StreamBiLocalWT, IoWriteError>
        where
            W: AsyncWrite + Unpin + ?Sized,
        {
            assert!(!self.stage.set_first_frame());

            Frame::new_webtransport(session_id)
                .write_async(writer)
                .await?;

            Ok(StreamBiLocalWT {
                kind: self.kind,
                stage: WT::new(session_id),
            })
        }

        /// Returns the needed capacity for upgrade via [`Self::upgrade`].
        pub fn upgrade_size(&self, session_id: SessionId) -> usize {
            Frame::new_webtransport(session_id).write_size()
        }

        /// Converts the stream into a `StreamSession`.
        pub fn into_session(self, session_request: SessionRequest) -> session::StreamSession {
            session::StreamSession {
                kind: Bi,
                stage: Session::new(session_request),
            }
        }

        fn validate_frame<'a>(&self, frame: Frame<'a>) -> Result<Frame<'a>, ErrorCode> {
            match frame.kind() {
                FrameKind::Data => Ok(frame),
                FrameKind::Headers => Ok(frame),
                FrameKind::Settings => Err(ErrorCode::FrameUnexpected),
                FrameKind::WebTransport => Err(ErrorCode::FrameUnexpected),
                FrameKind::Exercise(_) => Ok(frame),
            }
        }
    }

    impl StreamBiLocalWT {
        /// Returns the [`SessionId`] associated with this stream.
        #[inline(always)]
        pub fn session_id(&self) -> SessionId {
            self.stage.session_id()
        }
    }
}

/// unidirectional remote stream implementations.
pub mod uniremote {
    use super::*;
    use types::*;

    #[cfg(feature = "async")]
    use std::task::{ready, Context, Poll};

    /// A result of attempt to upgrade a `UniRemote` stream.
    pub enum MaybeUpgradeH3 {
        /// Stream cannot be upgraded. Not enough data.
        Quic(StreamUniRemoteQuic),

        /// Stream upgraded to HTTP3.
        H3(StreamUniRemoteH3),
    }

    /// QUIC unidirectional remote stream.
    pub type StreamUniRemoteQuic = Stream<UniRemote, Quic>;

    /// HTTP3 unidirectional remote stream.
    pub type StreamUniRemoteH3 = Stream<UniRemote, H3>;

    /// WebTransport unidirectional remote stream.
    pub type StreamUniRemoteWT = Stream<UniRemote, WT>;

    impl StreamUniRemoteQuic {
        /// Creates a new remote-initialized unidirectional stream.
        pub fn accept_uni() -> Self {
            Self {
                kind: UniRemote::default(),
                stage: Quic,
            }
        }

        /// Upgrades to an HTTP3 stream.
        ///
        /// Because `bytes_reader` could not contain all required data, this behaves more like
        /// an attempt of upgrading.
        ///
        /// In case there are no enough information, [`MaybeUpgradeH3::Quic`] (i.e, `self`)
        /// will be returned.
        ///
        /// If the stream type is unknown [`ErrorCode::StreamCreation`] is returned.
        /// In that case, MUST NOT consider unknown stream types to be a connection error of any kind.
        pub fn upgrade<'a, R>(self, bytes_reader: &mut R) -> Result<MaybeUpgradeH3, ErrorCode>
        where
            R: BytesReader<'a>,
        {
            match StreamHeader::read(bytes_reader) {
                Ok(Some(stream_header)) => Ok(MaybeUpgradeH3::H3(StreamUniRemoteH3 {
                    kind: self.kind,
                    stage: H3::new(Some(stream_header)),
                })),
                Ok(None) => Ok(MaybeUpgradeH3::Quic(self)),
                Err(stream_header::ParseError::UnknownStream) => Err(ErrorCode::StreamCreation),
                Err(stream_header::ParseError::InvalidSessionId) => Err(ErrorCode::Id),
            }
        }

        /// Upgrades to an HTTP3 stream.
        ///
        /// If the stream type is unknown [`ErrorCode::StreamCreation`] is returned.
        /// In that case, MUST NOT consider unknown stream types to be a connection error of any kind.
        ///
        /// A stream that ends or is reset before its header is complete gives
        /// [`IoReadError::IO`], never [`IoReadError::H3`]: a receiver must tolerate it
        /// (RFC 9114 §6.2), so it is no connection error either.
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn upgrade_async<R>(
            self,
            reader: &mut R,
        ) -> Result<StreamUniRemoteH3, IoReadError>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            match StreamHeader::read_async(reader).await {
                Ok(stream_header) => Ok(StreamUniRemoteH3 {
                    kind: self.kind,
                    stage: H3::new(Some(stream_header)),
                }),

                Err(stream_header::IoReadError::Parse(
                    stream_header::ParseError::UnknownStream,
                )) => Err(IoReadError::H3(ErrorCode::StreamCreation)),

                Err(stream_header::IoReadError::Parse(
                    stream_header::ParseError::InvalidSessionId,
                )) => Err(IoReadError::H3(ErrorCode::Id)),

                Err(stream_header::IoReadError::IO(io_error)) => Err(IoReadError::IO(io_error)),
            }
        }
    }

    impl StreamUniRemoteH3 {
        /// See [`Frame::read`].
        ///
        /// The stream allows the frames that `read_frame_async` does, but judges a frame only
        /// once it has been read whole.
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is [`StreamKind::WebTransport`]. In that case, use `upgrade` method.
        pub fn read_frame<'a, R>(
            &mut self,
            bytes_reader: &mut R,
        ) -> Result<Option<Frame<'a>>, ErrorCode>
        where
            R: BytesReader<'a>,
        {
            assert!(!matches!(self.kind(), StreamKind::WebTransport));

            loop {
                match Frame::read(bytes_reader) {
                    Ok(Some(frame)) => {
                        return Ok(Some(self.validate_frame(frame)?));
                    }
                    Ok(None) => {
                        return Ok(None);
                    }
                    Err(frame::ParseError::UnknownFrame) => {
                        self.validate_kind(None)?;
                        continue;
                    }
                    Err(frame::ParseError::InvalidSessionId) => {
                        return Err(ErrorCode::Id);
                    }
                    Err(frame::ParseError::PayloadTooBig) => {
                        return Err(ErrorCode::ExcessiveLoad);
                    }
                }
            }
        }

        /// See [`Frame::read_async`].
        ///
        /// A frame that the stream does not allow is refused as soon as its type is read,
        /// before its length and its payload: on a control stream, a first frame other than
        /// SETTINGS with [`ErrorCode::MissingSettings`] (RFC 9114 §6.2.1), whatever its type,
        /// and DATA, HEADERS, a WebTransport frame or a second SETTINGS with
        /// [`ErrorCode::FrameUnexpected`]. Once SETTINGS have been read, reserved and unknown
        /// frames are skipped, at any length.
        ///
        /// Cancel-safe: a read dropped part way through a frame resumes where it stopped.
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is [`StreamKind::WebTransport`]. In that case, use `upgrade` method.
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn read_frame_async<'a, R>(
            &mut self,
            reader: &mut R,
        ) -> Result<Frame<'a>, IoReadError>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            assert!(!matches!(self.kind(), StreamKind::WebTransport));

            std::future::poll_fn(|cx| self.poll_frame(cx, reader)).await
        }

        #[cfg(feature = "async")]
        fn poll_frame<R>(
            &mut self,
            cx: &mut Context<'_>,
            reader: &mut R,
        ) -> Poll<Result<Frame<'static>, IoReadError>>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            loop {
                let read = match ready!(self.stage.frame_reader.poll_kind(cx, reader)) {
                    Ok(kind_id) => {
                        if let Err(error_code) = self.validate_kind(FrameKind::parse(kind_id)) {
                            return Poll::Ready(Err(IoReadError::H3(error_code)));
                        }

                        ready!(self.stage.frame_reader.poll_read(cx, reader))
                    }
                    Err(error) => Err(error),
                };

                let result = match read {
                    Ok(frame) => self.validate_frame(frame).map_err(IoReadError::H3),
                    Err(frame::IoReadError::Parse(frame::ParseError::UnknownFrame)) => continue,
                    Err(frame::IoReadError::Parse(frame::ParseError::InvalidSessionId)) => {
                        Err(IoReadError::H3(ErrorCode::Id))
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::PayloadTooBig)) => {
                        Err(IoReadError::H3(ErrorCode::ExcessiveLoad))
                    }
                    Err(frame::IoReadError::IO(bytes::IoReadError::UnexpectedFin)) => {
                        Err(IoReadError::H3(ErrorCode::Frame))
                    }
                    Err(frame::IoReadError::IO(io_error)) => Err(IoReadError::IO(io_error)),
                };

                return Poll::Ready(result);
            }
        }

        /// See [`Frame::read_from_buffer`].
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is [`StreamKind::WebTransport`]. In that case, use `upgrade` method.
        pub fn read_frame_from_buffer<'a>(
            &mut self,
            buffer_reader: &mut BufferReader<'a>,
        ) -> Result<Option<Frame<'a>>, ErrorCode> {
            let mut buffer_reader_child = buffer_reader.child();

            match self.read_frame(&mut *buffer_reader_child)? {
                Some(frame) => {
                    buffer_reader_child.commit();
                    Ok(Some(frame))
                }
                None => Ok(None),
            }
        }

        /// Upgrades to a WebTransport stream.
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is not [`StreamKind::WebTransport`].
        pub fn upgrade(self) -> StreamUniRemoteWT {
            assert!(matches!(self.kind(), StreamKind::WebTransport));

            StreamUniRemoteWT {
                kind: self.kind,
                stage: WT::new(
                    self.stage
                        .stream_header()
                        .expect("Unistream has header")
                        .session_id()
                        .expect("WebTransport type has session id"),
                ),
            }
        }

        /// Returns the [`StreamKind`] associated with the stream.
        pub fn kind(&self) -> StreamKind {
            self.stage
                .stream_header()
                .expect("Unistream has header")
                .kind()
        }

        /// Returns the [`SessionId`] if stream is [`StreamKind::WebTransport`],
        /// otherwise returns [`None`].
        pub fn session_id(&self) -> Option<SessionId> {
            self.stage
                .stream_header()
                .expect("Unistream has header")
                .session_id()
        }

        fn validate_frame<'a>(&mut self, frame: Frame<'a>) -> Result<Frame<'a>, ErrorCode> {
            self.validate_kind(Some(frame.kind()))?;

            if matches!(frame.kind(), FrameKind::Settings) {
                self.stage.set_first_frame();
            }

            Ok(frame)
        }

        /// Whether the stream allows a frame of this kind next, `None` standing for an unknown
        /// kind (RFC 9114 §6.2.1 and §7.2).
        fn validate_kind(&self, kind: Option<FrameKind>) -> Result<(), ErrorCode> {
            let is_control = matches!(self.kind(), StreamKind::Control);

            match kind {
                Some(FrameKind::Settings) if is_control && self.stage.first_frame_done() => {
                    Err(ErrorCode::FrameUnexpected)
                }
                Some(FrameKind::Settings) => Ok(()),
                _ if is_control && !self.stage.first_frame_done() => {
                    Err(ErrorCode::MissingSettings)
                }
                Some(FrameKind::Data | FrameKind::Headers | FrameKind::WebTransport) => {
                    Err(ErrorCode::FrameUnexpected)
                }
                Some(FrameKind::Exercise(_)) | None => Ok(()),
            }
        }
    }

    impl StreamUniRemoteWT {
        /// Returns the [`SessionId`] associated with this stream.
        #[inline(always)]
        pub fn session_id(&self) -> SessionId {
            self.stage.session_id()
        }
    }
}

/// Unidirectional local stream implementations.
pub mod unilocal {
    use super::*;
    use types::*;

    /// QUIC unidirectional remote stream.
    pub type StreamUniLocalQuic = Stream<UniLocal, Quic>;

    /// HTTP3 unidirectional remote stream.
    pub type StreamUniLocalH3 = Stream<UniLocal, H3>;

    /// WebTransport unidirectional remote stream.
    pub type StreamUniLocalWT = Stream<UniLocal, WT>;

    impl StreamUniLocalQuic {
        /// Creates a new locally-initialized unidirectional stream.
        pub fn open_uni() -> Self {
            Self {
                kind: UniLocal::default(),
                stage: Quic,
            }
        }

        /// Upgrades to an HTTP3 stream.
        ///
        /// # Panics
        ///
        /// Panics if `bytes_writer` does not have enough capacity to write
        /// the `stream_header`.
        /// Check it with [`Self::upgrade_size`].
        pub fn upgrade<W>(
            self,
            stream_header: StreamHeader,
            bytes_writer: &mut W,
        ) -> StreamUniLocalH3
        where
            W: BytesWriter,
        {
            stream_header
                .write(bytes_writer)
                .expect("Upgrade failed because buffer too short");

            StreamUniLocalH3 {
                kind: self.kind,
                stage: H3::new(Some(stream_header)),
            }
        }

        /// Upgrades to an HTTP3 stream.
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn upgrade_async<W>(
            self,
            stream_header: StreamHeader,
            writer: &mut W,
        ) -> Result<StreamUniLocalH3, IoWriteError>
        where
            W: AsyncWrite + Unpin + ?Sized,
        {
            stream_header.write_async(writer).await?;

            Ok(StreamUniLocalH3 {
                kind: self.kind,
                stage: H3::new(Some(stream_header)),
            })
        }

        /// Returns the buffer capacity needed for [`Self::upgrade`].
        pub fn upgrade_size(stream_header: StreamHeader) -> usize {
            stream_header.write_size()
        }
    }

    impl StreamUniLocalH3 {
        /// See [`Frame::write`].
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is [`StreamKind::WebTransport`]. In that case, use `upgrade` method.
        pub fn write_frame<W>(
            &mut self,
            frame: Frame,
            bytes_writer: &mut W,
        ) -> Result<(), EndOfBuffer>
        where
            W: BytesWriter,
        {
            assert!(!matches!(self.kind(), StreamKind::WebTransport));
            frame.write(bytes_writer)?;
            Ok(())
        }

        /// See [`Frame::write_async`].
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is [`StreamKind::WebTransport`]. In that case, use `upgrade` method.
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn write_frame_async<W>(
            &mut self,
            frame: Frame<'_>,
            writer: &mut W,
        ) -> Result<(), IoWriteError>
        where
            W: AsyncWrite + Unpin + ?Sized,
        {
            assert!(!matches!(self.kind(), StreamKind::WebTransport));
            frame.write_async(writer).await?;
            Ok(())
        }

        /// See [`Frame::write_to_buffer`].
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is [`StreamKind::WebTransport`]. In that case, use `upgrade` method.
        pub fn write_frame_to_buffer(
            &mut self,
            frame: Frame,
            buffer_writer: &mut BufferWriter,
        ) -> Result<(), EndOfBuffer> {
            assert!(!matches!(self.kind(), StreamKind::WebTransport));
            frame.write_to_buffer(buffer_writer)?;
            Ok(())
        }

        /// Upgrades to a WebTransport stream.
        ///
        /// # Panics
        ///
        /// Panics if the stream kind is not [`StreamKind::WebTransport`].
        pub fn upgrade(self) -> StreamUniLocalWT {
            assert!(matches!(self.kind(), StreamKind::WebTransport));

            StreamUniLocalWT {
                kind: self.kind,
                stage: WT::new(
                    self.stage
                        .stream_header()
                        .expect("Unistream has header")
                        .session_id()
                        .expect("WebTransport type has session id"),
                ),
            }
        }

        /// Returns the [`StreamKind`] associated with the stream.
        pub fn kind(&self) -> StreamKind {
            self.stage
                .stream_header()
                .expect("Unistream has header")
                .kind()
        }

        /// Returns the [`SessionId`] if stream is [`StreamKind::WebTransport`],
        /// otherwise returns [`None`].
        pub fn session_id(&self) -> Option<SessionId> {
            self.stage
                .stream_header()
                .expect("Unistream has header")
                .session_id()
        }
    }

    impl StreamUniLocalWT {
        /// Returns the [`SessionId`] associated with this stream.
        #[inline(always)]
        pub fn session_id(&self) -> SessionId {
            self.stage.session_id()
        }
    }
}

/// Bidirectional local/remote stream implementations.
///
/// For WebTransport session request/response.
pub mod session {
    use super::*;
    use types::*;

    #[cfg(feature = "async")]
    use crate::capsule;

    #[cfg(feature = "async")]
    use crate::capsule::Capsule;

    #[cfg(feature = "async")]
    use std::task::{ready, Context, Poll};

    /// HTTP3 bidirectional stream carrying CONNECT request and response.
    pub type StreamSession = Stream<Bi, Session>;

    impl StreamSession {
        /// Reads the next capsule of a known kind from the payload of the DATA frames on
        /// this stream, which make up one byte stream of capsules (RFC 9297 §3.2). See
        /// [`CapsuleDecoder`](capsule::CapsuleDecoder) for how they are parsed.
        ///
        /// A DATA frame's payload is read as it arrives, so its size is not limited. Frames
        /// of other kinds are read as by [`Self::read_frame_async`] and discarded.
        ///
        /// The stream ending cleanly between capsules gives
        /// [`bytes::IoReadError::ImmediateFin`]. Ending part way through a capsule, which
        /// truncates it, gives [`ErrorCode::Message`] (RFC 9297 §3.3), and a known capsule
        /// longer than its kind allows gives [`ErrorCode::Datagram`] (RFC 9297 §5.2).
        ///
        /// Cancel-safe. Once called, read the stream only through it, as it may have read
        /// bytes past the capsule it returns.
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn read_capsule_async<R>(
            &mut self,
            reader: &mut R,
        ) -> Result<Capsule, IoReadError>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            std::future::poll_fn(|cx| self.poll_capsule(cx, reader)).await
        }

        #[cfg(feature = "async")]
        fn poll_capsule<R>(
            &mut self,
            cx: &mut Context<'_>,
            reader: &mut R,
        ) -> Poll<Result<Capsule, IoReadError>>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            let stage = &mut self.stage;

            loop {
                let mut data = &stage.data[stage.data_start..stage.data_end];
                let decoded = stage.capsule_decoder.decode(&mut data);
                stage.data_start = stage.data_end - data.len();

                match decoded {
                    Ok(Some(capsule)) => return Poll::Ready(Ok(capsule)),
                    Ok(None) => debug_assert_eq!(stage.data_start, stage.data_end),
                    Err(capsule::ParseError::PayloadTooBig) => {
                        return Poll::Ready(Err(IoReadError::H3(ErrorCode::Datagram)));
                    }
                }

                if stage.data.is_empty() {
                    stage.data = vec![0; Session::DATA_CHUNK].into_boxed_slice();
                }

                match ready!(stage
                    .frame_reader
                    .poll_read_data(cx, reader, &mut stage.data))
                {
                    Ok(frame::DataRead::Data(read)) => {
                        stage.data_start = 0;
                        stage.data_end = read;
                    }
                    Ok(frame::DataRead::Frame(frame)) => {
                        if let Err(error_code) = Self::validate_frame(frame) {
                            return Poll::Ready(Err(IoReadError::H3(error_code)));
                        }
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::UnknownFrame)) => {}
                    Err(frame::IoReadError::Parse(frame::ParseError::InvalidSessionId)) => {
                        return Poll::Ready(Err(IoReadError::H3(ErrorCode::Id)));
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::PayloadTooBig)) => {
                        return Poll::Ready(Err(IoReadError::H3(ErrorCode::ExcessiveLoad)));
                    }
                    Err(frame::IoReadError::IO(bytes::IoReadError::ImmediateFin))
                        if stage.capsule_decoder.is_mid_capsule() =>
                    {
                        return Poll::Ready(Err(IoReadError::H3(ErrorCode::Message)));
                    }
                    Err(frame::IoReadError::IO(bytes::IoReadError::UnexpectedFin)) => {
                        return Poll::Ready(Err(IoReadError::H3(ErrorCode::Frame)));
                    }
                    Err(frame::IoReadError::IO(io_error)) => {
                        return Poll::Ready(Err(IoReadError::IO(io_error)));
                    }
                }
            }
        }

        /// See [`Frame::read`].
        pub fn read_frame<'a, R>(
            &self,
            bytes_reader: &mut R,
        ) -> Result<Option<Frame<'a>>, ErrorCode>
        where
            R: BytesReader<'a>,
        {
            loop {
                match Frame::read(bytes_reader) {
                    Ok(Some(frame)) => {
                        return Ok(Some(Self::validate_frame(frame)?));
                    }
                    Ok(None) => {
                        return Ok(None);
                    }
                    Err(frame::ParseError::UnknownFrame) => {
                        continue;
                    }
                    Err(frame::ParseError::InvalidSessionId) => {
                        return Err(ErrorCode::Id);
                    }
                    Err(frame::ParseError::PayloadTooBig) => {
                        return Err(ErrorCode::ExcessiveLoad);
                    }
                }
            }
        }

        /// See [`Frame::read_async`].
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn read_frame_async<'a, R>(
            &mut self,
            reader: &mut R,
        ) -> Result<Frame<'a>, IoReadError>
        where
            R: AsyncRead + Unpin + ?Sized,
        {
            loop {
                match self.stage.frame_reader.read_async(reader).await {
                    Ok(frame) => {
                        return Self::validate_frame(frame).map_err(IoReadError::H3);
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::UnknownFrame)) => {
                        continue;
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::InvalidSessionId)) => {
                        return Err(IoReadError::H3(ErrorCode::Id));
                    }
                    Err(frame::IoReadError::Parse(frame::ParseError::PayloadTooBig)) => {
                        return Err(IoReadError::H3(ErrorCode::ExcessiveLoad));
                    }
                    Err(frame::IoReadError::IO(io_error)) => {
                        if matches!(io_error, bytes::IoReadError::UnexpectedFin) {
                            return Err(IoReadError::H3(ErrorCode::Frame));
                        }

                        return Err(IoReadError::IO(io_error));
                    }
                }
            }
        }

        /// See [`Frame::read_from_buffer`].
        pub fn read_frame_from_buffer<'a>(
            &self,
            buffer_reader: &mut BufferReader<'a>,
        ) -> Result<Option<Frame<'a>>, ErrorCode> {
            let mut buffer_reader_child = buffer_reader.child();

            match self.read_frame(&mut *buffer_reader_child)? {
                Some(frame) => {
                    buffer_reader_child.commit();
                    Ok(Some(frame))
                }
                None => Ok(None),
            }
        }

        /// See [`Frame::write`].
        pub fn write_frame<W>(&self, frame: Frame, bytes_writer: &mut W) -> Result<(), EndOfBuffer>
        where
            W: BytesWriter,
        {
            frame.write(bytes_writer)
        }

        /// See [`Frame::write_async`].
        #[cfg(feature = "async")]
        #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
        pub async fn write_frame_async<W>(
            &self,
            frame: Frame<'_>,
            writer: &mut W,
        ) -> Result<(), IoWriteError>
        where
            W: AsyncWrite + Unpin + ?Sized,
        {
            frame.write_async(writer).await
        }

        /// See [`Frame::write_to_buffer`].
        pub fn write_frame_to_buffer(
            &self,
            frame: Frame,
            buffer_writer: &mut BufferWriter,
        ) -> Result<(), EndOfBuffer> {
            frame.write_to_buffer(buffer_writer)
        }

        /// Returns the [`SessionRequest`] associated.
        #[inline(always)]
        pub fn request(&self) -> &SessionRequest {
            self.stage.request()
        }

        fn validate_frame<'a>(frame: Frame<'a>) -> Result<Frame<'a>, ErrorCode> {
            match frame.kind() {
                FrameKind::Data => Ok(frame),
                FrameKind::Headers => Ok(frame),
                FrameKind::Settings => Err(ErrorCode::FrameUnexpected),
                FrameKind::WebTransport => Err(ErrorCode::FrameUnexpected),
                FrameKind::Exercise(_) => Ok(frame),
            }
        }
    }
}

/// Types and states of a stream.
pub mod types {
    use super::*;

    /// QUIC stream type.
    pub struct Quic;

    /// HTTP3 stream type.
    pub struct H3 {
        stream_header: Option<StreamHeader>,
        first_frame_done: bool,
        /// Progress through the frame being read, kept across cancelled reads.
        #[cfg(feature = "async")]
        pub(super) frame_reader: frame::FrameReader,
    }

    impl H3 {
        #[inline(always)]
        pub(super) fn new(stream_header: Option<StreamHeader>) -> Self {
            Self {
                stream_header,
                first_frame_done: false,
                #[cfg(feature = "async")]
                frame_reader: Default::default(),
            }
        }

        /// Sets the first frame to done.
        ///
        /// Returns the previous value (false it this is the first frame).
        #[inline(always)]
        pub(super) fn set_first_frame(&mut self) -> bool {
            std::mem::replace(&mut self.first_frame_done, true)
        }

        #[inline(always)]
        pub(super) fn first_frame_done(&self) -> bool {
            self.first_frame_done
        }

        #[inline(always)]
        pub(super) fn stream_header(&self) -> Option<&StreamHeader> {
            self.stream_header.as_ref()
        }
    }

    /// WebTransport stream type.
    pub struct WT {
        session_id: SessionId,
    }

    impl WT {
        #[inline(always)]
        pub(super) fn new(session_id: SessionId) -> Self {
            Self { session_id }
        }

        #[inline(always)]
        pub(super) fn session_id(&self) -> SessionId {
            self.session_id
        }
    }

    /// Session (HTTP3-CONNECT) stream type.
    #[derive(Debug)]
    pub struct Session {
        session_request: SessionRequest,
        /// Progress through the frame being read, kept across cancelled reads.
        #[cfg(feature = "async")]
        pub(super) frame_reader: frame::FrameReader,
        /// Progress through the capsule being read, kept across cancelled reads.
        #[cfg(feature = "async")]
        pub(super) capsule_decoder: crate::capsule::CapsuleDecoder,
        /// DATA frame payload read from the stream, allocated on the first capsule read.
        /// What is left between `data_start` and `data_end` follows the last capsule read.
        #[cfg(feature = "async")]
        pub(super) data: Box<[u8]>,
        #[cfg(feature = "async")]
        pub(super) data_start: usize,
        #[cfg(feature = "async")]
        pub(super) data_end: usize,
    }

    impl Session {
        /// How much DATA frame payload is read from the stream at once.
        #[cfg(feature = "async")]
        pub(super) const DATA_CHUNK: usize = 1024;

        #[inline(always)]
        pub(super) fn new(session_request: SessionRequest) -> Self {
            Self {
                session_request,
                #[cfg(feature = "async")]
                frame_reader: Default::default(),
                #[cfg(feature = "async")]
                capsule_decoder: Default::default(),
                #[cfg(feature = "async")]
                data: Box::default(),
                #[cfg(feature = "async")]
                data_start: 0,
                #[cfg(feature = "async")]
                data_end: 0,
            }
        }

        #[inline(always)]
        pub(super) fn request(&self) -> &SessionRequest {
            &self.session_request
        }
    }

    /// Bidirectional stream type.
    #[derive(Debug)]
    pub struct Bi;

    /// Unidirectional stream type.
    #[derive(Debug)]
    pub struct Uni;

    /// Remote-initialized stream type.
    #[derive(Debug)]
    pub struct Remote;

    /// Local-initialized stream type.
    #[derive(Debug)]
    pub struct Local;

    /// Remote-initialized bi-directional stream type.
    #[derive(Debug)]
    pub struct BiRemote(Bi, Remote);

    impl Default for BiRemote {
        #[inline(always)]
        fn default() -> Self {
            Self(Bi, Remote)
        }
    }

    /// Local-initialized bi-directional stream type.
    pub struct BiLocal(Bi, Local);

    impl Default for BiLocal {
        #[inline(always)]
        fn default() -> Self {
            Self(Bi, Local)
        }
    }

    /// Remote-initialized uni-directional stream type.
    pub struct UniRemote(Uni, Remote);

    impl Default for UniRemote {
        #[inline(always)]
        fn default() -> Self {
            Self(Uni, Remote)
        }
    }

    /// Local-initialized uni-directional stream type.
    pub struct UniLocal(Uni, Local);

    impl Default for UniLocal {
        #[inline(always)]
        fn default() -> Self {
            Self(Uni, Local)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::VarInt;
    use std::borrow::Cow;

    #[test]
    fn bi_remote_webtransport() {
        let mut buffer = Vec::new();
        Frame::new_webtransport(SessionId::maybe_invalid(VarInt::from_u32(0)))
            .write(&mut buffer)
            .unwrap();

        let mut buffer_reader = BufferReader::new(buffer.as_slice());
        let mut stream = Stream::accept_bi().upgrade();
        let frame = stream
            .read_frame_from_buffer(&mut buffer_reader)
            .unwrap()
            .unwrap();

        let stream = stream.upgrade(frame.session_id().unwrap());

        assert_eq!(
            stream.session_id(),
            SessionId::maybe_invalid(VarInt::from_u32(0))
        );
    }

    #[test]
    fn bi_remote_webtransport_not_first() {
        let mut buffer = Vec::new();
        Frame::new_exercise(VarInt::from_u32(0x21), Cow::Borrowed(b"Payload"))
            .write(&mut buffer)
            .unwrap();
        Frame::new_webtransport(SessionId::maybe_invalid(VarInt::from_u32(0)))
            .write(&mut buffer)
            .unwrap();

        let mut buffer_reader = BufferReader::new(buffer.as_slice());
        let mut stream = Stream::accept_bi().upgrade();
        let frame = stream
            .read_frame_from_buffer(&mut buffer_reader)
            .unwrap()
            .unwrap();

        assert!(matches!(frame.kind(), FrameKind::Exercise(_)));

        let frame = stream.read_frame_from_buffer(&mut buffer_reader);

        assert!(matches!(frame, Err(ErrorCode::Frame)));
    }

    #[test]
    fn bi_remote_webtransport_after_unknown_frame() {
        let mut buffer = Vec::new();
        buffer.extend([0x07, 0x01, 0x00]); // GOAWAY, a frame this crate does not know.
        Frame::new_webtransport(SessionId::maybe_invalid(VarInt::from_u32(0)))
            .write(&mut buffer)
            .unwrap();

        let mut buffer_reader = BufferReader::new(buffer.as_slice());
        let mut stream = Stream::accept_bi().upgrade();
        let frame = stream.read_frame_from_buffer(&mut buffer_reader);

        assert!(matches!(frame, Err(ErrorCode::Frame)));
    }

    /// A control stream carrying SETTINGS, GOAWAY (a frame this crate does not know), then GREASE.
    fn control_stream_with_unknown_frame() -> Vec<u8> {
        let mut buffer = Vec::new();
        StreamHeader::new_control().write(&mut buffer).unwrap();
        crate::settings::Settings::builder()
            .build()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        // GOAWAY with stream ID 0: type 0x07, length 1, payload 0x00. Unless its length and
        // payload are skipped, 0x01 is read as a HEADERS frame, unexpected on a control stream.
        buffer.extend([0x07, 0x01, 0x00]);
        Frame::new_exercise(VarInt::from_u32(0x21), Cow::Borrowed(b"grease"))
            .write(&mut buffer)
            .unwrap();
        buffer
    }

    #[test]
    fn uni_remote_skips_unknown_frame() {
        let buffer = control_stream_with_unknown_frame();
        let mut buffer_reader = BufferReader::new(&buffer);

        let uniremote::MaybeUpgradeH3::H3(mut stream) =
            Stream::accept_uni().upgrade(&mut buffer_reader).unwrap()
        else {
            panic!("stream header is complete");
        };

        let frame = stream
            .read_frame_from_buffer(&mut buffer_reader)
            .unwrap()
            .unwrap();
        assert!(matches!(frame.kind(), FrameKind::Settings));

        let frame = stream
            .read_frame_from_buffer(&mut buffer_reader)
            .unwrap()
            .unwrap();
        assert!(matches!(frame.kind(), FrameKind::Exercise(_)));
        assert_eq!(frame.payload(), b"grease");
    }

    #[tokio::test]
    async fn uni_remote_skips_unknown_frame_async() {
        let buffer = control_stream_with_unknown_frame();
        let mut reader = buffer.as_slice();

        let mut stream = Stream::accept_uni()
            .upgrade_async(&mut reader)
            .await
            .unwrap();

        let frame = stream.read_frame_async(&mut reader).await.unwrap();
        assert!(matches!(frame.kind(), FrameKind::Settings));

        let frame = stream.read_frame_async(&mut reader).await.unwrap();
        assert!(matches!(frame.kind(), FrameKind::Exercise(_)));
        // Skipped rather than read, as a reserved frame carries nothing.
        assert!(frame.payload().is_empty());
        assert!(reader.is_empty());
    }

    const HEADERS: VarInt = VarInt::from_u32(0x01);
    const SETTINGS: VarInt = VarInt::from_u32(0x04);

    #[tokio::test]
    async fn request_headers_up_to_the_field_section_limit_are_read() {
        let limit = crate::headers::MAX_FIELD_SECTION_SIZE;
        let at_limit = Frame::serialize_any(HEADERS, &vec![0; limit]);
        let over_limit = Frame::serialize_any(HEADERS, &vec![0; limit + 1]);

        let frame = Stream::accept_bi()
            .upgrade()
            .read_frame_async(&mut at_limit.as_slice())
            .await
            .unwrap();
        assert!(matches!(frame.kind(), FrameKind::Headers));
        assert_eq!(frame.payload().len(), limit);
        let frame = Stream::accept_bi()
            .upgrade()
            .read_frame_from_buffer(&mut BufferReader::new(&at_limit))
            .unwrap()
            .unwrap();
        assert_eq!(frame.payload().len(), limit);
        let frame = Stream::open_bi()
            .upgrade()
            .read_frame_async(&mut at_limit.as_slice())
            .await
            .unwrap();
        assert_eq!(frame.payload().len(), limit);

        assert!(matches!(
            Stream::accept_bi()
                .upgrade()
                .read_frame_async(&mut over_limit.as_slice())
                .await,
            Err(IoReadError::H3(ErrorCode::ExcessiveLoad))
        ));
        assert!(matches!(
            Stream::accept_bi()
                .upgrade()
                .read_frame_from_buffer(&mut BufferReader::new(&over_limit)),
            Err(ErrorCode::ExcessiveLoad)
        ));
        assert!(matches!(
            Stream::open_bi()
                .upgrade()
                .read_frame_async(&mut over_limit.as_slice())
                .await,
            Err(IoReadError::H3(ErrorCode::ExcessiveLoad))
        ));
    }

    #[tokio::test]
    async fn control_stream_settings_keep_their_limit() {
        let mut control = Vec::new();
        StreamHeader::new_control().write(&mut control).unwrap();

        for (len, accepted) in [(Frame::MAX_PARSE_PAYLOAD_ALLOWED, true), (4097, false)] {
            let stream = [
                control.clone(),
                Frame::serialize_any(SETTINGS, &vec![0; len]),
            ]
            .concat();
            let mut reader = stream.as_slice();
            let mut stream = Stream::accept_uni()
                .upgrade_async(&mut reader)
                .await
                .unwrap();

            match stream.read_frame_async(&mut reader).await {
                Ok(frame) if accepted => assert_eq!(frame.payload().len(), len),
                Err(IoReadError::H3(ErrorCode::ExcessiveLoad)) if !accepted => {}
                other => panic!("{len} bytes: {:?}", other.map(|frame| frame.kind())),
            }
        }
    }

    mod control_stream {
        use super::*;
        use std::future::Future;
        use std::pin::Pin;
        use std::task::Context;
        use std::task::Poll;

        const DATA: VarInt = VarInt::from_u32(0x00);
        const RESERVED: VarInt = VarInt::from_u32(0x21);
        const UNKNOWN: VarInt = VarInt::from_u32(0x0042_4242);

        /// Hands out its data as far as `released`, and is pending beyond that, as a peer
        /// that has stopped sending is.
        struct Released {
            data: Vec<u8>,
            read: usize,
            released: usize,
        }

        impl AsyncRead for Released {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.read == self.released {
                    return Poll::Pending;
                }

                let len = buf.len().min(self.released - self.read);
                buf[..len].copy_from_slice(&self.data[self.read..self.read + len]);
                self.read += len;
                Poll::Ready(Ok(len))
            }
        }

        fn control_stream() -> uniremote::StreamUniRemoteH3 {
            let mut header = Vec::new();
            StreamHeader::new_control().write(&mut header).unwrap();

            match Stream::accept_uni().upgrade(&mut header.as_slice()) {
                Ok(uniremote::MaybeUpgradeH3::H3(stream)) => stream,
                _ => panic!("stream header is complete"),
            }
        }

        fn settings() -> Vec<u8> {
            let mut buffer = Vec::new();
            crate::settings::Settings::builder()
                .build()
                .generate_frame()
                .write(&mut buffer)
                .unwrap();
            buffer
        }

        /// The type and length of a frame, and `sent` bytes of its payload.
        fn frame_start(kind: VarInt, length: VarInt, sent: usize) -> Vec<u8> {
            let mut buffer = Vec::new();
            buffer.put_varint(kind).unwrap();
            buffer.put_varint(length).unwrap();
            buffer.resize(buffer.len() + sent, 0xab);
            buffer
        }

        fn webtransport() -> Vec<u8> {
            Frame::serialize_webtransport(SessionId::maybe_invalid(VarInt::from_u32(0)))
        }

        /// Reads frames from a control stream on which `data` has arrived and nothing more
        /// will, polling each read once: the kinds of the frames read, and the error the
        /// last read ended with, or `None` if it waits for more.
        fn read(data: Vec<u8>) -> (Vec<FrameKind>, Option<IoReadError>) {
            let released = data.len();
            read_resuming(data, released, |_| false)
        }

        /// As [`read`], but with only `released` bytes of `data` arrived at first: each time
        /// a read waits for more, it is dropped, and `more` decides whether to read on.
        fn read_resuming(
            data: Vec<u8>,
            released: usize,
            mut more: impl FnMut(&mut Released) -> bool,
        ) -> (Vec<FrameKind>, Option<IoReadError>) {
            let mut source = Released {
                data,
                read: 0,
                released,
            };
            let mut stream = control_stream();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut kinds = Vec::new();

            loop {
                let polled = {
                    let mut read = std::pin::pin!(stream.read_frame_async(&mut source));
                    read.as_mut().poll(&mut cx)
                };

                match polled {
                    Poll::Ready(Ok(frame)) => kinds.push(frame.kind()),
                    Poll::Ready(Err(error)) => return (kinds, Some(error)),
                    Poll::Pending if more(&mut source) => {}
                    Poll::Pending => return (kinds, None),
                }
            }
        }

        /// RFC 9114 §6.2.1: anything but SETTINGS first is `H3_MISSING_SETTINGS`, decided on
        /// its type, before a length or a payload the peer may never finish sending.
        #[test]
        fn first_frame_other_than_settings_is_refused_on_its_type() {
            for (case, data) in [
                (
                    "reserved, 2^62-1 bytes declared",
                    frame_start(RESERVED, VarInt::MAX, 100),
                ),
                (
                    "reserved, 1 MiB declared",
                    frame_start(RESERVED, VarInt::from_u32(1 << 20), 100),
                ),
                (
                    "unknown, 2^62-1 bytes declared",
                    frame_start(UNKNOWN, VarInt::MAX, 0),
                ),
                (
                    "reserved, then SETTINGS",
                    [Frame::serialize_any(RESERVED, b"reserved"), settings()].concat(),
                ),
                (
                    "unknown, then SETTINGS",
                    [Frame::serialize_any(UNKNOWN, b"unknown"), settings()].concat(),
                ),
                ("DATA", frame_start(DATA, VarInt::from_u32(1000), 10)),
                (
                    "HEADERS",
                    frame_start(HEADERS, VarInt::from_u32(16_384), 10),
                ),
                ("WEBTRANSPORT_STREAM", webtransport()),
            ] {
                let (kinds, end) = read(data);

                assert!(kinds.is_empty(), "{case}: {kinds:?}");
                assert!(
                    matches!(end, Some(IoReadError::H3(ErrorCode::MissingSettings))),
                    "{case}: {end:?}"
                );
            }
        }

        /// The type of a frame followed by the first byte of an 8-byte length.
        fn type_then_partial_length(kind: VarInt) -> Vec<u8> {
            let mut buffer = Vec::new();
            buffer.put_varint(kind).unwrap();
            buffer.push(0xc0);
            buffer
        }

        /// Reads `data`, which arrives a byte at a time, from a control stream, and nothing
        /// more after it.
        fn read_byte_by_byte(data: Vec<u8>) -> (Vec<FrameKind>, Option<IoReadError>) {
            let len = data.len();
            read_resuming(data, 0, |source| {
                source.released += 1;
                source.released <= len
            })
        }

        /// The verdict on a frame's type does not wait for its length, a byte of which may be
        /// all the peer ever sends.
        #[test]
        fn frame_is_refused_on_its_type_before_its_length() {
            for (case, kind) in [("reserved", RESERVED), ("unknown", UNKNOWN), ("DATA", DATA)] {
                let (kinds, end) = read_byte_by_byte(type_then_partial_length(kind));

                assert!(kinds.is_empty(), "{case}: {kinds:?}");
                assert!(
                    matches!(end, Some(IoReadError::H3(ErrorCode::MissingSettings))),
                    "{case}: {end:?}"
                );
            }

            for (case, kind) in [("DATA", DATA), ("HEADERS", HEADERS), ("SETTINGS", SETTINGS)] {
                let (kinds, end) =
                    read_byte_by_byte([settings(), type_then_partial_length(kind)].concat());

                assert!(
                    matches!(kinds.as_slice(), [FrameKind::Settings]),
                    "{case}: {kinds:?}"
                );
                assert!(
                    matches!(end, Some(IoReadError::H3(ErrorCode::FrameUnexpected))),
                    "{case}: {end:?}"
                );
            }
        }

        /// Frames that a control stream never allows are refused on their type too.
        #[test]
        fn frames_never_allowed_are_refused_on_their_type() {
            for (case, frame) in [
                (
                    "HEADERS",
                    frame_start(HEADERS, VarInt::from_u32(16_384), 10),
                ),
                ("DATA", frame_start(DATA, VarInt::from_u32(4096), 10)),
                (
                    "second SETTINGS",
                    frame_start(SETTINGS, VarInt::from_u32(100), 1),
                ),
                ("WEBTRANSPORT_STREAM", webtransport()),
            ] {
                let (kinds, end) = read([settings(), frame].concat());

                assert!(
                    matches!(kinds.as_slice(), [FrameKind::Settings]),
                    "{case}: {kinds:?}"
                );
                assert!(
                    matches!(end, Some(IoReadError::H3(ErrorCode::FrameUnexpected))),
                    "{case}: {end:?}"
                );
            }
        }

        /// Once SETTINGS have arrived, reserved and unknown frames are skipped at any length:
        /// a read waits for the rest of them.
        #[test]
        fn reserved_and_unknown_frames_are_skipped_after_settings() {
            for frame in [
                frame_start(RESERVED, VarInt::MAX, 100),
                frame_start(UNKNOWN, VarInt::from_u32(1 << 20), 100),
            ] {
                let (kinds, end) = read([settings(), frame].concat());

                assert!(
                    matches!(kinds.as_slice(), [FrameKind::Settings]),
                    "{kinds:?}"
                );
                assert!(end.is_none(), "{end:?}");
            }

            let (kinds, end) = read(
                [
                    settings(),
                    Frame::serialize_any(UNKNOWN, &[0; 5000]),
                    Frame::serialize_any(RESERVED, &[0; 5000]),
                ]
                .concat(),
            );
            assert!(
                matches!(
                    kinds.as_slice(),
                    [FrameKind::Settings, FrameKind::Exercise(_)]
                ),
                "{kinds:?}"
            );
            assert!(end.is_none(), "{end:?}");
        }

        /// A read dropped part way through a frame, its header included, resumes where it
        /// stopped, and still judges each frame by its type before its payload.
        #[test]
        fn reads_resume_after_cancel() {
            let data = [
                settings(),
                Frame::serialize_any(RESERVED, b"reserved"),
                Frame::serialize_any(UNKNOWN, b"unknown"),
                Frame::serialize_any(RESERVED, b""),
                frame_start(HEADERS, VarInt::from_u32(16_384), 0),
            ]
            .concat();

            let (kinds, end) = read_byte_by_byte(data);

            assert!(
                matches!(
                    kinds.as_slice(),
                    [
                        FrameKind::Settings,
                        FrameKind::Exercise(_),
                        FrameKind::Exercise(_)
                    ]
                ),
                "{kinds:?}"
            );
            assert!(
                matches!(end, Some(IoReadError::H3(ErrorCode::FrameUnexpected))),
                "{end:?}"
            );
        }

        /// Read from a buffer, a stream applies the same rules once a frame is whole.
        #[test]
        fn frames_read_from_a_buffer() {
            let read_from_buffer = |data: &[u8]| {
                let mut stream = control_stream();
                let mut buffer_reader = BufferReader::new(data);
                let mut kinds = Vec::new();

                loop {
                    match stream.read_frame_from_buffer(&mut buffer_reader) {
                        Ok(Some(frame)) => kinds.push(frame.kind()),
                        Ok(None) => return (kinds, None),
                        Err(error_code) => return (kinds, Some(error_code)),
                    }
                }
            };

            for data in [
                [Frame::serialize_any(RESERVED, b"reserved"), settings()].concat(),
                [Frame::serialize_any(UNKNOWN, b"unknown"), settings()].concat(),
                Frame::serialize_any(DATA, b"data"),
            ] {
                let (kinds, end) = read_from_buffer(&data);
                assert!(kinds.is_empty(), "{kinds:?}");
                assert_eq!(end, Some(ErrorCode::MissingSettings));
            }

            for frame in [
                Frame::serialize_any(HEADERS, b"headers"),
                Frame::serialize_any(SETTINGS, b""),
            ] {
                let (kinds, end) = read_from_buffer(&[settings(), frame].concat());
                assert!(
                    matches!(kinds.as_slice(), [FrameKind::Settings]),
                    "{kinds:?}"
                );
                assert_eq!(end, Some(ErrorCode::FrameUnexpected));
            }
        }
    }

    #[tokio::test]
    async fn uni_remote_header_ended_early_async() {
        let header =
            StreamHeader::new_webtransport(SessionId::maybe_invalid(VarInt::from_u32(0x1000)));
        let mut buffer = Vec::new();
        header.write(&mut buffer).unwrap();
        // Two bytes of type, then two of session ID.
        assert_eq!(buffer.len(), 4);

        for len in 0..buffer.len() {
            match (
                len,
                Stream::accept_uni()
                    .upgrade_async(&mut &buffer[..len])
                    .await,
            ) {
                (0, Err(IoReadError::IO(bytes::IoReadError::ImmediateFin))) => {}
                (1.., Err(IoReadError::IO(bytes::IoReadError::UnexpectedFin))) => {}
                (len, result) => panic!("{len} bytes: {:?}", result.err()),
            }
        }
    }

    mod capsules {
        use super::*;
        use crate::capsule::capsules::CloseWebTransportSession;
        use crate::capsule::Capsule;
        use std::future::Future;
        use std::pin::Pin;
        use std::task::Context;
        use std::task::Poll;

        fn session_stream() -> session::StreamSession {
            Stream::accept_bi()
                .upgrade()
                .into_session(SessionRequest::new("https://localhost/").unwrap())
        }

        fn frame(kind: VarInt, payload: &[u8]) -> Vec<u8> {
            Frame::serialize_any(kind, payload)
        }

        fn data(payload: &[u8]) -> Vec<u8> {
            frame(VarInt::from_u32(0x00), payload)
        }

        fn capsule(kind: u32, payload: &[u8]) -> Vec<u8> {
            let mut buffer = Vec::new();
            buffer.put_varint(VarInt::from_u32(kind)).unwrap();
            buffer
                .put_varint(VarInt::try_from(payload.len() as u64).unwrap())
                .unwrap();
            buffer.put_bytes(payload).unwrap();
            buffer
        }

        fn close_capsule(code: u32, reason: &str) -> Vec<u8> {
            capsule(0x2843, &[&code.to_be_bytes(), reason.as_bytes()].concat())
        }

        /// `DRAIN_WEBTRANSPORT_SESSION`, a capsule this crate does not know.
        fn drain_capsule() -> Vec<u8> {
            capsule(0x78ae, &[])
        }

        fn assert_close(capsule: Result<Capsule, IoReadError>, code: u32, reason: &str) {
            let close = CloseWebTransportSession::with_capsule(&capsule.unwrap()).unwrap();
            assert_eq!(close.error_code(), VarInt::from_u32(code));
            assert_eq!(close.reason(), reason.as_bytes());
        }

        #[tokio::test]
        async fn capsules_across_frames() {
            let close = close_capsule(42, "ledger locked");
            let stream = [
                data(&[drain_capsule().as_slice(), &close[..5]].concat()),
                frame(VarInt::from_u32(0x21), b"reserved"),
                frame(VarInt::from_u32(0x0042_4242), b"unknown"),
                frame(VarInt::from_u32(0x01), b"headers"),
                data(&close[5..]),
            ]
            .concat();
            let mut reader = stream.as_slice();
            let mut session = session_stream();

            assert_close(
                session.read_capsule_async(&mut reader).await,
                42,
                "ledger locked",
            );
            assert!(matches!(
                session.read_capsule_async(&mut reader).await,
                Err(IoReadError::IO(bytes::IoReadError::ImmediateFin))
            ));
        }

        #[tokio::test]
        async fn trailers_up_to_the_field_section_limit_are_skipped() {
            let limit = crate::headers::MAX_FIELD_SECTION_SIZE;
            let close = close_capsule(42, "ledger locked");
            let with_trailers = |len: usize| {
                [
                    data(&close[..5]),
                    frame(HEADERS, &vec![0; len]),
                    data(&close[5..]),
                ]
                .concat()
            };

            let stream = with_trailers(limit);
            assert_close(
                session_stream()
                    .read_capsule_async(&mut stream.as_slice())
                    .await,
                42,
                "ledger locked",
            );

            let stream = with_trailers(limit + 1);
            assert!(matches!(
                session_stream()
                    .read_capsule_async(&mut stream.as_slice())
                    .await,
                Err(IoReadError::H3(ErrorCode::ExcessiveLoad))
            ));
        }

        #[tokio::test]
        async fn capsules_in_one_frame() {
            let stream = data(
                &[
                    drain_capsule(),
                    close_capsule(1, "first"),
                    close_capsule(2, "second"),
                    close_capsule(3, "third")[..3].to_vec(),
                ]
                .concat(),
            );
            let mut reader = stream.as_slice();
            let mut session = session_stream();

            assert_close(session.read_capsule_async(&mut reader).await, 1, "first");
            assert_close(session.read_capsule_async(&mut reader).await, 2, "second");
            assert!(matches!(
                session.read_capsule_async(&mut reader).await,
                Err(IoReadError::H3(ErrorCode::Message))
            ));
        }

        #[tokio::test]
        async fn capsule_ended_early() {
            let close = close_capsule(42, "ledger locked");

            for len in 0..close.len() {
                let stream = data(&close[..len]);
                let result = session_stream()
                    .read_capsule_async(&mut stream.as_slice())
                    .await;

                match (len, result) {
                    (0, Err(IoReadError::IO(bytes::IoReadError::ImmediateFin))) => {}
                    (1.., Err(IoReadError::H3(ErrorCode::Message))) => {}
                    (len, result) => panic!("{len} bytes: {result:?}"),
                }
            }
        }

        #[tokio::test]
        async fn data_frame_ended_early() {
            let stream = data(&close_capsule(42, "ledger locked"));

            for len in 1..stream.len() {
                assert!(matches!(
                    session_stream()
                        .read_capsule_async(&mut &stream[..len])
                        .await,
                    Err(IoReadError::H3(ErrorCode::Frame))
                ));
            }
        }

        #[tokio::test]
        async fn large_unknown_capsule() {
            let stream = data(
                &[
                    capsule(0x29, &vec![0xab; 1 << 20]),
                    close_capsule(42, "ledger locked"),
                ]
                .concat(),
            );

            assert_close(
                session_stream()
                    .read_capsule_async(&mut stream.as_slice())
                    .await,
                42,
                "ledger locked",
            );
        }

        #[tokio::test]
        async fn close_capsule_too_long() {
            let stream = data(&close_capsule(42, &"r".repeat(1025)));

            assert!(matches!(
                session_stream()
                    .read_capsule_async(&mut stream.as_slice())
                    .await,
                Err(IoReadError::H3(ErrorCode::Datagram))
            ));
        }

        #[tokio::test]
        async fn unexpected_frame() {
            let stream = frame(VarInt::from_u32(0x04), b"");

            assert!(matches!(
                session_stream()
                    .read_capsule_async(&mut stream.as_slice())
                    .await,
                Err(IoReadError::H3(ErrorCode::FrameUnexpected))
            ));
        }

        /// Hands out one more byte of its data each time it is read, and is pending in
        /// between.
        struct Trickle {
            data: Vec<u8>,
            read: usize,
            ready: bool,
        }

        impl AsyncRead for Trickle {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<std::io::Result<usize>> {
                if !std::mem::replace(&mut self.ready, false) {
                    return Poll::Pending;
                }

                let len = buf.len().min(1).min(self.data.len() - self.read);
                buf[..len].copy_from_slice(&self.data[self.read..self.read + len]);
                self.read += len;
                Poll::Ready(Ok(len))
            }
        }

        #[test]
        fn capsule_read_resumes_after_cancel() {
            let close = close_capsule(42, "ledger locked");
            let mut source = Trickle {
                data: [
                    data(&[drain_capsule().as_slice(), &close[..5]].concat()),
                    frame(VarInt::from_u32(0x21), b"reserved"),
                    data(&close[5..]),
                ]
                .concat(),
                read: 0,
                ready: false,
            };
            let mut session = session_stream();
            let mut cx = Context::from_waker(std::task::Waker::noop());

            // Each read is dropped as soon as it has to wait for another byte.
            let capsule = loop {
                assert!(source.read < source.data.len(), "no capsule");
                source.ready = true;
                let mut read = std::pin::pin!(session.read_capsule_async(&mut source));
                if let Poll::Ready(result) = read.as_mut().poll(&mut cx) {
                    break result;
                }
            };

            assert_close(capsule, 42, "ledger locked");
            assert_eq!(source.read, source.data.len());
        }
    }
}
