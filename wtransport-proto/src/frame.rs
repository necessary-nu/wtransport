use crate::bytes::BufferReader;
use crate::bytes::BufferWriter;
use crate::bytes::BytesReader;
use crate::bytes::BytesWriter;
use crate::bytes::EndOfBuffer;
use crate::headers::MAX_FIELD_SECTION_SIZE;
use crate::ids::InvalidSessionId;
use crate::ids::SessionId;
use crate::varint::VarInt;
use std::borrow::Cow;

#[cfg(feature = "async")]
use crate::bytes::AsyncRead;

#[cfg(feature = "async")]
use crate::bytes::AsyncWrite;

#[cfg(feature = "async")]
use crate::bytes;

#[cfg(feature = "async")]
use std::pin::Pin;

#[cfg(feature = "async")]
use std::task::{ready, Context, Poll};

/// Error frame parsing.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// Error for unknown frame ID.
    ///
    /// The whole frame has been consumed, so the next frame can be read right after it.
    #[error("cannot parse HTTP3 frame as ID is unknown")]
    UnknownFrame,

    /// Error for invalid session ID.
    #[error("cannot parse HTTP3 frame as session ID is invalid")]
    InvalidSessionId,

    /// The frame's payload is larger than the reader holds whole for a frame of its kind (see
    /// [`FrameKind::max_parse_payload`]). None of the payload has been read.
    #[error("cannot parse HTTP3 frame as payload limit is reached")]
    PayloadTooBig,
}

/// An error during frame I/O read operation.
#[cfg(feature = "async")]
#[cfg_attr(docsrs, doc(cfg(feature = "async")))]
#[derive(Debug, thiserror::Error)]
pub enum IoReadError {
    /// Error during parsing a frame.
    #[error(transparent)]
    Parse(ParseError),

    /// Error due to I/O operation.
    #[error(transparent)]
    IO(bytes::IoReadError),
}

#[cfg(feature = "async")]
impl From<bytes::IoReadError> for IoReadError {
    #[inline(always)]
    fn from(io_error: bytes::IoReadError) -> Self {
        IoReadError::IO(io_error)
    }
}

/// An error during frame I/O write operation.
#[cfg(feature = "async")]
pub type IoWriteError = bytes::IoWriteError;

/// Alias for [`Frame<'static>`](Frame);
pub type FrameOwned = Frame<'static>;

/// An HTTP3 [`Frame`] type.
#[derive(Copy, Clone, Debug)]
pub enum FrameKind {
    /// DATA frame type.
    Data,

    /// HEADERS frame type.
    Headers,

    /// SETTINGS frame type.
    Settings,

    /// WebTransport frame type.
    WebTransport,

    /// Exercise frame.
    Exercise(VarInt),
}

impl FrameKind {
    /// Checks whether an `id` is valid for a [`FrameKind::Exercise`].
    #[inline(always)]
    pub const fn is_id_exercise(id: VarInt) -> bool {
        id.into_inner() >= 0x21 && (id.into_inner() - 0x21).is_multiple_of(0x1f)
    }

    pub(crate) const fn parse(id: VarInt) -> Option<Self> {
        match id {
            frame_kind_ids::DATA => Some(FrameKind::Data),
            frame_kind_ids::HEADERS => Some(FrameKind::Headers),
            frame_kind_ids::SETTINGS => Some(FrameKind::Settings),
            frame_kind_ids::WEBTRANSPORT_STREAM => Some(FrameKind::WebTransport),
            id if FrameKind::is_id_exercise(id) => Some(FrameKind::Exercise(id)),
            _ => None,
        }
    }

    const fn id(self) -> VarInt {
        match self {
            FrameKind::Data => frame_kind_ids::DATA,
            FrameKind::Headers => frame_kind_ids::HEADERS,
            FrameKind::Settings => frame_kind_ids::SETTINGS,
            FrameKind::WebTransport => frame_kind_ids::WEBTRANSPORT_STREAM,
            FrameKind::Exercise(id) => id,
        }
    }

    /// The largest payload, in bytes, of a frame of this kind that [`Frame::read`] and its
    /// asynchronous counterparts hold whole: of a larger one they return
    /// [`ParseError::PayloadTooBig`] without reading any of it, which a stream reports as
    /// [`ErrorCode::ExcessiveLoad`](crate::error::ErrorCode::ExcessiveLoad).
    ///
    /// For a HEADERS frame it is [`MAX_FIELD_SECTION_SIZE`], the field section size this crate
    /// accepts and advertises as `SETTINGS_MAX_FIELD_SECTION_SIZE`. An encoder that does not
    /// pad, and Huffman-codes a string only where that shortens it, encodes a field line in
    /// fewer bytes than the 32 that RFC 9114 §4.2.2 adds to its name and value, so a section
    /// within the limit fits in a frame within it. For every other kind it is
    /// [`Frame::MAX_PARSE_PAYLOAD_ALLOWED`].
    pub const fn max_parse_payload(self) -> usize {
        match self {
            FrameKind::Headers => MAX_FIELD_SECTION_SIZE,
            _ => Frame::MAX_PARSE_PAYLOAD_ALLOWED,
        }
    }
}

/// An HTTP3 frame.
///
/// [`Debug`](std::fmt::Debug) shows the length of the payload, not its bytes: the payload of a
/// HEADERS frame carries field values, credentials such as `authorization` among them.
pub struct Frame<'a> {
    kind: FrameKind,
    payload: Cow<'a, [u8]>,
    session_id: Option<SessionId>,
}

impl std::fmt::Debug for Frame<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("kind", &self.kind)
            .field("payload_len", &self.payload.len())
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl<'a> Frame<'a> {
    /// The largest payload, in bytes, of a frame other than HEADERS that [`Frame::read`] and
    /// its asynchronous counterparts hold whole, and of an unknown frame that [`Frame::read`]
    /// consumes: of a larger one they return [`ParseError::PayloadTooBig`].
    ///
    /// A HEADERS frame may be larger: see [`FrameKind::max_parse_payload`].
    pub const MAX_PARSE_PAYLOAD_ALLOWED: usize = 4096;

    /// Creates a new frame of type [`FrameKind::Headers`].
    ///
    /// # Panics
    ///
    /// Panics if the `payload` size if greater than [`VarInt::MAX`].
    #[inline(always)]
    pub fn new_headers(payload: Cow<'a, [u8]>) -> Self {
        Self::new(FrameKind::Headers, payload, None)
    }

    /// Creates a new frame of type [`FrameKind::Settings`].
    ///
    /// # Panics
    ///
    /// Panics if the `payload` size if greater than [`VarInt::MAX`].
    #[inline(always)]
    pub fn new_settings(payload: Cow<'a, [u8]>) -> Self {
        Self::new(FrameKind::Settings, payload, None)
    }

    /// Creates a new frame of type [`FrameKind::WebTransport`].
    #[inline(always)]
    pub fn new_webtransport(session_id: SessionId) -> Self {
        Self::new(
            FrameKind::WebTransport,
            Cow::Owned(Default::default()),
            Some(session_id),
        )
    }

    /// Creates a new frame of type [`FrameKind::Data`].
    ///
    /// # Panics
    ///
    /// Panics if the `payload` size if greater than [`VarInt::MAX`].
    #[inline(always)]
    pub fn new_data(payload: Cow<'a, [u8]>) -> Self {
        Self::new(FrameKind::Data, payload, None)
    }

    /// Creates a new frame of type [`FrameKind::Exercise`].
    ///
    /// # Panics
    ///
    /// * Panics if the `payload` size if greater than [`VarInt::MAX`].
    /// * Panics if `id` is not a valid exercise (see [`FrameKind::is_id_exercise`]).
    #[inline(always)]
    pub fn new_exercise(id: VarInt, payload: Cow<'a, [u8]>) -> Self {
        assert!(FrameKind::is_id_exercise(id));
        Self::new(FrameKind::Exercise(id), payload, None)
    }

    /// Reads a [`Frame`] from a [`BytesReader`].
    ///
    /// It returns [`None`] if the `bytes_reader` does not contain enough bytes
    /// to parse an entire frame.
    ///
    /// The payload of a frame of a known kind is limited in size as
    /// [`FrameKind::max_parse_payload`] says.
    ///
    /// An unknown frame is consumed whole before [`ParseError::UnknownFrame`] is returned,
    /// so the next frame can be read right after it. Its payload is limited in size to
    /// [`Frame::MAX_PARSE_PAYLOAD_ALLOWED`].
    ///
    /// In case [`None`] or [`Err`], `bytes_reader` might be partially read.
    pub fn read<R>(bytes_reader: &mut R) -> Result<Option<Self>, ParseError>
    where
        R: BytesReader<'a>,
    {
        let kind = match bytes_reader.get_varint() {
            Some(kind_id) => FrameKind::parse(kind_id),
            None => return Ok(None),
        };

        if matches!(kind, Some(FrameKind::WebTransport)) {
            let session_id = match bytes_reader.get_varint() {
                Some(session_id) => SessionId::try_from_varint(session_id)
                    .map_err(|InvalidSessionId| ParseError::InvalidSessionId)?,
                None => return Ok(None),
            };

            Ok(Some(Self::new_webtransport(session_id)))
        } else {
            let payload_len = match bytes_reader.get_varint() {
                Some(payload_len) => payload_len.into_inner(),
                None => return Ok(None),
            };

            let limit = kind.map_or(
                Self::MAX_PARSE_PAYLOAD_ALLOWED,
                FrameKind::max_parse_payload,
            );

            // Compared before narrowing, which on a 32-bit target would truncate a large
            // length to a small one that passes the limit.
            if payload_len > limit as u64 {
                return Err(ParseError::PayloadTooBig);
            }

            let Some(payload) = bytes_reader.get_bytes(payload_len as usize) else {
                return Ok(None);
            };

            // Unknown frames are discarded only once their payload is consumed (RFC 9114 §9).
            let kind = kind.ok_or(ParseError::UnknownFrame)?;

            Ok(Some(Self::new(kind, Cow::Borrowed(payload), None)))
        }
    }

    /// Reads a [`Frame`] from a `reader`.
    ///
    /// The payload of a frame of a known kind other than a reserved one is limited in size as
    /// [`FrameKind::max_parse_payload`] says.
    ///
    /// An unknown frame is consumed whole before [`ParseError::UnknownFrame`] is returned,
    /// so the next frame can be read right after it. Its payload is skipped as it arrives,
    /// without being buffered, so unlike that of a known frame its size is not limited.
    ///
    /// A reserved frame ([`FrameKind::Exercise`]) carries nothing (RFC 9114 §7.2.8), so its
    /// payload is skipped in the same way and it is returned with an empty payload.
    ///
    /// Not cancel-safe: see [`FrameReader`] for a version that is.
    #[cfg(feature = "async")]
    #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
    pub async fn read_async<R>(reader: &mut R) -> Result<Frame<'a>, IoReadError>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        FrameReader::default().read_async(reader).await
    }

    /// Reads a [`Frame`] from a [`BufferReader`].
    ///
    /// It returns [`None`] if the `buffer_reader` does not contain enough bytes
    /// to parse an entire frame.
    ///
    /// In case [`None`] or [`Err`], `buffer_reader` offset is not advanced, except
    /// for [`ParseError::UnknownFrame`], which advances it past the discarded frame.
    pub fn read_from_buffer(
        buffer_reader: &mut BufferReader<'a>,
    ) -> Result<Option<Self>, ParseError> {
        let mut buffer_reader_child = buffer_reader.child();

        match Self::read(&mut *buffer_reader_child) {
            Ok(Some(frame)) => {
                buffer_reader_child.commit();
                Ok(Some(frame))
            }
            Err(ParseError::UnknownFrame) => {
                buffer_reader_child.commit();
                Err(ParseError::UnknownFrame)
            }
            result => result,
        }
    }

    /// Writes a [`Frame`] into a [`BytesWriter`].
    ///
    /// It returns [`Err`] if the `bytes_writer` does not have enough capacity
    /// to write the entire frame.
    /// See [`Self::write_size`] to retrieve the exact amount of required capacity.
    ///
    /// In case [`Err`], `bytes_writer` might be partially written.
    ///
    /// # Panics
    ///
    /// Panics if the payload size if greater than [`VarInt::MAX`].
    pub fn write<W>(&self, bytes_writer: &mut W) -> Result<(), EndOfBuffer>
    where
        W: BytesWriter,
    {
        bytes_writer.put_varint(self.kind.id())?;

        if let Some(session_id) = self.session_id() {
            bytes_writer.put_varint(session_id.into_varint())?;
        } else {
            bytes_writer.put_varint(
                VarInt::try_from(self.payload.len() as u64)
                    .expect("Payload cannot be larger than varint max"),
            )?;
            bytes_writer.put_bytes(&self.payload)?;
        }

        Ok(())
    }

    /// Writes a [`Frame`] into a `writer`.
    ///
    /// # Panics
    ///
    /// Panics if the payload size if greater than [`VarInt::MAX`].
    #[cfg(feature = "async")]
    #[cfg_attr(docsrs, doc(cfg(feature = "async")))]
    pub async fn write_async<W>(&self, writer: &mut W) -> Result<(), IoWriteError>
    where
        W: AsyncWrite + Unpin + ?Sized,
    {
        use crate::bytes::BytesWriterAsync;

        writer.put_varint(self.kind.id()).await?;

        if let Some(session_id) = self.session_id() {
            writer.put_varint(session_id.into_varint()).await?;
        } else {
            writer
                .put_varint(
                    VarInt::try_from(self.payload.len() as u64)
                        .expect("Payload cannot be larger than varint max"),
                )
                .await?;
            writer.put_buffer(&self.payload).await?;
        }

        Ok(())
    }

    /// Writes this [`Frame`] into a buffer via [`BufferWriter`].
    ///
    /// In case [`Err`], `buffer_writer` is not advanced.
    ///
    /// # Panics
    ///
    /// Panics if the payload size if greater than [`VarInt::MAX`].
    pub fn write_to_buffer(&self, buffer_writer: &mut BufferWriter) -> Result<(), EndOfBuffer> {
        if buffer_writer.capacity() < self.write_size() {
            return Err(EndOfBuffer);
        }

        self.write(buffer_writer)
            .expect("Enough capacity for frame");

        Ok(())
    }

    /// Returns the needed capacity to write this frame into a buffer.
    pub fn write_size(&self) -> usize {
        if let Some(session_id) = self.session_id() {
            self.kind.id().size() + session_id.into_varint().size()
        } else {
            self.kind.id().size()
                + VarInt::try_from(self.payload.len() as u64)
                    .expect("Payload cannot be larger than varint max")
                    .size()
                + self.payload.len()
        }
    }

    /// Returns the [`FrameKind`] of this [`Frame`].
    #[inline(always)]
    pub const fn kind(&self) -> FrameKind {
        self.kind
    }

    /// Returns the payload of this [`Frame`].
    #[inline(always)]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Returns the [`SessionId`] if frame is [`FrameKind::WebTransport`],
    /// otherwise returns [`None`].
    #[inline(always)]
    pub fn session_id(&self) -> Option<SessionId> {
        matches!(self.kind, FrameKind::WebTransport).then(|| {
            self.session_id
                .expect("WebTransport frame contains session id")
        })
    }

    /// # Panics
    ///
    /// Panics if the `payload` size if greater than [`VarInt::MAX`].
    fn new(kind: FrameKind, payload: Cow<'a, [u8]>, session_id: Option<SessionId>) -> Self {
        if let FrameKind::Exercise(id) = kind {
            debug_assert!(FrameKind::is_id_exercise(id));
        } else if let FrameKind::WebTransport = kind {
            debug_assert!(payload.is_empty());
            debug_assert!(session_id.is_some());
        }

        assert!(payload.len() <= VarInt::MAX.into_inner() as usize);

        Self {
            kind,
            payload,
            session_id,
        }
    }

    #[cfg(test)]
    pub(crate) fn into_owned<'b>(self) -> Frame<'b> {
        Frame {
            kind: self.kind,
            payload: Cow::Owned(self.payload.into_owned()),
            session_id: self.session_id,
        }
    }

    #[cfg(test)]
    pub(crate) fn serialize_any(kind: VarInt, payload: &[u8]) -> Vec<u8> {
        let mut buffer = Vec::new();

        Self {
            kind: FrameKind::Exercise(kind),
            payload: Cow::Owned(payload.to_vec()),
            session_id: None,
        }
        .write(&mut buffer)
        .unwrap();

        buffer
    }

    #[cfg(test)]
    pub(crate) fn serialize_webtransport(session_id: SessionId) -> Vec<u8> {
        let mut buffer = Vec::new();

        Self {
            kind: FrameKind::WebTransport,
            payload: Cow::Owned(Default::default()),
            session_id: Some(session_id),
        }
        .write(&mut buffer)
        .unwrap();

        buffer
    }
}

/// Reads [`Frame`]s from a stream, keeping its progress through the current frame.
///
/// [`Frame::read_async`] keeps that progress in its future, so dropping the future part
/// way through a frame loses the bytes it has consumed and leaves the stream mid-frame.
/// Here it lives in the `FrameReader`, so [`Self::read_async`] is cancel-safe: a read
/// dropped part way through a frame resumes where it stopped when called again.
#[cfg(feature = "async")]
#[cfg_attr(docsrs, doc(cfg(feature = "async")))]
#[derive(Debug, Default)]
pub struct FrameReader {
    /// The frame type, then the payload length or, for a WebTransport frame, the session ID.
    header: [u8; 2 * VarInt::MAX_SIZE],
    header_len: usize,
    /// The payload of a known frame, allocated once its length is known.
    payload: Vec<u8>,
    /// How much of the payload has been read, or skipped for a frame that is discarded.
    payload_read: u64,
}

/// What [`FrameReader::poll_read_data`] read.
#[cfg(feature = "async")]
#[derive(Debug)]
pub(crate) enum DataRead {
    /// This many bytes of DATA frame payload, at the start of the buffer. Never zero.
    Data(usize),

    /// A frame of another kind.
    Frame(Frame<'static>),
}

#[cfg(feature = "async")]
impl FrameReader {
    /// Reads the next frame from `reader`, which must be the stream this reader was
    /// reading if a previous call was dropped part way through a frame.
    ///
    /// Cancel-safe. Otherwise behaves as [`Frame::read_async`].
    pub async fn read_async<R>(&mut self, reader: &mut R) -> Result<Frame<'static>, IoReadError>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        std::future::poll_fn(|cx| self.poll_read(cx, reader)).await
    }

    pub(crate) fn poll_read<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
    ) -> Poll<Result<Frame<'static>, IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let result = ready!(self.poll_frame(cx, reader));
        self.reset();
        Poll::Ready(result)
    }

    /// Reads the type of the next frame and returns it, so that the frame can be judged by
    /// its type before any more of it is read: not a byte of its length, which a peer may
    /// never finish sending, nor of its payload. The frame is left for [`Self::poll_read`],
    /// which resumes after the type.
    ///
    /// Like [`Self::read_async`], it keeps its progress in the reader: polled again before
    /// the frame has been read, it returns the same type without reading anything.
    pub(crate) fn poll_kind<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
    ) -> Poll<Result<VarInt, IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        match ready!(self.poll_kind_id(cx, reader)) {
            Ok(kind_id) => Poll::Ready(Ok(kind_id)),
            Err(error) => {
                self.reset();
                Poll::Ready(Err(error))
            }
        }
    }

    /// Reads the payload of DATA frames from `reader` into `buffer` as it arrives, rather
    /// than one frame at a time, so the size of a DATA frame is not limited. Frames of any
    /// other kind are returned as [`Self::read_async`] returns them.
    ///
    /// `buffer` must not be empty. Like [`Self::read_async`], it keeps its progress in the
    /// reader, so a read left pending resumes where it stopped.
    pub(crate) fn poll_read_data<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        buffer: &mut [u8],
    ) -> Poll<Result<DataRead, IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        debug_assert!(!buffer.is_empty());

        loop {
            let (kind_id, length) = match ready!(self.poll_full_header(cx, reader)) {
                Ok(header) => header,
                Err(error) => {
                    self.reset();
                    return Poll::Ready(Err(error));
                }
            };

            if kind_id != frame_kind_ids::DATA {
                return self
                    .poll_read(cx, reader)
                    .map(|result| result.map(DataRead::Frame));
            }

            let remaining = length.into_inner() - self.payload_read;

            if remaining == 0 {
                self.reset();
                continue;
            }

            let len = remaining.min(buffer.len() as u64) as usize;

            return match ready!(Self::poll_read_some(cx, reader, &mut buffer[..len])) {
                Ok(read) => {
                    self.payload_read += read as u64;

                    if self.payload_read == length.into_inner() {
                        self.reset();
                    }

                    Poll::Ready(Ok(DataRead::Data(read)))
                }
                Err(error) => {
                    self.reset();
                    Poll::Ready(Err(error))
                }
            };
        }
    }

    /// Forgets the frame being read, which is over: read in full or failed.
    fn reset(&mut self) {
        self.header_len = 0;
        self.payload = Vec::new();
        self.payload_read = 0;
    }

    fn poll_kind_id<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
    ) -> Poll<Result<VarInt, IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        // A varint's first byte gives its size.
        ready!(self.poll_header(cx, reader, 1))?;
        let kind_end = VarInt::parse_size(self.header[0]);
        ready!(self.poll_header(cx, reader, kind_end))?;

        let kind_id = BufferReader::new(&self.header[..kind_end])
            .get_varint()
            .expect("Frame type is complete");

        Poll::Ready(Ok(kind_id))
    }

    /// Reads the frame type and the varint that follows it: the payload length or, for a
    /// WebTransport frame, the session ID.
    fn poll_full_header<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
    ) -> Poll<Result<(VarInt, VarInt), IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let kind_id = ready!(self.poll_kind_id(cx, reader))?;
        let kind_end = VarInt::parse_size(self.header[0]);
        ready!(self.poll_header(cx, reader, kind_end + 1))?;
        let header_end = kind_end + VarInt::parse_size(self.header[kind_end]);
        ready!(self.poll_header(cx, reader, header_end))?;

        let value = BufferReader::new(&self.header[kind_end..header_end])
            .get_varint()
            .expect("Header is complete");

        Poll::Ready(Ok((kind_id, value)))
    }

    fn poll_frame<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
    ) -> Poll<Result<Frame<'static>, IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let (kind_id, value) = ready!(self.poll_full_header(cx, reader))?;

        match FrameKind::parse(kind_id) {
            Some(FrameKind::WebTransport) => {
                let session_id = SessionId::try_from_varint(value)
                    .map_err(|InvalidSessionId| IoReadError::Parse(ParseError::InvalidSessionId))?;

                Poll::Ready(Ok(Frame::new_webtransport(session_id)))
            }
            Some(FrameKind::Exercise(id)) => {
                ready!(self.poll_skip_payload(cx, reader, value))?;
                Poll::Ready(Ok(Frame::new_exercise(id, Cow::Owned(Vec::new()))))
            }
            Some(kind) => {
                if value.into_inner() > kind.max_parse_payload() as u64 {
                    return Poll::Ready(Err(IoReadError::Parse(ParseError::PayloadTooBig)));
                }

                // Does nothing once the payload is allocated.
                self.payload.resize(value.into_inner() as usize, 0);

                while self.payload_read < value.into_inner() {
                    let read = ready!(Self::poll_read_some(
                        cx,
                        reader,
                        &mut self.payload[self.payload_read as usize..]
                    ))?;
                    self.payload_read += read as u64;
                }

                let payload = std::mem::take(&mut self.payload);
                Poll::Ready(Ok(Frame::new(kind, Cow::Owned(payload), None)))
            }
            None => {
                // Unknown frames are discarded (RFC 9114 §9).
                ready!(self.poll_skip_payload(cx, reader, value))?;
                Poll::Ready(Err(IoReadError::Parse(ParseError::UnknownFrame)))
            }
        }
    }

    /// Reads and discards a payload of `length` bytes, without buffering it.
    fn poll_skip_payload<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        length: VarInt,
    ) -> Poll<Result<(), IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let mut discard = [0; 256];

        while self.payload_read < length.into_inner() {
            let remaining = length.into_inner() - self.payload_read;
            let len = remaining.min(discard.len() as u64) as usize;
            let read = ready!(Self::poll_read_some(cx, reader, &mut discard[..len]))?;
            self.payload_read += read as u64;
        }

        Poll::Ready(Ok(()))
    }

    /// Reads into the header until it holds `end` bytes.
    fn poll_header<R>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        end: usize,
    ) -> Poll<Result<(), IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        while self.header_len < end {
            match ready!(Self::poll_read_some(
                cx,
                reader,
                &mut self.header[self.header_len..end]
            )) {
                Ok(read) => self.header_len += read,
                // A stream that ends between frames ends cleanly.
                Err(IoReadError::IO(bytes::IoReadError::UnexpectedFin)) if self.header_len == 0 => {
                    return Poll::Ready(Err(IoReadError::IO(bytes::IoReadError::ImmediateFin)));
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Reads at least one byte into `buffer`, which must not be empty.
    fn poll_read_some<R>(
        cx: &mut Context<'_>,
        reader: &mut R,
        buffer: &mut [u8],
    ) -> Poll<Result<usize, IoReadError>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        let read =
            ready!(Pin::new(reader).poll_read(cx, buffer)).map_err(bytes::IoReadError::from)?;

        if read == 0 {
            // Only ever called mid-frame, except as handled by `poll_header`.
            return Poll::Ready(Err(IoReadError::IO(bytes::IoReadError::UnexpectedFin)));
        }

        Poll::Ready(Ok(read))
    }
}

mod frame_kind_ids {
    use crate::varint::VarInt;

    pub const DATA: VarInt = VarInt::from_u32(0x00);
    pub const HEADERS: VarInt = VarInt::from_u32(0x01);
    pub const SETTINGS: VarInt = VarInt::from_u32(0x04);
    pub const WEBTRANSPORT_STREAM: VarInt = VarInt::from_u32(0x41);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headers::Headers;
    use crate::settings::Settings;

    #[test]
    fn settings() {
        let settings = Settings::builder()
            .qpack_blocked_streams(VarInt::from_u32(1))
            .qpack_max_table_capacity(VarInt::from_u32(2))
            .enable_h3_datagrams()
            .enable_webtransport()
            .webtransport_max_sessions(VarInt::from_u32(3))
            .build();

        let frame = settings.generate_frame();
        assert!(frame.session_id().is_none());
        assert!(matches!(frame.kind(), FrameKind::Settings));

        let frame = utils::assert_serde(frame);
        Settings::with_frame(&frame).unwrap();
    }

    #[tokio::test]
    async fn settings_async() {
        let settings = Settings::builder()
            .qpack_blocked_streams(VarInt::from_u32(1))
            .qpack_max_table_capacity(VarInt::from_u32(2))
            .enable_h3_datagrams()
            .enable_webtransport()
            .webtransport_max_sessions(VarInt::from_u32(3))
            .build();

        let frame = settings.generate_frame();
        assert!(frame.session_id().is_none());
        assert!(matches!(frame.kind(), FrameKind::Settings));

        let frame = utils::assert_serde_async(frame).await;
        Settings::with_frame(&frame).unwrap();
    }

    #[test]
    fn headers() {
        let headers = Headers::try_from_iter([("key1", "value1")]).unwrap();

        let frame = headers.generate_frame();
        assert!(frame.session_id().is_none());
        assert!(matches!(frame.kind(), FrameKind::Headers));

        let frame = utils::assert_serde(frame);
        Headers::with_frame(&frame).unwrap();
    }

    #[test]
    fn debug_shows_no_payload() {
        let secret = "zzsecrettoken";
        let headers = Headers::try_from_iter([("authorization", secret)]).unwrap();
        let frame = headers.generate_frame();

        let printed = format!("{frame:?}");
        assert!(printed.contains("Headers"), "{printed}");
        assert!(
            printed.contains(&format!("payload_len: {}", frame.payload().len())),
            "{printed}"
        );
        assert!(!printed.contains(secret), "{printed}");
        let tail = &frame.payload()[frame.payload().len() - 4..];
        for bytes in [format!("{tail:?}"), format!("{tail:x?}")] {
            assert!(
                !printed.contains(bytes.trim_matches(['[', ']'])),
                "{printed}"
            );
        }
    }

    #[tokio::test]
    async fn headers_async() {
        let headers = Headers::try_from_iter([("key1", "value1")]).unwrap();

        let frame = headers.generate_frame();
        assert!(frame.session_id().is_none());
        assert!(matches!(frame.kind(), FrameKind::Headers));

        let frame = utils::assert_serde_async(frame).await;
        Headers::with_frame(&frame).unwrap();
    }

    #[test]
    fn webtransport() {
        let session_id = SessionId::try_from_varint(VarInt::from_u32(0)).unwrap();
        let frame = Frame::new_webtransport(session_id);

        assert!(frame.payload().is_empty());
        assert!(matches!(frame.session_id(), Some(x) if x == session_id));
        assert!(matches!(frame.kind(), FrameKind::WebTransport));

        let frame = utils::assert_serde(frame);

        assert!(frame.payload().is_empty());
        assert!(matches!(frame.session_id(), Some(x) if x == session_id));
        assert!(matches!(frame.kind(), FrameKind::WebTransport));
    }

    #[tokio::test]
    async fn webtransport_async() {
        let session_id = SessionId::try_from_varint(VarInt::from_u32(0)).unwrap();
        let frame = Frame::new_webtransport(session_id);

        assert!(frame.payload().is_empty());
        assert!(matches!(frame.session_id(), Some(x) if x == session_id));
        assert!(matches!(frame.kind(), FrameKind::WebTransport));

        let frame = utils::assert_serde_async(frame).await;

        assert!(frame.payload().is_empty());
        assert!(matches!(frame.session_id(), Some(x) if x == session_id));
        assert!(matches!(frame.kind(), FrameKind::WebTransport));
    }

    #[test]
    fn read_eof() {
        let buffer = Frame::serialize_any(FrameKind::Data.id(), b"This is a test payload");
        assert!(Frame::read(&mut &buffer[..buffer.len() - 1])
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn read_eof_async() {
        let buffer = Frame::serialize_any(FrameKind::Data.id(), b"This is a test payload");

        for len in 0..buffer.len() {
            let result = Frame::read_async(&mut &buffer[..len]).await;

            match len {
                0 => assert!(matches!(
                    result,
                    Err(IoReadError::IO(bytes::IoReadError::ImmediateFin))
                )),
                _ => assert!(matches!(
                    result,
                    Err(IoReadError::IO(bytes::IoReadError::UnexpectedFin))
                )),
            }
        }
    }

    #[tokio::test]
    async fn read_eof_webtransport_async() {
        let session_id = SessionId::try_from_varint(VarInt::from_u32(0)).unwrap();
        let buffer = Frame::serialize_webtransport(session_id);

        for len in 0..buffer.len() {
            let result = Frame::read_async(&mut &buffer[..len]).await;

            match len {
                0 => assert!(matches!(
                    result,
                    Err(IoReadError::IO(bytes::IoReadError::ImmediateFin))
                )),
                _ => assert!(matches!(
                    result,
                    Err(IoReadError::IO(bytes::IoReadError::UnexpectedFin))
                )),
            }
        }
    }

    #[test]
    fn unknown_frame() {
        let mut buffer =
            Frame::serialize_any(VarInt::from_u32(0x0042_4242), b"This is a test payload");
        buffer.extend(Frame::serialize_any(FrameKind::Data.id(), b"next"));
        let mut reader = buffer.as_slice();

        assert!(matches!(
            Frame::read(&mut reader),
            Err(ParseError::UnknownFrame)
        ));

        let frame = Frame::read(&mut reader).unwrap().unwrap();
        assert!(matches!(frame.kind(), FrameKind::Data));
        assert_eq!(frame.payload(), b"next");
        assert!(reader.is_empty());
    }

    #[tokio::test]
    async fn unknown_frame_async() {
        let mut buffer =
            Frame::serialize_any(VarInt::from_u32(0x0042_4242), b"This is a test payload");
        buffer.extend(Frame::serialize_any(FrameKind::Data.id(), b"next"));
        let mut reader = buffer.as_slice();

        assert!(matches!(
            Frame::read_async(&mut reader).await,
            Err(IoReadError::Parse(ParseError::UnknownFrame))
        ));

        let frame = Frame::read_async(&mut reader).await.unwrap();
        assert!(matches!(frame.kind(), FrameKind::Data));
        assert_eq!(frame.payload(), b"next");
        assert!(reader.is_empty());
    }

    #[test]
    fn unknown_frame_from_buffer() {
        let buffer = Frame::serialize_any(VarInt::from_u32(0x0042_4242), b"This is a test payload");

        for len in 0..buffer.len() {
            let mut buffer_reader = BufferReader::new(&buffer[..len]);
            assert!(Frame::read_from_buffer(&mut buffer_reader)
                .unwrap()
                .is_none());
            assert_eq!(buffer_reader.offset(), 0);
        }

        let mut buffer_reader = BufferReader::new(&buffer);
        assert!(matches!(
            Frame::read_from_buffer(&mut buffer_reader),
            Err(ParseError::UnknownFrame)
        ));
        assert_eq!(buffer_reader.offset(), buffer.len());
    }

    #[test]
    fn invalid_session_id() {
        let invalid_session_id = SessionId::maybe_invalid(VarInt::from_u32(1));
        let buffer = Frame::serialize_webtransport(invalid_session_id);

        assert!(matches!(
            Frame::read(&mut buffer.as_slice()),
            Err(ParseError::InvalidSessionId)
        ));
    }

    #[tokio::test]
    async fn invalid_session_id_async() {
        let invalid_session_id = SessionId::maybe_invalid(VarInt::from_u32(1));
        let buffer = Frame::serialize_webtransport(invalid_session_id);

        assert!(matches!(
            Frame::read_async(&mut buffer.as_slice()).await,
            Err(IoReadError::Parse(ParseError::InvalidSessionId))
        ));
    }

    #[test]
    fn payload_too_big() {
        let mut buffer = Vec::new();
        buffer.put_varint(FrameKind::Data.id()).unwrap();
        buffer
            .put_varint(VarInt::from_u32(
                Frame::MAX_PARSE_PAYLOAD_ALLOWED as u32 + 1,
            ))
            .unwrap();

        assert!(matches!(
            Frame::read_from_buffer(&mut BufferReader::new(&buffer)),
            Err(ParseError::PayloadTooBig)
        ));
    }

    #[test]
    fn payload_too_big_beyond_u32() {
        // Truncated to 32 bits the length is 4, which the payload that follows satisfies.
        let mut buffer = Vec::new();
        buffer.put_varint(FrameKind::Data.id()).unwrap();
        buffer
            .put_varint(VarInt::try_from((1u64 << 32) + 4).unwrap())
            .unwrap();
        buffer.put_bytes(b"next").unwrap();

        assert!(matches!(
            Frame::read(&mut buffer.as_slice()),
            Err(ParseError::PayloadTooBig)
        ));
        assert!(matches!(
            Frame::read_from_buffer(&mut BufferReader::new(&buffer)),
            Err(ParseError::PayloadTooBig)
        ));
    }

    #[tokio::test]
    async fn payload_too_big_async() {
        let mut buffer = Vec::new();
        buffer.put_varint(FrameKind::Data.id()).unwrap();
        buffer
            .put_varint(VarInt::from_u32(
                Frame::MAX_PARSE_PAYLOAD_ALLOWED as u32 + 1,
            ))
            .unwrap();

        assert!(matches!(
            Frame::read_async(&mut &*buffer).await,
            Err(IoReadError::Parse(ParseError::PayloadTooBig)),
        ));
    }

    /// Each kind of frame held whole, with the largest payload it may have.
    fn kinds_and_limits() -> [(FrameKind, usize); 4] {
        [
            (FrameKind::Headers, MAX_FIELD_SECTION_SIZE),
            (FrameKind::Data, 4096),
            (FrameKind::Settings, 4096),
            (FrameKind::Exercise(VarInt::from_u32(0x21)), 4096),
        ]
    }

    #[test]
    fn payload_limit_by_kind() {
        for (kind, limit) in kinds_and_limits() {
            assert_eq!(kind.max_parse_payload(), limit, "{kind:?}");

            let buffer = Frame::serialize_any(kind.id(), &vec![0; limit]);
            let frame = Frame::read(&mut buffer.as_slice()).unwrap().unwrap();
            assert_eq!(frame.payload().len(), limit, "{kind:?}");

            let buffer = Frame::serialize_any(kind.id(), &vec![0; limit + 1]);
            assert!(
                matches!(
                    Frame::read(&mut buffer.as_slice()),
                    Err(ParseError::PayloadTooBig)
                ),
                "{kind:?}"
            );
        }
    }

    #[tokio::test]
    async fn payload_limit_by_kind_async() {
        // Reserved frames are skipped rather than held, so they have no limit here.
        for (kind, limit) in &kinds_and_limits()[..3] {
            let buffer = Frame::serialize_any(kind.id(), &vec![0; *limit]);
            let frame = Frame::read_async(&mut buffer.as_slice()).await.unwrap();
            assert_eq!(frame.payload().len(), *limit, "{kind:?}");

            // Refused as soon as its length is read: none of the payload is read or held.
            let buffer = Frame::serialize_any(kind.id(), &vec![0; limit + 1]);
            let mut reader = buffer.as_slice();
            let mut frame_reader = FrameReader::default();
            assert!(
                matches!(
                    frame_reader.read_async(&mut reader).await,
                    Err(IoReadError::Parse(ParseError::PayloadTooBig))
                ),
                "{kind:?}"
            );
            assert_eq!(reader.len(), limit + 1, "{kind:?}");

            // Nor is room made for it: room for this one would be more than any memory.
            let mut buffer = Vec::new();
            buffer.put_varint(kind.id()).unwrap();
            buffer.put_varint(VarInt::MAX).unwrap();
            assert!(
                matches!(
                    frame_reader.read_async(&mut buffer.as_slice()).await,
                    Err(IoReadError::Parse(ParseError::PayloadTooBig))
                ),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn unknown_frame_payload_too_big() {
        let mut buffer = Vec::new();
        buffer.put_varint(VarInt::from_u32(0x0042_4242)).unwrap();
        buffer
            .put_varint(VarInt::from_u32(
                Frame::MAX_PARSE_PAYLOAD_ALLOWED as u32 + 1,
            ))
            .unwrap();

        assert!(matches!(
            Frame::read_from_buffer(&mut BufferReader::new(&buffer)),
            Err(ParseError::PayloadTooBig)
        ));
    }

    #[tokio::test]
    async fn unknown_frame_large_async() {
        // Skipped as it arrives, so not limited in size like the payload of a known frame.
        let payload = vec![0; Frame::MAX_PARSE_PAYLOAD_ALLOWED * 4];
        let mut buffer = Frame::serialize_any(VarInt::from_u32(0x0042_4242), &payload);
        buffer.extend(Frame::serialize_any(FrameKind::Data.id(), b"next"));
        let mut reader = buffer.as_slice();
        let mut frame_reader = FrameReader::default();

        assert!(matches!(
            frame_reader.read_async(&mut reader).await,
            Err(IoReadError::Parse(ParseError::UnknownFrame))
        ));
        let frame = frame_reader.read_async(&mut reader).await.unwrap();
        assert_eq!(frame.payload(), b"next");
        assert!(reader.is_empty());
    }

    #[tokio::test]
    async fn exercise_frame_large_async() {
        let payload = vec![0; Frame::MAX_PARSE_PAYLOAD_ALLOWED * 4];
        let id = VarInt::from_u32(0x21 + 0x1f * 3);
        let mut buffer = Frame::serialize_any(id, &payload);
        buffer.extend(Frame::serialize_any(FrameKind::Data.id(), b"next"));
        let mut reader = buffer.as_slice();
        let mut frame_reader = FrameReader::default();

        let frame = frame_reader.read_async(&mut reader).await.unwrap();
        assert!(matches!(frame.kind(), FrameKind::Exercise(kind) if kind == id));
        assert!(frame.payload().is_empty());
        let frame = frame_reader.read_async(&mut reader).await.unwrap();
        assert_eq!(frame.payload(), b"next");
        assert!(reader.is_empty());
    }

    /// Hands out its data only as far as `released`, and is pending beyond that.
    struct Trickle {
        data: Vec<u8>,
        read: usize,
        released: usize,
    }

    impl AsyncRead for Trickle {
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

    #[test]
    fn frame_reader_resumes_cancelled_reads() {
        use std::future::Future;

        let mut data = Frame::serialize_any(FrameKind::Data.id(), b"first");
        data.extend(Frame::serialize_any(
            VarInt::from_u32(0x0042_4242),
            b"unknown",
        ));
        data.extend(Frame::serialize_any(VarInt::from_u32(0x21), b"reserved"));
        data.extend(Frame::serialize_webtransport(SessionId::maybe_invalid(
            VarInt::from_u32(0),
        )));
        data.extend(Frame::serialize_any(FrameKind::Data.id(), b"last"));

        let mut source = Trickle {
            released: 0,
            read: 0,
            data,
        };
        let mut frame_reader = FrameReader::default();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut results = Vec::new();

        // One more byte at a time, each read dropped as soon as it has to wait for more.
        while source.released < source.data.len() {
            source.released += 1;
            let mut read = std::pin::pin!(frame_reader.read_async(&mut source));
            if let Poll::Ready(result) = read.as_mut().poll(&mut cx) {
                results.push(result);
            }
        }

        let [first, unknown, reserved, webtransport, last] = results.try_into().unwrap();
        assert_eq!(first.unwrap().payload(), b"first");
        assert!(matches!(
            unknown,
            Err(IoReadError::Parse(ParseError::UnknownFrame))
        ));
        assert!(matches!(reserved.unwrap().kind(), FrameKind::Exercise(_)));
        assert!(matches!(
            webtransport.unwrap().kind(),
            FrameKind::WebTransport
        ));
        assert_eq!(last.unwrap().payload(), b"last");
    }

    /// What [`read_data`] read.
    #[derive(Debug, Default)]
    struct DataReadAll {
        data: Vec<u8>,
        /// Frames of other kinds.
        frames: Vec<Frame<'static>>,
        unknown_frames: usize,
        /// The error reading stopped on, or [`None`] if it stopped as the source was pending.
        error: Option<IoReadError>,
    }

    /// Reads `source` with [`FrameReader::poll_read_data`] into a buffer of `buffer_len`
    /// bytes until it fails or is pending, calling `more` when it is pending and stopping
    /// unless that returns `true`.
    fn read_data<R>(
        source: &mut R,
        buffer_len: usize,
        mut more: impl FnMut(&mut R) -> bool,
    ) -> DataReadAll
    where
        R: AsyncRead + Unpin,
    {
        let mut frame_reader = FrameReader::default();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buffer = vec![0; buffer_len];
        let mut all = DataReadAll::default();

        loop {
            match frame_reader.poll_read_data(&mut cx, source, &mut buffer) {
                Poll::Ready(Ok(DataRead::Data(read))) => {
                    assert!(read > 0);
                    all.data.extend_from_slice(&buffer[..read]);
                }
                Poll::Ready(Ok(DataRead::Frame(frame))) => all.frames.push(frame),
                Poll::Ready(Err(IoReadError::Parse(ParseError::UnknownFrame))) => {
                    all.unknown_frames += 1;
                }
                Poll::Ready(Err(error)) => {
                    all.error = Some(error);
                    return all;
                }
                Poll::Pending if more(source) => {}
                Poll::Pending => return all,
            }
        }
    }

    #[test]
    fn data_payload_streamed() {
        let payload: Vec<u8> = (0..Frame::MAX_PARSE_PAYLOAD_ALLOWED * 3)
            .map(|i| i as u8)
            .collect();
        let mut source = Frame::serialize_any(FrameKind::Data.id(), &payload);
        source.extend(Frame::serialize_any(VarInt::from_u32(0x21), b"reserved"));
        source.extend(Frame::serialize_any(FrameKind::Data.id(), b""));
        source.extend(Frame::serialize_any(
            VarInt::from_u32(0x0042_4242),
            b"unknown",
        ));
        source.extend(Frame::serialize_any(FrameKind::Headers.id(), b"headers"));
        source.extend(Frame::serialize_any(FrameKind::Data.id(), b"tail"));

        let all = read_data(&mut source.as_slice(), 1000, |_| false);

        assert_eq!(all.data, [payload.as_slice(), b"tail"].concat());
        let [reserved, headers] = all.frames.try_into().unwrap();
        assert!(matches!(reserved.kind(), FrameKind::Exercise(_)));
        assert!(matches!(headers.kind(), FrameKind::Headers));
        assert_eq!(headers.payload(), b"headers");
        assert_eq!(all.unknown_frames, 1);
        assert!(matches!(
            all.error,
            Some(IoReadError::IO(bytes::IoReadError::ImmediateFin))
        ));
    }

    #[test]
    fn data_payload_streamed_to_the_end() {
        let source = Frame::serialize_any(FrameKind::Data.id(), b"payload");
        let header_len = 2;

        for len in 0..=source.len() {
            let all = read_data(&mut &source[..len], 3, |_| false);

            assert!(all.frames.is_empty());
            assert_eq!(all.data, &b"payload"[..len.saturating_sub(header_len)]);
            if len == 0 || len == source.len() {
                assert!(matches!(
                    all.error,
                    Some(IoReadError::IO(bytes::IoReadError::ImmediateFin))
                ));
            } else {
                assert!(matches!(
                    all.error,
                    Some(IoReadError::IO(bytes::IoReadError::UnexpectedFin))
                ));
            }
        }
    }

    #[test]
    fn data_payload_resumes_pending_reads() {
        let mut data = Frame::serialize_any(FrameKind::Data.id(), b"first");
        data.extend(Frame::serialize_any(VarInt::from_u32(0x21), b"reserved"));
        data.extend(Frame::serialize_any(FrameKind::Settings.id(), b"settings"));
        data.extend(Frame::serialize_any(FrameKind::Data.id(), b"last"));

        let mut source = Trickle {
            released: 0,
            read: 0,
            data,
        };

        // One more byte each time the read has to wait for more.
        let all = read_data(&mut source, 2, |source| {
            source.released += 1;
            source.released <= source.data.len()
        });

        assert_eq!(all.data, b"firstlast");
        let [reserved, settings] = all.frames.try_into().unwrap();
        assert!(matches!(reserved.kind(), FrameKind::Exercise(_)));
        assert_eq!(settings.payload(), b"settings");
        assert!(all.error.is_none());
        assert_eq!(source.read, source.data.len());
    }

    mod utils {
        use super::*;

        pub fn assert_serde(frame: Frame) -> Frame {
            let mut buffer = Vec::new();

            frame.write(&mut buffer).unwrap();
            assert_eq!(buffer.len(), frame.write_size());

            let mut buffer = buffer.as_slice();
            let frame = Frame::read(&mut buffer).unwrap().unwrap();
            assert!(buffer.is_empty());

            frame.into_owned()
        }

        #[cfg(feature = "async")]
        pub async fn assert_serde_async(frame: Frame<'_>) -> Frame<'_> {
            let mut buffer = Vec::new();

            frame.write_async(&mut buffer).await.unwrap();
            assert_eq!(buffer.len(), frame.write_size());

            let mut buffer = buffer.as_slice();
            let frame = Frame::read_async(&mut buffer).await.unwrap();
            assert!(buffer.is_empty());

            frame.into_owned()
        }
    }
}
