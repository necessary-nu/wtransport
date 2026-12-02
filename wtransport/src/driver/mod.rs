use crate::datagram::Datagram;
use crate::driver::streams::biremote::StreamBiRemoteH3;
use crate::driver::streams::biremote::StreamBiRemoteWT;
use crate::driver::streams::session::StreamSession;
use crate::driver::streams::uniremote::StreamUniRemoteWT;
use crate::driver::streams::Stream;
use crate::driver::utils::bichannel;
use crate::driver::utils::shared_result;
use crate::driver::utils::DatagramQueue;
use crate::driver::utils::SendError;
use crate::driver::utils::SharedResultGet;
use crate::driver::utils::SharedResultSet;
use crate::error::ApplicationClose;
use crate::error::ConnectionError;
use crate::error::SendDatagramError;
use crate::stream::OpeningBiStream;
use crate::stream::OpeningUniStream;
use crate::SessionId;
use crate::VarInt;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use tracing::debug;
use tracing::debug_span;
use tracing::instrument;
use tracing::trace;
use tracing::Instrument;
use utils::BiChannelEndpoint;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::Frame;
use wtransport_proto::headers::ReceiveOptions;
use wtransport_proto::session::SessionRequest;
use wtransport_proto::settings::Settings;

#[derive(Clone, Debug)]
pub enum DriverError {
    Proto(ErrorCode),
    ApplicationClosed(ApplicationClose),
    /// The peer reset its CONNECT stream with this code.
    SessionReset(VarInt),
    NotConnected,
    /// Every [`Driver`] handle is gone, so nothing takes the session's streams or datagrams any
    /// more, and the last one closed the connection as it went. Nothing can read this either:
    /// it only ends the worker.
    Abandoned,
}

pub(crate) const H3_INTERNAL_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x0102);

/// The most bytes that received datagrams waiting for the application take: their payloads
/// plus per-entry bookkeeping, the [`DATAGRAM_SLOT_SIZE`]-byte slots of the array that holds
/// them, before allocator rounding. The size of quinn's default datagram receive buffer.
/// Beyond it the oldest are dropped.
///
/// [`DATAGRAM_SLOT_SIZE`]: utils::DATAGRAM_SLOT_SIZE
pub const DATAGRAM_QUEUE_CAPACITY: usize = 1_250_000;

/// The unidirectional WebTransport streams the worker takes in for the session before the
/// application accepts them: the capacity of the queue they wait in. Once it is full, the
/// worker takes in no unidirectional stream until the application accepts one.
pub(crate) const QUEUED_UNI_STREAMS: u16 = 4;

/// The bidirectional counterpart of [`QUEUED_UNI_STREAMS`].
pub(crate) const QUEUED_BI_STREAMS: u16 = 1;

#[derive(Debug)]
pub struct Driver {
    quic_connection: quinn::Connection,
    ready_settings: Mutex<mpsc::Receiver<Settings>>,
    ready_sessions: BiChannelEndpoint<StreamSession>,
    ready_uni_wt_streams: Mutex<mpsc::Receiver<StreamUniRemoteWT>>,
    ready_bi_wt_streams: Mutex<mpsc::Receiver<StreamBiRemoteWT>>,
    datagrams: Arc<DatagramQueue>,
    driver_result: SharedResultGet<DriverError>,
}

impl Driver {
    /// Starts driving `quic_connection`, reading the request headers a server receives with
    /// `receive_options`.
    pub fn init(quic_connection: quinn::Connection, receive_options: ReceiveOptions) -> Self {
        let ready_settings = mpsc::channel(1);
        let ready_sessions = bichannel(1);
        let ready_uni_wt_streams = mpsc::channel(usize::from(QUEUED_UNI_STREAMS));
        let ready_bi_wt_streams = mpsc::channel(usize::from(QUEUED_BI_STREAMS));
        let datagrams = Arc::new(DatagramQueue::new(DATAGRAM_QUEUE_CAPACITY));
        let driver_result = shared_result();

        tokio::spawn(
            worker::Worker::new(
                quic_connection.clone(),
                ready_settings.0,
                ready_sessions.0,
                ready_uni_wt_streams.0,
                ready_bi_wt_streams.0,
                datagrams.clone(),
                driver_result.0,
            )
            .with_receive_options(receive_options)
            .run()
            .instrument(debug_span!("Driver", quic_id = quic_connection.stable_id())),
        );

        Self {
            quic_connection,
            ready_settings: Mutex::new(ready_settings.1),
            ready_sessions: ready_sessions.1,
            ready_uni_wt_streams: Mutex::new(ready_uni_wt_streams.1),
            ready_bi_wt_streams: Mutex::new(ready_bi_wt_streams.1),
            datagrams,
            driver_result: driver_result.1,
        }
    }

    pub async fn accept_settings(&self) -> Result<Settings, DriverError> {
        let mut lock = self.ready_settings.lock().await;

        match lock.recv().await {
            Some(settings) => Ok(settings),
            None => Err(self.result().await),
        }
    }

    pub async fn accept_session(&self) -> Result<StreamSession, DriverError> {
        match self.ready_sessions.recv().await {
            Some(session) => Ok(session),
            None => Err(self.result().await),
        }
    }

    pub async fn open_session(
        &self,
        session_request: SessionRequest,
    ) -> Result<StreamSession, DriverError> {
        let stream = Stream::open_bi(&self.quic_connection)
            .await
            .ok_or(DriverError::NotConnected)?
            .upgrade()
            .into_session(session_request);

        // Before the response is read: a server may send datagrams right after its response,
        // and they can arrive before the response does.
        self.datagrams.set_session(stream.session_id());

        Ok(stream)
    }

    pub async fn register_session(&self, stream_session: StreamSession) -> Result<(), DriverError> {
        match self.ready_sessions.send(stream_session).await {
            Ok(()) => Ok(()),
            Err(SendError) => Err(self.result().await),
        }
    }

    pub async fn accept_uni(
        &self,
        session_id: SessionId,
    ) -> Result<StreamUniRemoteWT, DriverError> {
        let mut lock = self.ready_uni_wt_streams.lock().await;

        loop {
            let Some(stream) = lock.recv().await else {
                return Err(self.result().await);
            };

            if stream.session_id() == session_id {
                return Ok(stream);
            }

            debug!(
                "Discarding WT stream (stream_id: {}, session_id: {})",
                stream.id(),
                stream.session_id()
            );

            let _ = stream
                .into_stream()
                .stop(ErrorCode::BufferedStreamRejected.to_code());
        }
    }

    pub async fn accept_bi(&self, session_id: SessionId) -> Result<StreamBiRemoteWT, DriverError> {
        let mut lock = self.ready_bi_wt_streams.lock().await;

        loop {
            let Some(stream) = lock.recv().await else {
                return Err(self.result().await);
            };

            if stream.session_id() == session_id {
                return Ok(stream);
            }

            debug!(
                "Discarding WT stream (stream_id: {}, session_id: {})",
                stream.id(),
                stream.session_id()
            );

            let (mut send, mut recv) = stream.into_stream();
            let code = ErrorCode::BufferedStreamRejected.to_code();
            let _ = recv.stop(code);
            let _ = send.reset(code);
        }
    }

    pub async fn receive_datagram(&self) -> Result<Datagram, DriverError> {
        match self.datagrams.pop().await {
            Some(datagram) => Ok(datagram),
            None => Err(self.result().await),
        }
    }

    pub async fn open_uni(&self, session_id: SessionId) -> Result<OpeningUniStream, DriverError> {
        let quic_stream = Stream::open_uni(&self.quic_connection)
            .await
            .ok_or(DriverError::NotConnected)?;

        Ok(OpeningUniStream::new(session_id, quic_stream))
    }

    pub async fn open_bi(&self, session_id: SessionId) -> Result<OpeningBiStream, DriverError> {
        let quic_stream = Stream::open_bi(&self.quic_connection)
            .await
            .ok_or(DriverError::NotConnected)?;

        Ok(OpeningBiStream::new(session_id, quic_stream))
    }

    pub fn send_datagram(
        &self,
        session_id: SessionId,
        payload: &[u8],
    ) -> Result<(), SendDatagramError> {
        match self
            .quic_connection
            .send_datagram(Datagram::encode(session_id, payload))
        {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::UnsupportedByPeer) => {
                Err(SendDatagramError::UnsupportedByPeer)
            }
            Err(quinn::SendDatagramError::Disabled) => Err(SendDatagramError::Disabled),
            Err(quinn::SendDatagramError::TooLarge) => Err(SendDatagramError::TooLarge),
            Err(quinn::SendDatagramError::ConnectionLost(_)) => {
                Err(SendDatagramError::NotConnected)
            }
        }
    }

    /// The error to report for an operation on the connection that failed with
    /// `driver_error`, as [`wait_connection_error`](Self::wait_connection_error) does but
    /// without waiting, which that does only while the connection is open.
    ///
    /// The worker publishes why it closed the connection before it does, so that is found;
    /// but a close by the peer can be seen here before the worker has published how the peer
    /// ended the session, and quinn's close is then reported instead.
    fn connection_error(&self, driver_error: DriverError) -> ConnectionError {
        let driver_error = match driver_error {
            DriverError::NotConnected => self
                .driver_result
                .peek()
                .unwrap_or(DriverError::NotConnected),
            driver_error => driver_error,
        };

        ConnectionError::with_driver_error(driver_error, &self.quic_connection)
    }

    /// The error to report for an operation on the connection that failed with
    /// `driver_error`.
    ///
    /// An operation that failed for want of a connection reports what the worker published:
    /// how the peer ended the session, or that it broke the protocol, rather than the close
    /// that quinn reports. Once the connection is closed this waits for the worker to publish,
    /// so that every call reports the same, however the close and the worker race.
    pub async fn wait_connection_error(&self, driver_error: DriverError) -> ConnectionError {
        match driver_error {
            DriverError::NotConnected if self.quic_connection.close_reason().is_some() => {
                self.published_error().await
            }
            driver_error => self.connection_error(driver_error),
        }
    }

    /// Waits for the connection to be closed, and returns why, as
    /// [`wait_connection_error`](Self::wait_connection_error) reports it.
    pub async fn closed(&self) -> ConnectionError {
        self.quic_connection.closed().await;
        self.published_error().await
    }

    /// Why the connection, which is closed, was: as the worker published it, waited for.
    ///
    /// The wait is bounded. The worker's loop always waits on a datagram read, among the rest,
    /// and quinn fails that read once the connection is closed and the few datagrams it still
    /// holds are taken, so the worker soon ends and publishes. A worker that dies first
    /// publishes from its `Drop`, and once it is gone without publishing
    /// [`result`](Self::result) returns at once. The worker never calls this, so it never
    /// waits for itself.
    async fn published_error(&self) -> ConnectionError {
        let driver_error = self.result().await;
        ConnectionError::with_driver_error(driver_error, &self.quic_connection)
    }

    /// The datagram queue, which the worker holds until it is dropped: once this handle no
    /// longer upgrades, without the driver, the worker has ended.
    #[cfg(all(test, feature = "self-signed"))]
    pub(crate) fn datagram_queue(&self) -> std::sync::Weak<DatagramQueue> {
        Arc::downgrade(&self.datagrams)
    }

    async fn result(&self) -> DriverError {
        self.driver_result
            .result()
            .await
            .unwrap_or(DriverError::NotConnected)
    }
}

impl Drop for Driver {
    /// Closes the connection with code 0 and no reason, as quinn closes a connection nothing
    /// holds, if it is still open.
    ///
    /// A stream the application kept may still hold it, which would keep it open with nothing
    /// reading its datagrams or its CONNECT stream. It is closed here, before the worker learns
    /// that the driver is gone, so the peer never sees the worker's control stream end; and a
    /// caller that closes the connection with a code of its own before it drops the driver
    /// knows that its code is the one sent, whichever thread the worker runs on.
    fn drop(&mut self) {
        self.quic_connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

mod worker {
    use super::*;
    use crate::driver::streams::qpack::RemoteQPackDecStream;
    use crate::driver::streams::qpack::RemoteQPackEncStream;
    use crate::driver::streams::settings::LocalSettingsStream;
    use crate::driver::streams::settings::RemoteSettingsStream;
    use crate::driver::streams::uniremote::StreamUniRemoteH3;
    use crate::driver::streams::ProtoReadError;
    use crate::driver::streams::ProtoWriteError;
    use crate::driver::utils::TrySendError;
    use bytes::Bytes;
    use std::future::Future;
    use std::pin::pin;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Waker;
    use streams::connect::ConnectStream;
    use tokio::task::JoinSet;
    use utils::varint_w2q;
    use wtransport_proto::frame::FrameKind;
    use wtransport_proto::headers::Headers;
    use wtransport_proto::session::HeadersParseError;
    use wtransport_proto::stream_header::StreamHeader;
    use wtransport_proto::stream_header::StreamKind;

    /// The most datagrams read at once. Bounded, so that the worker's other work goes on while
    /// quinn, on another thread, keeps adding to them.
    const DATAGRAM_DRAIN_LIMIT: usize = 1024;

    pub struct Worker {
        quic_connection: quinn::Connection,
        ready_settings: mpsc::Sender<Settings>,
        ready_sessions: BiChannelEndpoint<StreamSession>,
        ready_uni_wt_streams: mpsc::Sender<StreamUniRemoteWT>,
        ready_bi_wt_streams: mpsc::Sender<StreamBiRemoteWT>,
        datagrams: Arc<DatagramQueue>,
        driver_result: SharedResultSet<DriverError>,
        local_settings_stream: LocalSettingsStream,
        remote_settings_stream: RemoteSettingsStream,
        remote_qpack_enc_stream: RemoteQPackEncStream,
        remote_qpack_dec_stream: RemoteQPackDecStream,
        connect_stream: ConnectStream,
        /// Tasks reading the first bytes of incoming streams. Owned by the worker, so
        /// they are aborted with it: otherwise a peer that never completes those bytes
        /// leaves a task holding the stream, and so the QUIC connection, open forever.
        stream_tasks: JoinSet<()>,
        /// Whether the connection's one session request has gone to the driver. Nothing
        /// would ever answer a later one.
        session_handed_out: bool,
        receive_options: ReceiveOptions,
        published: bool,
    }

    impl Worker {
        pub fn new(
            quic_connection: quinn::Connection,
            ready_settings: mpsc::Sender<Settings>,
            ready_sessions: BiChannelEndpoint<StreamSession>,
            ready_uni_wt_streams: mpsc::Sender<StreamUniRemoteWT>,
            ready_bi_wt_streams: mpsc::Sender<StreamBiRemoteWT>,
            datagrams: Arc<DatagramQueue>,
            driver_result: SharedResultSet<DriverError>,
        ) -> Self {
            Self {
                quic_connection,
                ready_settings,
                ready_sessions,
                ready_uni_wt_streams,
                ready_bi_wt_streams,
                datagrams,
                driver_result,
                local_settings_stream: LocalSettingsStream::empty(),
                remote_settings_stream: RemoteSettingsStream::empty(),
                remote_qpack_enc_stream: RemoteQPackEncStream::empty(),
                remote_qpack_dec_stream: RemoteQPackDecStream::empty(),
                connect_stream: ConnectStream::empty(),
                stream_tasks: JoinSet::new(),
                session_handed_out: false,
                receive_options: ReceiveOptions::default(),
                published: false,
            }
        }

        /// Reads the request headers a server receives with `receive_options`, rather than
        /// strictly.
        pub fn with_receive_options(mut self, receive_options: ReceiveOptions) -> Self {
            self.receive_options = receive_options;
            self
        }

        pub async fn run(mut self) {
            debug!("Started");

            let error = match self
                .run_impl()
                .await
                .expect_err("Worker must return an error")
            {
                DriverError::NotConnected => self
                    .session_end_left_unread()
                    .unwrap_or(DriverError::NotConnected),
                error => error,
            };

            debug!("Ended with error: {:?}", error);

            let close_code = match &error {
                DriverError::ApplicationClosed(_) | DriverError::SessionReset(_) => {
                    Some(ErrorCode::NoError.to_code())
                }
                DriverError::Proto(error_code) => Some(error_code.to_code()),
                // The last driver closed the connection as it was dropped.
                DriverError::Abandoned | DriverError::NotConnected => None,
            };

            // Published before the connection is closed, so that a caller the close wakes
            // finds why, rather than taking the close for one the application asked for.
            self.driver_result.set(error);
            self.published = true;

            if let Some(close_code) = close_code {
                self.quic_connection.close(varint_w2q(close_code), b"");
            }

            self.take_remaining_datagrams();
        }

        /// How the peer ended the session, if it did so and then closed the connection before
        /// the loop read that end: once the connection is closed, every branch of the loop fails
        /// at once, and the one reading the CONNECT stream is only one of them. quinn still
        /// hands out what a stream received before the close.
        ///
        /// Only a whole end counts: a capsule cut short by the close is not a protocol error,
        /// as the peer's close ended the connection first.
        fn session_end_left_unread(&mut self) -> Option<DriverError> {
            if !matches!(
                self.quic_connection.close_reason(),
                Some(
                    quinn::ConnectionError::ApplicationClosed(_)
                        | quinn::ConnectionError::ConnectionClosed(_)
                )
            ) {
                return None;
            }

            let mut context = Context::from_waker(Waker::noop());

            // The session registered just before the close, which the loop has not taken yet.
            if self.connect_stream.is_empty() {
                if let Poll::Ready(Some(stream_session)) =
                    pin!(self.ready_sessions.recv()).poll(&mut context)
                {
                    self.connect_stream.set_stream(stream_session);
                }
            }

            match pin!(self.connect_stream.run()).poll(&mut context) {
                Poll::Ready(
                    end @ (DriverError::ApplicationClosed(_) | DriverError::SessionReset(_)),
                ) => Some(end),
                _ => None,
            }
        }

        /// Takes the datagrams quinn still holds out of a closed connection. Each keeps its whole
        /// received packet allocated, and would for as long as anything holds the connection,
        /// such as a stream the application kept.
        fn take_remaining_datagrams(&self) {
            // Only once the connection is closed, from when quinn takes in no more datagrams:
            // the loop then ends.
            if self.quic_connection.close_reason().is_none() {
                return;
            }

            let mut context = Context::from_waker(Waker::noop());
            while let Poll::Ready(Ok(quic_dgram)) =
                pin!(self.quic_connection.read_datagram()).poll(&mut context)
            {
                let _ = Self::handle_datagram(&self.datagrams, Ok(quic_dgram));
            }
        }

        async fn run_impl(&mut self) -> Result<(), DriverError> {
            let mut remote_settings_watcher = self.remote_settings_stream.subscribe();
            let mut ready_uni_h3_streams = mpsc::channel(4);
            let mut ready_bi_h3_streams = mpsc::channel(1);

            let driver_result = self.driver_result.clone();

            // Datagrams are read meanwhile too, so that a peer withholding the credit for the
            // control stream does not leave them to pile up in quinn.
            {
                let mut send_settings = std::pin::pin!(Self::open_and_send_settings(
                    &self.quic_connection,
                    &mut self.local_settings_stream
                ));
                loop {
                    tokio::select! {
                        result = &mut send_settings => {
                            result?;
                            break;
                        }

                        quic_dgram = self.quic_connection.read_datagram() => {
                            Self::handle_datagrams(&self.quic_connection,
                                                   &self.datagrams,
                                                   quic_dgram)?;
                        }

                        () = driver_result.closed() => return Err(DriverError::Abandoned),
                    }
                }
            }

            loop {
                tokio::select! {
                    result = Self::accept_uni(&self.quic_connection,
                                              &ready_uni_h3_streams.0,
                                              &self.ready_uni_wt_streams) => {
                        self.stream_tasks.spawn(result?);
                    }

                    result = Self::accept_bi(&self.quic_connection,
                                             &ready_bi_h3_streams.0,
                                             &self.ready_bi_wt_streams) => {
                        self.stream_tasks.spawn(result?);
                    }

                    // Reaps finished tasks. A panic in one concerns only its own stream, so
                    // it is ignored.
                    Some(_) = self.stream_tasks.join_next() => {}

                    quic_dgram = self.quic_connection.read_datagram() => {
                        Self::handle_datagrams(&self.quic_connection, &self.datagrams, quic_dgram)?;
                    }

                    uni_h3_stream = ready_uni_h3_streams.1.recv() => {
                        let uni_h3_stream = uni_h3_stream.expect("Sender cannot be dropped")?;
                        self.handle_uni_h3_stream(uni_h3_stream)?;
                    }

                    bi_h3_stream = ready_bi_h3_streams.1.recv() => {
                        let (bi_h3_stream, first_frame) = bi_h3_stream.expect("Sender cannot be dropped")?;
                        self.handle_bi_h3_stream(bi_h3_stream, first_frame)?;
                    }


                    settings = remote_settings_watcher.accept_settings() => {
                        let settings = settings.expect("Channel cannot be dropped");
                        self.handle_remote_settings(settings)?;
                    }

                    stream_session = self.ready_sessions.recv() => {
                        match stream_session {
                            Some(stream_session) => {
                                if self.connect_stream.is_empty() {
                                    self.connect_stream.set_stream(stream_session);
                                }
                            }
                            None => return Err(DriverError::Abandoned),
                        };
                    }

                    error = Self::run_control_streams(&mut self.local_settings_stream,
                                                      &mut self.remote_settings_stream,
                                                      &mut self.remote_qpack_enc_stream,
                                                      &mut self.remote_qpack_dec_stream,
                                                      &mut self.connect_stream) => {
                        return Err(error);
                    }

                    () = self.driver_result.closed() => {
                        return Err(DriverError::Abandoned);
                    }
                }
            }
        }

        async fn open_and_send_settings(
            quic_connection: &quinn::Connection,
            local_settings_stream: &mut LocalSettingsStream,
        ) -> Result<(), DriverError> {
            assert!(local_settings_stream.is_empty());

            let stream = match Stream::open_uni(quic_connection)
                .await
                .ok_or(DriverError::NotConnected)?
                .upgrade(StreamHeader::new_control())
                .await
            {
                Ok(h3_stream) => h3_stream,
                Err(ProtoWriteError::NotConnected) => return Err(DriverError::NotConnected),
                Err(ProtoWriteError::Stopped) => {
                    return Err(DriverError::Proto(ErrorCode::ClosedCriticalStream));
                }
            };

            local_settings_stream.set_stream(stream);
            local_settings_stream.send_settings().await
        }

        /// Accepts a unidirectional stream, returning a future, for the caller to spawn,
        /// that reads its header.
        async fn accept_uni(
            quic_connection: &quinn::Connection,
            ready_uni_h3_streams: &mpsc::Sender<Result<StreamUniRemoteH3, DriverError>>,
            ready_uni_wt_streams: &mpsc::Sender<StreamUniRemoteWT>,
        ) -> Result<impl Future<Output = ()> + Send + 'static, DriverError> {
            trace!("H3 uni queue capacity: {}", ready_uni_h3_streams.capacity());
            let h3_slot = ready_uni_h3_streams
                .clone()
                .reserve_owned()
                .await
                .expect("Receiver cannot be dropped");

            let wt_slot = match ready_uni_wt_streams.clone().reserve_owned().await {
                Ok(wt_slot) => wt_slot,
                Err(mpsc::error::SendError(_)) => return Err(DriverError::Abandoned),
            };

            let stream_quic = Stream::accept_uni(quic_connection)
                .await
                .ok_or(DriverError::NotConnected)?;

            let stream_id = stream_quic.id();
            debug!("New incoming uni stream ({})", stream_id);

            Ok(async move {
                let stream_h3 = match stream_quic.upgrade().await {
                    Ok(Some(stream_h3)) => stream_h3,
                    Ok(None) => {
                        debug!("Unknown type: ignored");
                        return;
                    }
                    Err(ProtoReadError::H3(error_code)) => {
                        h3_slot.send(Err(DriverError::Proto(error_code)));
                        return;
                    }
                    Err(ProtoReadError::IO(_)) => {
                        return;
                    }
                };

                let stream_kind = stream_h3.kind();
                debug!("Type: {:?}", stream_kind);

                if matches!(stream_kind, StreamKind::WebTransport) {
                    let stream_wt = stream_h3.upgrade();
                    wt_slot.send(stream_wt);
                } else {
                    h3_slot.send(Ok(stream_h3));
                }
            }
            .instrument(debug_span!("Stream", "id={}", stream_id)))
        }

        /// Accepts a bidirectional stream, returning a future, for the caller to spawn,
        /// that reads its first frame.
        async fn accept_bi(
            quic_connection: &quinn::Connection,
            ready_bi_h3_streams: &mpsc::Sender<
                Result<(StreamBiRemoteH3, Frame<'static>), DriverError>,
            >,
            ready_bi_wt_streams: &mpsc::Sender<StreamBiRemoteWT>,
        ) -> Result<impl Future<Output = ()> + Send + 'static, DriverError> {
            trace!("H3 bi queue capacity: {}", ready_bi_h3_streams.capacity());
            let h3_slot = ready_bi_h3_streams
                .clone()
                .reserve_owned()
                .await
                .expect("Receiver cannot be dropped");

            let wt_slot = match ready_bi_wt_streams.clone().reserve_owned().await {
                Ok(wt_slot) => wt_slot,
                Err(mpsc::error::SendError(_)) => return Err(DriverError::Abandoned),
            };

            let stream_quic = Stream::accept_bi(quic_connection)
                .await
                .ok_or(DriverError::NotConnected)?;

            let stream_id = stream_quic.id();
            debug!("New incoming bi stream ({})", stream_id);

            Ok(async move {
                let mut stream_h3 = stream_quic.upgrade();

                let frame = loop {
                    match stream_h3.read_frame().await {
                        Ok(frame) => {
                            debug!("Frame kind: {:?}", frame.kind());
                            if !matches!(frame.kind(), FrameKind::Exercise(_)) {
                                break frame;
                            }
                        }
                        Err(ProtoReadError::H3(error_code)) => {
                            h3_slot.send(Err(DriverError::Proto(error_code)));
                            return;
                        }
                        Err(ProtoReadError::IO(_)) => {
                            return;
                        }
                    }
                };

                // Not the payload: a HEADERS payload carries credentials such as Authorization.
                debug!(
                    "First frame: {:?} ({} bytes)",
                    frame.kind(),
                    frame.payload().len()
                );

                match frame.session_id() {
                    Some(session_id) => {
                        let stream_wt = stream_h3.upgrade(session_id);
                        wt_slot.send(stream_wt);
                    }
                    None => {
                        h3_slot.send(Ok((stream_h3, frame)));
                    }
                }
            }
            .instrument(debug_span!("Stream", "id={}", stream_id)))
        }

        /// Queues `quic_dgram`, then every other datagram quinn already holds.
        ///
        /// One datagram for each turn of the worker's loop would not keep up: a turn costs the
        /// task's cooperative budget for all the other branches, while quinn takes in all the
        /// datagrams of a whole batch of packets at once, and holds them at the cost of their
        /// packets.
        fn handle_datagrams(
            quic_connection: &quinn::Connection,
            datagrams: &DatagramQueue,
            quic_dgram: Result<Bytes, quinn::ConnectionError>,
        ) -> Result<(), DriverError> {
            Self::handle_datagram(datagrams, quic_dgram)?;

            // quinn has no non-blocking read: a read polled once, with a waker that is never
            // needed, is one.
            let mut context = Context::from_waker(Waker::noop());
            for _ in 0..DATAGRAM_DRAIN_LIMIT {
                match pin!(quic_connection.read_datagram()).poll(&mut context) {
                    Poll::Ready(quic_dgram) => Self::handle_datagram(datagrams, quic_dgram)?,
                    Poll::Pending => break,
                }
            }

            Ok(())
        }

        fn handle_datagram(
            datagrams: &DatagramQueue,
            quic_dgram: Result<Bytes, quinn::ConnectionError>,
        ) -> Result<(), DriverError> {
            let quic_dgram = quic_dgram.map_err(|_| DriverError::NotConnected)?;
            let datagram = Datagram::read(quic_dgram).map_err(DriverError::Proto)?;

            trace!(
                "New incoming datagram (session_id: {})",
                datagram.session_id()
            );

            datagrams.push(datagram);

            Ok(())
        }

        fn handle_uni_h3_stream(&mut self, stream: StreamUniRemoteH3) -> Result<(), DriverError> {
            match stream.kind() {
                StreamKind::Control => {
                    if !self.remote_settings_stream.is_empty() {
                        return Err(DriverError::Proto(ErrorCode::StreamCreation));
                    }

                    self.remote_settings_stream.set_stream(stream);
                }
                StreamKind::QPackEncoder => {
                    if !self.remote_qpack_enc_stream.is_empty() {
                        return Err(DriverError::Proto(ErrorCode::StreamCreation));
                    }

                    self.remote_qpack_enc_stream.set_stream(stream);
                }
                StreamKind::QPackDecoder => {
                    if !self.remote_qpack_dec_stream.is_empty() {
                        return Err(DriverError::Proto(ErrorCode::StreamCreation));
                    }

                    self.remote_qpack_dec_stream.set_stream(stream);
                }
                StreamKind::WebTransport => unreachable!(),
                StreamKind::Exercise(_) => {}
            }

            Ok(())
        }

        #[instrument(skip_all, name = "Stream", fields(id = %stream.id()))]
        fn handle_bi_h3_stream(
            &mut self,
            mut stream: StreamBiRemoteH3,
            first_frame: Frame<'static>,
        ) -> Result<(), DriverError> {
            // RFC 9114 §6.1: a server may open bidirectional streams only as an extension
            // allows, and WebTransport allows only streams that start with its signal, which
            // never get here.
            if self.quic_connection.side().is_client() {
                debug!("Server-initiated bidirectional stream is not WebTransport");
                return Err(DriverError::Proto(ErrorCode::StreamCreation));
            }

            match first_frame.kind() {
                FrameKind::Data => {
                    return Err(DriverError::Proto(ErrorCode::FrameUnexpected));
                }
                FrameKind::Headers => {
                    if self.session_handed_out {
                        debug!("Request refused: the connection already has a session request");
                        refuse_request(&mut stream, ErrorCode::RequestRejected);
                        return Ok(());
                    }

                    let headers =
                        match Headers::with_frame_and_options(&first_frame, self.receive_options) {
                            Ok(headers) => headers,
                            // A malformed message is a stream error (RFC 9114 §4.1.2); a field
                            // section that QPACK fails to decode stays a connection error.
                            Err(error) => match error.error_code() {
                                ErrorCode::Message => {
                                    debug!("Request refused as malformed: {error}");
                                    refuse_request(&mut stream, ErrorCode::Message);
                                    return Ok(());
                                }
                                error_code => return Err(DriverError::Proto(error_code)),
                            },
                        };

                    // Names only: values carry credentials such as Authorization and Cookie.
                    debug!(
                        "Header names: {:?}",
                        headers.as_ref().keys().collect::<Vec<_>>()
                    );

                    let stream_session = match SessionRequest::try_from(headers) {
                        Ok(session_request) => stream.into_session(session_request),
                        Err(error @ HeadersParseError::MethodNotConnect) => {
                            debug!("Request refused: {error}");
                            refuse_request(&mut stream, ErrorCode::RequestRejected);
                            return Ok(());
                        }
                        Err(error) => {
                            debug!("Request refused as malformed: {error}");
                            refuse_request(&mut stream, ErrorCode::Message);
                            return Ok(());
                        }
                    };

                    let session_id = stream_session.session_id();
                    match self.ready_sessions.try_send(stream_session) {
                        Ok(()) => {
                            self.session_handed_out = true;
                            self.datagrams.set_session(session_id);
                        }
                        Err(TrySendError::Full(mut stream)) => {
                            debug!("Discarding session request: sessions queue is full");
                            let code = ErrorCode::RequestRejected.to_code();
                            let _ = stream.stop(code);
                            stream.reset(code);
                        }
                        Err(TrySendError::Closed(_)) => return Err(DriverError::Abandoned),
                    }
                }
                FrameKind::Settings => {
                    return Err(DriverError::Proto(ErrorCode::FrameUnexpected));
                }
                FrameKind::WebTransport => unreachable!(),
                FrameKind::Exercise(_) => {}
            }

            Ok(())
        }

        async fn run_control_streams(
            local_settings: &mut LocalSettingsStream,
            remote_settings: &mut RemoteSettingsStream,
            remote_qpack_enc: &mut RemoteQPackEncStream,
            remote_qpack_dec: &mut RemoteQPackDecStream,
            connect_stream: &mut ConnectStream,
        ) -> DriverError {
            tokio::select! {
                error = connect_stream.run() => error,
                error = local_settings.run() => error,
                error = remote_settings.run() => error,
                error = remote_qpack_enc.run() => error,
                error = remote_qpack_dec.run() => error,
            }
        }

        fn handle_remote_settings(&mut self, settings: Settings) -> Result<(), DriverError> {
            debug!("Received: {:?}", settings);

            match self.ready_settings.try_send(settings) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(DriverError::Abandoned),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    unreachable!("No more than 1 setting frame can be processed")
                }
            }
        }
    }

    /// Refuses a request stream: stops the request and resets the response with the same
    /// code. A response half left to finish cleanly would end with a FIN and no HEADERS, which
    /// does not tell the peer that the request was refused.
    fn refuse_request(stream: &mut StreamBiRemoteH3, error_code: ErrorCode) {
        let code = error_code.to_code();
        let _ = stream.stop(code);
        stream.reset(code);
    }

    /// A worker dropped before [`Worker::run`] published its result has panicked, or its
    /// runtime has shut down. Nothing serves the QUIC connection any more, so it is closed
    /// rather than left half alive, and a result is published so that the driver's callers
    /// get an error.
    ///
    /// Either way the datagram queue is closed, which nothing else would do.
    impl Drop for Worker {
        fn drop(&mut self) {
            if !self.published {
                debug!("Ended without a result");

                // Closing first means a caller woken by the result finds the connection closed.
                self.quic_connection.close(H3_INTERNAL_ERROR, b"");
                self.driver_result.set(DriverError::NotConnected);
            }

            // After the result is set, which a receiver woken by the close then reads.
            self.datagrams.close();
        }
    }
}

pub(crate) mod streams;
pub(crate) mod utils;

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::driver::utils::varint_w2q;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::quic_connection_pair;
    use crate::test_utils::session_pair;
    use crate::tls::Identity;
    use crate::Endpoint;
    use std::borrow::Cow;
    use std::net::SocketAddr;
    use std::time::Duration;
    use wtransport_proto::frame::FrameKind;
    use wtransport_proto::qpack::Encoder;
    use wtransport_proto::session::SessionResponse;

    /// Checks that a driver whose worker is gone reports an error, and that both ends of
    /// the QUIC connection see it closed.
    async fn assert_worker_end_reported(
        driver: &Driver,
        quic_connection: &quinn::Connection,
        client_connection: &quinn::Connection,
    ) {
        let error = tokio::time::timeout(Duration::from_secs(2), driver.accept_settings())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, DriverError::NotConnected));
        assert_eq!(
            quic_connection.close_reason(),
            Some(quinn::ConnectionError::LocallyClosed)
        );

        let reason = tokio::time::timeout(Duration::from_secs(2), client_connection.closed())
            .await
            .unwrap();
        assert!(matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == H3_INTERNAL_ERROR
        ));
    }

    #[tokio::test]
    async fn worker_dropped_before_running_closes_connection() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        // Never driven, so the worker is dropped at shutdown without having run.
        let worker_runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let driver = {
            let _context = worker_runtime.enter();
            Driver::init(quic_connection.clone(), ReceiveOptions::default())
        };
        worker_runtime.shutdown_background();

        assert_worker_end_reported(&driver, &quic_connection, &client_connection).await;
    }

    #[tokio::test]
    async fn worker_dropped_while_running_closes_connection() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        let worker_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let driver = {
            let _context = worker_runtime.enter();
            Driver::init(quic_connection.clone(), ReceiveOptions::default())
        };

        // The worker's control stream reaching the client shows the worker has started. It is
        // held until the end: dropping it would stop the stream, and a worker that saw that
        // before it was killed would close with H3_CLOSED_CRITICAL_STREAM instead.
        let _control = client_connection.accept_uni().await.unwrap();
        worker_runtime.shutdown_background();

        assert_worker_end_reported(&driver, &quic_connection, &client_connection).await;
    }

    #[tokio::test]
    async fn send_datagram_disabled_locally() {
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.datagram_receive_buffer_size(None);
        let (server_connection, client_connection) =
            session_pair(Some(server_transport), None).await;

        assert_eq!(
            server_connection.send_datagram(b"datagram"),
            Err(SendDatagramError::Disabled)
        );
        assert!(server_connection.max_datagram_size().is_some());
        assert_eq!(
            client_connection.send_datagram(b"datagram"),
            Err(SendDatagramError::UnsupportedByPeer)
        );
        assert_eq!(client_connection.max_datagram_size(), None);
    }

    /// Opens a bidirectional stream on `connection` and writes on it a HEADERS frame of
    /// `field_lines`, encoded as they are.
    async fn send_headers(
        connection: &quinn::Connection,
        field_lines: &[(&str, &str)],
    ) -> (quinn::SendStream, quinn::RecvStream) {
        let payload = Encoder::encode(field_lines.iter().copied());
        send_headers_payload(connection, payload.into_vec()).await
    }

    /// Opens a bidirectional stream on `connection` and writes on it a HEADERS frame of
    /// `payload`.
    async fn send_headers_payload(
        connection: &quinn::Connection,
        payload: Vec<u8>,
    ) -> (quinn::SendStream, quinn::RecvStream) {
        let mut buffer = Vec::new();
        Frame::new_headers(Cow::Owned(payload))
            .write(&mut buffer)
            .unwrap();

        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&buffer).await.unwrap();
        (send, recv)
    }

    /// Asserts that the server refuses a request stream with `error_code`: it stops the
    /// request and resets the response, rather than ending it with a clean FIN.
    async fn assert_refused(
        send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        error_code: ErrorCode,
    ) {
        let code = varint_w2q(error_code.to_code());
        let (stopped, read) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(send.stopped(), recv.read_to_end(usize::MAX))
        })
        .await
        .unwrap();

        assert_eq!(stopped.unwrap(), Some(code));
        assert!(
            matches!(
                read,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(reset))) if reset == code
            ),
            "response half: {read:?}"
        );
    }

    fn session_id(session_stream_id: u32) -> SessionId {
        SessionId::try_from_session_stream(crate::StreamId::new(VarInt::from_u32(
            session_stream_id,
        )))
        .unwrap()
    }

    const CONNECT: [(&str, &str); 5] = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":protocol", "webtransport"),
        (":authority", "localhost"),
        (":path", "/session"),
    ];

    #[tokio::test]
    async fn refused_request_streams_are_reset() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let _driver = Driver::init(quic_connection, ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        let duplicated_path = [CONNECT.as_slice(), &[(":path", "/admin")]].concat();
        let without_protocol: Vec<_> = CONNECT
            .into_iter()
            .filter(|(name, _)| *name != ":protocol")
            .collect();
        let get = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/"),
        ];

        for (field_lines, error_code) in [
            (duplicated_path.as_slice(), ErrorCode::Message),
            (without_protocol.as_slice(), ErrorCode::Message),
            (get.as_slice(), ErrorCode::RequestRejected),
        ] {
            let (send, recv) = send_headers(&client_connection, field_lines).await;
            assert_refused(send, recv, error_code).await;
        }

        // Nothing takes the session request that reaches the driver first, so the other one
        // is refused.
        let (first_send, first_recv) = send_headers(&client_connection, &CONNECT).await;
        let (second_send, second_recv) = send_headers(&client_connection, &CONNECT).await;
        tokio::select! {
            () = assert_refused(first_send, first_recv, ErrorCode::RequestRejected) => {}
            () = assert_refused(second_send, second_recv, ErrorCode::RequestRejected) => {}
        }
    }

    #[tokio::test]
    async fn session_requests_after_the_first_are_refused() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        let (_request, _response) = send_headers(&client_connection, &CONNECT).await;
        tokio::time::timeout(Duration::from_secs(2), driver.accept_session())
            .await
            .unwrap()
            .unwrap();

        for _ in 0..2 {
            let (send, recv) = send_headers(&client_connection, &CONNECT).await;
            assert_refused(send, recv, ErrorCode::RequestRejected).await;
        }
        assert_eq!(quic_connection.close_reason(), None);
    }

    /// Waits until `condition` holds, failing the test after two seconds.
    async fn until(condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    /// A peer that withholds the credit for the server's control stream keeps the worker
    /// sending SETTINGS, and its datagrams are taken out of quinn all the same.
    #[tokio::test]
    async fn datagrams_are_read_while_settings_wait_for_stream_credit() {
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(0u32.into());
        let (quic_connection, client_connection) = quic_connection_pair(transport).await;
        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());
        // As once a session is set, so that what the worker takes out of quinn can be seen.
        driver.datagrams.set_session(session_id(0));

        for sequence in 0..50u64 {
            client_connection
                .send_datagram(Datagram::encode(session_id(0), &sequence.to_be_bytes()))
                .unwrap();
        }
        for sequence in 0..50u64 {
            let datagram = tokio::time::timeout(Duration::from_secs(2), driver.receive_datagram())
                .await
                .expect("the worker takes the datagram out of quinn")
                .unwrap();
            assert_eq!(*datagram, sequence.to_be_bytes());
        }

        // Without the credit, the worker cannot have opened its control stream.
        assert_eq!(quic_connection.stats().frame_tx.stream, 0);
        assert_eq!(quic_connection.close_reason(), None);
    }

    #[tokio::test]
    async fn datagrams_before_the_session_request_are_dropped() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        // For the session that the CONNECT below opens.
        client_connection
            .send_datagram(Datagram::encode(session_id(0), b"early"))
            .unwrap();
        until(|| quic_connection.stats().frame_rx.datagram == 1).await;

        let (_request, _response) = send_headers(&client_connection, &CONNECT).await;
        let session = tokio::time::timeout(Duration::from_secs(2), driver.accept_session())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.session_id(), session_id(0));

        client_connection
            .send_datagram(Datagram::encode(session_id(0), b"late"))
            .unwrap();
        let datagram = tokio::time::timeout(Duration::from_secs(2), driver.receive_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*datagram, b"late");
    }

    #[tokio::test]
    async fn client_keeps_datagrams_that_arrive_before_the_response() {
        let (server_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(client_connection.clone(), ReceiveOptions::default());

        let mut session = driver
            .open_session(SessionRequest::new("https://localhost/").unwrap())
            .await
            .unwrap();
        session
            .write_frame(session.request().headers().generate_frame())
            .await
            .unwrap();

        let (mut response, _request) = server_connection.accept_bi().await.unwrap();
        server_connection
            .send_datagram(Datagram::encode(session.session_id(), b"datagram"))
            .unwrap();
        until(|| client_connection.stats().frame_rx.datagram == 1).await;

        let mut buffer = Vec::new();
        SessionResponse::ok()
            .headers()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        response.write_all(&buffer).await.unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), session.read_frame())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(frame.kind(), FrameKind::Headers));
        driver.register_session(session).await.unwrap();

        let datagram = tokio::time::timeout(Duration::from_secs(2), driver.receive_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*datagram, b"datagram");
    }

    #[tokio::test]
    async fn server_initiated_request_stream_closes_the_client_connection() {
        let (server_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(client_connection, ReceiveOptions::default());

        let mut buffer = Vec::new();
        Frame::new_webtransport(session_id(0))
            .write(&mut buffer)
            .unwrap();
        let (mut send, _recv) = server_connection.open_bi().await.unwrap();
        send.write_all(&buffer).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), driver.accept_bi(session_id(0)))
            .await
            .unwrap()
            .unwrap();

        let (_request, _response) = send_headers(&server_connection, &CONNECT).await;
        let reason = tokio::time::timeout(Duration::from_secs(2), server_connection.closed())
            .await
            .unwrap();
        assert!(matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == varint_w2q(ErrorCode::StreamCreation.to_code())
        ));
    }

    #[tokio::test]
    async fn bi_stream_of_another_session_is_reset() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(quic_connection, ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        let mut buffer = Vec::new();
        Frame::new_webtransport(session_id(4))
            .write(&mut buffer)
            .unwrap();
        let (mut send, recv) = client_connection.open_bi().await.unwrap();
        send.write_all(&buffer).await.unwrap();

        tokio::select! {
            _ = driver.accept_bi(session_id(0)) => panic!("no stream of session 0 was opened"),
            () = assert_refused(send, recv, ErrorCode::BufferedStreamRejected) => {}
        }
    }

    #[tokio::test]
    async fn undecodable_request_headers_close_the_connection() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let _driver = Driver::init(quic_connection, ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        // A field line that refers to the dynamic table, which the decoder does not support.
        let _streams = send_headers_payload(&client_connection, vec![0x00, 0x00, 0x80]).await;

        let reason = tokio::time::timeout(Duration::from_secs(2), client_connection.closed())
            .await
            .unwrap();
        assert!(matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == varint_w2q(ErrorCode::Decompression.to_code())
        ));
    }

    #[tokio::test]
    async fn malformed_request_headers_stop_only_their_stream() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        let connect = [
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":protocol", "webtransport"),
            (":authority", "localhost"),
            (":path", "/session"),
        ];
        let duplicated_path = [connect.as_slice(), &[(":path", "/admin")]].concat();

        let (malformed, _malformed_response) =
            send_headers(&client_connection, &duplicated_path).await;
        let code = tokio::time::timeout(Duration::from_secs(2), malformed.stopped())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, Some(varint_w2q(ErrorCode::Message.to_code())));
        assert_eq!(client_connection.close_reason(), None);

        let (_request, _response) = send_headers(&client_connection, &connect).await;
        let session = tokio::time::timeout(Duration::from_secs(2), driver.accept_session())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.request().path(), "/session");
        assert_eq!(quic_connection.close_reason(), None);
        assert_eq!(client_connection.close_reason(), None);
    }

    /// A request that the header and session request checks refuse is refused on its own
    /// stream, and the connection goes on to take a well-formed request.
    #[tokio::test]
    async fn requests_the_header_checks_refuse_stop_only_their_stream() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;
        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());
        let _control = open_client_control_stream(&client_connection).await;

        fn encoded(field_lines: &[(&str, &str)]) -> Vec<u8> {
            Encoder::encode(field_lines.iter().copied()).into_vec()
        }
        fn connect_with(name: &str, value: &'static str) -> [(&'static str, &'static str); 5] {
            CONNECT.map(|(n, v)| if n == name { (n, value) } else { (n, v) })
        }

        // A value in Latin-1, as obs-text allows but UTF-8 does not.
        let not_utf8 = [encoded(&CONNECT), vec![0x23, b'x', b'-', b'a', 0x01, 0xE9]].concat();
        // A static field line repeated to the largest HEADERS frame read, over 700 KB once
        // joined.
        let mut amplified = encoded(&CONNECT);
        amplified.resize(FrameKind::Headers.max_parse_payload(), 0xC0 | 58);

        for payload in [
            not_utf8,
            amplified,
            encoded(&connect_with(":authority", "user@localhost")),
            encoded(&connect_with(":path", "/a\\b")),
            encoded(&[CONNECT.as_slice(), &[("host", "elsewhere")]].concat()),
        ] {
            let (send, recv) = send_headers_payload(&client_connection, payload).await;
            assert_refused(send, recv, ErrorCode::Message).await;
            assert_eq!(client_connection.close_reason(), None);
        }

        let (_request, _response) = send_headers(&client_connection, &CONNECT).await;
        let session = tokio::time::timeout(Duration::from_secs(2), driver.accept_session())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.request().path(), "/session");
        assert_eq!(quic_connection.close_reason(), None);
    }

    /// A unidirectional stream that ends inside its header is ignored, as one reset there
    /// is (RFC 9114 §6.2), rather than taken for a connection error.
    #[tokio::test]
    async fn uni_stream_ended_inside_its_header_is_ignored() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let client = plain_quic_client(identity.certificate_chain(), Default::default());
        // Room for the client's control stream and one more. The builder raises a limit below
        // the three streams HTTP/3 needs, so the transport is set directly.
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(2u32.into());
        let mut server_config = ServerConfig::builder()
            .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_identity(identity)
            .unwrap()
            .build();
        server_config
            .quic_config
            .transport_config(Arc::new(transport));
        let server = Endpoint::server(server_config).unwrap();
        let address = server.local_addr().unwrap();

        // Inside the stream type; right after the WebTransport type; inside the session ID.
        for header in [&[0x40][..], &[0x40, 0x54], &[0x40, 0x54, 0x50]] {
            let connecting = client.connect(address, "localhost").unwrap();
            let quic_connection = server.accept().await.unwrap().0.await.unwrap();
            let _driver = Driver::init(quic_connection, ReceiveOptions::default());
            let connection = connecting.await.unwrap();
            let _control = open_client_control_stream(&connection).await;

            let mut cut_short = connection.open_uni().await.unwrap();
            cut_short.write_all(header).await.unwrap();
            cut_short.finish().unwrap();

            let reason = tokio::time::timeout(Duration::from_secs(2), async {
                // The server grants the stream credit for this one only once it has
                // released the one above, by which time it has reported anything it made
                // of that one on the channel this one takes too. A second control stream
                // is a connection error, so the close code tells which the server acted on
                // first.
                if let Ok(mut second_control) = connection.open_uni().await {
                    let _ = second_control.write_all(&[0x00]).await;
                }
                connection.closed().await
            })
            .await
            .unwrap();
            assert!(
                matches!(
                    &reason,
                    quinn::ConnectionError::ApplicationClosed(close)
                        if close.error_code == varint_w2q(ErrorCode::StreamCreation.to_code())
                ),
                "{header:x?}: {reason:?}"
            );
        }
    }
}
