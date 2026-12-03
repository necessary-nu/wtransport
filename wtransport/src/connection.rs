//! # WebTransport Connection
//!
//! [`Connection`] provides an essential building block for managing WebTransport
//! connections. It allows you to initiate, accept, and control data *streams*, send and receive
//! *datagrams*, monitor connection status, and interact with various aspects of your WebTransport
//! communication.
//!
//! WebTransport exchanges data either via [*streams*](crate#streams) or [*datagrams*](crate#datagrams).
//!
//! ## Streams
//! WebTransport streams provide a lightweight, ordered byte-stream abstraction.
//!
//! There are two fundamental types of streams:
//!  - *Unidirectional* streams carry data in a single direction, from the stream initiator to its peer.
//!  - *Bidirectional* streams allow for data to be sent in both directions.
//!
//! Both server and client endpoints have the capability to create an arbitrary number of streams to
//! operate concurrently.
//!
//! Each stream can be independently cancelled by both side.
//!
//! A [`SendStream`] must be [finished](SendStream::finish) for the peer to see a clean end of the
//! stream: one dropped before that is reset, so a message cut short is never mistaken for a
//! complete one (see [Ending the stream](SendStream#ending-the-stream)).
//!
//! Streams belong to their session, which ends when the last [`Connection`] handle is dropped
//! (see [Dropping the last handle](Connection#dropping-the-last-handle)).
//!
//! ### Examples
//! #### Open a stream
//! ```no_run
//! # use anyhow::Result;
//! # async fn foo(connection: wtransport::Connection) -> Result<()> {
//! use wtransport::Connection;
//!
//! // Open a bi-directional stream
//! let (mut send_stream, mut recv_stream) = connection.open_bi().await?.await?;
//!
//! // Send data on the stream, then finish it
//! send_stream.write_all(b"Hello, wtransport!").await?;
//! send_stream.finish().await?;
//!
//! // Receive data from the stream
//! let mut buffer = vec![0; 1024];
//! let bytes_read = recv_stream.read(&mut buffer).await?;
//!
//! // Open an uni-directional stream (can only send data)
//! let mut send_stream = connection.open_uni().await?.await?;
//!
//! // Send data on the stream, then finish it
//! send_stream.write_all(b"Hello, wtransport!").await?;
//! send_stream.finish().await?;
//! # Ok(())
//! # }
//! ```
//!
//! #### Accept a stream
//! ```no_run
//! # use anyhow::Result;
//! # async fn foo(connection: wtransport::Connection) -> Result<()> {
//! use wtransport::Connection;
//!
//! // Await the peer opens a bi-directional stream
//! let (mut send_stream, mut recv_stream) = connection.accept_bi().await?;
//!
//! // Can send and receive data on peer's stream
//! send_stream.write_all(b"Hello, wtransport!").await?;
//! send_stream.finish().await?;
//! # let mut buffer = vec![0; 1024];
//! let bytes_read = recv_stream.read(&mut buffer).await?;
//!
//! // Await the peer opens an uni-directional stream (can only receive data)
//! let mut recv_stream = connection.accept_uni().await?;
//!
//! // Receive data on the stream
//! let bytes_read = recv_stream.read(&mut buffer).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Datagrams
//! WebTransport datagrams are similar to UDP datagrams but come with an
//! added layer of security through *encryption* and *congestion control*.
//! Datagrams can arrive out of order or might not arrive at all, offering
//! flexibility in data exchange scenarios.
//!
//! Unlike streams, which operate as byte-stream abstractions, WebTransport
//! datagrams act more like messages.
//!
//! ### Examples
//! ```no_run
//! # use anyhow::Result;
//! # async fn foo(connection: wtransport::Connection) -> Result<()> {
//! use wtransport::Connection;
//!
//! // Send datagram message
//! connection.send_datagram(b"Hello, wtransport!")?;
//!
//! // Receive a datagram message
//! let message = connection.receive_datagram().await?;
//! # Ok(())
//! # }
//! ```

use crate::datagram::Datagram;
use crate::driver::utils::varint_w2q;
use crate::driver::Driver;
use crate::error::ConnectionError;
use crate::error::ExportKeyingMaterialError;
use crate::error::SendDatagramError;
use crate::stream::OpeningBiStream;
use crate::stream::OpeningUniStream;
use crate::stream::RecvStream;
use crate::stream::SendStream;
use crate::tls::Certificate;
use crate::tls::CertificateChain;
use crate::tls::HandshakeData;
use crate::SessionId;
use crate::VarInt;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use wtransport_proto::headers::Headers;
use wtransport_proto::session::SessionResponse;

/// A WebTransport session connection.
///
/// For more details, see the [module documentation](crate::connection).
///
/// May be cloned to obtain another handle to the same connection.
///
/// # Dropping the last handle
///
/// The session lasts as long as a handle to it does. Dropping the last clone of a `Connection`
/// ends the session and closes the connection, with QUIC application error code 0 and no
/// reason, as an ordinary end, and so ends every stream taken from it: a [`SendStream`] or
/// [`RecvStream`] kept after that fails, and what was written on one but not yet received by
/// the peer is lost. Keep a handle until the session's streams are done with: until each
/// [`finish`](SendStream::finish) has returned, for the peer to have all of a reply.
#[derive(Clone)]
pub struct Connection {
    quic_connection: quinn::Connection,
    driver: Arc<Driver>,
    session_id: SessionId,
    session_response: Option<Arc<SessionResponse>>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("quic_connection", &self.quic_connection)
            .field("driver", &self.driver)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl Connection {
    pub(crate) fn new(
        quic_connection: quinn::Connection,
        driver: Driver,
        session_id: SessionId,
        session_response: Option<SessionResponse>,
    ) -> Self {
        Self {
            quic_connection,
            driver: Arc::new(driver),
            session_id,
            session_response: session_response.map(Arc::new),
        }
    }

    /// Returns the CONNECT response headers received by a client connection.
    ///
    /// The headers are those of the final response, `:status` included: interim (`1xx`)
    /// responses are dropped. Server-side connections return `None`.
    ///
    /// Field names are lower case, as HTTP/3 sends them (RFC 9114 §4.2), and
    /// [`Headers::get`] finds a name in any case: `get("X-Session-Id")` gives the
    /// `x-session-id` field. A field the server sent more than once is held once, its values
    /// joined in the order received with `", "`, or with `"; "` for `cookie`; for `set-cookie`,
    /// whose values may themselves contain commas, the join cannot be undone. A response whose
    /// field section is malformed, or that carries a pseudo-header field other than `:status`
    /// or a `te` field, never gets here: [`Endpoint::connect`](crate::Endpoint::connect)
    /// closes the connection with `H3_MESSAGE_ERROR` instead. A field name with upper-case
    /// letters makes the section malformed, unless the client
    /// [accepts upper-case names](crate::config::ClientConfigBuilder::accept_upper_case_header_names).
    pub fn response_headers(&self) -> Option<&Headers> {
        self.session_response
            .as_deref()
            .map(SessionResponse::headers)
    }

    /// Asynchronously accepts a unidirectional stream.
    ///
    /// This method is used to accept incoming unidirectional streams that have been initiated
    /// by the remote peer.
    /// It waits for the next unidirectional stream to be available, then wraps it in a
    /// [`RecvStream`] that can be used to read data from the stream.
    ///
    /// # Flow control
    ///
    /// Data the peer sends on a stream counts against the connection's receive window from the
    /// moment the stream opens, whether or not it has been accepted. The window the
    /// configuration builders derive by default is 8/7 of the stream limits times the stream
    /// receive window: (`max_concurrent_bidi_streams` + `max_concurrent_uni_streams`) ×
    /// `stream_receive_window` × 8/7, 45,714,286 bytes with their defaults (see [Receive
    /// windows and stream limits](crate::config#receive-windows-and-stream-limits)). That is
    /// room for a full stream receive window on every stream the peer may open, and a seventh
    /// more, as quinn returns the credit the application frees to the peer only once it
    /// amounts to an eighth of the window. So streams may be accepted and read one at a time.
    ///
    /// A connection receive window below 8/7 of the stream limits times the stream receive
    /// window, set with
    /// [`ServerConfigBuilder::receive_window`](crate::config::ServerConfigBuilder::receive_window)
    /// or
    /// [`ClientConfigBuilder::receive_window`](crate::config::ClientConfigBuilder::receive_window)
    /// or in a transport configuration of the caller's, is a hazard: once data on streams the
    /// application is not reading, those not yet accepted among them, holds more than 7/8 of
    /// the window, the peer gets no more credit for the stream being read. That stream then
    /// stalls until the idle timeout closes the connection, or for ever with keep-alive on.
    /// With such a window, accept and read every stream concurrently, or stop the ones that are
    /// not wanted; or raise the window, which [`VarInt::MAX`] makes unlimited. Replies to the
    /// bidirectional streams this side opens count against the same window (see
    /// [`open_bi`](Self::open_bi)).
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe.
    pub async fn accept_uni(&self) -> Result<RecvStream, ConnectionError> {
        match self.driver.accept_uni(self.session_id).await {
            Ok(stream) => Ok(RecvStream::new(stream.into_stream())),
            Err(driver_error) => Err(self.driver.wait_connection_error(driver_error).await),
        }
    }

    /// Asynchronously accepts a bidirectional stream.
    ///
    /// This method is used to accept incoming bidirectional streams that have been initiated
    /// by the remote peer.
    /// It waits for the next bidirectional stream to be available, then wraps it in a
    /// tuple containing a [`SendStream`] for sending data and a [`RecvStream`] for receiving
    /// data on the stream.
    ///
    /// The [`SendStream`] ends as any does: [finish](SendStream::finish) it, even with nothing
    /// written, for the peer to read a clean end. Dropped unfinished, it is reset, and the peer
    /// reads an error (see [Ending the stream](SendStream#ending-the-stream)).
    ///
    /// # Flow control
    ///
    /// As for [`accept_uni`](Self::accept_uni): with the window the configuration builders
    /// derive by default, streams may be accepted and read one at a time. With a connection
    /// receive window below 8/7 of the stream limits times the stream receive window, data on
    /// streams not accepted or not read can stall the stream being read, so accept and read
    /// every stream concurrently, or stop the ones that are not wanted.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        match self.driver.accept_bi(self.session_id).await {
            Ok(stream) => {
                let (send, recv) = stream.into_stream();
                Ok((SendStream::new(send), RecvStream::new(recv)))
            }
            Err(driver_error) => Err(self.driver.wait_connection_error(driver_error).await),
        }
    }

    /// Asynchronously opens a new unidirectional stream.
    ///
    /// This method is used to initiate the opening of a new unidirectional stream.
    ///
    /// # Asynchronous Behavior
    ///
    /// This method is asynchronous and involves two `await` points:
    ///
    /// 1. The first `await` occurs during the initial phase of opening the stream, which may involve awaiting
    ///    the flow controller. This wait is necessary to ensure proper resource allocation and flow control.
    ///    It is safe to cancel this `await` point if needed.
    ///
    /// 2. The second `await` is internal to the returned [`OpeningUniStream`] object when it is used to initialize
    ///    the WebTransport stream. Dropping this latter future before it completes resets the stream, as
    ///    dropping an unfinished [`SendStream`] does, so the peer never takes a partly written stream
    ///    header for a stream that ended cleanly.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use wtransport::Connection;
    /// # use anyhow::Result;
    /// # async fn run(connection: Connection) -> Result<()> {
    /// let send_stream = connection.open_uni().await?.await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn open_uni(&self) -> Result<OpeningUniStream, ConnectionError> {
        match self.driver.open_uni(self.session_id).await {
            Ok(stream) => Ok(stream),
            Err(driver_error) => Err(self.driver.wait_connection_error(driver_error).await),
        }
    }

    /// Asynchronously opens a new bidirectional stream.
    ///
    /// This method is used to initiate the opening of a new bidirectional stream.
    ///
    /// # Asynchronous Behavior
    ///
    /// This method is asynchronous and involves two `await` points:
    ///
    /// 1. The first `await` occurs during the initial phase of opening the stream, which may involve awaiting
    ///    the flow controller. This wait is necessary to ensure proper resource allocation and flow control.
    ///    It is safe to cancel this `await` point if needed.
    ///
    /// 2. The second `await` is internal to the returned [`OpeningBiStream`] object when it is used to initialize
    ///    the WebTransport stream. Dropping this latter future before it completes resets the stream's sending
    ///    side, as dropping an unfinished [`SendStream`] does, so the peer never takes a partly written
    ///    stream header for a stream that ended cleanly, and stops its receiving side, as dropping a
    ///    [`RecvStream`] does (see [`OpeningBiStream`]).
    ///
    /// # Flow control
    ///
    /// What the peer sends back on the stream counts against this connection's receive window,
    /// whatever the window: read it, or stop the [`RecvStream`], so that unread replies do not
    /// use up the window that other streams need.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use wtransport::Connection;
    /// # use anyhow::Result;
    /// # async fn run(connection: Connection) -> Result<()> {
    /// let (send_stream, recv_stream) = connection.open_bi().await?.await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn open_bi(&self) -> Result<OpeningBiStream, ConnectionError> {
        match self.driver.open_bi(self.session_id).await {
            Ok(stream) => Ok(stream),
            Err(driver_error) => Err(self.driver.wait_connection_error(driver_error).await),
        }
    }

    /// Asynchronously receives an application datagram from the remote peer.
    ///
    /// This method is used to receive an application datagram sent by the remote
    /// peer over the connection.
    /// It waits for a datagram to become available and returns the received [`Datagram`].
    ///
    /// Datagrams are returned in the order they arrived. Those not yet received by the
    /// application wait in a queue bounded to about 1,250,000 bytes: their payloads plus the
    /// array of entries that holds them, before allocator rounding. When it is full, the oldest
    /// are dropped. A server drops any datagram that arrives before the client's session
    /// request has been received.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use wtransport::Connection;
    /// # use anyhow::Result;
    /// # async fn run(connection: Connection) -> Result<()> {
    /// let datagram = connection.receive_datagram().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn receive_datagram(&self) -> Result<Datagram, ConnectionError> {
        match self.driver.receive_datagram().await {
            Ok(datagram) => Ok(datagram),
            Err(driver_error) => Err(self.driver.wait_connection_error(driver_error).await),
        }
    }

    /// Sends an application datagram to the remote peer.
    ///
    /// This method is used to send an application datagram to the remote peer
    /// over the connection.
    /// The datagram payload is provided as a reference to a slice of bytes.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use wtransport::Connection;
    /// # use anyhow::Result;
    /// # async fn run(connection: Connection) -> Result<()> {
    /// connection.send_datagram(b"Hello, wtransport!")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn send_datagram<D>(&self, payload: D) -> Result<(), SendDatagramError>
    where
        D: AsRef<[u8]>,
    {
        self.driver.send_datagram(self.session_id, payload.as_ref())
    }

    /// Closes the connection immediately.
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.quic_connection.close(varint_w2q(error_code), reason);
    }

    /// Waits for the connection to be closed for any reason.
    ///
    /// When this side closed the connection because of something the peer did, the error says
    /// what: [`ConnectionError::ApplicationClosed`], with the peer's code and reason, when the
    /// peer closed the session, even if it closed the connection right after;
    /// [`ConnectionError::SessionReset`] when it aborted the session; and
    /// [`ConnectionError::LocalH3Error`] when it broke the protocol.
    /// [`ConnectionError::LocallyClosed`] is for a close of this side's own, such as
    /// [`close`](Self::close). The other methods that fail once the connection is closed give the
    /// same error, and so does every later call.
    pub async fn closed(&self) -> ConnectionError {
        self.driver.closed().await
    }

    /// Returns the WebTransport session identifier.
    #[inline(always)]
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Returns the peer's UDP address.
    ///
    /// **Note**: as QUIC supports migration, remote address may change
    /// during connection. Furthermore, when IPv6 support is enabled, IPv4
    /// addresses may be mapped to IPv6.
    #[inline(always)]
    pub fn remote_address(&self) -> SocketAddr {
        self.quic_connection.remote_address()
    }

    /// A stable identifier for this connection.
    ///
    /// Peer addresses and connection IDs can change, but this value will remain
    /// fixed for the lifetime of the connection.
    #[inline(always)]
    pub fn stable_id(&self) -> usize {
        self.quic_connection.stable_id()
    }

    /// Computes the maximum size of datagrams that may be passed to
    /// [`send_datagram`](Self::send_datagram).
    ///
    /// Returns `None` if datagrams are unsupported by the peer, or if the peer's limit is too
    /// small to carry the session's datagram header.
    ///
    /// Only the peer's support is reflected here: with datagrams disabled locally (a transport
    /// configuration whose `datagram_receive_buffer_size` is `None`) this still returns a size,
    /// and [`send_datagram`](Self::send_datagram) fails with
    /// [`SendDatagramError::Disabled`].
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// # Peers with a small datagram buffer
    ///
    /// The size returned keeps within the limit the peer advertises. A quinn peer advertises its
    /// whole `datagram_receive_buffer_size` (up to 65,535 bytes) as that limit, but refuses any
    /// datagram larger than the buffer less 32 bytes (on 64-bit targets), and closes the whole
    /// connection with `PROTOCOL_VIOLATION` for one. When such a peer's buffer, rather than the
    /// path MTU, sets the size returned, as a buffer below about 1,500 bytes does, a datagram of
    /// that size closes the connection: the largest the peer accepts is 23 bytes smaller. With
    /// quinn's default buffer of 1,250,000 bytes the path MTU sets the size, and the peer accepts
    /// datagrams of the size returned.
    ///
    /// Not necessarily the maximum size of received datagrams.
    #[inline(always)]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.quic_connection
            .max_datagram_size()?
            .checked_sub(Datagram::header_size(self.session_id))
    }

    /// Current best estimate of this connection's latency (round-trip-time).
    #[inline(always)]
    pub fn rtt(&self) -> Duration {
        self.quic_connection.rtt()
    }

    /// Derive keying material from this connection's TLS session secrets.
    ///
    /// When both peers call this method with the same `label` and `context`
    /// arguments and `output` buffers of equal length, they will get the
    /// same sequence of bytes in `output`. These bytes are cryptographically
    /// strong and pseudorandom, and are suitable for use as keying material.
    ///
    /// See [RFC5705](https://tools.ietf.org/html/rfc5705) for more information.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.quic_connection
            .export_keying_material(output, label, context)
            .map_err(|_: quinn::crypto::ExportKeyingMaterialError| ExportKeyingMaterialError)
    }

    /// Returns the peer's identity as a certificate chain if available.
    ///
    /// This function returns an `Option` containing a [`CertificateChain`]. If the peer's identity
    /// is available, it is converted into a `CertificateChain` and returned. If the peer's identity
    /// is not available, `None` is returned.
    pub fn peer_identity(&self) -> Option<CertificateChain> {
        self.quic_connection.peer_identity().map(|any| {
            any.downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>()
                .expect("rustls certificate vector")
                .into_iter()
                .map(Certificate::from_rustls_pki)
                .collect()
        })
    }

    /// Retrieves handshake data associated with the connection.
    pub fn handshake_data(&self) -> HandshakeData {
        let hd = self
            .quic_connection
            .handshake_data()
            .expect("fully established connection")
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .expect("valid downcast");

        HandshakeData {
            alpn: hd.protocol,
            server_name: hd.server_name,
        }
    }

    /// Returns a reference to the inner QUIC connection.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_connection(&self) -> &quinn::Connection {
        &self.quic_connection
    }

    /// Returns a mutable reference to the inner QUIC connection.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    #[inline(always)]
    pub fn quic_connection_mut(&mut self) -> &mut quinn::Connection {
        &mut self.quic_connection
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::endpoint::endpoint_side::Server;
    use crate::error::ApplicationClose;
    use crate::error::StreamReadError;
    use crate::test_utils::close_session_frame;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::send_session_request;
    use crate::test_utils::session_pair;
    use crate::tls::Identity;
    use crate::Endpoint;
    use std::future::Future;
    use std::pin::pin;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Waker;
    use wtransport_proto::error::ErrorCode;
    use wtransport_proto::frame::Frame;

    /// A server endpoint and a plain QUIC client that trusts it.
    struct PlainEndpoints {
        server: Arc<Endpoint<Server>>,
        client: quinn::Endpoint,
    }

    impl PlainEndpoints {
        fn new() -> Self {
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

            Self {
                server: Arc::new(server),
                client,
            }
        }

        /// Has the client establish a session with the server.
        async fn session(&self) -> PlainClientSession {
            let address = self.server.local_addr().unwrap();

            let (session, (connection, control, (request, response))) =
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(
                        async {
                            let incoming = self.server.accept().await.unwrap();
                            incoming.await.unwrap().accept().await
                        },
                        async {
                            let connection = self.client.connect(address, "localhost").unwrap();
                            let connection = connection.await.unwrap();
                            let control = open_client_control_stream(&connection).await;
                            let streams =
                                send_session_request(&connection, "https://localhost/").await;
                            (connection, control, streams)
                        },
                    )
                })
                .await
                .expect("the session is established");

            PlainClientSession {
                _server: self.server.clone(),
                _client: self.client.clone(),
                session: session.unwrap(),
                connection,
                control,
                request,
                _response: response,
            }
        }
    }

    /// A session that a server endpoint accepted from a plain QUIC client.
    struct PlainClientSession {
        _server: Arc<Endpoint<Server>>,
        _client: quinn::Endpoint,
        /// The server's side of the session.
        session: Connection,
        /// The client's side of the QUIC connection.
        connection: quinn::Connection,
        control: quinn::SendStream,
        request: quinn::SendStream,
        _response: quinn::RecvStream,
    }

    async fn session_with_plain_client() -> PlainClientSession {
        PlainEndpoints::new().session().await
    }

    /// The errors each call that reports a closed connection gives on `connection`, once it
    /// is closed.
    async fn errors_once_closed(connection: &Connection) -> [ConnectionError; 6] {
        fn error<T>(result: Result<T, ConnectionError>) -> ConnectionError {
            result.err().expect("the call fails")
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            [
                connection.closed().await,
                error(connection.open_uni().await),
                error(connection.open_bi().await),
                error(connection.accept_uni().await),
                error(connection.accept_bi().await),
                error(connection.receive_datagram().await),
            ]
        })
        .await
        .expect("every call ends once the connection is closed")
    }

    // On several threads, so that a call waiting for the close can run while the driver
    // closes the connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_closing_the_session_is_reported_by_every_call() {
        let mut plain = session_with_plain_client().await;
        let waiting = tokio::spawn({
            let session = plain.session.clone();
            async move { session.closed().await }
        });

        plain
            .request
            .write_all(&close_session_frame(42, "ledger locked"))
            .await
            .unwrap();
        plain.request.finish().unwrap();

        let expected = ConnectionError::ApplicationClosed(ApplicationClose::new(
            VarInt::from_u32(42),
            b"ledger locked".as_slice().into(),
        ));
        let waited = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("closed() ends")
            .unwrap();
        assert_eq!(waited, expected);
        for error in errors_once_closed(&plain.session).await {
            assert_eq!(error, expected);
        }
    }

    /// A peer that ends the session, with a capsule or by resetting its CONNECT stream, and
    /// closes the connection as soon as it has sent that, so that both arrive together: every
    /// call reports how the session ended, first time and later, whichever of the calls, the
    /// close and the driver comes first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_closing_the_connection_right_after_the_session_is_reported_by_every_call() {
        let endpoints = PlainEndpoints::new();
        let closed = ConnectionError::ApplicationClosed(ApplicationClose::new(
            VarInt::from_u32(42),
            b"ledger locked".as_slice().into(),
        ));
        let reset = ConnectionError::SessionReset(VarInt::from_u32(0x10c));

        for (run, capsule) in [true, false].repeat(150).into_iter().enumerate() {
            let mut plain = endpoints.session().await;
            let waiting = tokio::spawn({
                let session = plain.session.clone();
                async move { session.closed().await }
            });

            let frames_sent = |connection: &quinn::Connection| {
                let frame_tx = connection.stats().frame_tx;
                frame_tx.stream + frame_tx.reset_stream
            };
            let sent = frames_sent(&plain.connection);
            let expected = if capsule {
                plain
                    .request
                    .write_all(&close_session_frame(42, "ledger locked"))
                    .await
                    .unwrap();
                plain.request.finish().unwrap();
                &closed
            } else {
                plain.request.reset(quinn::VarInt::from_u32(0x10c)).unwrap();
                &reset
            };
            // Once closed, quinn sends nothing but the close, so the end has to be out first.
            tokio::time::timeout(Duration::from_secs(2), async {
                while frames_sent(&plain.connection) == sent {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the end of the session is sent");
            plain
                .connection
                .close(varint_w2q(ErrorCode::NoError.to_code()), b"bye");

            let waited = tokio::time::timeout(Duration::from_secs(2), waiting)
                .await
                .expect("closed() ends")
                .unwrap();
            assert_eq!(&waited, expected, "run {run}");
            for error in errors_once_closed(&plain.session).await {
                assert_eq!(&error, expected, "run {run}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn peer_protocol_violation_is_reported_by_every_call() {
        let mut plain = session_with_plain_client().await;
        let waiting = tokio::spawn({
            let session = plain.session.clone();
            async move { session.closed().await }
        });

        // Ending its control stream is a connection error (RFC 9114 §6.2.1).
        plain.control.finish().unwrap();

        let expected = ConnectionError::local_h3_error(ErrorCode::ClosedCriticalStream);
        let waited = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("closed() ends")
            .unwrap();
        assert_eq!(waited, expected);
        for error in errors_once_closed(&plain.session).await {
            assert_eq!(error, expected);
        }
    }

    #[tokio::test]
    async fn application_close_is_reported_as_local() {
        let plain = session_with_plain_client().await;

        plain.session.close(VarInt::from_u32(7), b"done");

        for error in errors_once_closed(&plain.session).await {
            assert_eq!(error, ConnectionError::LocallyClosed);
        }
        let reason = tokio::time::timeout(Duration::from_secs(2), plain.connection.closed())
            .await
            .unwrap();
        assert!(
            matches!(&reason, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == quinn::VarInt::from_u32(7)),
            "{reason:?}"
        );
    }

    /// Opens a WebTransport bidirectional stream of `session_id` on `connection`, and writes
    /// `request` on it.
    async fn send_webtransport_request(
        connection: &quinn::Connection,
        session_id: SessionId,
        request: &[u8],
    ) -> (quinn::SendStream, quinn::RecvStream) {
        let mut buffer = Vec::new();
        Frame::new_webtransport(session_id)
            .write(&mut buffer)
            .unwrap();
        buffer.extend_from_slice(request);

        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&buffer).await.unwrap();
        (send, recv)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_the_last_handle_closes_a_connection_a_kept_stream_holds() {
        let plain = session_with_plain_client().await;
        let session_id = plain.session.session_id();
        let server_connection = plain.session.quic_connection.clone();

        // A stream the server application keeps, and a request it never accepts.
        let (_kept_request, _kept_reply) =
            send_webtransport_request(&plain.connection, session_id, b"GET BALANCE").await;
        let (_kept_send, mut kept_recv) =
            tokio::time::timeout(Duration::from_secs(2), plain.session.accept_bi())
                .await
                .unwrap()
                .unwrap();
        let (mut unread_request, mut unread_reply) =
            send_webtransport_request(&plain.connection, session_id, b"POST DEBIT 100.00").await;
        unread_request.finish().unwrap();

        let flood = tokio::spawn({
            let connection = plain.connection.clone();
            let datagram = Datagram::encode(session_id, &[0xAA]);
            async move {
                loop {
                    if let Err(error) = connection.send_datagram_wait(datagram.clone()).await {
                        return error;
                    }
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while server_connection.stats().frame_rx.datagram < 1000 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the flood is under way");

        let datagram_queue = plain.session.driver.datagram_queue();
        drop(plain.session);

        let flood_end = tokio::time::timeout(Duration::from_secs(2), flood)
            .await
            .expect("the connection is closed")
            .unwrap();
        assert!(
            matches!(
                &flood_end,
                quinn::SendDatagramError::ConnectionLost(
                    quinn::ConnectionError::ApplicationClosed(close)
                ) if close.error_code == quinn::VarInt::from_u32(0) && close.reason.is_empty()
            ),
            "{flood_end:?}"
        );
        assert_eq!(
            server_connection.close_reason(),
            Some(quinn::ConnectionError::LocallyClosed)
        );

        // Nothing quinn received keeps its packet allocated for as long as the stream is kept,
        // once the driver, which closes the connection before it takes what quinn holds, is
        // done.
        tokio::time::timeout(Duration::from_secs(2), async {
            while datagram_queue.strong_count() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the driver ends");
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            pin!(server_connection.read_datagram()).poll(&mut context),
            Poll::Ready(Err(quinn::ConnectionError::LocallyClosed))
        ));

        let mut buffer = [0; 64];
        let kept_end = loop {
            match kept_recv.read(&mut buffer).await {
                Ok(Some(_)) => {}
                end => break end,
            }
        };
        assert_eq!(kept_end, Err(StreamReadError::NotConnected));

        let unread_reply = unread_reply.read_to_end(usize::MAX).await;
        assert!(unread_reply.is_err(), "{unread_reply:?}");
    }

    /// When one side drops its last handle while keeping a stream, the other is told of an
    /// ordinary end of the session, never that a control stream ended.
    #[tokio::test]
    async fn dropping_the_last_handle_is_an_ordinary_close_for_the_peer() {
        let ordinary = ConnectionError::ApplicationClosed(ApplicationClose::new(
            VarInt::from_u32(0),
            Box::new([]),
        ));

        for client_drops in [true, false].repeat(10) {
            let (server, client) = session_pair(None, None).await;
            let (dropping, peer) = if client_drops {
                (client, server)
            } else {
                (server, client)
            };

            let (_kept_send, _kept_recv, _peer_streams) =
                tokio::time::timeout(Duration::from_secs(2), async {
                    let (mut send, recv) = dropping.open_bi().await.unwrap().await.unwrap();
                    send.write_all(b"GET BALANCE").await.unwrap();
                    (send, recv, peer.accept_bi().await.unwrap())
                })
                .await
                .unwrap();

            drop(dropping);

            let closed = tokio::time::timeout(Duration::from_secs(2), peer.closed())
                .await
                .unwrap();
            assert_eq!(closed, ordinary, "client drops: {client_drops}");
        }
    }

    #[tokio::test]
    async fn datagrams_wait_for_the_application_outside_quinn() {
        const COUNT: u64 = 4000;
        const BATCH: u64 = 200;

        // About 1,600 small datagrams fit in quinn's buffer at this size, and all of them in
        // the connection's own queue.
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.datagram_receive_buffer_size(Some(64 * 1024));
        let (server_connection, client_connection) =
            session_pair(Some(server_transport), None).await;

        // In batches far smaller than quinn's buffer, each received before the next is sent,
        // so that what waits in quinn between two reads by the driver never overflows it.
        for sent in (BATCH..=COUNT).step_by(BATCH as usize) {
            for sequence in sent - BATCH..sent {
                client_connection
                    .send_datagram(sequence.to_be_bytes())
                    .unwrap();
            }

            tokio::time::timeout(Duration::from_secs(2), async {
                while server_connection.quic_connection.stats().frame_rx.datagram < sent {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
        }

        for sequence in 0..COUNT {
            let datagram =
                tokio::time::timeout(Duration::from_secs(2), server_connection.receive_datagram())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(*datagram, sequence.to_be_bytes());
        }
    }

    #[tokio::test]
    async fn datagram_of_max_datagram_size_reaches_a_default_peer() {
        let (server_connection, client_connection) = session_pair(None, None).await;

        for (sender, receiver) in [
            (&server_connection, &client_connection),
            (&client_connection, &server_connection),
        ] {
            let size = sender.max_datagram_size().unwrap();
            let payload: Vec<u8> = (0..size).map(|index| index as u8).collect();
            sender.send_datagram(&payload).unwrap();

            let datagram =
                tokio::time::timeout(Duration::from_secs(2), receiver.receive_datagram())
                    .await
                    .expect("the datagram arrives")
                    .unwrap();
            assert_eq!(*datagram, payload[..]);
        }

        assert_eq!(server_connection.quic_connection.close_reason(), None);
        assert_eq!(client_connection.quic_connection.close_reason(), None);
    }

    #[tokio::test]
    async fn max_datagram_size_leaves_room_for_session_header() {
        // The client advertises its datagram receive buffer as its max_datagram_frame_size.
        // quinn keeps 9 bytes of that limit for the DATAGRAM frame's own header, and the
        // session ID of the first session takes 1 more. These sizes are what is reported,
        // not what a quinn client with such a buffer accepts (see max_datagram_size).
        for (peer_limit, expected) in [(1, None), (9, None), (10, Some(0)), (64, Some(54))] {
            let mut client_transport = quinn::TransportConfig::default();
            client_transport.datagram_receive_buffer_size(Some(peer_limit));
            let (server_connection, _client_connection) =
                session_pair(None, Some(client_transport)).await;

            assert_eq!(
                server_connection.max_datagram_size(),
                expected,
                "peer limit {peer_limit}"
            );
        }
    }
}
