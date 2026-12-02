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
    /// field section is malformed, or that carries a pseudo-header field other than `:status`,
    /// never gets here: [`Endpoint::connect`](crate::Endpoint::connect) closes the connection
    /// with `H3_MESSAGE_ERROR` instead.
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
    /// moment the stream opens, whether or not it has been accepted. If that window is smaller
    /// than what all the streams the peer may open can hold (see
    /// [`ServerConfigBuilder::receive_window`](crate::config::ServerConfigBuilder::receive_window)
    /// and
    /// [`ClientConfigBuilder::receive_window`](crate::config::ClientConfigBuilder::receive_window)),
    /// streams left unaccepted or unread can use it up and stall the one being read: then accept
    /// and read streams concurrently, or stop the ones that are not wanted.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe.
    pub async fn accept_uni(&self) -> Result<RecvStream, ConnectionError> {
        let stream = self
            .driver
            .accept_uni(self.session_id)
            .await
            .map_err(|driver_error| {
                ConnectionError::with_driver_error(driver_error, &self.quic_connection)
            })?
            .into_stream();

        Ok(RecvStream::new(stream))
    }

    /// Asynchronously accepts a bidirectional stream.
    ///
    /// This method is used to accept incoming bidirectional streams that have been initiated
    /// by the remote peer.
    /// It waits for the next bidirectional stream to be available, then wraps it in a
    /// tuple containing a [`SendStream`] for sending data and a [`RecvStream`] for receiving
    /// data on the stream.
    ///
    /// # Flow control
    ///
    /// Data the peer sends on a stream counts against the connection's receive window from the
    /// moment the stream opens, whether or not it has been accepted. If that window is smaller
    /// than what all the streams the peer may open can hold (see
    /// [`ServerConfigBuilder::receive_window`](crate::config::ServerConfigBuilder::receive_window)
    /// and
    /// [`ClientConfigBuilder::receive_window`](crate::config::ClientConfigBuilder::receive_window)),
    /// streams left unaccepted or unread can use it up and stall the one being read: then accept
    /// and read streams concurrently, or stop the ones that are not wanted.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let stream = self
            .driver
            .accept_bi(self.session_id)
            .await
            .map_err(|driver_error| {
                ConnectionError::with_driver_error(driver_error, &self.quic_connection)
            })?
            .into_stream();

        Ok((SendStream::new(stream.0), RecvStream::new(stream.1)))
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
        self.driver
            .open_uni(self.session_id)
            .await
            .map_err(|driver_error| {
                ConnectionError::with_driver_error(driver_error, &self.quic_connection)
            })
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
    ///    stream header for a stream that ended cleanly.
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
        self.driver
            .open_bi(self.session_id)
            .await
            .map_err(|driver_error| {
                ConnectionError::with_driver_error(driver_error, &self.quic_connection)
            })
    }

    /// Asynchronously receives an application datagram from the remote peer.
    ///
    /// This method is used to receive an application datagram sent by the remote
    /// peer over the connection.
    /// It waits for a datagram to become available and returns the received [`Datagram`].
    ///
    /// Datagrams are returned in the order they arrived. Those not yet received by the
    /// application wait in a queue of up to 1,250,000 bytes, counting a small overhead for each
    /// datagram; when it is full, the oldest are dropped. A server drops any datagram that
    /// arrives before the client's session request has been received.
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
        self.driver
            .receive_datagram()
            .await
            .map_err(|driver_error| {
                ConnectionError::with_driver_error(driver_error, &self.quic_connection)
            })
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
    pub async fn closed(&self) -> ConnectionError {
        self.quic_connection.closed().await.into()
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
    use crate::test_utils::session_pair;
    use std::time::Duration;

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
