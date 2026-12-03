use crate::config::ClientConfig;
use crate::config::DnsResolver;
use crate::config::ServerConfig;
use crate::config::SessionLimits;
#[cfg(feature = "quinn")]
use crate::config::DEFAULT_HANDSHAKE_TIMEOUT;
use crate::connection::Connection;
use crate::driver::streams::session::StreamSession;
use crate::driver::streams::ProtoReadError;
use crate::driver::streams::ProtoWriteError;
use crate::driver::utils::varint_w2q;
use crate::driver::Driver;
use crate::driver::DriverError;
use crate::driver::H3_INTERNAL_ERROR;
use crate::error::AcceptError;
use crate::error::ConnectingError;
use crate::error::ConnectionError;
use crate::error::HeadersTooLarge;
use crate::error::SessionRejection;
use crate::VarInt;
use quinn::TokioRuntime;
use std::fmt;
use std::future::Future;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::pin::pin;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::PoisonError;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use tokio::time::error::Elapsed;
use tracing::debug;
use url::Host;
use url::Url;
use wtransport_proto::bytes::IoReadError;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::FrameKind;
use wtransport_proto::headers::Headers;
use wtransport_proto::headers::InvalidHeader;
use wtransport_proto::headers::ReceiveOptions;
use wtransport_proto::headers::MAX_FIELD_SECTION_SIZE;
use wtransport_proto::session::SessionRequest as SessionRequestProto;
use wtransport_proto::session::SessionResponse as SessionResponseProto;
use wtransport_proto::settings::SettingId;
use wtransport_proto::settings::Settings;

/// Helper structure for Endpoint types.
pub mod endpoint_side {
    use super::*;

    /// Type of endpoint accepting multiple WebTransport connections.
    ///
    /// Use [`Endpoint::server`] to create and server-endpoint.
    pub struct Server {
        pub(super) accepting: Mutex<Accepting>,
    }

    /// Type of endpoint opening a WebTransport connection.
    ///
    /// Use [`Endpoint::client`] to create and client-endpoint.
    pub struct Client {
        pub(super) dns_resolver: Arc<dyn DnsResolver + Send + Sync>,
        pub(super) handshake_timeout: Option<Duration>,
        pub(super) receive_options: ReceiveOptions,
        pub(super) reach: Reach,
    }
}

/// Entrypoint for creating client or server connections.
///
/// A single endpoint can be used to accept or connect multiple connections.
/// Each endpoint internally binds an UDP socket.
///
/// # Server
/// Use [`Endpoint::server`] for creating a server-side endpoint.
/// Afterwards use the method [`Endpoint::accept`] for awaiting on incoming session request.
///
/// Handle each connection in a task of its own, which handles its own errors: awaiting an
/// [`IncomingSession`] lasts until the client has sent its session request, up to the
/// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout), so an accept
/// loop that awaited it would let one slow client hold up every other, and one that returned
/// its error would let one failing client end the server.
///
/// ```no_run
/// # use anyhow::Result;
/// # use wtransport::ServerConfig;
/// # use wtransport::Identity;
/// use wtransport::endpoint::IncomingSession;
/// use wtransport::Endpoint;
///
/// # async fn run() -> Result<()> {
/// # let config = ServerConfig::builder()
/// #       .with_bind_default(4433)
/// #       .with_identity(Identity::load_pemfiles("cert.pem", "key.pem").await?)?
/// #       .build();
/// let server = Endpoint::server(config)?;
/// while let Some(incoming_session) = server.accept().await {
///     tokio::spawn(async move {
///         if let Err(error) = handle_connection(incoming_session).await {
///             eprintln!("Connection failed: {error}");
///         }
///     });
/// }
/// # Ok(())
/// # }
///
/// async fn handle_connection(incoming_session: IncomingSession) -> anyhow::Result<()> {
///     let session_request = incoming_session.await?;
///     let connection = session_request.accept().await?;
///     // ...
///     Ok(())
/// }
/// ```
///
/// # Bounding load
///
/// A server endpoint queues every connection attempt it is sent, up to 65,536 that
/// [`accept`](Endpoint::accept) has not yet returned, and each connection the application
/// takes in costs memory and a task whatever the client goes on to do. With a configuration
/// whose transport the builder made, one connection can make the endpoint hold:
///
/// - Before the application accepts its session: up to 65,536 bytes of stream data, the part
///   of the [`receive_window`](crate::config::ServerConfigBuilder::receive_window) granted
///   until then, on at most 8 unidirectional and 3 bidirectional streams, fewer if the stream
///   limits below are lower, and the packets that carried it, which quinn keeps whole while
///   any of their data is unread: about 0.4 MB (see `receive_window`). Once the client's
///   session request has arrived, about 1,250,000 bytes of datagrams, their payloads and the
///   queue that holds them, wait for [`Connection::receive_datagram`]. Awaiting the
///   [`IncomingSession`] fails once the
///   [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout) has passed,
///   10 seconds by default, but the [`SessionRequest`] it yields keeps the connection until
///   the application answers it or drops it, which closes the connection.
/// - Once its session is accepted: up to the whole `receive_window`, 45,714,286 bytes by
///   default, of stream data the application has not read, and the packets that carried it,
///   and about the same 1,250,000 bytes of datagrams, for as long as the client keeps the
///   connection alive and the application a [`Connection`] handle: dropping the last one
///   closes the connection. [Receive windows and stream
///   limits](crate::config#receive-windows-and-stream-limits) gives how the window follows
///   from the stream window and limits, and what a smaller one costs.
/// - State for every stream that
///   [`max_concurrent_bidi_streams`](crate::config::ServerConfigBuilder::max_concurrent_bidi_streams)
///   and
///   [`max_concurrent_uni_streams`](crate::config::ServerConfigBuilder::max_concurrent_uni_streams)
///   let the client open, 16 of each by default, once its session is accepted, and for at
///   most the 8 and 3 above until then.
/// - From the start: a HEADERS frame of up to [`MAX_FIELD_SECTION_SIZE`] (16,384) bytes, which
///   it reads whole before it parses the request, one request stream at a time; and, once the
///   session is accepted, one more for trailers on its CONNECT stream.
/// - What the application sends: quinn keeps the data written on the connection's streams
///   until the client acknowledges it, up to its send window of 10,000,000 bytes per
///   connection, which the builder leaves at quinn's default. A client that reads nothing, or
///   that grants credit but stops acknowledging, keeps that data held, and keeps
///   [`write`](crate::stream::SendStream::write),
///   [`write_all`](crate::stream::SendStream::write_all) and
///   [`finish`](crate::stream::SendStream::finish) waiting, without bound, for as long as it
///   keeps the connection alive: any packet from it, an acknowledgement of a keep-alive
///   included, restarts the idle timeout. Give such writes a deadline, as
///   [`SendStream`](crate::stream::SendStream#waiting-on-the-peer) shows; the task that
///   awaits them is held as long as they are.
///
/// A transport configuration the caller supplies through the `quinn` feature sets its own
/// limits instead, and its connections get its whole receive window and its stream limits from
/// the start.
///
/// Nothing but the application bounds the number of connections, and so the total. Check
/// [`open_connections`](Endpoint::open_connections) before taking in an attempt, and
/// [`refuse`](IncomingSession::refuse) it when there are too many. Before that,
/// [`retry`](IncomingSession::retry) can make a client prove that it receives at the address
/// it sends from, which a sender of spoofed packets cannot, at the cost of a round trip.
/// `open_connections` counts a connection from when its [`IncomingSession`] is first awaited
/// until it has closed, so attempts handed to tasks that have not yet run are not in it:
/// leave room for them, or count the tasks.
///
/// ```no_run
/// # use wtransport::endpoint::endpoint_side::Server;
/// # use wtransport::endpoint::IncomingSession;
/// # use wtransport::Endpoint;
/// # async fn handle_connection(_: IncomingSession) {}
/// const MAX_CONNECTIONS: usize = 1_000;
///
/// # async fn run(server: Endpoint<Server>) {
/// while let Some(incoming_session) = server.accept().await {
///     let open = server.open_connections();
///
///     if open >= MAX_CONNECTIONS {
///         incoming_session.refuse();
///     } else if open >= MAX_CONNECTIONS / 2 && !incoming_session.remote_address_validated() {
///         incoming_session.retry();
///     } else {
///         tokio::spawn(handle_connection(incoming_session));
///     }
/// }
/// # }
/// ```
///
/// # Client
/// Use [`Endpoint::client`] for creating a client-side endpoint and use [`Endpoint::connect`]
/// to connect to a server specifying the URL.
///
/// ```no_run
/// # use anyhow::Result;
/// use wtransport::ClientConfig;
/// use wtransport::Endpoint;
///
/// # async fn run() -> Result<()> {
/// let connection = Endpoint::client(ClientConfig::default())?
///     .connect("https://localhost:4433")
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct Endpoint<Side> {
    endpoint: quinn::Endpoint,
    side: Side,
}

impl<Side> Endpoint<Side> {
    /// Closes all of this endpoint's connections immediately and cease accepting new connections.
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.endpoint.close(varint_w2q(error_code), reason);
    }

    /// Waits for all connections on the endpoint to be cleanly shut down.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }

    /// Gets the local [`SocketAddr`] the underlying socket is bound to.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Get the number of connections that are currently open.
    pub fn open_connections(&self) -> usize {
        self.endpoint.open_connections()
    }
}

impl Endpoint<endpoint_side::Server> {
    /// Constructs a *server* endpoint.
    pub fn server(server_config: ServerConfig) -> std::io::Result<Self> {
        let accepting = Accepting::new(&server_config);
        let socket = server_config.bind_address_config.bind_socket()?;
        let runtime = Arc::new(TokioRuntime);

        let endpoint = quinn::Endpoint::new(
            server_config.endpoint_config,
            Some(accepting.quic_config.as_ref().clone()),
            socket,
            runtime,
        )?;

        Ok(Self {
            endpoint,
            side: endpoint_side::Server {
                accepting: Mutex::new(accepting),
            },
        })
    }

    /// Get the next incoming connection attempt from a client.
    ///
    /// Returns `None` once the endpoint accepts no more connections: after
    /// [`close`](Endpoint::close), or once the task driving its socket has stopped, as it does on
    /// a socket error it cannot recover from. Every later call returns `None` as well.
    ///
    /// Attempts that arrived before [`close`](Endpoint::close) and that no call has returned yet
    /// are still returned after it, one per call, before the first `None`. Awaiting one of them,
    /// or an [`IncomingSession`] returned before the close, fails at once with
    /// [`ConnectionError::LocallyClosed`], so a loop that awaits each attempt still ends.
    ///
    /// The [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout) starts
    /// once the returned [`IncomingSession`] is awaited.
    pub async fn accept(&self) -> Option<IncomingSession> {
        let quic_incoming = self.endpoint.accept().await?;

        debug!("New incoming QUIC connection");

        Some(IncomingSession(quic_incoming, self.accepting()))
    }

    /// Reloads the server configuration.
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    ///
    /// `server_config` applies to the incoming sessions [`accept`](Self::accept) returns from
    /// then on, its [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout)
    /// included.
    ///
    /// # Arguments
    ///
    /// * `server_config` - The new configuration for the server.
    /// * `rebind` - A boolean indicating whether the server should rebind its socket.
    ///   If `true`, the server will bind to a new socket with the provided configuration.
    ///   If `false`, the bind address configuration will be ignored.
    pub fn reload_config(&self, server_config: ServerConfig, rebind: bool) -> std::io::Result<()> {
        let accepting = Accepting::new(&server_config);

        if rebind {
            let socket = server_config.bind_address_config.bind_socket()?;
            self.endpoint.rebind(socket)?;
        }

        self.endpoint
            .set_server_config(Some(accepting.quic_config.as_ref().clone()));

        *self
            .side
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = accepting;

        Ok(())
    }

    fn accepting(&self) -> Accepting {
        self.side
            .accepting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// What a server endpoint accepts a connection with.
#[derive(Clone)]
struct Accepting {
    /// The QUIC configuration of the connection until the application accepts its session.
    quic_config: Arc<quinn::ServerConfig>,
    handshake_timeout: Option<Duration>,
    /// The limits to raise the connection to once the application accepts its session, if
    /// `quic_config` grants less.
    session_limits: Option<SessionLimits>,
    receive_options: ReceiveOptions,
}

impl Accepting {
    fn new(server_config: &ServerConfig) -> Self {
        let (quic_config, session_limits) = server_config.pre_session_quic_config();
        Self {
            quic_config: Arc::new(quic_config),
            handshake_timeout: server_config.handshake_timeout,
            session_limits,
            receive_options: receive_options(server_config.accept_upper_case_header_names),
        }
    }
}

impl Endpoint<endpoint_side::Client> {
    /// Constructs a *client* endpoint.
    pub fn client(client_config: ClientConfig) -> std::io::Result<Self> {
        let endpoint_config = client_config.endpoint_config;
        let quic_config = client_config.quic_config;
        let socket = client_config.bind_address_config.bind_socket()?;
        let reach = Reach::of(&socket)?;
        let runtime = Arc::new(TokioRuntime);

        let mut endpoint = quinn::Endpoint::new(endpoint_config, None, socket, runtime)?;

        endpoint.set_default_client_config(quic_config);

        Ok(Self {
            endpoint,
            side: endpoint_side::Client {
                dns_resolver: client_config.dns_resolver,
                handshake_timeout: client_config.handshake_timeout,
                receive_options: receive_options(client_config.accept_upper_case_header_names),
                reach,
            },
        })
    }

    /// Establishes a WebTransport connection to a specified URL.
    ///
    /// This method initiates a WebTransport connection to the specified URL.
    /// It validates the URL, and performs necessary steps to establish a secure connection.
    ///
    /// # Arguments
    ///
    /// * `options` - Connection options specifying the URL and additional headers.
    ///   It can be simply an [URL](https://en.wikipedia.org/wiki/URL) string representing
    ///   the WebTransport endpoint to connect to. It must have an `https` scheme.
    ///   The URL can specify either an IP address or a hostname.
    ///   When specifying a hostname, the method will internally perform DNS resolution,
    ///   configured with
    ///   [`ClientConfigBuilder::dns_resolver`](crate::config::ClientConfigBuilder::dns_resolver),
    ///   and race connection attempts to the addresses the hostname resolves to, as below.
    ///
    /// # Addresses tried
    ///
    /// A URL with an IP address has that one address to try. Of the addresses a hostname
    /// resolves to, this tries those the client's socket can send to, each once, at most 8 of
    /// them, in the order the resolver gives them but with the address families alternating,
    /// starting with the family of the first: IPv6, IPv4, IPv6, ... if the first is an IPv6
    /// address, and the addresses of one family left over once the other has run out at the
    /// end. An IPv4-mapped IPv6 address counts as the IPv4 address it maps. A socket bound to
    /// the unspecified IPv6 address and open to IPv4 too, as the default binding is, sends to
    /// both families.
    ///
    /// As RFC 8305 (Happy Eyeballs) has it, this starts a QUIC connection attempt to the first
    /// of these addresses at once, and one to the next each time 250 ms pass without any
    /// attempt having completed its QUIC handshake, or at once when an attempt fails, until no
    /// address is left. Attempts already started go on. The first attempt to complete its QUIC
    /// handshake, the one to the earlier address if two complete together, gives the
    /// connection, and every other attempt is abandoned and its connection closed at that
    /// moment. A closed attempt still counts in [`open_connections`](Endpoint::open_connections),
    /// and [`wait_idle`](Endpoint::wait_idle) waits for it, until quinn has drained it: three
    /// probe timeouts, about 3 seconds for an attempt that never heard from its address. An
    /// error that no other address would change ends it at once, with no further address
    /// tried, and is what this returns: [`ConnectingError::EndpointStopping`],
    /// [`ConnectingError::InvalidServerName`], [`ConnectingError::InvalidQuicConfig`],
    /// [`ConnectingError::CidsExhausted`] and [`ConnectionError::CidsExhausted`], and
    /// [`ConnectionError::LocallyClosed`] once the endpoint is [closed](Endpoint::close).
    ///
    /// If no attempt completes its QUIC handshake, this ends once every attempt has failed, or
    /// once the [`handshake_timeout`](crate::config::ClientConfigBuilder::handshake_timeout)
    /// has passed, whichever comes first. Until then, it waits for the addresses that have not
    /// answered, though an attempt to another address has failed, since one of them may be the
    /// one that works. It then returns the error of the earliest address, in the order above,
    /// whose attempt failed other than by timing out: the server refused the connection, the
    /// client refused the server's certificate, or the like. An attempt times out, with
    /// [`ConnectionError::TimedOut`], once nothing has come from its address for the
    /// [`max_idle_timeout`](crate::config::ClientConfigBuilder::max_idle_timeout), or for
    /// three probe timeouts if that is longer, which for an attempt that never heard from its
    /// address is about 3 seconds. If no attempt has failed other than by timing out, this
    /// returns [`ConnectionError::TimedOut`].
    ///
    /// Only the QUIC handshake is raced. The server's SETTINGS, the session request and its
    /// response pass on the one connection that won, and whatever they end in is final: a
    /// rejection or a protocol error from the server at one address is not followed by an
    /// attempt at another, and the handshake timeout passing then gives
    /// [`ConnectionError::TimedOut`], whatever the other attempts failed with.
    ///
    /// An address where nothing answers, as when the packets sent to it are dropped, delays
    /// the connection by 250 ms if it is tried before one that answers. Without a handshake
    /// timeout, if no attempt completes its QUIC handshake, this ends only once every attempt
    /// has failed, which an attempt that gets no answer does once it has timed out as above,
    /// and never if there is no idle timeout either and an address does not answer. A resolver
    /// that gives one address, as one that implements only [`DnsResolver::resolve`] does, has
    /// only that address tried.
    ///
    /// Each attempt that fails is logged at debug level with `tracing`, with its address and
    /// error, and so is the number of resolved addresses left untried when more than 8
    /// resolve.
    ///
    /// # Examples
    ///
    /// Connect using a URL with a hostname (DNS resolution is performed):
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::endpoint_side::Client;
    /// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
    /// let url = "https://example.com:4433/webtransport";
    /// let connection = endpoint.connect(url).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Connect using a URL with an IP address:
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::endpoint_side::Client;
    /// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
    /// let url = "https://127.0.0.1:4343/webtransport";
    /// let connection = endpoint.connect(url).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Connect adding an additional header:
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::endpoint_side::Client;
    /// # use wtransport::endpoint::ConnectOptions;
    /// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
    /// let options = ConnectOptions::builder("https://example.com:4433/webtransport")
    ///     .add_header("Authorization", "AuthToken")?
    ///     .build();
    /// let connection = endpoint.connect(options).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ConnectingError::ConnectionError`] with [`ConnectionError::TimedOut`] if the
    /// connection is not established within the
    /// [`handshake_timeout`](crate::config::ClientConfigBuilder::handshake_timeout), unless no
    /// attempt has completed its QUIC handshake and one has failed other than by timing out:
    /// it then returns, at that deadline or once every attempt has failed if that comes first,
    /// the error of the earliest address whose attempt failed that way (see "Addresses
    /// tried"). If every attempt times out first, it returns [`ConnectionError::TimedOut`] too.
    ///
    /// Returns [`ConnectingError::InvalidRemoteAddress`] at once if the client's socket cannot
    /// send to the URL's IP address, or to any address its host resolves to: an IPv4 socket
    /// sends to no IPv6 address, and an IPv6 socket that is IPv6-only, or bound to a given
    /// IPv6 address, to no IPv4 or IPv4-mapped one.
    ///
    /// Before it resolves the server name, it returns [`ConnectingError::InvalidUrl`] if the
    /// URL is not an `https` URL, if its host has a character that RFC 3986 does not allow in
    /// a host, such as `{`, or if the URL alone makes the request larger than
    /// [`MAX_FIELD_SECTION_SIZE`] bytes; and
    /// [`ConnectingError::RequestTooLarge`] if the URL and the additional headers together do.
    /// Once the server's SETTINGS have arrived, it returns [`ConnectingError::RequestTooLarge`],
    /// and closes the connection, if the request is larger than the
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` they carry, or, if they carry none, if the payload of
    /// its HEADERS frame would be larger than 4,096 bytes (see [`HeadersTooLarge::FrameLimit`]).
    /// No request is sent in any of these cases.
    ///
    /// Interim (`1xx`) responses to the request are read and dropped, all within the handshake
    /// timeout, until the final one. A `101` response, which HTTP/3 does not support, closes
    /// the connection with `H3_MESSAGE_ERROR`, and so does a malformed response.
    ///
    /// Returns [`ConnectingError::SessionRejected`] if the server answers with a status that is
    /// not a success, or refuses the request stream without answering (see
    /// [`SessionRejection`]). The client then closes the connection with `H3_NO_ERROR`
    /// (`0x100`), the application error code the server sees. If the connection closes first,
    /// it returns
    /// [`ConnectingError::ConnectionError`] with why: with [`ConnectionError::LocalH3Error`]
    /// if the client closed it because the server broke the protocol.
    pub async fn connect<O>(&self, options: O) -> Result<Connection, ConnectingError>
    where
        O: IntoConnectOptions,
    {
        let options = options.into_options();

        let url = Url::parse(&options.url)
            .map_err(|parse_error| ConnectingError::InvalidUrl(parse_error.to_string()))?;

        if url.scheme() != "https" {
            return Err(ConnectingError::InvalidUrl(
                "WebTransport URL scheme must be 'https'".to_string(),
            ));
        }

        let session_request = session_request(&url, &options.additional_headers)?;

        let progress = HandshakeProgress::default();
        let failure = RaceFailure::default();
        let connecting = self.connect_url(url, session_request, &progress, &failure);

        match progress
            .within(self.side.handshake_timeout, connecting)
            .await
        {
            Ok(result) => result,
            Err(Elapsed { .. }) => Err(failure
                .take()
                .unwrap_or(ConnectingError::ConnectionError(ConnectionError::TimedOut))),
        }
    }

    async fn connect_url(
        &self,
        url: Url,
        session_request_proto: SessionRequestProto,
        progress: &HandshakeProgress,
        failure: &RaceFailure<ConnectingError>,
    ) -> Result<Connection, ConnectingError> {
        let host = url.host().expect("https scheme must have an host");
        let port = url.port().unwrap_or(443);

        let (socket_addresses, server_name) = match host {
            Host::Domain(domain) => {
                let socket_addresses = self
                    .side
                    .dns_resolver
                    .resolve_all(&format!("{domain}:{port}"))
                    .await
                    .map_err(ConnectingError::DnsLookup)?;

                (socket_addresses, domain.to_string())
            }
            Host::Ipv4(address) => {
                let socket_address = SocketAddr::V4(SocketAddrV4::new(address, port));
                (vec![socket_address], address.to_string())
            }
            Host::Ipv6(address) => {
                let socket_address = SocketAddr::V6(SocketAddrV6::new(address, port, 0, 0));
                (vec![socket_address], address.to_string())
            }
        };

        let candidates = self.side.reach.candidates(&socket_addresses);
        if socket_addresses.len() > MAX_CONNECTION_ATTEMPTS {
            debug!(
                "{} of the {} addresses resolved left untried",
                socket_addresses.len() - candidates.len(),
                socket_addresses.len()
            );
        }
        let raced = race(&candidates, failure, |socket_address| {
            attempt(&self.endpoint, socket_address, &server_name)
        });

        let quic_connection = match raced.await {
            Ok(quic_connection) => quic_connection,
            Err(Some(error)) => return Err(error),
            Err(None) => {
                return Err(match socket_addresses.first() {
                    Some(&unreachable) => ConnectingError::InvalidRemoteAddress(unreachable),
                    None => ConnectingError::DnsNotFound,
                })
            }
        };

        request_session(
            quic_connection,
            session_request_proto,
            self.side.receive_options,
            progress,
        )
        .await
    }
}

/// Requests the session of `session_request_proto` on `quic_connection`, a QUIC connection to
/// the server whose handshake is done, reading the response with `receive_options`, and
/// reporting how far it got to `progress`.
async fn request_session(
    quic_connection: quinn::Connection,
    session_request_proto: SessionRequestProto,
    receive_options: ReceiveOptions,
    progress: &HandshakeProgress,
) -> Result<Connection, ConnectingError> {
    progress.connected(&quic_connection);

    let driver = Driver::init(quic_connection.clone(), receive_options);
    let protocol_error = |error_code| {
        close_with(&quic_connection, error_code);
        ConnectingError::ConnectionError(ConnectionError::local_h3_error(error_code))
    };
    // The connection carries no session but this one. Closed before the driver is dropped,
    // which would close it with code 0, not an HTTP/3 code.
    let rejected = |rejection| {
        close_with(&quic_connection, ErrorCode::NoError);
        ConnectingError::SessionRejected(rejection)
    };

    let settings = match driver.accept_settings().await {
        Ok(settings) => settings,
        Err(driver_error) => return Err(gone(&driver, driver_error).await),
    };
    progress.received_settings();

    if !server_supports_webtransport(&settings) {
        return Err(ConnectingError::ConnectionError(requirements_not_met(
            &quic_connection,
        )));
    }

    if let Err(too_large) = check_peer_limit(session_request_proto.headers(), &settings) {
        close_with(&quic_connection, ErrorCode::NoError);
        return Err(ConnectingError::RequestTooLarge(too_large));
    }

    let mut stream_session = match driver.open_session(session_request_proto).await {
        Ok(stream_session) => stream_session,
        Err(driver_error) => return Err(gone(&driver, driver_error).await),
    };

    let session_id = stream_session.session_id();

    match stream_session
        .write_frame(stream_session.request().headers().generate_frame())
        .await
    {
        Ok(()) => {}
        Err(ProtoWriteError::Stopped)
            if stream_session.refusal_code() == Some(ErrorCode::NoError.to_code()) => {}
        Err(ProtoWriteError::Stopped) => return Err(rejected(refusal(&stream_session))),
        Err(ProtoWriteError::NotConnected) => {
            return Err(gone(&driver, DriverError::NotConnected).await);
        }
    }

    // The request is written once quinn has buffered it, so a stop that comes later is
    // seen only while the response is awaited.
    let stopped = refusing_stop(stream_session.stopped());
    let response = tokio::select! {
        biased;
        code = stopped => {
            return Err(rejected(SessionRejection::Refused(code)));
        }
        response = read_final_response(&mut stream_session, receive_options) => {
            response
        }
    };
    let session_response = match response {
        Ok(session_response) => session_response,
        Err(ProtoReadError::H3(error_code)) => return Err(protocol_error(error_code)),
        // A frame cut short by the end of the stream (RFC 9114 §7.1).
        Err(ProtoReadError::IO(IoReadError::UnexpectedFin)) => {
            return Err(protocol_error(ErrorCode::Frame));
        }
        // The connection is still open, but the server will not answer on the stream.
        Err(ProtoReadError::IO(IoReadError::Reset | IoReadError::ImmediateFin)) => {
            return Err(rejected(refusal(&stream_session)));
        }
        Err(ProtoReadError::IO(IoReadError::NotConnected)) => {
            return Err(gone(&driver, DriverError::NotConnected).await);
        }
    };

    if !session_response.code().is_successful() {
        return Err(rejected(SessionRejection::Status(session_response.code())));
    }

    if let Err(driver_error) = driver.register_session(stream_session).await {
        return Err(gone(&driver, driver_error).await);
    }

    Ok(Connection::new(
        quic_connection,
        driver,
        session_id,
        Some(session_response),
    ))
}

/// Options for establishing a client WebTransport connection.
///
/// Used in [`Endpoint::connect`].
///
/// # Examples
///
/// ```no_run
/// # use anyhow::Result;
/// # use wtransport::endpoint::endpoint_side::Client;
/// # use wtransport::endpoint::ConnectOptions;
/// # async fn example(endpoint: wtransport::Endpoint<Client>) -> Result<()> {
/// let options = ConnectOptions::builder("https://example.com:4433/webtransport")
///     .add_header("Authorization", "AuthToken")?
///     .build();
/// let connection = endpoint.connect(options).await?;
/// # Ok(())
/// # }
/// ```
///
/// [`Debug`](fmt::Debug) leaves out what may be credentials: the URL's userinfo, its query and
/// its fragment, and the values of the additional headers. A query is printed as
/// `?<redacted>`, so a token carried in it, such as `?access_token=...`, stays out of whatever
/// logs the options: browsers cannot set headers on a WebTransport session, so servers often
/// take tokens there. The path is printed as it is. [`url`](Self::url) returns the URL whole.
#[derive(Clone)]
pub struct ConnectOptions {
    url: String,
    additional_headers: Headers,
}

impl fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("url", &RedactedUrl(&self.url))
            .field("additional_headers", &self.additional_headers)
            .finish()
    }
}

/// A URL printed without its userinfo, query or fragment, with [`REDACTED_QUERY`] in place of
/// a query; or not at all if it does not parse, since the text that would have been userinfo
/// or query cannot then be told apart.
struct RedactedUrl<'a>(&'a str);

const REDACTED_QUERY: &str = "?<redacted>";

impl fmt::Debug for RedactedUrl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Ok(mut url) = Url::parse(self.0) else {
            return f.write_str("<unparsable URL>");
        };

        if url.set_username("").is_err() || url.set_password(None).is_err() {
            return f.write_str("<URL without a host>");
        }

        let has_query = url.query().is_some();
        url.set_query(None);
        url.set_fragment(None);

        let mut printed = String::from(url);
        if has_query {
            printed.push_str(REDACTED_QUERY);
        }

        fmt::Debug::fmt(printed.as_str(), f)
    }
}

impl ConnectOptions {
    /// Creates a new `ConnectOptions` using a builder pattern.
    ///
    /// # Arguments
    ///
    /// * `url` - A [URL](https://en.wikipedia.org/wiki/URL) string representing the WebTransport
    ///   endpoint to connect to. It must have an `https` scheme.
    ///   The URL can specify either an IP address or a hostname.
    ///   When specifying a hostname, [`Endpoint::connect`] resolves it with the resolver set
    ///   with
    ///   [`ClientConfigBuilder::dns_resolver`](crate::config::ClientConfigBuilder::dns_resolver),
    ///   and races connection attempts to the addresses it resolves to, as the section
    ///   "Addresses tried" of its documentation sets out.
    pub fn builder<S>(url: S) -> ConnectRequestBuilder
    where
        S: ToString,
    {
        ConnectRequestBuilder {
            url: url.to_string(),
            additional_headers: Default::default(),
        }
    }

    /// Gets the URL which this will connect to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Gets the additional headers that will be passed when connecting.
    ///
    /// Their names are lower case, and [`Headers::get`] finds a name in any case:
    /// `get("Authorization")` gives the value added as `Authorization`. See
    /// [`ConnectRequestBuilder::add_header`].
    pub fn additional_headers(&self) -> &Headers {
        &self.additional_headers
    }
}

/// A trait for converting types into `ConnectOptions`.
pub trait IntoConnectOptions {
    /// Perform value-to-value conversion into [`ConnectOptions`].
    fn into_options(self) -> ConnectOptions;
}

/// A builder for [`ConnectOptions`].
///
/// See [`ConnectOptions::builder`].
pub struct ConnectRequestBuilder {
    url: String,
    additional_headers: Headers,
}

impl ConnectRequestBuilder {
    /// Adds a header to the connection options.
    ///
    /// The name is lower-cased, as HTTP/3 requires (RFC 9114 §4.2): `Authorization` is sent,
    /// and kept in [`ConnectOptions::additional_headers`], as `authorization`. Adding a name
    /// again, in any case, replaces the value added before.
    ///
    /// A server on an older release of this crate looks a header up by exact name, so one that
    /// looks for `Authorization` does not find it, and nothing fails here or at
    /// [`connect`](Endpoint::connect). Change such a server to look up the lower-case name, or
    /// upgrade it, before its clients move to this release (see
    /// [`accept_upper_case_header_names`](crate::config::ClientConfigBuilder::accept_upper_case_header_names)).
    ///
    /// # Errors
    ///
    /// Returns the error, and drops the builder, if the header is refused:
    /// - [`InvalidHeader::PseudoHeader`] if the name starts with `:`: pseudo-header fields are
    ///   set from the URL;
    /// - [`InvalidHeader::Name`] if the name is not a token (RFC 9110 §5.6.2);
    /// - [`InvalidHeader::Value`] if the value contains a control character other than
    ///   horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F);
    /// - [`InvalidHeader::ConnectionSpecific`] if the field is one that HTTP/3 forbids (RFC 9114
    ///   §4.2): `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding` or
    ///   `upgrade`, or `te` with a value other than `trailers`;
    /// - [`InvalidHeader::Host`] if the name is `host`, in any case and whatever its value:
    ///   the request's `:authority` is the URL's host and port, and a server refuses a request
    ///   whose `host` differs from it (RFC 9114 §4.3.1);
    /// - [`InvalidHeader::SectionTooLarge`] if the additional headers would be larger than
    ///   [`MAX_FIELD_SECTION_SIZE`] bytes as RFC 9114 §4.2.2 counts them.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use wtransport::endpoint::ConnectOptions;
    ///
    /// # fn run() -> Result<(), wtransport::proto::headers::InvalidHeader> {
    /// let options = ConnectOptions::builder("https://example.com:4433/webtransport")
    ///     .add_header("Authorization", "AuthToken")?
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn add_header<K, V>(mut self, key: K, value: V) -> Result<Self, InvalidHeader>
    where
        K: ToString,
        V: ToString,
    {
        let key = key.to_string();

        // `:authority` comes from the URL, and a server compares `host` with it.
        if key.eq_ignore_ascii_case("host") {
            return Err(InvalidHeader::Host);
        }

        self.additional_headers.insert(key, value)?;
        Ok(self)
    }

    /// Constructs the [`ConnectOptions`] from the builder configuration.
    pub fn build(self) -> ConnectOptions {
        ConnectOptions {
            url: self.url,
            additional_headers: self.additional_headers,
        }
    }
}

impl IntoConnectOptions for ConnectRequestBuilder {
    fn into_options(self) -> ConnectOptions {
        self.build()
    }
}

impl IntoConnectOptions for ConnectOptions {
    fn into_options(self) -> ConnectOptions {
        self
    }
}

impl<S> IntoConnectOptions for S
where
    S: ToString,
{
    fn into_options(self) -> ConnectOptions {
        ConnectOptions::builder(self).build()
    }
}

type DynFutureIncomingSession =
    dyn Future<Output = Result<SessionRequest, ConnectionError>> + Send + Sync;

/// [`IntoFuture`] for an in-progress incoming connection attempt.
///
/// Created by [`Endpoint::accept`]. The future it gives resolves to
/// [`ConnectionError::TimedOut`] if the client has not requested its session within the
/// endpoint's [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout),
/// counted from when the future is first polled.
pub struct IncomingSession(pub(crate) quinn::Incoming, Accepting);

impl IncomingSession {
    /// The peer's UDP address.
    pub fn remote_address(&self) -> SocketAddr {
        self.0.remote_address()
    }

    /// Whether the socket address that is initiating this connection has been validated.
    ///
    /// This means that the sender of the initial packet has proved that they can receive traffic
    /// sent to `self.remote_address()`.
    pub fn remote_address_validated(&self) -> bool {
        self.0.remote_address_validated()
    }

    /// Respond with a retry packet, requiring the client to retry with address validation
    ///
    /// # Panics
    ///
    /// If `remote_address_validated()` is true.
    pub fn retry(self) {
        self.0.retry().expect("remote address already verified");
    }

    /// Reject this incoming connection attempt.
    pub fn refuse(self) {
        self.0.refuse();
    }

    /// Ignore this incoming connection attempt, not sending any packet in response.
    pub fn ignore(self) {
        self.0.ignore();
    }
}

impl IntoFuture for IncomingSession {
    type IntoFuture = IncomingSessionFuture;
    type Output = Result<SessionRequest, ConnectionError>;

    fn into_future(self) -> Self::IntoFuture {
        let IncomingSession(quic_incoming, accepting) = self;
        let quic_config = accepting.quic_config;
        let connecting = async move { quic_incoming.accept_with(quic_config)?.await };

        IncomingSessionFuture::handshake(
            connecting,
            accepting.handshake_timeout,
            accepting.session_limits,
            accepting.receive_options,
        )
    }
}

/// [`Future`] for an in-progress incoming connection attempt.
///
/// Created by awaiting an [`IncomingSession`]
pub struct IncomingSessionFuture(Pin<Box<DynFutureIncomingSession>>);

impl IncomingSessionFuture {
    /// Creates a future from [`quinn::Incoming`].
    ///
    /// The returned future resolves to a [`SessionRequest`] once the QUIC connection
    /// is established and the WebTransport session has been accepted.
    ///
    /// With no endpoint configuration to take it from, it applies the default
    /// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout) of 10
    /// seconds, to the future and to the returned [`SessionRequest`];
    /// [`with_quic_incoming_and_timeout`](Self::with_quic_incoming_and_timeout) takes another.
    ///
    /// Header names with upper-case letters are always refused:
    /// [`accept_upper_case_header_names`](crate::config::ServerConfigBuilder::accept_upper_case_header_names)
    /// does not apply, and cannot be set here. The connection keeps whatever windows and stream
    /// limits the caller's quinn configuration set, from the start, with no staging: it does
    /// not start at the small receive window and stream limits an [`Endpoint`] grants until
    /// the session is accepted, and [`SessionRequest::accept`] does not raise them.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_quic_incoming(quic_incoming: quinn::Incoming) -> Self {
        Self::with_quic_incoming_and_timeout(quic_incoming, Some(DEFAULT_HANDSHAKE_TIMEOUT))
    }

    /// Creates a future from [`quinn::Incoming`], as
    /// [`with_quic_incoming`](Self::with_quic_incoming) does, that applies `handshake_timeout`
    /// to the future and to the returned [`SessionRequest`] as the server's
    /// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout) would.
    ///
    /// `None` removes the deadline: a client can then hold the connection, and the task
    /// awaiting it, for as long as it keeps the connection alive.
    ///
    /// As with `with_quic_incoming`, header names with upper-case letters are always refused
    /// ([`accept_upper_case_header_names`](crate::config::ServerConfigBuilder::accept_upper_case_header_names)
    /// does not apply), and the connection keeps whatever windows and stream limits the
    /// caller's quinn configuration set, with no staging.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_quic_incoming_and_timeout(
        quic_incoming: quinn::Incoming,
        handshake_timeout: Option<Duration>,
    ) -> Self {
        Self::handshake(
            quic_incoming,
            handshake_timeout,
            None,
            ReceiveOptions::default(),
        )
    }

    /// Creates a future from [`quinn::Connecting`].
    ///
    /// This is useful when a [`quinn::Connecting`] is already available and needs to be
    /// driven to completion to accept an incoming WebTransport session.
    ///
    /// The returned future resolves to a [`SessionRequest`] once the QUIC connection
    /// is established and the WebTransport session has been accepted.
    ///
    /// With no endpoint configuration to take it from, it applies the default
    /// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout) of 10
    /// seconds, to the future and to the returned [`SessionRequest`];
    /// [`with_quic_connecting_and_timeout`](Self::with_quic_connecting_and_timeout) takes
    /// another.
    ///
    /// Header names with upper-case letters are always refused:
    /// [`accept_upper_case_header_names`](crate::config::ServerConfigBuilder::accept_upper_case_header_names)
    /// does not apply, and cannot be set here. The connection keeps whatever windows and stream
    /// limits the caller's quinn configuration set, from the start, with no staging: it does
    /// not start at the small receive window and stream limits an [`Endpoint`] grants until
    /// the session is accepted, and [`SessionRequest::accept`] does not raise them.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_quic_connecting(quic_connecting: quinn::Connecting) -> Self {
        Self::with_quic_connecting_and_timeout(quic_connecting, Some(DEFAULT_HANDSHAKE_TIMEOUT))
    }

    /// Creates a future from [`quinn::Connecting`], as
    /// [`with_quic_connecting`](Self::with_quic_connecting) does, that applies
    /// `handshake_timeout` to the future and to the returned [`SessionRequest`] as the server's
    /// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout) would.
    ///
    /// `None` removes the deadline: a client can then hold the connection, and the task
    /// awaiting it, for as long as it keeps the connection alive.
    ///
    /// As with `with_quic_connecting`, header names with upper-case letters are always refused
    /// ([`accept_upper_case_header_names`](crate::config::ServerConfigBuilder::accept_upper_case_header_names)
    /// does not apply), and the connection keeps whatever windows and stream limits the
    /// caller's quinn configuration set, with no staging.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_quic_connecting_and_timeout(
        quic_connecting: quinn::Connecting,
        handshake_timeout: Option<Duration>,
    ) -> Self {
        Self::handshake(
            quic_connecting,
            handshake_timeout,
            None,
            ReceiveOptions::default(),
        )
    }

    /// Completes the QUIC handshake of `connecting`, then waits for the client's SETTINGS and
    /// session request, all within `handshake_timeout` of the future's first poll.
    ///
    /// Accepting the session raises the connection's receive window and stream limits to
    /// `session_limits`, if there are any. The request headers are read with
    /// `receive_options`.
    fn handshake<C>(
        connecting: C,
        handshake_timeout: Option<Duration>,
        session_limits: Option<SessionLimits>,
        receive_options: ReceiveOptions,
    ) -> Self
    where
        C: IntoFuture<Output = Result<quinn::Connection, quinn::ConnectionError>>
            + Send
            + Sync
            + 'static,
        C::IntoFuture: Send + Sync,
    {
        Self(Box::pin(async move {
            let progress = HandshakeProgress::default();
            let accepting = Self::accept(
                connecting,
                handshake_timeout,
                session_limits,
                receive_options,
                &progress,
            );

            match progress.within(handshake_timeout, accepting).await {
                Ok(result) => result,
                Err(Elapsed { .. }) => Err(ConnectionError::TimedOut),
            }
        }))
    }

    async fn accept<C>(
        connecting: C,
        handshake_timeout: Option<Duration>,
        session_limits: Option<SessionLimits>,
        receive_options: ReceiveOptions,
        progress: &HandshakeProgress,
    ) -> Result<SessionRequest, ConnectionError>
    where
        C: IntoFuture<Output = Result<quinn::Connection, quinn::ConnectionError>>,
    {
        let quic_connection = connecting.await?;
        progress.connected(&quic_connection);

        let driver = Driver::init(quic_connection.clone(), receive_options);

        let settings = match driver.accept_settings().await {
            Ok(settings) => settings,
            Err(driver_error) => return Err(driver.wait_connection_error(driver_error).await),
        };
        progress.received_settings();

        // Any session would be malformed, and the connection carries nothing else.
        if !client_supports_webtransport(&settings) {
            return Err(requirements_not_met(&quic_connection));
        }

        let stream_session = match driver.accept_session().await {
            Ok(stream_session) => stream_session,
            Err(driver_error) => return Err(driver.wait_connection_error(driver_error).await),
        };

        Ok(SessionRequest {
            unanswered: RejectOnDrop(Some(quic_connection.clone())),
            quic_connection,
            driver,
            stream_session,
            client_settings: settings,
            handshake_timeout,
            session_limits,
        })
    }
}

impl Future for IncomingSessionFuture {
    type Output = Result<SessionRequest, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Future::poll(self.0.as_mut(), cx)
    }
}

/// A incoming client session request.
///
/// Server should use methods [`accept`](Self::accept), [`forbidden`](Self::forbidden),
/// [`not_found`](Self::not_found) or [`too_many_requests`](Self::too_many_requests) in order
/// to validate or reject the client request. Each rejection closes the connection.
///
/// Dropping a `SessionRequest` without calling one of them, or dropping the future one of them
/// returned before the session is accepted, closes the connection at once with
/// `H3_REQUEST_REJECTED` (`0x10b`), which a client built on this crate reports as
/// [`ConnectionError::ApplicationClosed`] with that code. The client is not told why, nor
/// given a status: answer with [`forbidden`](Self::forbidden) or another rejection to give
/// one.
///
/// A connection carries this one session: the server refuses every later request the client
/// sends on it, before or after this one is answered, by stopping its request stream and
/// resetting its response stream with `H3_REQUEST_REJECTED`.
pub struct SessionRequest {
    /// First, so that it closes the connection before the driver does, with code 0, as it
    /// is dropped.
    unanswered: RejectOnDrop,
    quic_connection: quinn::Connection,
    driver: Driver,
    stream_session: StreamSession,
    client_settings: Settings,
    handshake_timeout: Option<Duration>,
    session_limits: Option<SessionLimits>,
}

impl SessionRequest {
    /// Returns the peer's UDP address.
    ///
    /// **Note**: as QUIC supports migration, remote address may change
    /// during connection. Furthermore, when IPv6 support is enabled, IPv4
    /// addresses may be mapped to IPv6.
    #[inline(always)]
    pub fn remote_address(&self) -> SocketAddr {
        self.quic_connection.remote_address()
    }

    /// Returns the `:authority` field of the request.
    ///
    /// It is a host and an optional port, as the client sent it: compare it
    /// case-insensitively. It never holds `%`, so there is nothing to decode. See
    /// [`proto::session::SessionRequest::authority`](crate::proto::session::SessionRequest::authority)
    /// for the syntax a request must meet to get here.
    pub fn authority(&self) -> &str {
        self.stream_session.request().authority()
    }

    /// Returns the `:path` field of the request.
    ///
    /// It holds the query too, where clients that cannot set headers, such as browsers, put
    /// tokens, so it may carry a credential: this crate never logs it.
    ///
    /// It is as the client sent it, neither percent-decoded nor normalised, and it may start
    /// with `//`. Do not resolve it against a base URL, for example with `Url::join`:
    /// `//evil.example/x` would make `evil.example` the host. See
    /// [`proto::session::SessionRequest::path`](crate::proto::session::SessionRequest::path)
    /// for the syntax a request must meet to get here.
    pub fn path(&self) -> &str {
        self.stream_session.request().path()
    }

    /// Returns the `origin` field of the request if present.
    ///
    /// It is as sent, and may hold any Unicode text but a control character other than
    /// horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format
    /// characters such as bidirectional controls and zero-width characters included: escape
    /// it before it is logged or displayed.
    pub fn origin(&self) -> Option<&str> {
        self.stream_session.request().origin()
    }

    /// Returns the `user-agent` field of the request if present.
    ///
    /// It is as sent, and may hold any Unicode text but a control character other than
    /// horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format
    /// characters such as bidirectional controls and zero-width characters included: escape
    /// it before it is logged or displayed.
    pub fn user_agent(&self) -> Option<&str> {
        self.stream_session.request().user_agent()
    }

    /// Returns all header fields associated with the request, its pseudo-header fields
    /// (`:method`, `:scheme`, `:protocol`, `:authority` and `:path`) included.
    ///
    /// Field names are lower case, as HTTP/3 sends them (RFC 9114 §4.2), and [`Headers::get`]
    /// finds a name in any case: `get("Authorization")` gives the `authorization` field. A
    /// field the client sent more than once is held once, its values joined in the order
    /// received with `", "`, or with `"; "` for `cookie`. A value may hold any Unicode text but
    /// a control character other than horizontal tab (U+0000 to U+001F but U+0009, U+007F, or
    /// U+0080 to U+009F), format characters such as bidirectional controls and zero-width
    /// characters included: escape it before it is logged or displayed.
    ///
    /// A malformed request never gets here: the server stops its request stream and resets its
    /// response stream with `H3_MESSAGE_ERROR`, and logs at debug level the rule it broke. That
    /// is a request with a name that is empty, not a token or not lower case (unless the server
    /// [accepts upper-case names](crate::config::ServerConfigBuilder::accept_upper_case_header_names)),
    /// a name or value that is not UTF-8, a value that contains a control character other than
    /// horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), a
    /// connection-specific field (`connection`, `keep-alive`, `proxy-connection`,
    /// `transfer-encoding` or `upgrade`, or `te` with a value other than `trailers`), a
    /// pseudo-header field that is unknown, repeated or after a regular field, a field section
    /// larger than [`MAX_FIELD_SECTION_SIZE`] bytes as RFC 9114 §4.2.2 counts them, an
    /// `:authority` or `:path` of the wrong syntax (see [`authority`](Self::authority) and
    /// [`path`](Self::path)), or a `host` field that differs from `:authority`.
    ///
    /// Some requests close the whole connection instead: one whose HEADERS frame has a payload
    /// larger than [`MAX_FIELD_SECTION_SIZE`] bytes, which no field section within that limit
    /// needs (see
    /// [`FrameKind::max_parse_payload`](crate::proto::frame::FrameKind::max_parse_payload)),
    /// with `H3_EXCESSIVE_LOAD`, and one whose field section QPACK cannot decode, with
    /// `QPACK_DECOMPRESSION_FAILED`.
    pub fn headers(&self) -> &Headers {
        self.stream_session.request().headers()
    }

    /// Accepts the client request, sending `headers` with the response.
    ///
    /// [`Headers`] checks each field as it is inserted (see [`Headers::insert`]), so an
    /// invalid name or value is refused there, before this is called and while the request can
    /// still be answered. `insert` also refuses pseudo-header fields, but [`Headers`] taken
    /// from a request ([`headers`](Self::headers)) or a response
    /// ([`Connection::response_headers`]), or read from a frame, hold theirs: build the
    /// response's headers from their regular fields only. `:status` is always the `200` this
    /// method sets.
    ///
    /// ```no_run
    /// # use anyhow::Result;
    /// # use wtransport::endpoint::SessionRequest;
    /// use wtransport::proto::headers::Headers;
    ///
    /// # async fn run(request: SessionRequest) -> Result<()> {
    /// let headers = Headers::try_from_iter([("x-session-id", "42")])?;
    /// let connection = request.accept_with_headers(headers).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// See [`accept`](Self::accept) for the receive window.
    ///
    /// # Errors
    ///
    /// Returns [`AcceptError::ResponseTooLarge`] if the response, `headers` and `:status`
    /// together, is larger than one of these (see [`HeadersTooLarge`]):
    /// - [`MAX_FIELD_SECTION_SIZE`] bytes, as
    ///   RFC 9114 §4.2.2 counts them;
    /// - the `SETTINGS_MAX_FIELD_SECTION_SIZE` the client advertised;
    /// - if the client advertised none, 4,096 bytes of HEADERS frame payload once encoded, the
    ///   most that releases of this crate that advertise none read.
    ///
    /// Returns [`AcceptError::InvalidHeader`] with [`InvalidHeader::PseudoHeader`] if
    /// `headers` holds a pseudo-header field. Such a field is never skipped: a forwarded
    /// `:status` of `404` would otherwise turn into a `200`. Returns it with
    /// [`InvalidHeader::ConnectionSpecific`] if `headers` holds a `te` field, which
    /// [`Headers::insert`] takes with the value `trailers` but HTTP/3 allows in a request only
    /// (RFC 9114 §4.2).
    ///
    /// No response is sent in either case: the request is gone, as this method took it, and
    /// the connection is closed with `H3_INTERNAL_ERROR`, which the client sees in place of the
    /// response.
    ///
    /// Otherwise as [`accept`](Self::accept).
    pub async fn accept_with_headers(self, headers: Headers) -> Result<Connection, AcceptError> {
        self.accept_impl(headers).await
    }

    /// Accepts the client request and it establishes the WebTransport session.
    ///
    /// On a request from an [`Endpoint`], this raises the connection's receive window from
    /// the part granted until now to the whole
    /// [`receive_window`](crate::config::ServerConfigBuilder::receive_window), and its stream
    /// limits to the configured ones, so the client may send on its streams at full speed.
    ///
    /// # Errors
    ///
    /// Returns [`AcceptError::ConnectionError`] with [`ConnectionError::TimedOut`], and closes
    /// the connection, if the response is not written within the
    /// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout), counted
    /// from the first poll of the returned future.
    ///
    /// Returns [`AcceptError::ConnectionError`] with [`ConnectionError::SessionReset`], which
    /// carries the client's code, and closes the connection with `H3_NO_ERROR`, if the client
    /// has cancelled its request: it stopped the stream the response goes on before the
    /// response was written. [`forbidden`](Self::forbidden), [`not_found`](Self::not_found)
    /// and [`too_many_requests`](Self::too_many_requests) close the connection the same way
    /// then.
    ///
    /// Returns [`AcceptError::ResponseTooLarge`], as
    /// [`accept_with_headers`](Self::accept_with_headers) does, if the client advertised a
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` too small even for `:status` alone.
    pub async fn accept(self) -> Result<Connection, AcceptError> {
        self.accept_impl(Headers::new()).await
    }

    /// Rejects the client request by replying with `403` status code, then closes the
    /// connection.
    ///
    /// See [`too_many_requests`](Self::too_many_requests) for how the rejection ends.
    pub async fn forbidden(self) {
        self.reject(SessionResponseProto::forbidden()).await;
    }

    /// Rejects the client request by replying with `404` status code, then closes the
    /// connection.
    ///
    /// See [`too_many_requests`](Self::too_many_requests) for how the rejection ends.
    pub async fn not_found(self) {
        self.reject(SessionResponseProto::not_found()).await;
    }

    /// Rejects the client request by replying with `429` status code, then closes the
    /// connection.
    ///
    /// Waits until the client has acknowledged the response, then closes the connection with
    /// `H3_NO_ERROR`. If that takes longer than the
    /// [`handshake_timeout`](crate::config::ServerConfigBuilder::handshake_timeout), counted
    /// from the first poll of the returned future, it stops waiting and closes the connection
    /// all the same, so the client may not get the response.
    pub async fn too_many_requests(self) {
        self.reject(SessionResponseProto::too_many_requests()).await;
    }

    async fn accept_impl(self, headers: Headers) -> Result<Connection, AcceptError> {
        let quic_connection = self.quic_connection.clone();

        let response = session_response(&headers).and_then(|response| {
            check_peer_limit(response.headers(), &self.client_settings)
                .map_err(AcceptError::ResponseTooLarge)?;
            Ok(response)
        });

        let response = match response {
            Ok(response) => response,
            Err(error) => {
                quic_connection.close(H3_INTERNAL_ERROR, b"");
                return Err(error);
            }
        };

        if let Some(session_limits) = self.session_limits {
            session_limits.raise(&quic_connection);
        }

        let handshake_timeout = self.handshake_timeout;
        // Dropped only once the connection is closed: it holds the driver, which closes the
        // connection with code 0 as it goes.
        let mut responding = pin!(self.respond_ok(response));

        match within(handshake_timeout, responding.as_mut()).await {
            Ok(result) => Ok(result?),
            Err(Elapsed { .. }) => {
                close_with(&quic_connection, ErrorCode::NoError);
                Err(ConnectionError::TimedOut.into())
            }
        }
    }

    async fn respond_ok(
        mut self,
        response: SessionResponseProto,
    ) -> Result<Connection, ConnectionError> {
        self.send_response(response).await?;

        let session_id = self.stream_session.session_id();

        if let Err(driver_error) = self.driver.register_session(self.stream_session).await {
            return Err(self.driver.wait_connection_error(driver_error).await);
        }

        self.unanswered.disarm();
        Ok(Connection::new(
            self.quic_connection,
            self.driver,
            session_id,
            None,
        ))
    }

    async fn reject(mut self, response: SessionResponseProto) {
        let _ = within(self.handshake_timeout, self.respond_and_finish(response)).await;

        // The connection carries no session but this one. Closed before the driver is dropped,
        // which would close it with code 0.
        close_with(&self.quic_connection, ErrorCode::NoError);
    }

    /// Sends `response` and waits for the client to acknowledge it.
    async fn respond_and_finish(&mut self, response: SessionResponseProto) {
        let _ = self.send_response(response).await;
        self.stream_session.finish().await;
    }

    async fn send_response(
        &mut self,
        response: SessionResponseProto,
    ) -> Result<(), ConnectionError> {
        let frame = response.headers().generate_frame();

        match self.stream_session.write_frame(frame).await {
            Ok(()) => Ok(()),
            Err(ProtoWriteError::NotConnected) => Err(self
                .driver
                .wait_connection_error(DriverError::NotConnected)
                .await),
            // The client cancelled its request (RFC 9114 §4.1.1), which ends the session it
            // asked for: a request stream is not a critical stream.
            Err(ProtoWriteError::Stopped) => {
                close_with(&self.quic_connection, ErrorCode::NoError);
                let code = self
                    .stream_session
                    .refusal_code()
                    .unwrap_or(H3_REQUEST_CANCELLED);

                Err(ConnectionError::SessionReset(code))
            }
        }
    }
}

/// Closes the connection of a session request, unless [disarmed](Self::disarm), when dropped:
/// with `H3_REQUEST_REJECTED`, so that the client is not told that the session ended cleanly,
/// as quinn's close with code 0 would. Every answer closes the connection with a code of its
/// own first, or hands it to the session it establishes.
struct RejectOnDrop(Option<quinn::Connection>);

impl RejectOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for RejectOnDrop {
    fn drop(&mut self) {
        if let Some(quic_connection) = &self.0 {
            close_with(quic_connection, ErrorCode::RequestRejected);
        }
    }
}

/// Reads the response to the session request on `stream_session`, skipping interim (`1xx`)
/// responses (RFC 9114 §4.1).
///
/// A peer can send interim responses without end, but each is dropped once read, and the
/// task yields after each so that a deadline around this future is checked even while more
/// are already buffered.
async fn read_final_response(
    stream_session: &mut StreamSession,
    receive_options: ReceiveOptions,
) -> Result<SessionResponseProto, ProtoReadError> {
    loop {
        let frame = loop {
            let frame = stream_session.read_frame().await?;

            if !matches!(frame.kind(), FrameKind::Exercise(_)) {
                break frame;
            }
        };

        if !matches!(frame.kind(), FrameKind::Headers) {
            return Err(ProtoReadError::H3(ErrorCode::FrameUnexpected));
        }

        let headers =
            Headers::with_frame_and_options(&frame, receive_options).map_err(|error| {
                debug!("Response refused: {error}");
                ProtoReadError::H3(error.error_code())
            })?;
        let response = SessionResponseProto::try_from(headers).map_err(|error| {
            debug!("Response refused: {error}");
            ProtoReadError::H3(ErrorCode::Message)
        })?;

        match response.code().into_inner() {
            // HTTP/3 does not support it (RFC 9114 §4.5).
            101 => return Err(ProtoReadError::H3(ErrorCode::Message)),
            100..=199 => tokio::task::yield_now().await,
            _ => return Ok(response),
        }
    }
}

/// The session request for `url`, with `additional_headers`.
fn session_request(
    url: &Url,
    additional_headers: &Headers,
) -> Result<SessionRequestProto, ConnectingError> {
    let mut request = SessionRequestProto::new(url.as_str())
        .map_err(|error| ConnectingError::InvalidUrl(error.to_string()))?;

    // The request holds only pseudo-header fields, and `add_header` refuses them, so no field
    // replaces another and the sizes add up: within the limit, no insert fails for size.
    let size = request
        .headers()
        .field_section_size()
        .saturating_add(additional_headers.field_section_size());

    if size > MAX_FIELD_SECTION_SIZE {
        return Err(ConnectingError::RequestTooLarge(section_limit(size)));
    }

    for (name, value) in additional_headers {
        request
            .insert(name, value)
            .map_err(ConnectingError::InvalidHeader)?;
    }

    Ok(request)
}

/// The response that accepts a session, with `headers`.
///
/// `headers` may hold pseudo-header fields, as those taken from a request or a response do.
/// They are refused, never skipped: skipping a forwarded `:status` of `404` would answer `200`.
fn session_response(headers: &Headers) -> Result<SessionResponseProto, AcceptError> {
    let mut response = SessionResponseProto::ok();

    // `add` refuses `:status`, so, as for the request, the sizes add up.
    let size = response
        .headers()
        .field_section_size()
        .saturating_add(headers.field_section_size());

    if size > MAX_FIELD_SECTION_SIZE {
        return Err(AcceptError::ResponseTooLarge(section_limit(size)));
    }

    for (name, value) in headers {
        response
            .add(name, value)
            .map_err(AcceptError::InvalidHeader)?;
    }

    Ok(response)
}

fn section_limit(size: usize) -> HeadersTooLarge {
    HeadersTooLarge::SectionLimit {
        size,
        limit: MAX_FIELD_SECTION_SIZE,
    }
}

/// `H3_REQUEST_CANCELLED`, the code RFC 9114 §4.1.1 has a client cancel a request with: the one
/// reported for a client's stop whose own code cannot be read.
const H3_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x010c);

/// The largest HEADERS frame payload sent to a peer that advertises no
/// `SETTINGS_MAX_FIELD_SECTION_SIZE`.
///
/// Releases of this crate from before it advertised one close the connection on a larger
/// HEADERS frame, although with no limit advertised RFC 9114 §4.2.2 lets a peer send any size.
const UNADVERTISED_FRAME_LIMIT: usize = 4096;

/// Refuses `headers` that the peer whose SETTINGS are `settings` is not to be sent: larger than
/// the `SETTINGS_MAX_FIELD_SECTION_SIZE` they carry, which RFC 9114 §4.2.2 says not to send, or,
/// if they carry none, in a HEADERS frame whose payload is larger than
/// [`UNADVERTISED_FRAME_LIMIT`].
fn check_peer_limit(headers: &Headers, settings: &Settings) -> Result<(), HeadersTooLarge> {
    match settings.max_field_section_size() {
        Some(limit) => {
            let size = headers.field_section_size();

            if size as u64 > limit.into_inner() {
                return Err(HeadersTooLarge::PeerLimit {
                    size,
                    limit: limit.into_inner(),
                });
            }
        }
        None => {
            let size = headers.generate_frame().payload().len();

            if size > UNADVERTISED_FRAME_LIMIT {
                return Err(HeadersTooLarge::FrameLimit {
                    size,
                    limit: UNADVERTISED_FRAME_LIMIT,
                });
            }
        }
    }

    Ok(())
}

fn receive_options(accept_upper_case_header_names: bool) -> ReceiveOptions {
    ReceiveOptions::default().lower_case_names(accept_upper_case_header_names)
}

/// Whether a server's SETTINGS let a client establish a WebTransport session, under
/// any of the drafts this client can speak.
fn server_supports_webtransport(settings: &Settings) -> bool {
    let value = |id| settings.get(id).map_or(0, VarInt::into_inner);

    let enabled = value(SettingId::WtEnabled) > 0 // draft-15 and later
        || value(SettingId::WtMaxSessions) > 0 // draft-13 and draft-14
        || value(SettingId::WebTransportMaxSessions) > 0; // draft-07 to draft-12
    let current = enabled
        && value(SettingId::EnableConnectProtocol) == 1
        && value(SettingId::H3Datagram) == 1;

    // SETTINGS_ENABLE_WEBTRANSPORT (draft-02 to draft-06) is enough on its own: up to
    // draft-04 it implied extended CONNECT, and Chromium still treats it that way.
    current || value(SettingId::EnableWebTransport) == 1
}

/// Whether a client's SETTINGS let a server accept its WebTransport session.
fn client_supports_webtransport(settings: &Settings) -> bool {
    settings.get(SettingId::H3Datagram) == Some(VarInt::from_u32(1))
}

/// Closes the connection with `WT_REQUIREMENTS_NOT_MET`, returning the error for it.
fn requirements_not_met(quic_connection: &quinn::Connection) -> ConnectionError {
    quic_connection.close(
        varint_w2q(ErrorCode::RequirementsNotMet.to_code()),
        b"SETTINGS do not support WebTransport",
    );
    ConnectionError::local_h3_error(ErrorCode::RequirementsNotMet)
}

fn close_with(quic_connection: &quinn::Connection, error_code: ErrorCode) {
    quic_connection.close(varint_w2q(error_code.to_code()), b"");
}

/// The error for a step of a client's handshake on `driver` that failed with `driver_error`:
/// why the connection is gone, waited for as [`Connection::closed`] waits for it.
async fn gone(driver: &Driver, driver_error: DriverError) -> ConnectingError {
    ConnectingError::ConnectionError(driver.wait_connection_error(driver_error).await)
}

/// How the server refused the session request on `stream_session` without answering.
fn refusal(stream_session: &StreamSession) -> SessionRejection {
    match stream_session.refusal_code() {
        Some(code) => SessionRejection::Refused(code),
        None => SessionRejection::Unanswered,
    }
}

/// The code of a stop, as `stopped` gives it, that refuses a request; never ends otherwise.
///
/// A server may stop the request with `H3_NO_ERROR` and still answer it (RFC 9114 §4.1.1),
/// and a request stream that is closed or a connection that is lost is not a refusal.
async fn refusing_stop(stopped: impl Future<Output = Option<VarInt>>) -> VarInt {
    match stopped.await {
        Some(code) if code != ErrorCode::NoError.to_code() => code,
        _ => std::future::pending().await,
    }
}

/// Runs `future` to completion, or until `timeout` has passed since the first poll.
async fn within<F>(timeout: Option<Duration>, future: F) -> Result<F::Output, Elapsed>
where
    F: Future,
{
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, future).await,
        None => Ok(future.await),
    }
}

/// The address families a client's socket can send to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    Ipv4,
    Ipv6,
    Both,
}

impl Reach {
    /// The families `socket` can send to: those of its address, and IPv4 too, through
    /// IPv4-mapped addresses, for an IPv6 socket that is not IPv6-only and is bound to the
    /// unspecified address. One bound to a given IPv6 address sends from it, so not to IPv4.
    fn of(socket: &std::net::UdpSocket) -> std::io::Result<Self> {
        Ok(match socket.local_addr()? {
            SocketAddr::V4(_) => Reach::Ipv4,
            SocketAddr::V6(_) if socket2::SockRef::from(socket).only_v6()? => Reach::Ipv6,
            SocketAddr::V6(address)
                if !address.ip().is_unspecified() && address.ip().to_ipv4_mapped().is_none() =>
            {
                Reach::Ipv6
            }
            SocketAddr::V6(_) => Reach::Both,
        })
    }

    /// Whether this reaches `socket_address`. An IPv4-mapped IPv6 address is IPv4 on the wire.
    fn reaches(self, socket_address: &SocketAddr) -> bool {
        match (self, socket_address) {
            (Reach::Both, _) => true,
            (Reach::Ipv4, socket_address) => socket_address.is_ipv4(),
            (Reach::Ipv6, SocketAddr::V4(_)) => false,
            (Reach::Ipv6, SocketAddr::V6(address)) => address.ip().to_ipv4_mapped().is_none(),
        }
    }

    /// The addresses of `socket_addresses` to try to connect to, in the order to try them:
    /// those this reaches, each once, with the address families alternating, starting with the
    /// family of the first, as RFC 8305 §4 has them, and at most [`MAX_CONNECTION_ATTEMPTS`].
    ///
    /// quinn takes an address the socket cannot send to, and its handshake then waits out the
    /// deadline, so those are left out. An IPv4-mapped address is IPv4 on the wire: it is of
    /// that family, and the same address as the IPv4 one it maps.
    fn candidates(self, socket_addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let on_the_wire = |socket_address: &SocketAddr| match socket_address {
            SocketAddr::V6(address) => match address.ip().to_ipv4_mapped() {
                Some(ipv4) => SocketAddr::from((ipv4, address.port())),
                None => *socket_address,
            },
            SocketAddr::V4(_) => *socket_address,
        };

        let mut reached: Vec<SocketAddr> = Vec::new();
        for socket_address in socket_addresses {
            let duplicate = reached
                .iter()
                .any(|seen| on_the_wire(seen) == on_the_wire(socket_address));
            if self.reaches(socket_address) && !duplicate {
                reached.push(*socket_address);
            }
        }

        let Some(first) = reached.first() else {
            return reached;
        };
        let first_family = on_the_wire(first).is_ipv4();
        let (first_family, other_family): (Vec<SocketAddr>, Vec<SocketAddr>) = reached
            .iter()
            .partition(|socket_address| on_the_wire(socket_address).is_ipv4() == first_family);

        let mut first_family = first_family.into_iter();
        let mut other_family = other_family.into_iter();
        std::iter::from_fn(|| match (first_family.next(), other_family.next()) {
            (None, None) => None,
            (first, other) => Some(first.into_iter().chain(other)),
        })
        .flatten()
        .take(MAX_CONNECTION_ATTEMPTS)
        .collect()
    }
}

/// How long [`race`] waits, after it has started an attempt, before it starts the next, if no
/// attempt has failed or completed its QUIC handshake meanwhile: the Connection Attempt Delay
/// that RFC 8305 (Happy Eyeballs) §5 recommends.
const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// The most addresses [`Endpoint::connect`] tries, which bounds the connections a resolver
/// that returns many addresses can make it open. RFC 8305 sets no limit: this one is the
/// crate's own, and the last of these attempts, [`CONNECTION_ATTEMPT_DELAY`] apart, starts
/// 1.75 seconds in, well within the default handshake timeout of 10 seconds.
const MAX_CONNECTION_ATTEMPTS: usize = 8;

/// How an attempt to connect to one address failed.
#[derive(Debug)]
enum AttemptError<E> {
    /// Another address may do better, and the error says what went wrong at this one.
    Address(E),
    /// The attempt timed out, as one does when nothing answers at its address: another address
    /// may do better, and the error says no more than that nothing answered in time.
    TimedOut(E),
    /// Any other address would fail the same way, as when the endpoint is closing: nothing
    /// more is tried.
    Final(E),
}

/// Starts a QUIC connection attempt to `socket_address` on `endpoint`, with `server_name`,
/// whose future ends once its QUIC handshake does.
fn attempt(
    endpoint: &quinn::Endpoint,
    socket_address: SocketAddr,
    server_name: &str,
) -> impl Future<Output = Result<quinn::Connection, AttemptError<ConnectingError>>> {
    let connecting = endpoint.connect(socket_address, server_name);

    async move {
        let result = match connecting {
            Ok(connecting) => connecting.await.map_err(|connection_error| {
                let kind = match connection_error {
                    // Both are the endpoint's doing: on this side, nothing else closes a
                    // connection still in its handshake, and the connection IDs are the
                    // endpoint's.
                    quinn::ConnectionError::LocallyClosed
                    | quinn::ConnectionError::CidsExhausted => AttemptError::Final,
                    quinn::ConnectionError::TimedOut => AttemptError::TimedOut,
                    _ => AttemptError::Address,
                };
                kind(ConnectingError::ConnectionError(connection_error.into()))
            }),
            Err(connect_error) => {
                let of_the_address =
                    matches!(connect_error, quinn::ConnectError::InvalidRemoteAddress(_));
                let error = ConnectingError::with_connect_error(connect_error);
                Err(match of_the_address {
                    true => AttemptError::Address(error),
                    false => AttemptError::Final(error),
                })
            }
        };

        if let Err(
            AttemptError::Address(error)
            | AttemptError::TimedOut(error)
            | AttemptError::Final(error),
        ) = &result
        {
            debug!("Connection attempt to {socket_address} failed: {error}");
        }
        result
    }
}

/// The failure a race that ends with no winner reports: that of the earliest candidate whose
/// attempt failed with [`AttemptError::Address`]. Kept apart from the race's future, which
/// records it, so that it outlives that future when a deadline drops it.
struct RaceFailure<E>(Mutex<Option<(usize, E)>>);

impl<E> Default for RaceFailure<E> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl<E> RaceFailure<E> {
    /// Records that the attempt to candidate `candidate` failed with `error`, unless an
    /// earlier candidate's failure is recorded.
    fn record(&self, candidate: usize, error: E) {
        let mut recorded = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if recorded
            .as_ref()
            .is_none_or(|&(earliest, _)| candidate < earliest)
        {
            *recorded = Some((candidate, error));
        }
    }

    fn take(&self) -> Option<E> {
        let mut recorded = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        recorded.take().map(|(_, error)| error)
    }
}

/// Races the attempts `attempt` starts to connect to each of `candidates`, as RFC 8305 (Happy
/// Eyeballs) §5 has them raced.
///
/// It starts the attempt to the first candidate at once, and the next candidate's once
/// [`CONNECTION_ATTEMPT_DELAY`] has passed since it last started one, or at once for each
/// attempt that fails with [`AttemptError::Address`] or [`AttemptError::TimedOut`], until there
/// are no more candidates. Attempts already started go on.
///
/// Returns the output of the first attempt to succeed, of the earliest candidate among those
/// that succeed together, and leaves `failure` empty; or else the error of the first to fail
/// with [`AttemptError::Final`]; or else, once every attempt has failed, the error `failure`
/// holds, or if it holds none the error of the first candidate's attempt, `None` only if there
/// are no candidates. Until then, `failure` holds the error of the earliest candidate whose
/// attempt has failed with [`AttemptError::Address`], for a caller whose deadline drops this
/// future to report. The attempts still running are dropped as it returns, whatever they would
/// have ended in.
async fn race<T, E, F>(
    candidates: &[SocketAddr],
    failure: &RaceFailure<E>,
    mut attempt: impl FnMut(SocketAddr) -> F,
) -> Result<T, Option<E>>
where
    F: Future<Output = Result<T, AttemptError<E>>>,
{
    let mut waiting = candidates.iter().copied().enumerate();
    let mut running: Vec<(usize, Pin<Box<F>>)> = Vec::new();
    let mut to_start = 1;
    let mut first_timeout = None;
    let mut next_start = pin!(tokio::time::sleep(CONNECTION_ATTEMPT_DELAY));

    std::future::poll_fn(|cx| loop {
        let running_before = running.len();
        for (candidate, socket_address) in waiting.by_ref().take(to_start) {
            running.push((candidate, Box::pin(attempt(socket_address))));
        }
        if running.len() > running_before {
            let deadline = tokio::time::Instant::now() + CONNECTION_ATTEMPT_DELAY;
            next_start.as_mut().reset(deadline);
        }
        to_start = 0;

        // In the order the attempts started, so that the earliest candidate wins a tie.
        let mut index = 0;
        while let Some((candidate, attempting)) = running.get_mut(index) {
            match attempting.as_mut().poll(cx) {
                Poll::Pending => index += 1,
                Poll::Ready(Ok(output)) => {
                    failure.take();
                    return Poll::Ready(Ok(output));
                }
                Poll::Ready(Err(AttemptError::Final(error))) => {
                    return Poll::Ready(Err(Some(error)));
                }
                Poll::Ready(Err(AttemptError::Address(error))) => {
                    failure.record(*candidate, error);
                    running.remove(index);
                    to_start += 1;
                }
                Poll::Ready(Err(AttemptError::TimedOut(error))) => {
                    if *candidate == 0 {
                        first_timeout = Some(error);
                    }
                    running.remove(index);
                    to_start += 1;
                }
            }
        }

        if waiting.len() == 0 {
            return match running.is_empty() {
                true => Poll::Ready(Err(failure.take().or(first_timeout.take()))),
                false => Poll::Pending,
            };
        }
        if to_start == 0 && next_start.as_mut().poll(cx).is_ready() {
            to_start = 1;
        }
        if to_start == 0 {
            return Poll::Pending;
        }
    })
    .await
}

/// How far a handshake has got, kept apart from the handshake's future, which reports to it,
/// so that the connection can be closed with the code that fits when the deadline passes.
#[derive(Default)]
struct HandshakeProgress {
    quic_connection: OnceLock<quinn::Connection>,
    settings_received: AtomicBool,
}

impl HandshakeProgress {
    /// Notes that the QUIC handshake is done.
    fn connected(&self, quic_connection: &quinn::Connection) {
        let _ = self.quic_connection.set(quic_connection.clone());
    }

    /// Notes that the peer's SETTINGS have arrived.
    fn received_settings(&self) {
        self.settings_received.store(true, Ordering::Relaxed);
    }

    /// Runs `handshake` until it ends, or until `timeout` has passed since the first poll; in
    /// that case it [expires](Self::expire) the handshake before it drops `handshake`, which
    /// may hold the driver, and the driver closes the connection with code 0 as it goes.
    async fn within<F>(&self, timeout: Option<Duration>, handshake: F) -> Result<F::Output, Elapsed>
    where
        F: Future,
    {
        let mut handshake = pin!(handshake);
        let result = within(timeout, handshake.as_mut()).await;

        if result.is_err() {
            self.expire();
        }

        result
    }

    /// Closes the connection of a handshake whose deadline has passed.
    ///
    /// A connection still in its QUIC handshake has no handle here: quinn closes it once the
    /// deadline has dropped its last handle.
    fn expire(&self) {
        let Some(quic_connection) = self.quic_connection.get() else {
            return;
        };

        let error_code = if self.settings_received.load(Ordering::Relaxed) {
            ErrorCode::NoError
        } else {
            ErrorCode::MissingSettings
        };
        close_with(quic_connection, error_code);
    }
}

/// Tests of which attempts [`race`] starts when, and what it returns, on tokio's paused clock,
/// where time moves only when every task waits on a timer.
#[cfg(test)]
mod race_tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use tokio::time::Instant;

    const DELAY: Duration = CONNECTION_ATTEMPT_DELAY;

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    fn v4(host: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, host), 443))
    }

    fn v6(host: u16) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host), 443))
    }

    /// What the attempt to an address does once started.
    #[derive(Clone, Copy, Debug)]
    enum Outcome {
        /// Completes its handshake after this long.
        Succeeds(Duration),
        /// Completes its QUIC handshake after this long, and the rest of the session's
        /// handshake on its connection never ends.
        Connects(Duration),
        /// Fails after this long, as another address might not.
        Fails(Duration),
        /// Times out after this long, as an attempt does when nothing answers.
        TimesOut(Duration),
        /// Fails after this long, as any other address would.
        FailsFinally(Duration),
        /// Never ends.
        Hangs,
    }

    /// What a race did, each time counted from its start.
    #[derive(Debug, Default)]
    struct Raced {
        /// What it returned; or, if the deadline passed first, what [`Endpoint::connect`]
        /// returns then: the failure the race recorded, `None` for a timeout. Also `None` if a
        /// race with no deadline has not ended in a day. An attempt's output and error are its
        /// address.
        result: Option<Result<SocketAddr, Option<SocketAddr>>>,
        /// When it returned, or the deadline passed.
        ended: Duration,
        /// The attempts started, and when.
        started: Vec<(SocketAddr, Duration)>,
        /// The attempts dropped before they ended, and when.
        abandoned: Vec<(SocketAddr, Duration)>,
    }

    /// Records the drop of an attempt that has not ended.
    struct Abandoned {
        socket_address: SocketAddr,
        start: Instant,
        raced: Arc<Mutex<Raced>>,
        ended: bool,
    }

    impl Drop for Abandoned {
        fn drop(&mut self) {
            if !self.ended {
                let abandoned = (self.socket_address, self.start.elapsed());
                self.raced.lock().unwrap().abandoned.push(abandoned);
            }
        }
    }

    /// Races attempts to the addresses of `outcomes`, in that order, each doing what its
    /// outcome says, then runs the rest of the session's handshake on the connection that won,
    /// all within `deadline`, or a day if there is none.
    async fn race_outcomes(
        outcomes: &[(SocketAddr, Outcome)],
        deadline: Option<Duration>,
    ) -> Raced {
        let start = Instant::now();
        let raced = Arc::new(Mutex::new(Raced::default()));
        let candidates: Vec<SocketAddr> = outcomes.iter().map(|&(address, _)| address).collect();
        let outcome_of = |socket_address| {
            let (_, outcome) = outcomes
                .iter()
                .find(|&&(address, _)| address == socket_address)
                .copied()
                .unwrap();
            outcome
        };
        let failure = RaceFailure::default();

        let racing = race(&candidates, &failure, |socket_address| {
            let outcome = outcome_of(socket_address);
            raced
                .lock()
                .unwrap()
                .started
                .push((socket_address, start.elapsed()));
            let abandoned = Abandoned {
                socket_address,
                start,
                raced: raced.clone(),
                ended: false,
            };

            async move {
                // Moved whole: the block would otherwise capture only the field it sets.
                let mut abandoned = abandoned;
                let (after, result) = match outcome {
                    Outcome::Succeeds(after) | Outcome::Connects(after) => {
                        (after, Ok(socket_address))
                    }
                    Outcome::Fails(after) => (after, Err(AttemptError::Address(socket_address))),
                    Outcome::TimesOut(after) => {
                        (after, Err(AttemptError::TimedOut(socket_address)))
                    }
                    Outcome::FailsFinally(after) => {
                        (after, Err(AttemptError::Final(socket_address)))
                    }
                    Outcome::Hangs => std::future::pending().await,
                };
                // So that an attempt that takes no time ends on its first poll.
                if !after.is_zero() {
                    tokio::time::sleep(after).await;
                }
                abandoned.ended = true;
                result
            }
        });
        let connecting = async {
            let won = racing.await;
            if let Ok(winner) = won {
                if let Outcome::Connects(_) = outcome_of(winner) {
                    std::future::pending::<()>().await;
                }
            }
            won
        };
        let result = match deadline {
            Some(deadline) => match tokio::time::timeout(deadline, connecting).await {
                Ok(result) => Some(result),
                Err(Elapsed { .. }) => failure.take().map(|error| Err(Some(error))),
            },
            // So that a race that never ends fails its test, and at once, as the paused clock
            // skips ahead whenever every task waits on a timer.
            None => {
                let day = Duration::from_secs(24 * 60 * 60);
                tokio::time::timeout(day, connecting).await.ok()
            }
        };

        let mut raced = Arc::into_inner(raced).unwrap().into_inner().unwrap();
        raced.result = result;
        raced.ended = start.elapsed();
        raced
    }

    #[tokio::test(start_paused = true)]
    async fn attempt_that_succeeds_at_once_is_the_only_one_started() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Succeeds(Duration::ZERO)),
                (v4(1), Outcome::Succeeds(Duration::ZERO)),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v6(1))));
        assert_eq!(raced.ended, Duration::ZERO);
        assert_eq!(raced.started, [(v6(1), Duration::ZERO)]);
        assert!(raced.abandoned.is_empty(), "{:?}", raced.abandoned);
    }

    #[tokio::test(start_paused = true)]
    async fn next_attempt_starts_once_the_delay_has_passed() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Hangs),
                (v4(1), Outcome::Succeeds(Duration::ZERO)),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v4(1))));
        assert_eq!(raced.started, [(v6(1), Duration::ZERO), (v4(1), DELAY)]);
        assert_eq!(raced.abandoned, [(v6(1), DELAY)]);
        assert_eq!(raced.ended, DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn next_attempt_starts_at_once_when_one_fails() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(Duration::ZERO)),
                (v4(1), Outcome::Succeeds(ms(100))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v4(1))));
        assert_eq!(
            raced.started,
            [(v6(1), Duration::ZERO), (v4(1), Duration::ZERO)]
        );
        assert_eq!(raced.ended, ms(100));

        // The delay counts from the latest attempt started, a failure's included.
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(ms(100))),
                (v4(1), Outcome::Hangs),
                (v6(2), Outcome::Succeeds(Duration::ZERO)),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v6(2))));
        assert_eq!(
            raced.started,
            [
                (v6(1), Duration::ZERO),
                (v4(1), ms(100)),
                (v6(2), ms(100) + DELAY)
            ]
        );
        assert_eq!(raced.abandoned, [(v4(1), ms(100) + DELAY)]);
    }

    #[tokio::test(start_paused = true)]
    async fn each_failure_starts_an_attempt() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(ms(300))),
                (v4(1), Outcome::Fails(ms(300) - DELAY)),
                (v6(2), Outcome::Hangs),
                (v4(2), Outcome::Hangs),
                (v6(3), Outcome::Succeeds(Duration::ZERO)),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v6(3))));
        assert_eq!(
            raced.started,
            [
                (v6(1), Duration::ZERO),
                (v4(1), DELAY),
                (v6(2), ms(300)),
                (v4(2), ms(300)),
                (v6(3), ms(300) + DELAY),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_started_go_on_after_the_next_starts() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Succeeds(DELAY + ms(150))),
                (v4(1), Outcome::Hangs),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v6(1))));
        assert_eq!(raced.started, [(v6(1), Duration::ZERO), (v4(1), DELAY)]);
        assert_eq!(raced.abandoned, [(v4(1), DELAY + ms(150))]);
    }

    /// The first candidate's attempt fails last, then first.
    #[tokio::test(start_paused = true)]
    async fn every_attempt_failing_gives_the_error_of_the_first_candidate() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(ms(1000))),
                (v4(1), Outcome::Fails(Duration::ZERO)),
                (v6(2), Outcome::Fails(ms(10))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v6(1)))));
        assert_eq!(raced.ended, ms(1000));
        assert_eq!(
            raced.started,
            [(v6(1), Duration::ZERO), (v4(1), DELAY), (v6(2), DELAY)]
        );
        assert!(raced.abandoned.is_empty(), "{:?}", raced.abandoned);

        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(ms(10))),
                (v4(1), Outcome::Fails(ms(1000))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v6(1)))));
        assert_eq!(raced.ended, ms(1010));
    }

    #[tokio::test(start_paused = true)]
    async fn final_failure_ends_the_race_at_once() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Hangs),
                (v4(1), Outcome::FailsFinally(Duration::ZERO)),
                (v6(2), Outcome::Succeeds(Duration::ZERO)),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v4(1)))));
        assert_eq!(raced.ended, DELAY);
        assert_eq!(raced.started, [(v6(1), Duration::ZERO), (v4(1), DELAY)]);
        assert_eq!(raced.abandoned, [(v6(1), DELAY)]);
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_that_hang_run_until_the_deadline() {
        let deadline = ms(1000);
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Hangs),
                (v4(1), Outcome::Hangs),
                (v6(2), Outcome::Hangs),
            ],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, None);
        assert_eq!(raced.ended, deadline);
        assert_eq!(
            raced.started,
            [(v6(1), Duration::ZERO), (v4(1), DELAY), (v6(2), 2 * DELAY)]
        );
        assert_eq!(
            raced.abandoned,
            [(v6(1), deadline), (v4(1), deadline), (v6(2), deadline)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failure_is_reported_at_the_deadline_while_another_address_does_not_answer() {
        let deadline = ms(1000);
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(Duration::ZERO)),
                (v4(1), Outcome::Hangs),
            ],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v6(1)))));
        assert_eq!(raced.ended, deadline);
        assert_eq!(
            raced.started,
            [(v6(1), Duration::ZERO), (v4(1), Duration::ZERO)]
        );
        assert_eq!(raced.abandoned, [(v4(1), deadline)]);

        let raced = race_outcomes(
            &[(v6(1), Outcome::Hangs), (v4(1), Outcome::Fails(ms(10)))],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v4(1)))));
        assert_eq!(raced.ended, deadline);
        assert_eq!(raced.started, [(v6(1), Duration::ZERO), (v4(1), DELAY)]);
        assert_eq!(raced.abandoned, [(v6(1), deadline)]);
    }

    /// The first candidate's attempt times out last.
    #[tokio::test(start_paused = true)]
    async fn failure_is_reported_over_the_first_candidate_timing_out() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::TimesOut(ms(1000))),
                (v4(1), Outcome::Fails(ms(10))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v4(1)))));
        assert_eq!(raced.ended, ms(1000));
        assert_eq!(raced.started, [(v6(1), Duration::ZERO), (v4(1), DELAY)]);
        assert!(raced.abandoned.is_empty(), "{:?}", raced.abandoned);
    }

    /// The later candidate's attempt fails first.
    #[tokio::test(start_paused = true)]
    async fn failure_of_the_earlier_candidate_is_reported() {
        let deadline = ms(1000);
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(DELAY + ms(100))),
                (v4(1), Outcome::Fails(ms(10))),
                (v6(2), Outcome::Hangs),
            ],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v6(1)))));
        assert_eq!(raced.ended, deadline);
        assert_eq!(
            raced.started,
            [
                (v6(1), Duration::ZERO),
                (v4(1), DELAY),
                (v6(2), DELAY + ms(10))
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_that_only_time_out_give_the_first_candidate_error_or_a_timeout() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::TimesOut(ms(1000))),
                (v4(1), Outcome::TimesOut(ms(10))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Err(Some(v6(1)))));
        assert_eq!(raced.ended, ms(1000));

        let deadline = ms(1000);
        let raced = race_outcomes(
            &[(v6(1), Outcome::TimesOut(ms(10))), (v4(1), Outcome::Hangs)],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, None);
        assert_eq!(raced.ended, deadline);
    }

    /// Once an attempt has won, the deadline that passes during the rest of the handshake is a
    /// timeout, whatever the attempts that lost failed with.
    #[tokio::test(start_paused = true)]
    async fn failures_before_a_winner_are_not_reported() {
        let deadline = ms(1000);
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(Duration::ZERO)),
                (v4(1), Outcome::Connects(ms(100))),
            ],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, None);
        assert_eq!(raced.ended, deadline);
        assert_eq!(
            raced.started,
            [(v6(1), Duration::ZERO), (v4(1), Duration::ZERO)]
        );

        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Fails(Duration::ZERO)),
                (v4(1), Outcome::Succeeds(ms(100))),
            ],
            Some(deadline),
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v4(1))));
        assert_eq!(raced.ended, ms(100));
    }

    #[tokio::test(start_paused = true)]
    async fn tie_goes_to_the_earlier_candidate() {
        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Succeeds(DELAY + ms(50))),
                (v4(1), Outcome::Succeeds(ms(50))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v6(1))));
        assert_eq!(raced.ended, DELAY + ms(50));
        assert_eq!(raced.abandoned, [(v4(1), DELAY + ms(50))]);

        let raced = race_outcomes(
            &[
                (v6(1), Outcome::Succeeds(DELAY + ms(51))),
                (v4(1), Outcome::Succeeds(ms(50))),
            ],
            None,
        )
        .await;

        assert_eq!(raced.result, Some(Ok(v4(1))));
        assert_eq!(raced.abandoned, [(v6(1), DELAY + ms(50))]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_candidates_is_no_error() {
        let raced = race_outcomes(&[], None).await;

        assert_eq!(raced.result, Some(Err(None)));
        assert!(raced.started.is_empty(), "{:?}", raced.started);
    }

    #[test]
    fn candidates_alternate_families_starting_with_the_first() {
        for (addresses, expected) in [
            (
                vec![v6(1), v6(2), v6(3), v4(1), v4(2)],
                vec![v6(1), v4(1), v6(2), v4(2), v6(3)],
            ),
            (
                vec![v4(1), v6(1), v6(2), v4(2), v4(3), v4(4)],
                vec![v4(1), v6(1), v4(2), v6(2), v4(3), v4(4)],
            ),
            (vec![v6(2), v6(1)], vec![v6(2), v6(1)]),
            (vec![], vec![]),
        ] {
            assert_eq!(
                Reach::Both.candidates(&addresses),
                expected,
                "{addresses:?}"
            );
        }
    }

    #[test]
    fn candidates_are_the_addresses_the_socket_reaches() {
        let mapped = |address: SocketAddr| match address {
            SocketAddr::V4(address) => {
                SocketAddr::from((address.ip().to_ipv6_mapped(), address.port()))
            }
            SocketAddr::V6(_) => address,
        };
        let addresses = [v6(1), mapped(v4(1)), v4(2), v6(2)];

        assert_eq!(Reach::Ipv4.candidates(&addresses), [v4(2)]);
        assert_eq!(Reach::Ipv6.candidates(&addresses), [v6(1), v6(2)]);
        assert_eq!(
            Reach::Both.candidates(&addresses),
            [v6(1), mapped(v4(1)), v6(2), v4(2)]
        );
    }

    #[test]
    fn candidates_are_each_tried_once() {
        let mapped = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(), 443));
        let other_port = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4433));

        assert_eq!(
            Reach::Both.candidates(&[v6(1), v4(1), v6(1), mapped, v4(1), other_port, v6(2)]),
            [v6(1), v4(1), v6(2), other_port]
        );
    }

    #[test]
    fn candidates_are_at_most_eight() {
        let addresses: Vec<SocketAddr> = (1..=10).map(v6).chain((1..=10).map(v4)).collect();

        assert_eq!(MAX_CONNECTION_ATTEMPTS, 8);
        assert_eq!(
            Reach::Both.candidates(&addresses),
            [v6(1), v4(1), v6(2), v4(2), v6(3), v4(3), v6(4), v4(4)]
        );
        let ipv6: Vec<SocketAddr> = (1..=10).map(v6).collect();
        assert_eq!(Reach::Ipv6.candidates(&addresses), ipv6[..8]);
    }

    #[tokio::test(start_paused = true)]
    async fn eight_attempts_at_most_are_started() {
        let addresses: Vec<SocketAddr> = (1..=10).map(v6).collect();
        let outcomes: Vec<(SocketAddr, Outcome)> = Reach::Ipv6
            .candidates(&addresses)
            .into_iter()
            .map(|address| (address, Outcome::Hangs))
            .collect();

        let raced = race_outcomes(&outcomes, Some(ms(10_000))).await;

        let expected: Vec<(SocketAddr, Duration)> = (0..8)
            .map(|index| (addresses[index], index as u32 * DELAY))
            .collect();
        assert_eq!(raced.started, expected);
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::config::DnsLookupAllFuture;
    use crate::config::DnsLookupFuture;
    use crate::config::TokioDnsResolver;
    use crate::error::ApplicationClose;
    use crate::test_utils::close_session_frame;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::quic_connection_pair;
    use crate::test_utils::send_session_request;
    use crate::tls::CertificateChain;
    use crate::tls::Identity;
    use std::time::Duration;
    use std::time::Instant;
    use tokio::task::JoinHandle;
    use wtransport_proto::bytes::BufferReader;
    use wtransport_proto::bytes::BytesWriter;
    use wtransport_proto::frame::Frame;
    use wtransport_proto::qpack::Encoder;
    use wtransport_proto::settings::SettingsBuilder;
    use wtransport_proto::stream_header::StreamHeader;
    use wtransport_proto::stream_header::StreamKind;

    /// Handshake timeout of the tests that let it pass.
    const DEADLINE: Duration = Duration::from_millis(400);

    /// How long a test waits for something that ends at once, or at [`DEADLINE`], before it
    /// fails: long enough that a loaded machine does not reach it.
    const HANG_GUARD: Duration = Duration::from_secs(10);

    /// Handshake timeout of the tests that only check which one is kept. It counts while the
    /// QUIC handshake runs, so a short one could pass if the machine stalls; this one is
    /// longer than [`HANG_GUARD`], and differs from [`DEFAULT_HANDSHAKE_TIMEOUT`].
    const KEPT_DEADLINE: Duration = Duration::from_secs(60);

    fn loopback() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    /// The server's handshake for a QUIC connection that is already established, with
    /// `handshake_timeout`, which then cannot pass during the QUIC handshake, where a
    /// connection has no HTTP/3 code to close with.
    fn accept_established(
        quic_connection: quinn::Connection,
        handshake_timeout: Option<Duration>,
    ) -> IncomingSessionFuture {
        IncomingSessionFuture::handshake(
            std::future::ready(Ok(quic_connection)),
            handshake_timeout,
            None,
            ReceiveOptions::default(),
        )
    }

    /// A server endpoint with `handshake_timeout`, and the certificate chain its clients are to
    /// trust.
    fn server_with_handshake_timeout(
        handshake_timeout: Option<Duration>,
    ) -> (Endpoint<endpoint_side::Server>, CertificateChain) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let certificate_chain = identity.certificate_chain().clone();
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(loopback())
                .with_identity(identity)
                .unwrap()
                .handshake_timeout(handshake_timeout)
                .build(),
        )
        .unwrap();
        (server, certificate_chain)
    }

    /// A transport configuration that keeps a connection alive however long the peer is silent.
    fn keep_alive() -> quinn::TransportConfig {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.keep_alive_interval(Some(Duration::from_millis(100)));
        transport_config
    }

    async fn assert_closed_with(connection: &quinn::Connection, error_code: ErrorCode) {
        let reason = tokio::time::timeout(HANG_GUARD, connection.closed())
            .await
            .expect("the peer closes the connection");
        assert!(
            matches!(
                &reason,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == varint_w2q(error_code.to_code())
            ),
            "{reason:?}"
        );
    }

    /// A plain QUIC client connected to a server endpoint, and the server's side of the
    /// handshake, awaited in a task of its own.
    struct PlainHandshake {
        _client: quinn::Endpoint,
        connection: quinn::Connection,
        server_side: JoinHandle<Result<SessionRequest, ConnectionError>>,
        started: Instant,
    }

    impl PlainHandshake {
        async fn start(
            server: &Endpoint<endpoint_side::Server>,
            certificate_chain: &CertificateChain,
            transport_config: quinn::TransportConfig,
        ) -> Self {
            let client = plain_quic_client(certificate_chain, transport_config);
            let connecting = client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap();

            let incoming = server.accept().await.unwrap();
            let started = Instant::now();
            let server_side = tokio::spawn(incoming.into_future());
            let connection = connecting.await.unwrap();

            Self {
                _client: client,
                connection,
                server_side,
                started,
            }
        }

        /// Waits for the server's side of the handshake, returning its result and how long it
        /// took at least.
        async fn server_result(&mut self) -> (Result<SessionRequest, ConnectionError>, Duration) {
            let result = tokio::time::timeout(HANG_GUARD, &mut self.server_side)
                .await
                .expect("the server's handshake ends")
                .unwrap();
            (result, self.started.elapsed())
        }
    }

    /// Runs the server's handshake of `quic_connection`, established, with a deadline of
    /// [`DEADLINE`], and asserts that it ends there, closing the connection, whose client's
    /// side is `client_connection`, with `error_code`.
    async fn assert_server_handshake_times_out(
        quic_connection: quinn::Connection,
        client_connection: &quinn::Connection,
        error_code: ErrorCode,
    ) {
        let started = Instant::now();
        let result = tokio::time::timeout(
            HANG_GUARD,
            accept_established(quic_connection, Some(DEADLINE)),
        )
        .await
        .expect("the server's handshake ends");

        assert!(
            matches!(result, Err(ConnectionError::TimedOut)),
            "{:?}",
            result.map(|_| ())
        );
        assert!(started.elapsed() >= DEADLINE);
        assert_closed_with(client_connection, error_code).await;
    }

    #[tokio::test]
    async fn server_handshake_times_out_without_settings() {
        let (quic_connection, client_connection) = quic_connection_pair(keep_alive()).await;

        assert_server_handshake_times_out(
            quic_connection,
            &client_connection,
            ErrorCode::MissingSettings,
        )
        .await;
    }

    /// The deadline starts once the server has read the client's SETTINGS: one started before
    /// could pass, if the machine stalls, while they are still unread, and the handshake
    /// would then rightly close with `H3_MISSING_SETTINGS`.
    #[tokio::test]
    async fn server_handshake_times_out_without_session_request() {
        let (quic_connection, client_connection) = quic_connection_pair(keep_alive()).await;
        let _control = open_client_control_stream(&client_connection).await;

        let progress = HandshakeProgress::default();
        let mut accepting = pin!(IncomingSessionFuture::accept(
            std::future::ready(Ok(quic_connection)),
            Some(DEADLINE),
            None,
            ReceiveOptions::default(),
            &progress,
        ));
        let reading_settings = std::future::poll_fn(|cx| {
            if let Poll::Ready(result) = accepting.as_mut().poll(cx) {
                panic!("the handshake ended: {:?}", result.map(|_| ()));
            }
            match progress.settings_received.load(Ordering::Relaxed) {
                true => Poll::Ready(()),
                false => Poll::Pending,
            }
        });
        tokio::time::timeout(HANG_GUARD, reading_settings)
            .await
            .expect("the server reads the client's SETTINGS");

        let started = Instant::now();
        let result = tokio::time::timeout(
            HANG_GUARD,
            progress.within(Some(DEADLINE), accepting.as_mut()),
        )
        .await
        .expect("the server's handshake ends");

        assert!(result.is_err(), "the handshake did not time out");
        assert!(started.elapsed() >= DEADLINE);
        assert_closed_with(&client_connection, ErrorCode::NoError).await;
    }

    /// The deadline also covers the QUIC handshake, where a connection closed has no HTTP/3
    /// code: only that the handshake ends there is checked.
    #[tokio::test]
    async fn server_handshake_deadline_counts_from_the_first_poll() {
        let (server, certificate_chain) = server_with_handshake_timeout(Some(DEADLINE));
        let mut handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;

        let (result, elapsed) = handshake.server_result().await;

        assert!(matches!(result, Err(ConnectionError::TimedOut)));
        assert!(elapsed >= DEADLINE, "{elapsed:?}");
    }

    #[tokio::test]
    async fn server_handshake_without_timeout_waits_for_the_client() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let mut handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;

        let waited = tokio::time::timeout(3 * DEADLINE, &mut handshake.server_side).await;

        assert!(waited.is_err());
        assert_eq!(handshake.connection.close_reason(), None);
    }

    /// A plain QUIC server endpoint with the QUIC configuration of a server configuration with
    /// the default options, and the certificate chain its clients are to trust.
    fn plain_quic_server() -> (quinn::Endpoint, CertificateChain) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let certificate_chain = identity.certificate_chain().clone();
        let quic_config = ServerConfig::builder()
            .with_bind_address(loopback())
            .with_identity(identity)
            .unwrap()
            .build()
            .quic_config;
        let server = quinn::Endpoint::server(quic_config, loopback()).unwrap();
        (server, certificate_chain)
    }

    /// Has a client that never sends its SETTINGS connect to a plain QUIC server, and awaits
    /// the server's handshake of the connection made by `handshake`, returning its result if it
    /// ends within `wait`, and how long it took.
    #[cfg(feature = "quinn")]
    async fn quic_handshake_of_silent_client(
        handshake: impl FnOnce(quinn::Incoming) -> IncomingSessionFuture,
        wait: Duration,
    ) -> Option<(Result<SessionRequest, ConnectionError>, Duration)> {
        let (server, certificate_chain) = plain_quic_server();
        let client = plain_quic_client(&certificate_chain, keep_alive());
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();

        let started = Instant::now();
        let server_side = tokio::spawn(handshake(server.accept().await.unwrap()));
        let _connection = connecting.await.unwrap();

        let result = tokio::time::timeout(wait, server_side).await.ok()?.unwrap();
        Some((result, started.elapsed()))
    }

    #[cfg(feature = "quinn")]
    #[tokio::test]
    async fn quic_constructors_apply_the_handshake_timeout_given() {
        let handshakes: [fn(quinn::Incoming) -> IncomingSessionFuture; 2] = [
            |incoming| {
                IncomingSessionFuture::with_quic_incoming_and_timeout(incoming, Some(DEADLINE))
            },
            |incoming| {
                IncomingSessionFuture::with_quic_connecting_and_timeout(
                    incoming.accept().unwrap(),
                    Some(DEADLINE),
                )
            },
        ];

        let [incoming, connecting] =
            handshakes.map(|handshake| quic_handshake_of_silent_client(handshake, HANG_GUARD));
        let ended = tokio::join!(incoming, connecting);

        for ended in [ended.0, ended.1] {
            let (result, elapsed) = ended.expect("the server's handshake ends");
            assert!(matches!(result, Err(ConnectionError::TimedOut)));
            assert!(elapsed >= DEADLINE, "{elapsed:?}");
        }
    }

    #[cfg(feature = "quinn")]
    #[tokio::test]
    async fn quic_constructors_without_handshake_timeout_wait_for_the_client() {
        let handshakes: [fn(quinn::Incoming) -> IncomingSessionFuture; 2] = [
            |incoming| IncomingSessionFuture::with_quic_incoming_and_timeout(incoming, None),
            |incoming| {
                IncomingSessionFuture::with_quic_connecting_and_timeout(
                    incoming.accept().unwrap(),
                    None,
                )
            },
        ];

        let [incoming, connecting] =
            handshakes.map(|handshake| quic_handshake_of_silent_client(handshake, 3 * DEADLINE));
        let ended = tokio::join!(incoming, connecting);

        assert!(ended.0.is_none());
        assert!(ended.1.is_none());
    }

    /// The handshake timeout the session request `handshake` yields keeps for its answer, with
    /// a client that sends its SETTINGS and session request at once.
    #[cfg(feature = "quinn")]
    async fn handshake_timeout_kept(
        handshake: impl FnOnce(quinn::Incoming) -> IncomingSessionFuture,
    ) -> Option<Duration> {
        let (server, certificate_chain) = plain_quic_server();
        let client = plain_quic_client(&certificate_chain, keep_alive());
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();

        let server_side = tokio::spawn(handshake(server.accept().await.unwrap()));
        let connection = connecting.await.unwrap();
        let _control = open_client_control_stream(&connection).await;
        let _request = send_session_request(&connection, "https://localhost/").await;

        let request = tokio::time::timeout(HANG_GUARD, server_side)
            .await
            .expect("the server's handshake ends")
            .unwrap()
            .unwrap();
        request.handshake_timeout
    }

    /// What the constructors are given is what the request keeps, `None` included: a wait for
    /// a silent client could not tell `None` from the 10 second default.
    #[cfg(feature = "quinn")]
    #[tokio::test]
    async fn quic_constructors_keep_the_handshake_timeout_given() {
        for given in [None, Some(KEPT_DEADLINE)] {
            let kept = handshake_timeout_kept(|incoming| {
                IncomingSessionFuture::with_quic_incoming_and_timeout(incoming, given)
            })
            .await;
            assert_eq!(kept, given);

            let kept = handshake_timeout_kept(|incoming| {
                IncomingSessionFuture::with_quic_connecting_and_timeout(
                    incoming.accept().unwrap(),
                    given,
                )
            })
            .await;
            assert_eq!(kept, given);
        }

        let kept = handshake_timeout_kept(IncomingSessionFuture::with_quic_incoming).await;
        assert_eq!(kept, Some(DEFAULT_HANDSHAKE_TIMEOUT));
        let kept = handshake_timeout_kept(|incoming| {
            IncomingSessionFuture::with_quic_connecting(incoming.accept().unwrap())
        })
        .await;
        assert_eq!(kept, Some(DEFAULT_HANDSHAKE_TIMEOUT));
    }

    #[tokio::test]
    async fn endpoint_keeps_the_handshake_timeout_configured() {
        for configured in [None, Some(KEPT_DEADLINE)] {
            let (server, certificate_chain) = server_with_handshake_timeout(configured);
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            let _control = open_client_control_stream(&handshake.connection).await;
            let _request = send_session_request(&handshake.connection, "https://localhost/").await;

            let request = handshake.server_result().await.0.unwrap();
            assert_eq!(request.handshake_timeout, configured);
        }
    }

    /// What the client is configured with is what it keeps, `None` included: a wait for a
    /// silent server could not tell `None` from the 10 second default.
    #[tokio::test]
    async fn client_keeps_the_handshake_timeout_configured() {
        let (server, certificate_chain) = plain_quic_server();

        for configured in [None, Some(KEPT_DEADLINE)] {
            let client = client_with_handshake_timeout(&certificate_chain, configured);
            assert_eq!(client.side.handshake_timeout, configured);
        }
        let client = pinning_client(&certificate_chain);
        assert_eq!(client.side.handshake_timeout, Some(Duration::from_secs(10)));

        // And without a deadline, connect still waits for the answer once three times
        // `DEADLINE` have passed since the server took the request.
        let client = client_with_handshake_timeout(&certificate_chain, None);
        let url = format!("https://{}/", server.local_addr().unwrap());
        tokio::time::timeout(HANG_GUARD, async {
            tokio::select! {
                connected = client.connect(url) => panic!("connect ended: {connected:?}"),
                _streams = async {
                    let (connection, control, response, mut request) =
                        accept_request_stream(&server).await;
                    read_headers_frame_len(&mut request).await;
                    tokio::time::sleep(3 * DEADLINE).await;
                    (connection, control, response, request)
                } => {}
            }
        })
        .await
        .expect("the server takes the request");
    }

    #[tokio::test]
    async fn reloaded_handshake_timeout_applies_to_later_accepts() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let certificate_chain = identity.certificate_chain().clone();
        let config = |handshake_timeout| {
            ServerConfig::builder()
                .with_bind_address(loopback())
                .with_identity(identity.clone_identity())
                .unwrap()
                .handshake_timeout(handshake_timeout)
                .build()
        };
        let server = Endpoint::server(config(None)).unwrap();
        server.reload_config(config(Some(DEADLINE)), false).unwrap();

        let mut handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
        let (result, _) = handshake.server_result().await;

        assert!(matches!(result, Err(ConnectionError::TimedOut)));
    }

    #[tokio::test]
    async fn accept_ends_once_the_endpoint_is_closed() {
        let (server, _) = server_with_handshake_timeout(None);

        let accepting = server.accept();
        tokio::pin!(accepting);
        let waiting =
            std::future::poll_fn(|cx| Poll::Ready(accepting.as_mut().poll(cx).is_pending())).await;
        assert!(waiting);

        server.close(VarInt::from_u32(0), b"shutdown");

        let accepted = tokio::time::timeout(Duration::from_secs(1), accepting)
            .await
            .expect("accept ends");
        assert!(accepted.is_none());
        assert!(server.accept().await.is_none());
    }

    #[tokio::test]
    async fn attempt_awaited_after_close_is_locally_closed() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let client = plain_quic_client(&certificate_chain, quinn::TransportConfig::default());
        let _connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let incoming = server.accept().await.unwrap();

        server.close(VarInt::from_u32(0), b"shutdown");

        let result = tokio::time::timeout(Duration::from_secs(1), incoming.into_future())
            .await
            .expect("awaiting the attempt ends at once");
        assert!(
            matches!(result, Err(ConnectionError::LocallyClosed)),
            "{:?}",
            result.map(|_| ())
        );
        assert!(server.accept().await.is_none());
    }

    #[tokio::test]
    async fn client_handshake_times_out_without_settings() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        // A plain QUIC server: it completes the handshake, with the HTTP/3 ALPN, then stays
        // silent.
        let quic_config = ServerConfig::builder()
            .with_bind_address(loopback())
            .with_identity(identity)
            .unwrap()
            .build()
            .quic_config;
        let server = quinn::Endpoint::server(quic_config, loopback()).unwrap();
        let url = format!("https://{}/", server.local_addr().unwrap());

        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([hash])
                .handshake_timeout(Some(DEADLINE))
                .build(),
        )
        .unwrap();

        // The deadline also covers the QUIC handshake, where a connection closed has no
        // HTTP/3 code: the code is checked below, on an established connection. So the server
        // may never get a connection, or one already closed, if the machine stalls.
        let started = Instant::now();
        let connected = tokio::time::timeout(HANG_GUARD, async {
            tokio::select! {
                connected = client.connect(url) => connected,
                () = async {
                    let _connection = server.accept().await.unwrap().await;
                    std::future::pending().await
                } => unreachable!(),
            }
        })
        .await
        .expect("connect ends");

        assert!(matches!(
            connected,
            Err(ConnectingError::ConnectionError(ConnectionError::TimedOut))
        ));
        assert!(started.elapsed() >= DEADLINE);
    }

    #[tokio::test]
    async fn client_handshake_closes_with_missing_settings_at_its_deadline() {
        let (server, certificate_chain) = plain_quic_server();
        let client = plain_quic_client(&certificate_chain, keep_alive());
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let server_connection = server.accept().await.unwrap().await.unwrap();
        let quic_connection = connecting.await.unwrap();

        let progress = HandshakeProgress::default();
        let request = SessionRequestProto::new("https://localhost/").unwrap();
        let requesting = request_session(
            quic_connection,
            request,
            ReceiveOptions::default(),
            &progress,
        );
        let started = Instant::now();
        let result = tokio::time::timeout(HANG_GUARD, progress.within(Some(DEADLINE), requesting))
            .await
            .expect("the client's handshake ends");

        assert!(result.is_err(), "the handshake did not time out");
        assert!(started.elapsed() >= DEADLINE);
        assert_closed_with(&server_connection, ErrorCode::MissingSettings).await;
    }

    /// A handshake timeout far enough off that a handshake ending there cannot pass for one
    /// refused at once.
    const DISTANT_DEADLINE: Duration = Duration::from_secs(5);

    /// Control streams whose first frame is not SETTINGS, each cut short where the peer stops
    /// sending: after the first byte of an 8-byte length, or after a whole header declaring
    /// 2^62-1 bytes and a part of them.
    fn control_streams_without_settings_first() -> [(&'static str, Vec<u8>); 4] {
        const RESERVED: u32 = 0x21;
        const UNKNOWN: u32 = 0x0042_4242;

        let control = |kind: u32, rest: &[u8]| {
            let mut buffer = Vec::new();
            StreamHeader::new_control().write(&mut buffer).unwrap();
            buffer.put_varint(VarInt::from_u32(kind)).unwrap();
            buffer.extend_from_slice(rest);
            buffer
        };
        let whole_header = [[0xff; 8].as_slice(), &[0xab; 100]].concat();

        [
            ("reserved, partial length", control(RESERVED, &[0xc0])),
            ("unknown, partial length", control(UNKNOWN, &[0xc0])),
            ("reserved, whole header", control(RESERVED, &whole_header)),
            ("unknown, whole header", control(UNKNOWN, &whole_header)),
        ]
    }

    #[tokio::test]
    async fn server_refuses_a_first_frame_other_than_settings_at_once() {
        let (server, certificate_chain) = server_with_handshake_timeout(Some(DISTANT_DEADLINE));

        for (case, control) in control_streams_without_settings_first() {
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            // Kept open: the end of a control stream would close the connection too.
            let mut stream = handshake.connection.open_uni().await.unwrap();
            stream.write_all(&control).await.unwrap();

            let (result, _) = handshake.server_result().await;

            assert_eq!(
                result.err(),
                Some(ConnectionError::local_h3_error(ErrorCode::MissingSettings)),
                "{case}"
            );
            assert_closed_with(&handshake.connection, ErrorCode::MissingSettings).await;
        }
    }

    #[tokio::test]
    async fn client_refuses_a_first_frame_other_than_settings_at_once() {
        let (server, certificate_chain) = plain_quic_server();
        let client = client_with_handshake_timeout(&certificate_chain, Some(DISTANT_DEADLINE));
        let url = format!("https://{}/", server.local_addr().unwrap());

        for (case, control) in control_streams_without_settings_first() {
            let (connected, (connection, _stream)) = tokio::time::timeout(HANG_GUARD, async {
                tokio::join!(client.connect(url.as_str()), async {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    let mut stream = connection.open_uni().await.unwrap();
                    stream.write_all(&control).await.unwrap();
                    (connection, stream)
                })
            })
            .await
            .expect("connect ends");

            assert!(
                matches!(
                    &connected,
                    Err(ConnectingError::ConnectionError(error))
                        if *error == ConnectionError::local_h3_error(ErrorCode::MissingSettings)
                ),
                "{case}: {connected:?}"
            );
            assert_closed_with(&connection, ErrorCode::MissingSettings).await;
        }
    }

    #[derive(Debug)]
    struct UnresponsiveResolver;

    impl DnsResolver for UnresponsiveResolver {
        fn resolve(&self, _host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
            Box::pin(std::future::pending::<std::io::Result<Option<SocketAddr>>>())
        }
    }

    #[tokio::test]
    async fn client_handshake_times_out_resolving_the_server_name() {
        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([])
                .handshake_timeout(Some(DEADLINE))
                .dns_resolver(UnresponsiveResolver)
                .build(),
        )
        .unwrap();

        let connected =
            tokio::time::timeout(Duration::from_secs(2), client.connect("https://localhost/"))
                .await
                .expect("connect ends");

        assert!(matches!(
            connected,
            Err(ConnectingError::ConnectionError(ConnectionError::TimedOut))
        ));
    }

    /// The deadline connect applies is the one configured, `None` none at all, and the default
    /// one is 10 seconds: checked on the paused clock, which takes no real time, with a name
    /// that never resolves, so that only the deadline can end connect.
    #[tokio::test(start_paused = true)]
    async fn connect_applies_the_handshake_timeout_configured() {
        /// Longer than any deadline under test.
        const WAIT: Duration = Duration::from_secs(24 * 60 * 60);
        let config = |handshake_timeout| {
            let builder = ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([])
                .dns_resolver(UnresponsiveResolver);
            match handshake_timeout {
                Some(handshake_timeout) => builder.handshake_timeout(handshake_timeout).build(),
                None => builder.build(),
            }
        };

        for (configured, applied) in [
            (Some(Some(KEPT_DEADLINE)), Some(KEPT_DEADLINE)),
            (Some(None), None),
            (None, Some(Duration::from_secs(10))),
        ] {
            let client = Endpoint::client(config(configured)).unwrap();
            let started = tokio::time::Instant::now();

            let connected = tokio::time::timeout(WAIT, client.connect("https://localhost/")).await;

            let elapsed = started.elapsed();
            match applied {
                Some(deadline) => {
                    assert!(
                        matches!(
                            connected,
                            Ok(Err(ConnectingError::ConnectionError(
                                ConnectionError::TimedOut
                            )))
                        ),
                        "{configured:?}: {connected:?}"
                    );
                    assert_eq!(elapsed, deadline, "{configured:?}");
                }
                None => {
                    assert!(connected.is_err(), "{configured:?}: {connected:?}");
                    assert_eq!(elapsed, WAIT);
                }
            }
        }
    }

    #[cfg(feature = "quinn")]
    #[tokio::test]
    async fn unsupported_quic_version_is_an_error() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let config = || {
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([certificate_chain.as_slice()[0].hash()])
                .build()
        };

        // QUIC version 2, which quinn does not support; then a list of supported versions
        // without the client's version.
        let mut version_2 = config();
        version_2.quic_config_mut().version(0x6b33_43cf);
        let mut draft_29_only = config();
        draft_29_only
            .quic_endpoint_config_mut()
            .supported_versions(vec![0xff00_001d]);

        for config in [version_2, draft_29_only] {
            let client = Endpoint::client(config).unwrap();
            let url = url.clone();
            let connected = tokio::spawn(async move { client.connect(url).await });
            let connected = tokio::time::timeout(Duration::from_secs(2), connected)
                .await
                .expect("connect ends at once")
                .expect("connect does not panic");

            assert!(
                matches!(connected, Err(ConnectingError::InvalidQuicConfig(_))),
                "{connected:?}"
            );
        }
    }

    #[test]
    fn first_candidate_is_the_first_address_the_socket_reaches() {
        let ipv4 = SocketAddr::from(([127, 0, 0, 1], 4433));
        let ipv6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 4433));
        let mapped = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 4433));

        for (reach, addresses, expected) in [
            (Reach::Ipv4, vec![ipv6, ipv4], Some(ipv4)),
            (Reach::Ipv6, vec![ipv4, ipv6], Some(ipv6)),
            (Reach::Ipv6, vec![mapped, ipv6], Some(ipv6)),
            (Reach::Both, vec![ipv6, ipv4], Some(ipv6)),
            (Reach::Both, vec![ipv4, ipv6], Some(ipv4)),
            (Reach::Both, vec![mapped], Some(mapped)),
            (Reach::Ipv4, vec![ipv6], None),
            (Reach::Ipv6, vec![ipv4], None),
            (Reach::Ipv6, vec![mapped], None),
            (Reach::Ipv4, vec![], None),
        ] {
            assert_eq!(
                reach.candidates(&addresses).first().copied(),
                expected,
                "{reach:?} {addresses:?}"
            );
        }
    }

    #[test]
    fn reach_is_that_of_the_socket() {
        use crate::config::BindAddressConfig;
        use crate::config::Ipv6DualStackConfig;
        use std::net::Ipv6Addr;
        use std::net::SocketAddrV6;

        let socket = BindAddressConfig::from(loopback()).bind_socket().unwrap();
        assert_eq!(Reach::of(&socket).unwrap(), Reach::Ipv4);

        let unspecified_v6 = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
        let loopback_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
        for (address, dual_stack, expected) in [
            (unspecified_v6, Ipv6DualStackConfig::Deny, Reach::Ipv6),
            (unspecified_v6, Ipv6DualStackConfig::Allow, Reach::Both),
            (loopback_v6, Ipv6DualStackConfig::Deny, Reach::Ipv6),
            (loopback_v6, Ipv6DualStackConfig::Allow, Reach::Ipv6),
        ] {
            // A host without IPv6 has nothing to check.
            let Ok(socket) = BindAddressConfig::AddressV6(address, dual_stack).bind_socket() else {
                return;
            };
            assert_eq!(
                Reach::of(&socket).unwrap(),
                expected,
                "{address} {dual_stack:?}"
            );
        }
    }

    /// Resolves every name to the addresses it holds.
    #[derive(Debug)]
    struct FixedResolver(Vec<std::net::IpAddr>);

    impl DnsResolver for FixedResolver {
        fn resolve(&self, host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
            let lookup = self.resolve_all(host);
            Box::pin(async move { Ok(lookup.await?.into_iter().next()) })
        }

        fn resolve_all(&self, host: &str) -> Pin<Box<dyn DnsLookupAllFuture>> {
            let port = host
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            let addresses = self.0.clone();
            Box::pin(async move {
                let port = port.ok_or_else(|| std::io::Error::other("no port"))?;
                Ok(addresses
                    .into_iter()
                    .map(|address| SocketAddr::new(address, port))
                    .collect())
            })
        }
    }

    #[tokio::test]
    async fn address_the_socket_cannot_send_to_is_refused_at_once() {
        use crate::config::Ipv6DualStackConfig;
        use std::net::IpAddr;
        use std::net::Ipv4Addr;
        use std::net::Ipv6Addr;

        let ipv4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let unspecified = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
        let loopback_v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);

        // A socket bound to a given IPv6 address, or IPv6-only; with no handshake deadline, a
        // client that tried the address would never end.
        for (bind, dual_stack) in [
            (loopback_v6, Ipv6DualStackConfig::Allow),
            (unspecified, Ipv6DualStackConfig::Deny),
        ] {
            for (url, resolved) in [
                ("https://127.0.0.1:4433/", vec![]),
                ("https://[::ffff:127.0.0.1]:4433/", vec![]),
                ("https://localhost:4433/", vec![ipv4]),
                ("https://localhost:4433/", vec![mapped, ipv4]),
            ] {
                let config = ClientConfig::builder()
                    .with_bind_address_v6(bind, dual_stack)
                    .with_server_certificate_hashes([])
                    .handshake_timeout(None)
                    .dns_resolver(FixedResolver(resolved.clone()))
                    .build();
                // A host without IPv6 has nothing to check.
                let Ok(client) = Endpoint::client(config) else {
                    return;
                };

                let connected = tokio::time::timeout(HANG_GUARD, client.connect(url))
                    .await
                    .expect("connect ends at once");
                assert!(
                    matches!(connected, Err(ConnectingError::InvalidRemoteAddress(_))),
                    "{bind} {dual_stack:?} {url} {resolved:?}: {connected:?}"
                );
            }
        }
    }

    /// Resolves every name to the IPv6 loopback address, then the IPv4 one, as some systems
    /// resolve `localhost`.
    #[derive(Debug)]
    struct Ipv6FirstResolver;

    impl DnsResolver for Ipv6FirstResolver {
        fn resolve(&self, host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
            let lookup = self.resolve_all(host);
            Box::pin(async move { Ok(lookup.await?.into_iter().next()) })
        }

        fn resolve_all(&self, host: &str) -> Pin<Box<dyn DnsLookupAllFuture>> {
            let port = host
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok());
            Box::pin(async move {
                let port = port.ok_or_else(|| std::io::Error::other("no port"))?;
                Ok(vec![
                    SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
                    SocketAddr::from(([127, 0, 0, 1], port)),
                ])
            })
        }
    }

    #[tokio::test]
    async fn ipv4_client_connects_to_the_ipv4_address_of_a_name() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let port = server.local_addr().unwrap().port();
        let url = format!("https://localhost:{port}/");
        let client = |resolver: Arc<dyn DnsResolver + Send + Sync>| {
            let mut config = ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([certificate_chain.as_slice()[0].hash()])
                .build();
            config.dns_resolver = resolver;
            Endpoint::client(config).unwrap()
        };

        let mut resolvers: Vec<Arc<dyn DnsResolver + Send + Sync>> =
            vec![Arc::new(Ipv6FirstResolver)];
        // The default resolver, where the system resolves `localhost` to an IPv4 address.
        let localhost = tokio::net::lookup_host(("localhost", port)).await.unwrap();
        if localhost.into_iter().any(|address| address.is_ipv4()) {
            resolvers.push(Arc::new(TokioDnsResolver));
        }

        for resolver in resolvers {
            let client = client(resolver);
            let (connected, accepted) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(url.as_str()), async {
                    server.accept().await.unwrap().await.unwrap().accept().await
                })
            })
            .await
            .expect("the client connects to the IPv4 address");

            connected.unwrap();
            accepted.unwrap();
        }
    }

    /// Resolves every name to these addresses, ports included.
    #[derive(Debug)]
    struct SocketAddressResolver(Vec<SocketAddr>);

    impl DnsResolver for SocketAddressResolver {
        fn resolve(&self, _host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
            let first = self.0.first().copied();
            Box::pin(async move { Ok(first) })
        }

        fn resolve_all(&self, _host: &str) -> Pin<Box<dyn DnsLookupAllFuture>> {
            let socket_addresses = self.0.clone();
            Box::pin(async move { Ok(socket_addresses) })
        }
    }

    /// An address where nothing answers, and the socket bound to it, to be kept: bound, so
    /// that the system sends back no ICMP error, and never read.
    fn silent_address() -> (std::net::UdpSocket, SocketAddr) {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        let socket_address = socket.local_addr().unwrap();
        (socket, socket_address)
    }

    /// Handshake timeout of the tests that race attempts: the second attempt starts after
    /// [`CONNECTION_ATTEMPT_DELAY`], and its QUIC handshake has to be done before this passes.
    const RACE_DEADLINE: Duration = Duration::from_secs(2);

    /// A client that trusts the server whose certificate chain is `certificate_chain`, resolves
    /// every name to `socket_addresses`, and has `handshake_timeout`.
    ///
    /// Its initial RTT estimate is 10 ms, not quinn's 333 ms, from which a connection closed
    /// before any answer stays on the endpoint, draining, for 3 seconds.
    fn racing_client(
        certificate_chain: &CertificateChain,
        socket_addresses: Vec<SocketAddr>,
        handshake_timeout: Option<Duration>,
    ) -> Endpoint<endpoint_side::Client> {
        let mut config = ClientConfig::builder()
            .with_bind_address(loopback())
            .with_server_certificate_hashes([certificate_chain.as_slice()[0].hash()])
            .handshake_timeout(handshake_timeout)
            .dns_resolver(SocketAddressResolver(socket_addresses))
            .build();
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.initial_rtt(Duration::from_millis(10));
        config
            .quic_config
            .transport_config(Arc::new(transport_config));
        Endpoint::client(config).unwrap()
    }

    /// Waits for `client` to have `count` QUIC connections, those draining included.
    async fn wait_for_open_connections(client: &Endpoint<endpoint_side::Client>, count: usize) {
        tokio::time::timeout(HANG_GUARD, async {
            while client.open_connections() != count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{} connections open, not {count}",
                client.open_connections()
            )
        });
    }

    #[tokio::test]
    async fn connect_tries_the_next_address_when_the_first_does_not_answer() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let live = server.local_addr().unwrap();
        let (_socket, silent) = silent_address();

        for socket_addresses in [vec![silent, live], vec![live, silent]] {
            let client = racing_client(
                &certificate_chain,
                socket_addresses.clone(),
                Some(RACE_DEADLINE),
            );

            let (connected, accepted) = tokio::time::timeout(HANG_GUARD, async {
                tokio::join!(client.connect("https://localhost/"), async {
                    server.accept().await.unwrap().await.unwrap().accept().await
                })
            })
            .await
            .expect("connect ends");

            let connection = connected.unwrap_or_else(|error| {
                panic!("{socket_addresses:?}: {error:?}");
            });
            let _server_connection = accepted.unwrap();
            assert_eq!(connection.remote_address(), live);
            // The connection connect returned, and no other.
            wait_for_open_connections(&client, 1).await;
        }
    }

    #[tokio::test]
    async fn connect_to_addresses_where_nothing_answers_ends_at_the_handshake_timeout() {
        let (_server, certificate_chain) = server_with_handshake_timeout(None);
        let (_first_socket, first) = silent_address();
        let (_second_socket, second) = silent_address();
        let client = racing_client(&certificate_chain, vec![first, second], Some(DEADLINE));

        let connected = tokio::time::timeout(HANG_GUARD, client.connect("https://localhost/"))
            .await
            .expect("connect ends");

        assert!(
            matches!(
                connected,
                Err(ConnectingError::ConnectionError(ConnectionError::TimedOut))
            ),
            "{connected:?}"
        );
        tokio::time::timeout(HANG_GUARD, client.wait_idle())
            .await
            .expect("every attempt is closed");
        assert_eq!(client.open_connections(), 0);
    }

    /// What this crate's endpoint module logs at debug level on the current thread while the
    /// guard [`capture`](Self::capture) returns is held.
    #[derive(Clone, Default)]
    struct DebugLog(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for DebugLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl DebugLog {
        fn capture(&self) -> tracing::subscriber::DefaultGuard {
            let log = self.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || log.clone())
                .with_env_filter("wtransport::endpoint=debug")
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .finish();
            tracing::subscriber::set_default(subscriber)
        }

        fn lines(&self) -> Vec<String> {
            let log = self.0.lock().unwrap();
            String::from_utf8_lossy(&log)
                .lines()
                .map(str::to_owned)
                .collect()
        }
    }

    /// The client's refusal of the certificate of the server at one address is what connect
    /// reports, though it waits until the deadline for another address, where nothing answers.
    #[tokio::test]
    async fn connect_reports_the_failure_of_an_address_that_answered() {
        let (server, _) = server_with_handshake_timeout(None);
        let refusing = server.local_addr().unwrap();
        let (_socket, silent) = silent_address();
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let untrusted = identity.certificate_chain();
        let accepting = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(incoming.into_future());
            }
        });
        let log = DebugLog::default();
        let _logging = log.capture();

        let connect = |socket_addresses: Vec<SocketAddr>| {
            let client = racing_client(untrusted, socket_addresses, Some(RACE_DEADLINE));
            async move {
                let started = Instant::now();
                let connected = client.connect("https://localhost/").await;
                (connected, started.elapsed())
            }
        };
        let (refusing_first, silent_first) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(
                connect(vec![refusing, silent]),
                connect(vec![silent, refusing])
            )
        })
        .await
        .expect("connect ends");
        accepting.abort();

        for (connected, elapsed) in [refusing_first, silent_first] {
            assert!(
                matches!(
                    &connected,
                    Err(ConnectingError::ConnectionError(ConnectionError::QuicProto(error)))
                        if error.to_string().contains("invalid peer certificate")
                ),
                "{connected:?}"
            );
            assert!(elapsed >= RACE_DEADLINE, "{elapsed:?}");
        }
        let log = log.lines();
        let failed = format!("Connection attempt to {refusing} failed: QUIC protocol error: ");
        let logged = log.iter().filter(|line| line.contains(&failed)).count();
        assert_eq!(logged, 2, "{log:#?}");
        let silent = silent.to_string();
        assert!(!log.iter().any(|line| line.contains(&silent)), "{log:#?}");
    }

    #[tokio::test]
    async fn addresses_left_untried_are_logged() {
        let (_server, certificate_chain) = server_with_handshake_timeout(None);
        let sockets: Vec<(std::net::UdpSocket, SocketAddr)> =
            (0..10).map(|_| silent_address()).collect();
        let addresses = sockets.iter().map(|&(_, address)| address).collect();
        let client = racing_client(&certificate_chain, addresses, Some(DEADLINE));
        let log = DebugLog::default();
        let _logging = log.capture();

        let connected = tokio::time::timeout(HANG_GUARD, client.connect("https://localhost/"))
            .await
            .expect("connect ends");

        assert!(
            matches!(
                connected,
                Err(ConnectingError::ConnectionError(ConnectionError::TimedOut))
            ),
            "{connected:?}"
        );
        let log = log.lines();
        let untried = "2 of the 10 addresses resolved left untried";
        assert_eq!(
            log.iter().filter(|line| line.contains(untried)).count(),
            1,
            "{log:#?}"
        );
    }

    /// Only the QUIC handshake is raced: what the server that answered first does with the
    /// session request is final, though an attempt to another address is still running, or
    /// still to start.
    #[tokio::test]
    async fn rejection_is_not_followed_by_an_attempt_at_another_address() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let live = server.local_addr().unwrap();
        let (_socket, silent) = silent_address();

        for socket_addresses in [vec![silent, live], vec![live, silent]] {
            let client = racing_client(
                &certificate_chain,
                socket_addresses.clone(),
                Some(RACE_DEADLINE),
            );

            let (connected, ()) = tokio::time::timeout(HANG_GUARD, async {
                tokio::join!(client.connect("https://localhost/"), async {
                    server
                        .accept()
                        .await
                        .unwrap()
                        .await
                        .unwrap()
                        .forbidden()
                        .await
                })
            })
            .await
            .expect("connect ends");

            assert!(
                matches!(
                    &connected,
                    Err(ConnectingError::SessionRejected(SessionRejection::Status(status)))
                        if *status == wtransport_proto::ids::StatusCode::FORBIDDEN
                ),
                "{socket_addresses:?}: {connected:?}"
            );
        }
    }

    /// The deadline closes the connection that won the race, which has no SETTINGS yet, with
    /// `H3_MISSING_SETTINGS`.
    #[tokio::test]
    async fn handshake_timeout_closes_the_connection_that_won() {
        let (server, certificate_chain) = plain_quic_server();
        let (_socket, silent) = silent_address();
        let client = racing_client(
            &certificate_chain,
            vec![silent, server.local_addr().unwrap()],
            Some(RACE_DEADLINE),
        );

        let (connected, server_connection) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(client.connect("https://localhost/"), async {
                server.accept().await.unwrap().await.unwrap()
            })
        })
        .await
        .expect("connect ends");

        assert!(
            matches!(
                connected,
                Err(ConnectingError::ConnectionError(ConnectionError::TimedOut))
            ),
            "{connected:?}"
        );
        assert_closed_with(&server_connection, ErrorCode::MissingSettings).await;
    }

    #[tokio::test]
    async fn attempt_failure_ends_connect_only_if_no_other_address_would_do_better() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let live = server.local_addr().unwrap();
        let (_socket, silent) = silent_address();
        let client = racing_client(&certificate_chain, vec![], None);
        let endpoint = &client.endpoint;

        let zero_port = SocketAddr::from(([127, 0, 0, 1], 0));
        let failed = attempt(endpoint, zero_port, "localhost").await;
        assert!(
            matches!(
                &failed,
                Err(AttemptError::Address(ConnectingError::InvalidRemoteAddress(address)))
                    if *address == zero_port
            ),
            "{failed:?}"
        );

        let (failed, ()) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(attempt(endpoint, live, "localhost"), async {
                server.accept().await.unwrap().refuse();
            })
        })
        .await
        .expect("the attempt ends");
        assert!(
            matches!(
                &failed,
                Err(AttemptError::Address(ConnectingError::ConnectionError(
                    ConnectionError::ConnectionClosed(_)
                )))
            ),
            "{failed:?}"
        );

        let failed = attempt(endpoint, silent, "").await;
        assert!(
            matches!(
                &failed,
                Err(AttemptError::Final(ConnectingError::InvalidServerName(_)))
            ),
            "{failed:?}"
        );

        let mut config = ClientConfig::builder()
            .with_bind_address(loopback())
            .with_server_certificate_hashes([])
            .build();
        let mut transport_config = quinn::TransportConfig::default();
        transport_config
            .initial_rtt(Duration::from_millis(10))
            .max_idle_timeout(Some(Duration::from_millis(200).try_into().unwrap()));
        config
            .quic_config
            .transport_config(Arc::new(transport_config));
        let impatient = Endpoint::client(config).unwrap();
        let failed = tokio::time::timeout(
            HANG_GUARD,
            attempt(&impatient.endpoint, silent, "localhost"),
        )
        .await
        .expect("the attempt ends");
        assert!(
            matches!(
                &failed,
                Err(AttemptError::TimedOut(ConnectingError::ConnectionError(
                    ConnectionError::TimedOut
                )))
            ),
            "{failed:?}"
        );

        let attempting = attempt(endpoint, silent, "localhost");
        client.close(VarInt::from_u32(0), b"");
        let failed = tokio::time::timeout(HANG_GUARD, attempting)
            .await
            .expect("the attempt ends");
        assert!(
            matches!(
                &failed,
                Err(AttemptError::Final(ConnectingError::ConnectionError(
                    ConnectionError::LocallyClosed
                )))
            ),
            "{failed:?}"
        );

        let failed = attempt(endpoint, silent, "localhost").await;
        assert!(
            matches!(
                &failed,
                Err(AttemptError::Final(ConnectingError::EndpointStopping))
            ),
            "{failed:?}"
        );
    }

    #[tokio::test]
    async fn client_can_read_connect_response_headers() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(loopback)
                .with_identity(identity)
                .unwrap()
                .build(),
        )
        .unwrap();
        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback)
                .with_server_certificate_hashes([hash])
                .build(),
        )
        .unwrap();
        let url = format!("https://{}", server.local_addr().unwrap());

        for expected in [Some("example"), None] {
            let accept = async {
                let request = server.accept().await.unwrap().await.unwrap();
                match expected {
                    Some(value) => {
                        let headers = Headers::try_from_iter([("x-session-id", value)]).unwrap();
                        request.accept_with_headers(headers).await
                    }
                    None => request.accept().await,
                }
            };
            let (server_connection, client_connection) =
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(accept, client.connect(url.as_str()))
                })
                .await
                .unwrap();

            assert!(server_connection.unwrap().response_headers().is_none());
            let client_connection = client_connection.unwrap();
            let headers = client_connection.response_headers().unwrap();
            assert_eq!(headers.get(":status"), Some("200"));
            assert_eq!(headers.get("x-session-id"), expected);
        }
    }

    fn pinning_client(certificate_chain: &CertificateChain) -> Endpoint<endpoint_side::Client> {
        Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([certificate_chain.as_slice()[0].hash()])
                .build(),
        )
        .unwrap()
    }

    #[test]
    fn add_header_keeps_the_last_value_of_a_name_in_any_case() {
        let options = ConnectOptions::builder("https://localhost/")
            .add_header("X-Token", "first")
            .unwrap()
            .add_header("x-TOKEN", "second")
            .unwrap()
            .build();

        assert_eq!(
            options.additional_headers().iter().collect::<Vec<_>>(),
            [("x-token", "second")]
        );
        assert_eq!(options.additional_headers().get("X-Token"), Some("second"));
    }

    #[test]
    fn connect_options_debug_leaves_out_credentials() {
        let options = ConnectOptions::builder(
            "https://alice:s3cret@example.com:4433/s?access_token=QUERY-456#frag-789",
        )
        .add_header("Authorization", "Bearer TOKEN-123")
        .unwrap()
        .build();
        for printed in [format!("{options:?}"), format!("{options:#?}")] {
            assert!(
                printed.contains("\"https://example.com:4433/s?<redacted>\""),
                "{printed}"
            );
            assert!(printed.contains("authorization"), "{printed}");
            for secret in [
                "alice",
                "s3cret",
                "TOKEN-123",
                "access_token",
                "QUERY-456",
                "789",
            ] {
                assert!(!printed.contains(secret), "{secret} printed: {printed}");
            }
        }

        for (url, expected) in [
            ("https://example.com/s", "\"https://example.com/s\""),
            (
                "https://example.com/s?",
                "\"https://example.com/s?<redacted>\"",
            ),
            ("https://example.com/s#zz", "\"https://example.com/s\""),
            ("https://example.com/s#?zz", "\"https://example.com/s\""),
            (
                "https://example.com/s?a#zz?b",
                "\"https://example.com/s?<redacted>\"",
            ),
            (
                "https://alice@example.com/?zz",
                "\"https://example.com/?<redacted>\"",
            ),
            ("https://alice:s3cret@exa mple.com/?zz", "<unparsable URL>"),
            ("mailto:alice:s3cret@example.com?zz", "<URL without a host>"),
        ] {
            let printed = format!("{:?}", ConnectOptions::builder(url).build());
            assert!(printed.contains(expected), "{url}: {printed}");
            for secret in ["alice", "s3cret", "zz"] {
                assert!(!printed.contains(secret), "{url}: {printed}");
            }
        }
    }

    #[tokio::test]
    async fn connect_errors_leave_out_the_query() {
        let client = client_that_never_resolves();
        let long_path = "a".repeat(MAX_FIELD_SECTION_SIZE);

        for url in [
            "http://localhost/?access_token=zzsecret".to_string(),
            "https://localhost:99999/?access_token=zzsecret".to_string(),
            "https://a{b}/?access_token=zzsecret".to_string(),
            format!("https://localhost/{long_path}?access_token=zzsecret"),
        ] {
            let connected = tokio::time::timeout(Duration::from_secs(2), client.connect(&url))
                .await
                .expect("the URL is refused at once");
            let error = connected.expect_err("the URL is refused");

            for printed in [error.to_string(), format!("{error:?}")] {
                assert!(!printed.contains("zzsecret"), "{url}: {printed}");
            }
        }
    }

    #[test]
    fn add_header_refuses_an_invalid_header() {
        let builder = || ConnectOptions::builder("https://localhost/");
        let largest = "a".repeat(MAX_FIELD_SECTION_SIZE - "x-a".len() - 32);

        for (name, value, error) in [
            (":path", "/admin", InvalidHeader::PseudoHeader),
            (":Authority", "evil.example", InvalidHeader::PseudoHeader),
            ("x note", "paid", InvalidHeader::Name),
            ("", "paid", InvalidHeader::Name),
            ("x-note", "paid\r\nx-approved: yes", InvalidHeader::Value),
            ("x-note", "paid\0", InvalidHeader::Value),
            ("x-note", "paid\u{1b}[2J", InvalidHeader::Value),
            ("x-note", "paid\u{9b}2J", InvalidHeader::Value),
            ("x-note", "paid\u{85}", InvalidHeader::Value),
            ("Connection", "close", InvalidHeader::ConnectionSpecific),
            ("te", "gzip", InvalidHeader::ConnectionSpecific),
            ("host", "evil.example", InvalidHeader::Host),
            (
                "x-a",
                &format!("{largest}a"),
                InvalidHeader::SectionTooLarge,
            ),
        ] {
            assert_eq!(
                builder().add_header(name, value).err(),
                Some(error),
                "{name:?}"
            );
        }

        let full = builder().add_header("x-a", &largest).unwrap();
        assert_eq!(
            full.add_header("x-b", "").err(),
            Some(InvalidHeader::SectionTooLarge)
        );
    }

    #[test]
    fn add_header_refuses_a_host_field() {
        for (url, name, host) in [
            ("https://example.com:4433/", "Host", "example.com"),
            ("https://example.com/", "host", "example.com:443"),
            ("https://example.com/", "HOST", "other.example"),
            ("https://example.com/", "host", ""),
            ("https://example.com:4433/", "host", "example.com:4433"),
            ("https://example.com/", "Host", "EXAMPLE.com"),
            ("https://[::1]:4433/", "host", "[::1]:4433"),
            ("not a url", "host", "example.com"),
        ] {
            let refused = ConnectOptions::builder(url).add_header(name, host).err();
            assert_eq!(refused, Some(InvalidHeader::Host), "{url} {name}: {host:?}");
            assert_eq!(
                refused.unwrap().to_string(),
                "'host' field not accepted: the request's authority comes from its URL"
            );
        }
    }

    /// A client whose server name never resolves, so that a request refused only once the name
    /// is resolved is never refused.
    fn client_that_never_resolves() -> Endpoint<endpoint_side::Client> {
        Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([])
                .handshake_timeout(None)
                .dns_resolver(UnresponsiveResolver)
                .build(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn request_refused_before_the_server_name_is_resolved() {
        let client = client_that_never_resolves();

        let url = "https://localhost/";
        let request_size = SessionRequestProto::new(url)
            .unwrap()
            .headers()
            .field_section_size();
        let value = "a".repeat(MAX_FIELD_SECTION_SIZE - "x-a".len() - 32);
        let options = ConnectOptions::builder(url)
            .add_header("x-a", &value)
            .unwrap();

        let connected = tokio::time::timeout(Duration::from_secs(2), client.connect(options))
            .await
            .expect("the request is refused at once");
        assert!(
            matches!(
                connected,
                Err(ConnectingError::RequestTooLarge(HeadersTooLarge::SectionLimit {
                    size,
                    limit: MAX_FIELD_SECTION_SIZE,
                })) if size == MAX_FIELD_SECTION_SIZE + request_size
            ),
            "{connected:?}"
        );

        // A host that the URL Standard allows but RFC 3986 does not.
        let connected =
            tokio::time::timeout(Duration::from_secs(2), client.connect("https://a{b}/"))
                .await
                .expect("the URL is refused at once");
        assert!(
            matches!(connected, Err(ConnectingError::InvalidUrl(_))),
            "{connected:?}"
        );
    }

    /// Asserts that the client's attempt to connect ended with the connection closed by the
    /// server with `H3_INTERNAL_ERROR`, before any response.
    fn assert_closed_with_internal_error(connected: Result<Connection, ConnectingError>) {
        assert!(
            matches!(
                &connected,
                Err(ConnectingError::ConnectionError(ConnectionError::ApplicationClosed(close)))
                    if close.code() == VarInt::from_u32(0x0102)
            ),
            "{connected:?}"
        );
    }

    #[tokio::test]
    async fn response_larger_than_this_crate_sends_closes_the_connection() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let status_size = SessionResponseProto::ok().headers().field_section_size();
        // As large as headers can be, which leaves no room for `:status`.
        let largest = "a".repeat(MAX_FIELD_SECTION_SIZE - "x-a".len() - 32);
        let headers = Headers::try_from_iter([("x-a", largest)]).unwrap();

        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                async {
                    let request = server.accept().await.unwrap().await.unwrap();
                    request.accept_with_headers(headers).await
                },
                client.connect(url.as_str())
            )
        })
        .await
        .expect("the session request ends");

        assert_eq!(
            accepted.err(),
            Some(AcceptError::ResponseTooLarge(
                HeadersTooLarge::SectionLimit {
                    size: MAX_FIELD_SECTION_SIZE + status_size,
                    limit: MAX_FIELD_SECTION_SIZE,
                }
            ))
        );
        assert_closed_with_internal_error(connected);
    }

    #[tokio::test]
    async fn response_with_the_request_headers_is_refused_for_its_pseudo_header_fields() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let options = ConnectOptions::builder(&url)
            .add_header("x-trace", "abc")
            .unwrap();

        let (accepted, connected) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(
                async {
                    let request = server.accept().await.unwrap().await.unwrap();
                    let echoed = request.headers().clone();
                    request.accept_with_headers(echoed).await
                },
                client.connect(options)
            )
        })
        .await
        .expect("the session request ends");

        assert_eq!(
            accepted.err(),
            Some(AcceptError::InvalidHeader(InvalidHeader::PseudoHeader))
        );
        assert_closed_with_internal_error(connected);
    }

    /// RFC 9114 §4.2 allows `te: trailers` in a request, and `te` in no response.
    #[tokio::test]
    async fn te_field_is_sent_in_a_request_but_not_in_a_response() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let options = ConnectOptions::builder(&url)
            .add_header("te", "trailers")
            .unwrap();

        let ((received, accepted), connected) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(
                async {
                    let request = server.accept().await.unwrap().await.unwrap();
                    let received = request.headers().get("te").map(str::to_string);
                    let headers = Headers::try_from_iter([("te", "trailers")]).unwrap();
                    (received, request.accept_with_headers(headers).await)
                },
                client.connect(options)
            )
        })
        .await
        .expect("the session request ends");

        assert_eq!(received.as_deref(), Some("trailers"));
        assert_eq!(
            accepted.err(),
            Some(AcceptError::InvalidHeader(
                InvalidHeader::ConnectionSpecific
            ))
        );
        assert_closed_with_internal_error(connected);
    }

    /// A response with a `te` field is malformed, as one with another connection-specific
    /// field is (RFC 9114 §4.2).
    #[tokio::test]
    async fn client_refuses_a_response_with_a_te_field() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());

        for field in [("te", "trailers"), ("connection", "close")] {
            let (connected, (connection, _control, _response)) =
                tokio::time::timeout(HANG_GUARD, async {
                    tokio::join!(client.connect(url.as_str()), async {
                        let (connection, control, mut response, request) =
                            accept_request_stream(&server).await;
                        let answer = headers_frame(&[(":status", "200"), field]);
                        response.write_all(&answer).await.unwrap();
                        (connection, control, (response, request))
                    })
                })
                .await
                .expect("the session request ends");

            assert!(
                matches!(
                    &connected,
                    Err(ConnectingError::ConnectionError(error))
                        if *error == ConnectionError::local_h3_error(ErrorCode::Message)
                ),
                "{field:?}: {connected:?}"
            );
            assert_closed_with(&connection, ErrorCode::Message).await;
        }
    }

    #[test]
    fn request_header_the_request_refuses_is_not_reported_as_too_large() {
        let url = Url::parse("https://example.com/").unwrap();
        // `Headers` knows no authority, so it takes a `host` that the request refuses.
        let headers = Headers::try_from_iter([("host", "other.example")]).unwrap();

        assert!(
            matches!(
                session_request(&url, &headers),
                Err(ConnectingError::InvalidHeader(InvalidHeader::HostMismatch))
            ),
            "{:?}",
            session_request(&url, &headers).map(|_| ())
        );
    }

    /// `~` repeated to make a field `x-a` that brings a message whose other fields are `base`
    /// bytes to `extra` bytes over [`MAX_FIELD_SECTION_SIZE`]. QPACK sends `~` as it is, so the
    /// HEADERS frame is nearly as large as the field section.
    fn padding_over_limit(base: usize, extra: usize) -> String {
        "~".repeat(MAX_FIELD_SECTION_SIZE + extra - base - "x-a".len() - 32)
    }

    #[tokio::test]
    async fn largest_request_and_response_pass_between_two_peers() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let request_base = SessionRequestProto::new(&url)
            .unwrap()
            .headers()
            .field_section_size();
        let response_base = SessionResponseProto::ok().headers().field_section_size();
        let request_options = |extra| {
            ConnectOptions::builder(&url)
                .add_header("x-a", padding_over_limit(request_base, extra))
                .unwrap()
        };

        // One byte more is refused before anything is sent.
        let connected =
            tokio::time::timeout(Duration::from_secs(2), client.connect(request_options(1)))
                .await
                .expect("the request is refused at once");
        assert!(
            matches!(
                connected,
                Err(ConnectingError::RequestTooLarge(HeadersTooLarge::SectionLimit {
                    size,
                    limit: MAX_FIELD_SECTION_SIZE,
                })) if size == MAX_FIELD_SECTION_SIZE + 1
            ),
            "{connected:?}"
        );

        for extra in [0, 1] {
            let response =
                Headers::try_from_iter([("x-a", padding_over_limit(response_base, extra))])
                    .unwrap();

            let ((request, accepted), connected) =
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(
                        async {
                            let request = server.accept().await.unwrap().await.unwrap();
                            let headers = request.headers().clone();
                            (headers, request.accept_with_headers(response).await)
                        },
                        client.connect(request_options(0))
                    )
                })
                .await
                .expect("the session request ends");

            assert_eq!(request.field_section_size(), MAX_FIELD_SECTION_SIZE);
            assert!(request.generate_frame().payload().len() > UNADVERTISED_FRAME_LIMIT);

            if extra == 0 {
                accepted.unwrap();
                let connection = connected.unwrap();
                let response = connection.response_headers().unwrap();
                assert_eq!(response.field_section_size(), MAX_FIELD_SECTION_SIZE);
                assert!(response.generate_frame().payload().len() > UNADVERTISED_FRAME_LIMIT);
            } else {
                assert_eq!(
                    accepted.err(),
                    Some(AcceptError::ResponseTooLarge(
                        HeadersTooLarge::SectionLimit {
                            size: MAX_FIELD_SECTION_SIZE + 1,
                            limit: MAX_FIELD_SECTION_SIZE,
                        }
                    ))
                );
                assert_closed_with_internal_error(connected);
            }
        }
    }

    /// `~` repeated to make a field `x-a` that brings the HEADERS frame of `headers` to a payload
    /// of `payload_len` bytes.
    fn padding_to_frame(headers: &Headers, payload_len: usize) -> String {
        let base = headers.generate_frame().payload().len();

        (payload_len.saturating_sub(base + 8)..payload_len)
            .map(|len| "~".repeat(len))
            .find(|value| {
                let mut padded = headers.clone();
                padded.insert("x-a", value).unwrap();
                padded.generate_frame().payload().len() == payload_len
            })
            .expect("a value of some length makes the frame that large")
    }

    /// Reads a HEADERS frame from `stream`, returning the length of its payload.
    async fn read_headers_frame_len(stream: &mut quinn::RecvStream) -> usize {
        let mut received = Vec::new();

        loop {
            if let Some(frame) = Frame::read(&mut BufferReader::new(&received)).unwrap() {
                assert!(matches!(frame.kind(), FrameKind::Headers));
                return frame.payload().len();
            }

            let chunk = stream.read_chunk(usize::MAX, true).await.unwrap().unwrap();
            received.extend_from_slice(&chunk.bytes);
        }
    }

    #[tokio::test]
    async fn server_that_advertises_no_limit_gets_no_request_frame_over_4096_bytes() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let request = SessionRequestProto::new(&url).unwrap();

        for (payload_len, sent) in [
            (UNADVERTISED_FRAME_LIMIT, true),
            (UNADVERTISED_FRAME_LIMIT + 1, false),
        ] {
            let options = ConnectOptions::builder(&url)
                .add_header("x-a", padding_to_frame(request.headers(), payload_len))
                .unwrap();

            let (connected, (connection, _control, received)) =
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(client.connect(options), async {
                        let connection = server.accept().await.unwrap().await.unwrap();
                        // SETTINGS without SETTINGS_MAX_FIELD_SECTION_SIZE.
                        let control =
                            open_control_stream(&connection, webtransport_settings().build()).await;
                        let received = match connection.accept_bi().await {
                            Ok((mut response, mut request)) => {
                                let received = read_headers_frame_len(&mut request).await;
                                let ok = headers_frame(&[(":status", "200")]);
                                response.write_all(&ok).await.unwrap();
                                Some((received, (response, request)))
                            }
                            Err(_) => None,
                        };
                        (connection, control, received)
                    })
                })
                .await
                .expect("the session request ends");

            if sent {
                connected.unwrap();
                assert_eq!(received.map(|(len, _)| len), Some(payload_len));
            } else {
                assert!(
                    matches!(
                        connected,
                        Err(ConnectingError::RequestTooLarge(HeadersTooLarge::FrameLimit {
                            size,
                            limit: UNADVERTISED_FRAME_LIMIT,
                        })) if size == payload_len
                    ),
                    "{connected:?}"
                );
                assert!(received.is_none(), "the client opened a request stream");
                assert_closed_with(&connection, ErrorCode::NoError).await;
            }
        }
    }

    #[tokio::test]
    async fn client_that_advertises_no_limit_gets_no_response_frame_over_4096_bytes() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let response = SessionResponseProto::ok();

        for (payload_len, sent) in [
            (UNADVERTISED_FRAME_LIMIT, true),
            (UNADVERTISED_FRAME_LIMIT + 1, false),
        ] {
            let headers = Headers::try_from_iter([(
                "x-a",
                padding_to_frame(response.headers(), payload_len),
            )])
            .unwrap();
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            // SETTINGS without SETTINGS_MAX_FIELD_SECTION_SIZE.
            let _control = open_client_control_stream(&handshake.connection).await;
            let (_request, mut response_stream) =
                send_session_request(&handshake.connection, "https://localhost/").await;
            let request = handshake.server_result().await.0.unwrap();

            let (accepted, received) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(request.accept_with_headers(headers), async {
                    if sent {
                        Some(read_headers_frame_len(&mut response_stream).await)
                    } else {
                        None
                    }
                })
            })
            .await
            .expect("accept ends");

            if sent {
                accepted.unwrap();
                assert_eq!(received, Some(payload_len));
            } else {
                assert_eq!(
                    accepted.err(),
                    Some(AcceptError::ResponseTooLarge(HeadersTooLarge::FrameLimit {
                        size: payload_len,
                        limit: UNADVERTISED_FRAME_LIMIT,
                    }))
                );
                let reason =
                    tokio::time::timeout(Duration::from_secs(1), handshake.connection.closed())
                        .await
                        .expect("the server closes the connection");
                assert_eq!(
                    reason,
                    quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                        error_code: H3_INTERNAL_ERROR,
                        reason: Default::default(),
                    })
                );
            }
        }
    }

    fn frame_of_len(kind_id: u32, payload_len: usize) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.put_varint(VarInt::from_u32(kind_id)).unwrap();
        frame
            .put_varint(VarInt::try_from(payload_len as u64).unwrap())
            .unwrap();
        frame.resize(frame.len() + payload_len, 0);
        frame
    }

    #[tokio::test]
    async fn frame_over_its_limit_closes_the_connection_with_excessive_load() {
        const HEADERS: u32 = 0x01;
        const SETTINGS: u32 = 0x04;

        // A request one byte over the limit of a HEADERS frame, then SETTINGS one byte over
        // theirs.
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        for settings_over_limit in [false, true] {
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            // Kept open: the end of a control stream would close the connection too.
            let _streams = if settings_over_limit {
                let mut control = Vec::new();
                StreamHeader::new_control().write(&mut control).unwrap();
                control.extend(frame_of_len(SETTINGS, Frame::MAX_PARSE_PAYLOAD_ALLOWED + 1));
                let mut stream = handshake.connection.open_uni().await.unwrap();
                let _ = stream.write_all(&control).await;
                (stream, None)
            } else {
                let control = open_client_control_stream(&handshake.connection).await;
                let (mut request, response) = handshake.connection.open_bi().await.unwrap();
                let _ = request
                    .write_all(&frame_of_len(HEADERS, MAX_FIELD_SECTION_SIZE + 1))
                    .await;
                (control, Some((request, response)))
            };

            assert_closed_with(&handshake.connection, ErrorCode::ExcessiveLoad).await;
            let (result, _) = handshake.server_result().await;
            assert_eq!(
                result.err(),
                Some(ConnectionError::local_h3_error(ErrorCode::ExcessiveLoad))
            );
        }

        // A response one byte over the limit of a HEADERS frame.
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let (connected, (connection, _control, _response)) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(url), async {
                    let (connection, control, mut response, request) =
                        accept_request_stream(&server).await;
                    let answer = frame_of_len(HEADERS, MAX_FIELD_SECTION_SIZE + 1);
                    let _ = response.write_all(&answer).await;
                    (connection, control, (response, request))
                })
            })
            .await
            .expect("the session request ends");

        assert!(
            matches!(
                &connected,
                Err(ConnectingError::ConnectionError(error))
                    if *error == ConnectionError::local_h3_error(ErrorCode::ExcessiveLoad)
            ),
            "{connected:?}"
        );
        assert_closed_with(&connection, ErrorCode::ExcessiveLoad).await;
    }

    /// Opens a control stream on `connection` and sends `settings` on it.
    async fn open_control_stream(
        connection: &quinn::Connection,
        settings: Settings,
    ) -> quinn::SendStream {
        let mut buffer = Vec::new();
        StreamHeader::new_control().write(&mut buffer).unwrap();
        settings.generate_frame().write(&mut buffer).unwrap();

        let mut control = connection.open_uni().await.unwrap();
        control.write_all(&buffer).await.unwrap();
        control
    }

    /// Reads the SETTINGS the peer of `connection` sends on its control stream, the first
    /// unidirectional stream it opens.
    async fn read_peer_settings(connection: &quinn::Connection) -> Settings {
        let mut control = connection.accept_uni().await.unwrap();
        let mut received = Vec::new();

        loop {
            let mut reader = BufferReader::new(&received);
            if let Some(header) = StreamHeader::read(&mut reader).unwrap() {
                assert!(matches!(header.kind(), StreamKind::Control));
                if let Some(frame) = Frame::read(&mut reader).unwrap() {
                    return Settings::with_frame(&frame).unwrap();
                }
            }

            let chunk = control.read_chunk(usize::MAX, true).await.unwrap().unwrap();
            received.extend_from_slice(&chunk.bytes);
        }
    }

    #[tokio::test]
    async fn both_ends_advertise_the_largest_field_section_they_accept() {
        let advertised = Some(VarInt::from_u32(MAX_FIELD_SECTION_SIZE as u32));

        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
        let server_settings = tokio::time::timeout(
            Duration::from_secs(2),
            read_peer_settings(&handshake.connection),
        )
        .await
        .expect("the server sends its SETTINGS");
        assert_eq!(server_settings.max_field_section_size(), advertised);

        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let connecting = client.connect(url);
        let client_settings = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = connecting => panic!("the client gets no SETTINGS"),
                settings = async {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    read_peer_settings(&connection).await
                } => settings,
            }
        })
        .await
        .expect("the client sends its SETTINGS");
        assert_eq!(client_settings.max_field_section_size(), advertised);
    }

    /// The SETTINGS of a server that lets a client open a WebTransport session.
    fn webtransport_settings() -> SettingsBuilder {
        Settings::builder()
            .enable_webtransport()
            .enable_connect_protocol()
            .enable_h3_datagrams()
            .webtransport_max_sessions(VarInt::from_u32(1))
    }

    /// SETTINGS that let a client open a WebTransport session, with the given
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`.
    fn settings_with_limit(max_field_section_size: u32) -> Settings {
        webtransport_settings()
            .max_field_section_size(VarInt::from_u32(max_field_section_size))
            .build()
    }

    /// A HEADERS frame of `field_lines`, encoded as they are.
    fn headers_frame(field_lines: &[(&str, &str)]) -> Vec<u8> {
        let payload = Encoder::encode(field_lines.iter().copied()).into_vec();
        let mut buffer = Vec::new();
        Frame::new_headers(payload.into())
            .write(&mut buffer)
            .unwrap();
        buffer
    }

    /// A plain QUIC server's side of a session request: it sends SETTINGS that let the client
    /// open a session, then takes the request stream. Returns the connection, the control
    /// stream, the stream to respond on and the request stream. The control and request
    /// streams have to be kept open: the end of a control stream is a connection error, and
    /// dropping the request stream stops it with code 0, which refuses the request.
    async fn accept_request_stream(
        server: &quinn::Endpoint,
    ) -> (
        quinn::Connection,
        quinn::SendStream,
        quinn::SendStream,
        quinn::RecvStream,
    ) {
        let connection = server.accept().await.unwrap().await.unwrap();
        let control = open_control_stream(&connection, webtransport_settings().build()).await;
        let (response, request) = connection.accept_bi().await.unwrap();
        (connection, control, response, request)
    }

    /// A request as releases of this crate from before it checked headers sent it: the names
    /// as the application wrote them.
    const MIXED_CASE_REQUEST: [(&str, &str); 8] = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":protocol", "webtransport"),
        (":authority", "localhost"),
        (":path", "/"),
        ("Authorization", "Bearer abc"),
        ("X-Request-Id", "1"),
        ("x-request-id", "2"),
    ];

    #[tokio::test]
    async fn server_accepts_upper_case_names_only_when_configured() {
        for accept_upper_case in [false, true] {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let certificate_chain = identity.certificate_chain().clone();
            let server = Endpoint::server(
                ServerConfig::builder()
                    .with_bind_address(loopback())
                    .with_identity(identity)
                    .unwrap()
                    .handshake_timeout(None)
                    .accept_upper_case_header_names(accept_upper_case)
                    .build(),
            )
            .unwrap();
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            let _control = open_client_control_stream(&handshake.connection).await;
            let (mut request, _response) = handshake.connection.open_bi().await.unwrap();
            request
                .write_all(&headers_frame(&MIXED_CASE_REQUEST))
                .await
                .unwrap();

            if accept_upper_case {
                let request = handshake.server_result().await.0.unwrap();
                assert_eq!(request.headers().get("authorization"), Some("Bearer abc"));
                assert_eq!(request.headers().get("X-Request-Id"), Some("1, 2"));
            } else {
                let stopped = tokio::time::timeout(Duration::from_secs(2), request.stopped())
                    .await
                    .expect("the request is refused");
                assert_eq!(stopped, Ok(Some(varint_w2q(ErrorCode::Message.to_code()))));
                handshake.server_side.abort();
            }
        }
    }

    #[tokio::test]
    async fn client_accepts_upper_case_names_only_when_configured() {
        let (server, certificate_chain) = plain_quic_server();
        let url = format!("https://{}/", server.local_addr().unwrap());

        for accept_upper_case in [false, true] {
            let client = Endpoint::client(
                ClientConfig::builder()
                    .with_bind_address(loopback())
                    .with_server_certificate_hashes([certificate_chain.as_slice()[0].hash()])
                    .accept_upper_case_header_names(accept_upper_case)
                    .build(),
            )
            .unwrap();

            let (connected, (connection, _control, _response)) =
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(client.connect(url.as_str()), async {
                        let (connection, control, mut response, request) =
                            accept_request_stream(&server).await;
                        let answer = headers_frame(&[
                            (":status", "200"),
                            ("X-Session-Id", "1"),
                            ("Content-Type", "text/plain"),
                        ]);
                        response.write_all(&answer).await.unwrap();
                        (connection, control, (response, request))
                    })
                })
                .await
                .expect("the session request ends");

            if accept_upper_case {
                let connection = connected.unwrap();
                let headers = connection.response_headers().unwrap();
                assert_eq!(headers.get("x-session-id"), Some("1"));
                assert_eq!(headers.get("Content-Type"), Some("text/plain"));
            } else {
                assert!(
                    matches!(
                        &connected,
                        Err(ConnectingError::ConnectionError(error))
                            if *error == ConnectionError::local_h3_error(ErrorCode::Message)
                    ),
                    "{connected:?}"
                );
                assert_closed_with(&connection, ErrorCode::Message).await;
            }
        }
    }

    #[tokio::test]
    async fn client_skips_interim_responses() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());

        let (connected, _server_side) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(client.connect(url), async {
                let (connection, control, mut response, request) =
                    accept_request_stream(&server).await;
                let responses = [
                    headers_frame(&[(":status", "100")]),
                    headers_frame(&[(":status", "103"), ("link", "</style.css>")]),
                    headers_frame(&[(":status", "200"), ("x-final", "1")]),
                ]
                .concat();
                response.write_all(&responses).await.unwrap();
                (connection, control, (response, request))
            })
        })
        .await
        .expect("the session request ends");

        let connection = connected.unwrap();
        let headers = connection.response_headers().unwrap();
        assert_eq!(headers.get(":status"), Some("200"));
        assert_eq!(headers.get("x-final"), Some("1"));
        assert_eq!(headers.get("link"), None);
    }

    #[tokio::test]
    async fn status_101_closes_the_connection() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());

        let (connected, (connection, _control, _response)) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(url), async {
                    let (connection, control, mut response, request) =
                        accept_request_stream(&server).await;
                    let switching = headers_frame(&[(":status", "101")]);
                    response.write_all(&switching).await.unwrap();
                    (connection, control, (response, request))
                })
            })
            .await
            .expect("the session request ends");

        assert!(
            matches!(
                &connected,
                Err(ConnectingError::ConnectionError(error))
                    if *error == ConnectionError::local_h3_error(ErrorCode::Message)
            ),
            "{connected:?}"
        );
        assert_closed_with(&connection, ErrorCode::Message).await;
    }

    /// The deadline starts once the client is reading interim responses: one started before
    /// could pass, if the machine stalls, before the client has read any.
    #[tokio::test]
    async fn endless_interim_responses_end_at_the_handshake_timeout() {
        const STREAM_WINDOW: u32 = 1024;

        let (server, certificate_chain) = plain_quic_server();
        // The server can send no more than this on the response stream until the client has
        // read from it.
        let mut transport_config = keep_alive();
        transport_config.stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW));
        let quic_client = plain_quic_client(&certificate_chain, transport_config);
        let connecting = quic_client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let server_connection = server.accept().await.unwrap().await.unwrap();
        let quic_connection = connecting.await.unwrap();
        let _control =
            open_control_stream(&server_connection, webtransport_settings().build()).await;

        let interim = headers_frame(&[(":status", "103"), ("link", "</style.css>")]).repeat(256);
        assert!(interim.len() > 2 * STREAM_WINDOW as usize);

        let progress = HandshakeProgress::default();
        let mut requesting = pin!(request_session(
            quic_connection,
            SessionRequestProto::new("https://localhost/").unwrap(),
            ReceiveOptions::default(),
            &progress,
        ));
        let (mut response, _request) = tokio::time::timeout(HANG_GUARD, async {
            tokio::select! {
                requested = requesting.as_mut() => panic!("connect ended: {requested:?}"),
                streams = async {
                    let (mut response, request) = server_connection.accept_bi().await.unwrap();
                    response.write_all(&interim).await.unwrap();
                    (response, request)
                } => streams,
            }
        })
        .await
        .expect("the client reads interim responses");

        let started = Instant::now();
        let (result, ()) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(progress.within(Some(DEADLINE), requesting), async {
                while response.write_all(&interim).await.is_ok() {}
            })
        })
        .await
        .expect("connect ends at the handshake timeout");

        assert!(result.is_err(), "{:?}", result.ok());
        assert!(started.elapsed() >= DEADLINE);
        assert_closed_with(&server_connection, ErrorCode::NoError).await;
    }

    #[tokio::test]
    async fn accept_reports_the_protocol_error_that_closed_the_connection() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let mut handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
        let mut control = open_client_control_stream(&handshake.connection).await;
        let _request = send_session_request(&handshake.connection, "https://localhost/").await;
        let request = handshake.server_result().await.0.unwrap();

        // Ending its control stream is a connection error (RFC 9114 §6.2.1).
        control.finish().unwrap();
        assert_closed_with(&handshake.connection, ErrorCode::ClosedCriticalStream).await;

        let accepted = tokio::time::timeout(Duration::from_secs(2), request.accept())
            .await
            .expect("accept ends");
        assert_eq!(
            accepted.err(),
            Some(AcceptError::ConnectionError(
                ConnectionError::local_h3_error(ErrorCode::ClosedCriticalStream)
            ))
        );
    }

    #[tokio::test]
    async fn connect_reports_the_protocol_error_that_closed_the_connection() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());

        let (connected, _server_side) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(client.connect(url), async {
                let (connection, mut control, response, request) =
                    accept_request_stream(&server).await;
                control.finish().unwrap();
                (connection, (response, request))
            })
        })
        .await
        .expect("the session request ends");

        assert!(
            matches!(
                &connected,
                Err(ConnectingError::ConnectionError(error))
                    if *error == ConnectionError::local_h3_error(ErrorCode::ClosedCriticalStream)
            ),
            "{connected:?}"
        );
    }

    #[tokio::test]
    async fn refused_request_is_rejected_with_the_code_it_was_refused_with() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let rejected = ErrorCode::RequestRejected.to_code();
        let malformed = ErrorCode::Message.to_code();

        // The code the server stops the request with, and the one it resets the response with,
        // or else finishes it with no answer: as this crate's server refuses a request, a
        // response reset alone, as releases before it refused one, and no answer at all.
        for (stop, reset, expected) in [
            (
                Some(rejected),
                Some(rejected),
                SessionRejection::Refused(rejected),
            ),
            (None, Some(malformed), SessionRejection::Refused(malformed)),
            (Some(rejected), None, SessionRejection::Refused(rejected)),
            (None, None, SessionRejection::Unanswered),
        ] {
            let (connected, _server_side) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(url.as_str()), async {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    let control =
                        open_control_stream(&connection, webtransport_settings().build()).await;
                    let (mut response, mut request) = connection.accept_bi().await.unwrap();
                    if let Some(code) = stop {
                        request.stop(varint_w2q(code)).unwrap();
                    }
                    match reset {
                        Some(code) => response.reset(varint_w2q(code)).unwrap(),
                        None => response.finish().unwrap(),
                    }
                    (connection, control, response, request)
                })
            })
            .await
            .expect("the session request ends");

            assert!(
                matches!(
                    &connected,
                    Err(ConnectingError::SessionRejected(rejection)) if *rejection == expected
                ),
                "{stop:?} {reset:?}: {connected:?}"
            );
        }
    }

    /// How a plain QUIC server rejects a session request in
    /// [`rejected_client_closes_the_connection_with_no_error`].
    #[derive(Debug, Clone, Copy)]
    enum ServerRejection {
        Forbidden,
        StopRequest,
        ResetResponse,
        FinishResponse,
    }

    #[tokio::test]
    async fn rejected_client_closes_the_connection_with_no_error() {
        let (server, certificate_chain) = plain_quic_server();
        // No handshake deadline, whose expiry would close the connection on its own.
        let client = client_with_handshake_timeout(&certificate_chain, None);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let rejected = ErrorCode::RequestRejected.to_code();

        for (rejection, expected) in [
            (
                ServerRejection::Forbidden,
                SessionRejection::Status(wtransport_proto::ids::StatusCode::FORBIDDEN),
            ),
            (
                ServerRejection::StopRequest,
                SessionRejection::Refused(rejected),
            ),
            (
                ServerRejection::ResetResponse,
                SessionRejection::Refused(rejected),
            ),
            (
                ServerRejection::FinishResponse,
                SessionRejection::Unanswered,
            ),
        ] {
            let (connected, (connection, _control, _response, _request)) =
                tokio::time::timeout(HANG_GUARD, async {
                    tokio::join!(client.connect(url.as_str()), async {
                        let (connection, control, mut response, mut request) =
                            accept_request_stream(&server).await;
                        read_headers_frame_len(&mut request).await;
                        match rejection {
                            ServerRejection::Forbidden => response
                                .write_all(&headers_frame(&[(":status", "403")]))
                                .await
                                .unwrap(),
                            ServerRejection::StopRequest => {
                                request.stop(varint_w2q(rejected)).unwrap()
                            }
                            ServerRejection::ResetResponse => {
                                response.reset(varint_w2q(rejected)).unwrap()
                            }
                            ServerRejection::FinishResponse => response.finish().unwrap(),
                        }
                        (connection, control, response, request)
                    })
                })
                .await
                .expect("the session request ends");

            assert!(
                matches!(
                    &connected,
                    Err(ConnectingError::SessionRejected(got)) if *got == expected
                ),
                "{rejection:?}: {connected:?}"
            );
            assert_closed_with(&connection, ErrorCode::NoError).await;
        }
    }

    /// A client that trusts the server whose certificate chain is `certificate_chain`, with
    /// `handshake_timeout`.
    fn client_with_handshake_timeout(
        certificate_chain: &CertificateChain,
        handshake_timeout: Option<Duration>,
    ) -> Endpoint<endpoint_side::Client> {
        Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([certificate_chain.as_slice()[0].hash()])
                .handshake_timeout(handshake_timeout)
                .build(),
        )
        .unwrap()
    }

    /// Has the plain QUIC `server` read the whole of a client's request, stop the request stream
    /// with `stop`, then send `answer`, if any, on a response stream it keeps open. Returns
    /// what `connect` gave.
    async fn connect_to_a_server_that_stops_the_request(
        server: &quinn::Endpoint,
        client: &Endpoint<endpoint_side::Client>,
        stop: VarInt,
        answer: Option<&[(&str, &str)]>,
    ) -> Result<Connection, ConnectingError> {
        let url = format!("https://{}/", server.local_addr().unwrap());

        let (connected, _server_side) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(client.connect(url), async {
                let connection = server.accept().await.unwrap().await.unwrap();
                let control =
                    open_control_stream(&connection, webtransport_settings().build()).await;
                let (mut response, mut request) = connection.accept_bi().await.unwrap();
                // The request arrived whole, so the client has written all of it.
                read_headers_frame_len(&mut request).await;
                request.stop(varint_w2q(stop)).unwrap();
                if let Some(answer) = answer {
                    response.write_all(&headers_frame(answer)).await.unwrap();
                }
                (connection, control, response)
            })
        })
        .await
        .expect("connect ends");

        connected
    }

    #[tokio::test]
    async fn request_stopped_without_a_reset_is_refused_at_once() {
        let rejected = ErrorCode::RequestRejected.to_code();
        // No handshake deadline: if the stop went unseen, connect would not end.
        let (server, certificate_chain) = plain_quic_server();
        let client = client_with_handshake_timeout(&certificate_chain, None);

        let connected =
            connect_to_a_server_that_stops_the_request(&server, &client, rejected, None).await;

        assert!(
            matches!(
                &connected,
                Err(ConnectingError::SessionRejected(SessionRejection::Refused(code)))
                    if *code == rejected
            ),
            "{connected:?}"
        );
    }

    /// The deadline of the unanswered request starts once the client's QUIC stack has the
    /// stop: one started before could pass, if the machine stalls, before the client has seen
    /// the stop, and so check nothing.
    #[tokio::test]
    async fn request_stopped_with_no_error_is_still_waited_for() {
        let no_error = ErrorCode::NoError.to_code();
        let (server, certificate_chain) = plain_quic_server();
        let client = client_with_handshake_timeout(&certificate_chain, None);
        let ok: &[(&str, &str)] = &[(":status", "200")];

        let answered =
            connect_to_a_server_that_stops_the_request(&server, &client, no_error, Some(ok)).await;
        assert!(answered.is_ok(), "{answered:?}");

        let quic_client = plain_quic_client(&certificate_chain, keep_alive());
        let connecting = quic_client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let server_connection = server.accept().await.unwrap().await.unwrap();
        let quic_connection = connecting.await.unwrap();
        let _control =
            open_control_stream(&server_connection, webtransport_settings().build()).await;

        let progress = HandshakeProgress::default();
        let mut requesting = pin!(request_session(
            quic_connection.clone(),
            SessionRequestProto::new("https://localhost/").unwrap(),
            ReceiveOptions::default(),
            &progress,
        ));
        let stopping = async {
            let (response, mut request) = server_connection.accept_bi().await.unwrap();
            // The request arrived whole, so the client has written all of it.
            read_headers_frame_len(&mut request).await;
            request.stop(varint_w2q(no_error)).unwrap();
            while quic_connection.stats().frame_rx.stop_sending == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            (response, request)
        };
        let _streams = tokio::time::timeout(HANG_GUARD, async {
            tokio::select! {
                requested = requesting.as_mut() => panic!("connect ended: {requested:?}"),
                streams = stopping => streams,
            }
        })
        .await
        .expect("the stop reaches the client");

        let started = Instant::now();
        let unanswered =
            tokio::time::timeout(HANG_GUARD, progress.within(Some(DEADLINE), requesting))
                .await
                .expect("connect ends");

        assert!(unanswered.is_err(), "{:?}", unanswered.ok());
        assert!(started.elapsed() >= DEADLINE);
    }

    // On several threads, so that a call waiting for the close can run while the driver
    // closes the connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_closing_the_session_is_reported_to_the_client() {
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());

        let (connected, (_connection, _control, (mut response, _request))) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(url), async {
                    let (connection, control, mut response, request) =
                        accept_request_stream(&server).await;
                    let ok = headers_frame(&[(":status", "200")]);
                    response.write_all(&ok).await.unwrap();
                    (connection, control, (response, request))
                })
            })
            .await
            .expect("the session is established");
        let connection = connected.unwrap();
        let waiting = tokio::spawn({
            let connection = connection.clone();
            async move { connection.closed().await }
        });

        response
            .write_all(&close_session_frame(42, "ledger locked"))
            .await
            .unwrap();
        response.finish().unwrap();

        let expected = ConnectionError::ApplicationClosed(ApplicationClose::new(
            VarInt::from_u32(42),
            b"ledger locked".as_slice().into(),
        ));
        let waited = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("closed() ends")
            .unwrap();
        assert_eq!(waited, expected);
        let (opened_uni, opened_bi) = tokio::time::timeout(Duration::from_secs(2), async {
            (connection.open_uni().await, connection.open_bi().await)
        })
        .await
        .expect("opening ends");
        assert_eq!(opened_uni.err(), Some(expected.clone()));
        assert_eq!(opened_bi.err(), Some(expected));
    }

    #[tokio::test]
    async fn request_larger_than_the_server_accepts_is_not_sent() {
        const LIMIT: u32 = 300;
        let (server, certificate_chain) = plain_quic_server();
        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let options = ConnectOptions::builder(&url)
            .add_header("x-a", "a".repeat(LIMIT as usize))
            .unwrap();
        let request_size = SessionRequestProto::new(&url)
            .unwrap()
            .headers()
            .field_section_size()
            + "x-a".len()
            + LIMIT as usize
            + 32;

        let (connected, (connection, request_stream)) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(options), async {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    let _control =
                        open_control_stream(&connection, settings_with_limit(LIMIT)).await;
                    let request_stream = connection.accept_bi().await;
                    (connection, request_stream)
                })
            })
            .await
            .expect("the session request ends");

        assert!(
            matches!(
                connected,
                Err(ConnectingError::RequestTooLarge(HeadersTooLarge::PeerLimit {
                    size,
                    limit,
                })) if size == request_size && limit == u64::from(LIMIT)
            ),
            "{connected:?}"
        );
        assert!(
            request_stream.is_err(),
            "the client opened a request stream"
        );
        assert_closed_with(&connection, ErrorCode::NoError).await;
    }

    #[tokio::test]
    async fn response_larger_than_the_client_accepts_closes_the_connection() {
        const LIMIT: u32 = 100;
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let status_size = SessionResponseProto::ok().headers().field_section_size();

        // `:status` alone fits; with `x-a` it does not. Then a limit too small for `:status`.
        let padding = "a".repeat(LIMIT as usize - status_size);
        for (limit, headers) in [
            (LIMIT, Headers::try_from_iter([("x-a", padding)]).unwrap()),
            (status_size as u32 - 1, Headers::new()),
        ] {
            let size = status_size + headers.field_section_size();
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            let _control =
                open_control_stream(&handshake.connection, settings_with_limit(limit)).await;
            let (_request, mut response) =
                send_session_request(&handshake.connection, "https://localhost/").await;
            let request = handshake.server_result().await.0.unwrap();

            let accepted = tokio::time::timeout(Duration::from_secs(2), async {
                if headers.is_empty() {
                    request.accept().await
                } else {
                    request.accept_with_headers(headers).await
                }
            })
            .await
            .expect("accept ends");

            assert_eq!(
                accepted.err(),
                Some(AcceptError::ResponseTooLarge(HeadersTooLarge::PeerLimit {
                    size,
                    limit: u64::from(limit),
                }))
            );
            let read = tokio::time::timeout(Duration::from_secs(2), response.read_to_end(1024))
                .await
                .expect("the response stream ends");
            assert!(read.is_err(), "{read:?}");
            assert_eq!(
                handshake.connection.close_reason(),
                Some(quinn::ConnectionError::ApplicationClosed(
                    quinn::ApplicationClose {
                        error_code: H3_INTERNAL_ERROR,
                        reason: Default::default(),
                    }
                ))
            );
        }
    }

    /// Names written in mixed case go on the wire in lower case, and both ends find them again
    /// by the name as written.
    #[tokio::test]
    async fn header_names_are_found_in_any_case_at_both_ends() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let client = pinning_client(&certificate_chain);
        let options = ConnectOptions::builder(format!("https://{}/", server.local_addr().unwrap()))
            .add_header("Authorization", "Bearer abc")
            .unwrap()
            .build();
        assert_eq!(
            options.additional_headers().get("Authorization"),
            Some("Bearer abc")
        );
        // The same name in eight cases, so that the last one is sent by more than chance.
        let answer = Headers::try_from_iter(
            ["X-ANSWER", "X-Answer", "x-Answer", "x-ANSWER"]
                .into_iter()
                .chain(["X-aNSWER", "x-aNswer", "X-AnSwEr", "x-answer"])
                .enumerate()
                .map(|(index, name)| (name, index.to_string()))
                .chain([("X-Session-Id", "1".to_string())]),
        )
        .unwrap();

        let ((request_headers, server_connection), client_connection) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    async {
                        let request = server.accept().await.unwrap().await.unwrap();
                        let request_headers = request.headers().clone();
                        (request_headers, request.accept_with_headers(answer).await)
                    },
                    client.connect(options)
                )
            })
            .await
            .expect("the session is established");
        server_connection.unwrap();
        let client_connection = client_connection.unwrap();

        for name in ["Authorization", "authorization", "AUTHORIZATION"] {
            assert_eq!(request_headers.get(name), Some("Bearer abc"), "{name}");
            assert!(request_headers.contains(name), "{name}");
        }
        let response_headers = client_connection.response_headers().unwrap();
        for name in ["X-Session-Id", "x-session-id"] {
            assert_eq!(response_headers.get(name), Some("1"), "{name}");
        }
        assert_eq!(response_headers.get("X-Answer"), Some("7"));
        assert!(request_headers
            .iter()
            .chain(response_headers)
            .all(|(name, _)| !name.bytes().any(|byte| byte.is_ascii_uppercase())));
    }

    #[tokio::test]
    async fn dropping_driver_before_settings_closes_quic_connection() {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.max_concurrent_uni_streams(0u32.into());
        transport_config.keep_alive_interval(Some(Duration::from_millis(200)));
        let (quic_connection, client_connection) = quic_connection_pair(transport_config).await;

        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());
        drop(driver);
        drop(quic_connection);

        assert!(
            tokio::time::timeout(Duration::from_secs(5), client_connection.closed())
                .await
                .is_ok()
        );
    }

    /// Parses SETTINGS made of `(id, value)` pairs.
    fn settings(pairs: &[(u32, u32)]) -> Settings {
        let mut payload = Vec::new();
        for &(id, value) in pairs {
            payload.put_varint(VarInt::from_u32(id)).unwrap();
            payload.put_varint(VarInt::from_u32(value)).unwrap();
        }
        Settings::with_frame(&Frame::new_settings(payload.into())).unwrap()
    }

    #[test]
    fn server_settings_requirements() {
        const CONNECT: u32 = 0x08;
        const DATAGRAM: u32 = 0x33;

        // Draft-02 to draft-06.
        assert!(server_supports_webtransport(&settings(&[(0x2b60_3742, 1)])));

        // Draft-07 to draft-12, draft-13 and draft-14, and draft-15 and later.
        for id in [0xc671_706a, 0x14e9_cd29, 0x2c7c_f000] {
            let supports = |pairs: &[(u32, u32)]| server_supports_webtransport(&settings(pairs));
            assert!(supports(&[(id, 1), (CONNECT, 1), (DATAGRAM, 1)]));
            assert!(!supports(&[(id, 0), (CONNECT, 1), (DATAGRAM, 1)]));
            assert!(!supports(&[(id, 1), (DATAGRAM, 1)]));
            assert!(!supports(&[(id, 1), (CONNECT, 1)]));
        }

        assert!(!server_supports_webtransport(&settings(&[
            (CONNECT, 1),
            (DATAGRAM, 1)
        ])));
    }

    #[test]
    fn client_settings_requirements() {
        assert!(client_supports_webtransport(&settings(&[(0x33, 1)])));
        assert!(!client_supports_webtransport(&settings(&[])));
    }

    #[tokio::test]
    async fn client_without_datagrams_is_refused() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        let server = tokio::spawn(accept_established(quic_connection, None));

        // SETTINGS without SETTINGS_H3_DATAGRAM, then a CONNECT request.
        let mut control = client_connection.open_uni().await.unwrap();
        let mut buffer = Vec::new();
        StreamHeader::new_control().write(&mut buffer).unwrap();
        Settings::builder()
            .enable_webtransport()
            .build()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        control.write_all(&buffer).await.unwrap();

        let (mut request, _response) = client_connection.open_bi().await.unwrap();
        let mut buffer = Vec::new();
        SessionRequestProto::new("https://localhost/")
            .unwrap()
            .headers()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        request.write_all(&buffer).await.unwrap();

        let reason = tokio::time::timeout(Duration::from_secs(5), client_connection.closed())
            .await
            .unwrap();
        assert!(matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == varint_w2q(ErrorCode::RequirementsNotMet.to_code())
        ));
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn client_with_datagrams_is_accepted() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        let _control = open_client_control_stream(&client_connection).await;

        let (mut request, _response) = client_connection.open_bi().await.unwrap();
        let mut buffer = Vec::new();
        SessionRequestProto::new("https://localhost/session")
            .unwrap()
            .headers()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        request.write_all(&buffer).await.unwrap();

        let session_request = tokio::time::timeout(
            Duration::from_secs(5),
            accept_established(quic_connection, None),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(session_request.path(), "/session");
    }

    #[tokio::test]
    async fn client_and_server_accept_each_others_settings() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();

        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_identity(identity)
                .unwrap()
                .build(),
        )
        .unwrap();
        let url = format!("https://{}/", server.local_addr().unwrap());

        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_server_certificate_hashes([hash])
                .build(),
        )
        .unwrap();

        let (connection, request) = tokio::join!(client.connect(url), async {
            server.accept().await.unwrap().await.unwrap().accept().await
        });
        connection.unwrap();
        request.unwrap();
    }

    #[tokio::test]
    async fn settings_frame_split_by_another_stream() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());

        let settings = Settings::builder()
            .qpack_max_table_capacity(VarInt::from_u32(0))
            .build();
        let frame = settings.generate_frame();
        let mut buffer = Vec::new();
        StreamHeader::new_control().write(&mut buffer).unwrap();
        frame.write(&mut buffer).unwrap();
        let (head, payload) = buffer.split_at(buffer.len() - frame.payload().len());

        // The frame's type and length, then a new stream while the driver waits for the
        // payload. Should the driver drop its read of the frame to handle the new stream,
        // the type and length are lost, and the payload is read as a HEADERS frame.
        let mut control = client_connection.open_uni().await.unwrap();
        control.write_all(head).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut reserved = client_connection.open_uni().await.unwrap();
        reserved.write_all(&[0x21]).await.unwrap(); // A reserved stream type, ignored.
        tokio::time::sleep(Duration::from_millis(100)).await;
        control.write_all(payload).await.unwrap();

        let settings = tokio::time::timeout(Duration::from_secs(5), driver.accept_settings())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            settings.get(SettingId::QPackMaxTableCapacity),
            Some(VarInt::from_u32(0))
        );
    }

    #[tokio::test]
    async fn dropping_driver_with_incomplete_stream_closes_quic_connection() {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.keep_alive_interval(Some(Duration::from_millis(200)));
        let (quic_connection, client_connection) = quic_connection_pair(transport_config).await;

        let driver = Driver::init(quic_connection.clone(), ReceiveOptions::default());

        // A stream whose type never completes: 0x40 starts a two-byte varint. A
        // bidirectional stream whose first frame never completes is handled the same way,
        // but only unidirectional streams can be ordered against the control stream below.
        // Both streams stay open: finishing either lets the driver's tasks end on their own.
        let mut incomplete = client_connection.open_uni().await.unwrap();
        incomplete.write_all(&[0x40]).await.unwrap();

        // The control stream comes after it, so once the driver has its settings, it has
        // also accepted the incomplete stream.
        let mut control = client_connection.open_uni().await.unwrap();
        let mut buffer = Vec::new();
        StreamHeader::new_control().write(&mut buffer).unwrap();
        Settings::builder()
            .build()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        control.write_all(&buffer).await.unwrap();
        driver.accept_settings().await.unwrap();

        drop(driver);
        drop(quic_connection);

        assert!(
            tokio::time::timeout(Duration::from_secs(5), client_connection.closed())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn unknown_uni_stream_is_stopped() {
        let (quic_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        let driver = Driver::init(quic_connection, ReceiveOptions::default());

        // 0x3f is neither a stream type this crate knows nor a reserved one.
        let mut unknown = client_connection.open_uni().await.unwrap();
        unknown.write_all(&[0x3f]).await.unwrap();

        let stopped = tokio::time::timeout(Duration::from_secs(5), unknown.stopped())
            .await
            .unwrap();
        assert_eq!(
            stopped,
            Ok(Some(varint_w2q(ErrorCode::StreamCreation.to_code())))
        );

        // The connection carries on.
        let mut control = client_connection.open_uni().await.unwrap();
        let mut buffer = Vec::new();
        StreamHeader::new_control().write(&mut buffer).unwrap();
        Settings::builder()
            .build()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        control.write_all(&buffer).await.unwrap();
        driver.accept_settings().await.unwrap();
    }

    #[tokio::test]
    async fn rejection_ends_within_handshake_timeout_when_client_stops_acknowledging() {
        // No deadline until the request is taken, so the one under test is the rejection's.
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let server_address = server.local_addr().unwrap();

        let (requested, freeze) = tokio::sync::oneshot::channel::<()>();
        let client = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = runtime.block_on(async move {
                let endpoint =
                    plain_quic_client(&certificate_chain, quinn::TransportConfig::default());
                let connection = endpoint
                    .connect(server_address, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
                let control = open_client_control_stream(&connection).await;
                let request = send_session_request(&connection, "https://localhost/").await;
                freeze.await.unwrap();
                (endpoint, connection, control, request)
            });
            // The client's QUIC tasks go with the runtime: from here on it neither
            // acknowledges nor closes anything, while its connection stays open.
            drop(runtime);
            client
        });

        let mut request =
            tokio::time::timeout(HANG_GUARD, async { server.accept().await.unwrap().await })
                .await
                .expect("the server's handshake ends")
                .unwrap();
        request.handshake_timeout = Some(DEADLINE);
        requested.send(()).unwrap();
        let _client = tokio::task::spawn_blocking(move || client.join().unwrap())
            .await
            .unwrap();

        let quic_connection = request.quic_connection.clone();
        let rejecting = Instant::now();
        tokio::time::timeout(HANG_GUARD, request.forbidden())
            .await
            .expect("the rejection ends");

        assert!(rejecting.elapsed() >= DEADLINE);
        assert_eq!(
            quic_connection.close_reason(),
            Some(quinn::ConnectionError::LocallyClosed)
        );
    }

    #[tokio::test]
    async fn accept_times_out_when_client_withholds_flow_control_credit() {
        // No deadline until the request is taken, so the one under test is accept's alone.
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        // Room for the server's SETTINGS but not for the response below. Nothing reads the
        // response, so the room never grows.
        let mut transport_config = keep_alive();
        transport_config.stream_receive_window(quinn::VarInt::from_u32(1024));
        let mut handshake =
            PlainHandshake::start(&server, &certificate_chain, transport_config).await;
        let _control = open_client_control_stream(&handshake.connection).await;
        let _request = send_session_request(&handshake.connection, "https://localhost/").await;
        let mut request = handshake.server_result().await.0.unwrap();
        request.handshake_timeout = Some(DEADLINE);

        let accepting = Instant::now();
        let padding = Headers::try_from_iter([("x-padding", "x".repeat(4096))]).unwrap();
        let accepted = tokio::time::timeout(HANG_GUARD, request.accept_with_headers(padding))
            .await
            .expect("accept ends");

        assert!(matches!(
            accepted,
            Err(AcceptError::ConnectionError(ConnectionError::TimedOut))
        ));
        assert!(accepting.elapsed() >= DEADLINE);
        assert_closed_with(&handshake.connection, ErrorCode::NoError).await;
    }

    #[tokio::test]
    async fn rejection_reaches_the_client_then_closes_the_connection() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(loopback())
                .with_identity(identity)
                .unwrap()
                .build(),
        )
        .unwrap();
        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([hash])
                .build(),
        )
        .unwrap();
        let url = format!("https://{}/", server.local_addr().unwrap());

        let (connected, quic_connection) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(client.connect(url), async {
                let request = server.accept().await.unwrap().await.unwrap();
                let quic_connection = request.quic_connection.clone();
                request.forbidden().await;
                quic_connection
            })
        })
        .await
        .expect("the session request ends");

        assert!(
            matches!(
                connected,
                Err(ConnectingError::SessionRejected(SessionRejection::Status(status)))
                    if status.into_inner() == 403
            ),
            "{connected:?}"
        );
        assert_eq!(
            quic_connection.close_reason(),
            Some(quinn::ConnectionError::LocallyClosed)
        );
    }

    #[tokio::test]
    async fn request_the_client_cancels_ends_as_a_session_reset() {
        let cancelled = VarInt::from_u32(0x010c);
        let (server, certificate_chain) = server_with_handshake_timeout(None);

        for reject in [false, true] {
            let mut handshake =
                PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
            let _control = open_client_control_stream(&handshake.connection).await;
            let (_request, mut response) =
                send_session_request(&handshake.connection, "https://localhost/").await;
            let request = handshake.server_result().await.0.unwrap();

            response.stop(varint_w2q(cancelled)).unwrap();
            let stopped = tokio::time::timeout(HANG_GUARD, request.stream_session.stopped())
                .await
                .expect("the stop reaches the server");
            assert_eq!(stopped, Some(cancelled));

            if reject {
                tokio::time::timeout(HANG_GUARD, request.forbidden())
                    .await
                    .expect("the rejection ends");
            } else {
                let accepted = tokio::time::timeout(HANG_GUARD, request.accept())
                    .await
                    .expect("accept ends");
                assert_eq!(
                    accepted.err(),
                    Some(AcceptError::ConnectionError(ConnectionError::SessionReset(
                        cancelled
                    )))
                );
            }
            assert_closed_with(&handshake.connection, ErrorCode::NoError).await;
        }
    }

    #[tokio::test]
    async fn dropping_an_unanswered_request_closes_with_request_rejected() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);

        let mut handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
        let _control = open_client_control_stream(&handshake.connection).await;
        let _request = send_session_request(&handshake.connection, "https://localhost/").await;
        let request = handshake.server_result().await.0.unwrap();

        drop(request);
        assert_closed_with(&handshake.connection, ErrorCode::RequestRejected).await;

        let client = pinning_client(&certificate_chain);
        let url = format!("https://{}/", server.local_addr().unwrap());
        let (connected, ()) = tokio::time::timeout(HANG_GUARD, async {
            tokio::join!(client.connect(url), async {
                drop(server.accept().await.unwrap().await.unwrap());
            })
        })
        .await
        .expect("the session request ends");
        assert!(
            matches!(
                &connected,
                Err(ConnectingError::ConnectionError(ConnectionError::ApplicationClosed(close)))
                    if close.code() == ErrorCode::RequestRejected.to_code()
            ),
            "{connected:?}"
        );
    }

    #[tokio::test]
    async fn rejection_closes_the_connection_with_no_error() {
        let (server, certificate_chain) = server_with_handshake_timeout(None);
        let mut handshake = PlainHandshake::start(&server, &certificate_chain, keep_alive()).await;
        let _control = open_client_control_stream(&handshake.connection).await;
        let _request = send_session_request(&handshake.connection, "https://localhost/").await;
        let request = handshake.server_result().await.0.unwrap();

        tokio::time::timeout(HANG_GUARD, request.not_found())
            .await
            .expect("the rejection ends");

        assert_closed_with(&handshake.connection, ErrorCode::NoError).await;
    }
}
