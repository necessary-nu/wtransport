//!
//! This module defines configurations for the WebTransport server and client.
//!
//! It provides builders for creating server and client configurations with various options.
//!
//! The module includes:
//! - [`ServerConfig`]: Configuration for the WebTransport server.
//! - [`ClientConfig`]: Configuration for the WebTransport client.
//!
//! Example for creating a server configuration:
//!
//! ```no_run
//! # async fn run() -> anyhow::Result<()> {
//! use wtransport::Identity;
//! use wtransport::ServerConfig;
//!
//! let server_config = ServerConfig::builder()
//!     .with_bind_default(443)
//!     .with_identity(Identity::load_pemfiles("cert.pem", "key.pem").await?)?
//!     .build();
//!
//! # Ok(())
//! # }
//! ```
//!
//! Example for creating a client configuration:
//!
//! ```no_run
//! use wtransport::ClientConfig;
//!
//! let client_config = ClientConfig::builder()
//!     .with_bind_default()
//!     .with_native_certs()
//!     .build();
//! ```
//!
//! # Receive windows and stream limits
//!
//! Three quantities, set by options of the same names on [`ServerConfigBuilder`] and
//! [`ClientConfigBuilder`], decide how much stream data the peer can make an endpoint hold
//! and how fast a stream moves. The server's options govern what clients send, the client's
//! what servers send.
//!
//! - `stream_receive_window`: the bytes the peer may send on one stream before the
//!   application reads from it. One stream moves at most about 0.95 × this window per round
//!   trip, however fast the path, as quinn returns the credit as the application reads, an
//!   eighth of the window at a time.
//! - `max_concurrent_bidi_streams` and `max_concurrent_uni_streams`: the streams of each kind
//!   the peer may have open at once, from when it opens one until it is closed, whether or
//!   not the application has accepted it.
//! - `receive_window`: the bytes the peer may send across all streams of a connection before
//!   the application reads some of them. This bounds the unread stream data the peer can make
//!   the endpoint hold per connection (the packets that carry it can take more memory: see
//!   [`ServerConfigBuilder::receive_window`]).
//!
//! Unless `receive_window` is set, the builders derive it from the other three, rounded up:
//!
//! ```text
//! receive_window = (max_concurrent_bidi_streams + max_concurrent_uni_streams)
//!                  × stream_receive_window × 8/7
//! ```
//!
//! That is room for a full stream window on every stream the peer may have open, and a seventh
//! more, so the application may read streams one at a time (see
//! [`ServerConfigBuilder::receive_window`]). Each stream allowed adds 8/7 of the stream window
//! to the bound.
//!
//! ## Defaults
//!
//! The builders' own transport configuration has a `stream_receive_window` of 1,250,000 bytes
//! and allows 16 streams of each kind, which derive a `receive_window` of 45,714,286 bytes: a
//! peer can make the endpoint hold up to that much unread stream data per connection, and each
//! stream allowed adds about 1,428,572 bytes to it. Measured over a lossless path with a round
//! trip of 100 ms, one stream of 16 MB moved at about 7.4 MB/s. Until the application accepts
//! a session, a server endpoint grants the connection less (see
//! [`ServerConfigBuilder::receive_window`]).
//!
//! HTTP/3 keeps some of the streams for the whole connection, so a WebTransport session has
//! fewer of its own:
//!
//! - On a server, a client of this crate takes 1 unidirectional stream for its control
//!   stream, and a browser 3 for its control and QPACK streams; the session request takes 1
//!   bidirectional stream. Of the default 16 of each kind, a client's session may thus have
//!   15 unidirectional (a browser's 13) and 15 bidirectional streams of its own open at once.
//! - On a client, a server of this crate takes 1 unidirectional stream for its control
//!   stream, and one that also opens QPACK streams 3. The session request is the client's own
//!   stream and does not count, so the server may have 15 unidirectional (13 if it opens QPACK
//!   streams) and 16 bidirectional streams of the session open at once.
//!
//! A peer that wants more streams open at once waits for one to close. Over a lossless path
//! with a round trip of 50 ms, fifty concurrent unidirectional streams of 256 KB took about
//! 0.7 s with 100 streams of each kind allowed, 0.8 s with 16, 1.1 s with 8 and 1.5 s with 4,
//! under stream windows of 312,500 bytes or more. Raise the limits where an application needs
//! more streams at once: each adds 8/7 of the stream window to the bound.
//!
//! ## A smaller bound
//!
//! A smaller `stream_receive_window` lowers the bound in proportion and slows each stream.
//! These were measured with one stream of 16 MB over a lossless path with a round trip of
//! 100 ms:
//!
//! | `stream_receive_window` | One stream | Derived `receive_window` with 16 + 16 streams |
//! |---|---|---|
//! | 50,000 | 0.47 MB/s | 1,828,572 |
//! | 312,500 | 2.7 MB/s | 11,428,572 |
//! | 625,000 | 4.7 MB/s | 22,857,143 |
//! | 1,250,000 | 7.4 MB/s | 45,714,286 |
//!
//! A transfer of 16 MB spends part of its time growing quinn's congestion window, so the
//! larger windows come out below 0.95 × the window per round trip. Exchanges of a request and
//! a response are not slowed: 200 exchanges of 4 KB took a round trip each under windows of
//! 50,000, 312,500 and 1,250,000 bytes alike. Fewer streams lower the bound too, at the cost
//! of the streams a session may have open at once.
//!
//! Setting `receive_window` below the derived value lowers the bound and keeps each stream's
//! window, but is a hazard for an application that reads streams one at a time (see
//! [`ServerConfigBuilder::receive_window`]).
//!
//! [`ServerConfigBuilder`]: crate::config::ServerConfigBuilder
//! [`ClientConfigBuilder`]: crate::config::ClientConfigBuilder
//! [`ServerConfigBuilder::receive_window`]: crate::config::ServerConfigBuilder::receive_window

use crate::driver::utils::varint_w2q;
use crate::driver::QUEUED_BI_STREAMS;
use crate::driver::QUEUED_UNI_STREAMS;
use crate::tls::build_native_cert_store;
use crate::tls::error::InvalidIdentity;
use crate::tls::Identity;
use crate::VarInt;
use socket2::Domain as SocketDomain;
use socket2::Protocol as SocketProtocol;
use socket2::Socket;
use socket2::Type as SocketType;
use std::fmt::Debug;
use std::fmt::Display;
use std::future::Future;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::net::UdpSocket;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use wtransport_proto::WEBTRANSPORT_ALPN;

/// Alias of [`crate::tls::rustls::ServerConfig`].
pub type TlsServerConfig = rustls::ServerConfig;

/// Alias of [`crate::tls::rustls::ClientConfig`].
pub type TlsClientConfig = rustls::ClientConfig;

/// Alias of [`crate::quinn::TransportConfig`].
#[cfg(feature = "quinn")]
#[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
pub type QuicTransportConfig = quinn::TransportConfig;

/// Alias of [`crate::quinn::ServerConfig`].
#[cfg(feature = "quinn")]
#[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
pub type QuicServerConfig = quinn::ServerConfig;

/// Alias of [`crate::quinn::ClientConfig`].
#[cfg(feature = "quinn")]
#[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
pub type QuicClientConfig = quinn::ClientConfig;

/// Configuration for IP address socket bind.
#[derive(Debug, Copy, Clone)]
pub enum IpBindConfig {
    /// Bind to LOCALHOST IPv4 address (no IPv6).
    LocalV4,

    /// Bind to LOCALHOST IPv6 address (no IPv4).
    LocalV6,

    /// Bind to LOCALHOST both IPv4 and IPv6 address (dual stack, if supported).
    LocalDual,

    /// Bind to `INADDR_ANY` IPv4 address (no IPv6).
    InAddrAnyV4,

    /// Bind to `INADDR_ANY` IPv6 address (no IPv4).
    InAddrAnyV6,

    /// Bind to `INADDR_ANY` both IPv4 and IPv6 address (dual stack, if supported).
    InAddrAnyDual,
}

impl IpBindConfig {
    fn into_ip(self) -> IpAddr {
        match self {
            IpBindConfig::LocalV4 => Ipv4Addr::LOCALHOST.into(),
            IpBindConfig::LocalV6 => Ipv6Addr::LOCALHOST.into(),
            IpBindConfig::LocalDual => Ipv6Addr::LOCALHOST.into(),
            IpBindConfig::InAddrAnyV4 => Ipv4Addr::UNSPECIFIED.into(),
            IpBindConfig::InAddrAnyV6 => Ipv6Addr::UNSPECIFIED.into(),
            IpBindConfig::InAddrAnyDual => Ipv6Addr::UNSPECIFIED.into(),
        }
    }

    fn into_dual_stack_config(self) -> Ipv6DualStackConfig {
        match self {
            IpBindConfig::LocalV4 | IpBindConfig::InAddrAnyV4 => Ipv6DualStackConfig::OsDefault,
            IpBindConfig::LocalV6 | IpBindConfig::InAddrAnyV6 => Ipv6DualStackConfig::Deny,
            IpBindConfig::LocalDual | IpBindConfig::InAddrAnyDual => Ipv6DualStackConfig::Allow,
        }
    }
}

/// Configuration for IPv6 dual stack.
#[derive(Debug, Copy, Clone)]
pub enum Ipv6DualStackConfig {
    /// Do not configure dual stack. Use OS's default.
    OsDefault,

    /// Deny dual stack. This is equivalent to `IPV6_V6ONLY`.
    ///
    /// Socket will only bind for IPv6 (IPv4 port will still be available).
    Deny,

    /// Allow dual stack.
    ///
    /// Please note that not all configurations/platforms support dual stack.
    Allow,
}

/// Invalid idle timeout.
pub struct InvalidIdleTimeout;

/// A TLS configuration that cannot secure QUIC connections.
///
/// Returned by the configuration builders' `with_custom_tls` and
/// `with_custom_tls_and_transport` methods. Its message says why. When rustls refused the
/// configuration, the [`rustls::Error`] is its [`source`](std::error::Error::source), which
/// the message does not repeat: print the error chain, as `anyhow`'s `{:#}` does, to see it.
#[derive(Debug)]
pub struct InvalidTlsConfig(TlsConfigRefusal);

#[derive(Debug, thiserror::Error)]
enum TlsConfigRefusal {
    #[error("rustls refuses it for QUIC")]
    Rustls(rustls::Error),
    #[error("no TLS13_AES_128_GCM_SHA256 cipher suite, which protects QUIC initial packets")]
    NoInitialCipherSuite,
    #[error("ALPN protocol {index} is {length} bytes long, where TLS takes 1 to 255 bytes")]
    AlpnProtocolLength { index: usize, length: usize },
    #[error(
        "the ALPN protocols take {0} bytes with their lengths, more than the \
         {MAX_ALPN_PROTOCOLS_LENGTH} a client hello leaves them"
    )]
    AlpnProtocolsLength(usize),
}

impl Display for InvalidTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TLS configuration cannot secure QUIC connections: {}",
            self.0
        )
    }
}

impl std::error::Error for InvalidTlsConfig {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            TlsConfigRefusal::Rustls(error) => Some(error),
            TlsConfigRefusal::NoInitialCipherSuite
            | TlsConfigRefusal::AlpnProtocolLength { .. }
            | TlsConfigRefusal::AlpnProtocolsLength(_) => None,
        }
    }
}

/// The most bytes the ALPN protocols of a TLS configuration may take, each with its length
/// byte: half of the 65,535 bytes TLS gives all the extensions of a client hello, leaving the
/// other half for the rest of them.
///
/// rustls checks no length when it encodes a client hello. Past what fits, or with a protocol
/// that is empty or longer than 255 bytes, it panics in a build with debug assertions, and
/// without them writes a hello the server refuses.
const MAX_ALPN_PROTOCOLS_LENGTH: usize = 32_768;

/// Checks that rustls can encode `alpn_protocols` in a handshake.
fn check_alpn(alpn_protocols: &[Vec<u8>]) -> Result<(), InvalidTlsConfig> {
    let refused = |refusal| Err(InvalidTlsConfig(refusal));

    if let Some((index, protocol)) = alpn_protocols
        .iter()
        .enumerate()
        .find(|(_, protocol)| !(1..=255).contains(&protocol.len()))
    {
        let length = protocol.len();
        return refused(TlsConfigRefusal::AlpnProtocolLength { index, length });
    }

    let length = alpn_protocols
        .iter()
        .map(|protocol| 1 + protocol.len())
        .sum();
    if length > MAX_ALPN_PROTOCOLS_LENGTH {
        return refused(TlsConfigRefusal::AlpnProtocolsLength(length));
    }

    Ok(())
}

/// Server name of the QUIC connection a client TLS configuration is checked with. The `.invalid`
/// top-level domain names no real server (RFC 6761), so the check finds no session ticket of
/// the caller's to use up.
const TLS_PROBE_SERVER_NAME: &str = "wtransport.invalid";

/// quinn's crypto configuration of `tls_config`, which has to secure QUIC connections.
///
/// rustls checks a configuration for QUIC only when a connection is made with it, and quinn
/// panics if that fails, while it holds its endpoint's lock: the panic poisons the lock and
/// aborts the process. Making a connection here moves the check to configuration time.
///
/// quinn's own check comes first: some rustls releases also refuse a configuration without the
/// cipher suite of initial packets, and the reason given must not depend on the release.
fn quic_server_crypto(
    tls_config: TlsServerConfig,
) -> Result<Arc<quinn::crypto::rustls::QuicServerConfig>, InvalidTlsConfig> {
    check_alpn(&tls_config.alpn_protocols)?;
    let tls_config = Arc::new(tls_config);

    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config.clone())
        .map_err(|_| InvalidTlsConfig(TlsConfigRefusal::NoInitialCipherSuite))?;

    rustls::quic::ServerConnection::new(tls_config, rustls::quic::Version::V1, Vec::new())
        .map_err(|error| InvalidTlsConfig(TlsConfigRefusal::Rustls(error)))?;

    Ok(Arc::new(crypto))
}

/// quinn's crypto configuration of a client TLS configuration this crate makes.
fn default_client_crypto(
    tls_config: TlsClientConfig,
) -> Arc<quinn::crypto::rustls::QuicClientConfig> {
    quic_client_crypto(tls_config).expect("the default TLS configuration secures QUIC")
}

/// The client counterpart of [`quic_server_crypto`].
fn quic_client_crypto(
    tls_config: TlsClientConfig,
) -> Result<Arc<quinn::crypto::rustls::QuicClientConfig>, InvalidTlsConfig> {
    check_alpn(&tls_config.alpn_protocols)?;
    let tls_config = Arc::new(tls_config);
    let server_name = rustls::pki_types::ServerName::try_from(TLS_PROBE_SERVER_NAME)
        .expect("the probe's server name is a DNS name");

    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config.clone())
        .map_err(|_| InvalidTlsConfig(TlsConfigRefusal::NoInitialCipherSuite))?;

    rustls::quic::ClientConnection::new(
        tls_config,
        rustls::quic::Version::V1,
        server_name,
        Vec::new(),
    )
    .map_err(|error| InvalidTlsConfig(TlsConfigRefusal::Rustls(error)))?;

    Ok(Arc::new(crypto))
}

/// Handshake timeout of every configuration whose builder was not given one.
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Stream receive window of the transport configuration the builders create: quinn's own, which
/// lets one stream move about 7.4 MB/s at a round trip of 100 ms.
///
/// With the default stream limits it makes a connection receive window of 45,714,286 bytes.
const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 1_250_000;

/// Number of bidirectional, and of unidirectional, streams the transport configuration the
/// builders create lets a peer have open at once.
///
/// Fewer than quinn's 100: every stream a peer may have open adds 8/7 of the stream receive
/// window to the data it can make the endpoint hold.
const DEFAULT_MAX_CONCURRENT_STREAMS: u16 = 16;

/// The most of its connection receive window a server endpoint grants a connection until the
/// application accepts its session: room for the client's SETTINGS, its session request and
/// some data sent ahead of the response, but little for a client that is never accepted to
/// make the server hold.
const PRE_SESSION_RECEIVE_WINDOW: u32 = 65_536;

/// The fewest unidirectional streams HTTP/3 lets an endpoint allow its peer: the peer's control
/// stream and its two QPACK streams (RFC 9114, section 6.2).
const MIN_UNI_STREAMS: u16 = 3;

/// The fewest bidirectional streams a server can allow a client and still take its session
/// request.
const MIN_SERVER_BIDI_STREAMS: u16 = 1;

/// The smallest stream receive window, and connection receive window, the builders set: the
/// stream window HTTP/3 expects an endpoint to allow (RFC 9114, section 6.2). With a window of
/// 0 the peer cannot send even its SETTINGS, and every handshake ends in the timeout.
const MIN_RECEIVE_WINDOW: u32 = 1_024;

/// The most unidirectional streams a server endpoint lets a client have open until the
/// application accepts its session: the client's HTTP/3 control and QPACK streams, the
/// WebTransport streams the driver takes in meanwhile, and one the driver has dropped, of a
/// type it ignores, which keeps its place until the client resets it.
///
/// More would take the driver no further before the session is accepted, while every stream
/// a client opens can pin up to about 32 KB of packet buffers in quinn with a byte of data.
const PRE_SESSION_UNI_STREAMS: u16 = MIN_UNI_STREAMS + QUEUED_UNI_STREAMS + 1;

/// The bidirectional counterpart of [`PRE_SESSION_UNI_STREAMS`]: the session's request stream,
/// the WebTransport stream the driver takes in meanwhile, and one the driver has dropped, a
/// second request it refused for one, which keeps its place until the client closes it.
const PRE_SESSION_BIDI_STREAMS: u16 = MIN_SERVER_BIDI_STREAMS + QUEUED_BI_STREAMS + 1;

enum TransportBuilder {
    /// The crate's own transport configuration, made from these options when the builder
    /// builds.
    Default(TransportOptions),

    /// A caller's transport configuration, used as given but for the builder's options,
    /// applied as they are given.
    #[cfg_attr(not(feature = "quinn"), allow(dead_code))]
    Custom(quinn::TransportConfig),
}

impl TransportBuilder {
    fn max_idle_timeout(&mut self, idle_timeout: Option<quinn::IdleTimeout>) {
        match self {
            Self::Default(options) => options.max_idle_timeout = Some(idle_timeout),
            Self::Custom(transport_config) => {
                transport_config.max_idle_timeout(idle_timeout);
            }
        }
    }

    fn keep_alive_interval(&mut self, interval: Option<Duration>) {
        match self {
            Self::Default(options) => options.keep_alive_interval = interval,
            Self::Custom(transport_config) => {
                transport_config.keep_alive_interval(interval);
            }
        }
    }

    fn receive_window(&mut self, value: VarInt) {
        match self {
            Self::Default(options) => options.receive_window = Some(value),
            Self::Custom(transport_config) => {
                transport_config.receive_window(varint_w2q(value));
            }
        }
    }

    fn stream_receive_window(&mut self, value: VarInt) {
        match self {
            Self::Default(options) => options.stream_receive_window = value,
            Self::Custom(transport_config) => {
                transport_config.stream_receive_window(varint_w2q(value));
            }
        }
    }

    fn max_concurrent_bidi_streams(&mut self, value: u16) {
        match self {
            Self::Default(options) => options.max_concurrent_bidi_streams = value,
            Self::Custom(transport_config) => {
                transport_config.max_concurrent_bidi_streams(value.into());
            }
        }
    }

    fn max_concurrent_uni_streams(&mut self, value: u16) {
        match self {
            Self::Default(options) => options.max_concurrent_uni_streams = value,
            Self::Custom(transport_config) => {
                transport_config.max_concurrent_uni_streams(value.into());
            }
        }
    }

    fn build(self) -> quinn::TransportConfig {
        match self {
            Self::Default(options) => options.transport_config(),
            Self::Custom(transport_config) => transport_config,
        }
    }
}

/// The options of the crate's own transport configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
struct TransportOptions {
    /// `None` keeps quinn's default.
    max_idle_timeout: Option<Option<quinn::IdleTimeout>>,
    keep_alive_interval: Option<Duration>,
    /// `None` derives the window from the stream limits and the stream receive window.
    receive_window: Option<VarInt>,
    stream_receive_window: VarInt,
    max_concurrent_bidi_streams: u16,
    max_concurrent_uni_streams: u16,
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            max_idle_timeout: None,
            keep_alive_interval: None,
            receive_window: None,
            stream_receive_window: VarInt::from_u32(DEFAULT_STREAM_RECEIVE_WINDOW),
            max_concurrent_bidi_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_concurrent_uni_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
        }
    }
}

impl TransportOptions {
    /// The connection receive window: the one set, or else room for a full stream receive
    /// window on every stream the peer may open, and a seventh more.
    ///
    /// The seventh is for quinn's `MAX_DATA` step, a hazard that depends on quinn's internals:
    /// quinn-proto 0.11 announces the credit the application frees only once it amounts to an
    /// eighth of the connection window. Once the peer has used its credit, the stream being
    /// read gets more only if the window less the data held on the other streams reaches that
    /// eighth. With streams × stream window alone, it does not once about 7/8 of the streams
    /// hold a full window, and a reader that takes streams one at a time stalls for good. With
    /// a seventh more, the other streams can hold at most 7/8 of the window. Should quinn
    /// change the fraction, the derivation has to follow.
    fn receive_window(&self) -> VarInt {
        self.receive_window.unwrap_or_else(|| {
            let streams = u64::from(self.max_concurrent_bidi_streams)
                + u64::from(self.max_concurrent_uni_streams);
            let streams_window = streams.saturating_mul(self.stream_receive_window.into_inner());
            let window = streams_window.saturating_add(streams_window.div_ceil(7));
            VarInt::try_from_u64(window).unwrap_or(VarInt::MAX)
        })
    }

    /// The options a server endpoint gives a connection until the application accepts its
    /// session, and the limits it raises the connection to then, if any of these options is
    /// larger.
    ///
    /// The connection receive window and the stream limits can only grow once granted, so the
    /// smaller ones have to be the ones a connection starts with.
    fn pre_session(&self) -> Option<(Self, SessionLimits)> {
        let session_limits = SessionLimits {
            receive_window: self.receive_window(),
            max_concurrent_bidi_streams: self.max_concurrent_bidi_streams,
            max_concurrent_uni_streams: self.max_concurrent_uni_streams,
        };
        let staged = Self {
            receive_window: Some(
                session_limits
                    .receive_window
                    .min(VarInt::from_u32(PRE_SESSION_RECEIVE_WINDOW)),
            ),
            max_concurrent_bidi_streams: self
                .max_concurrent_bidi_streams
                .min(PRE_SESSION_BIDI_STREAMS),
            max_concurrent_uni_streams: self
                .max_concurrent_uni_streams
                .min(PRE_SESSION_UNI_STREAMS),
            ..*self
        };

        let raises = staged.receive_window() < session_limits.receive_window
            || staged.max_concurrent_bidi_streams < session_limits.max_concurrent_bidi_streams
            || staged.max_concurrent_uni_streams < session_limits.max_concurrent_uni_streams;
        raises.then_some((staged, session_limits))
    }

    fn transport_config(&self) -> quinn::TransportConfig {
        let mut transport_config = quinn::TransportConfig::default();
        if let Some(idle_timeout) = self.max_idle_timeout {
            transport_config.max_idle_timeout(idle_timeout);
        }
        transport_config
            .keep_alive_interval(self.keep_alive_interval)
            .receive_window(varint_w2q(self.receive_window()))
            .stream_receive_window(varint_w2q(self.stream_receive_window))
            .max_concurrent_bidi_streams(self.max_concurrent_bidi_streams.into())
            .max_concurrent_uni_streams(self.max_concurrent_uni_streams.into());
        transport_config
    }
}

/// Names the WebTransport ALPN protocol in a caller's TLS configuration that names none.
///
/// With no protocols a server takes only clients that offer none and a client offers none,
/// while this crate speaks nothing but HTTP/3.
fn default_alpn(alpn_protocols: &mut Vec<Vec<u8>>) {
    if alpn_protocols.is_empty() {
        alpn_protocols.push(WEBTRANSPORT_ALPN.to_vec());
    }
}

/// Server configuration.
///
/// You can create an instance of `ServerConfig` using its builder pattern by calling
/// the [`builder()`](Self::builder) method.
/// Once you have an instance, you can further customize it by chaining method calls
/// to set various configuration options.
///
/// ## Configuration Builder States
///
/// The configuration process follows a *state-based builder pattern*, where the server
/// configuration progresses through *3* states.
///
/// ### 1. `WantsBindAddress`
///
/// The caller must supply a binding address for the server. This is where to specify
/// the listening port of the server.
/// The following options are mutually exclusive:
///
///   - [`with_bind_default`](ServerConfigBuilder::with_bind_default): the simplest
///     configuration where only the port will be specified.
///   - [`with_bind_config`](ServerConfigBuilder::with_bind_config): configures
///     binding to an address determined by a configuration preset.
///   - [`with_bind_address`](ServerConfigBuilder::with_bind_address): configures
///     binding to a custom-specified socket address.
///   - [`with_bind_address_v6`](ServerConfigBuilder::with_bind_address_v6): configures
///     binding to a custom-specified socket address for *IPv6*, along with the [dual stack
///     configuration](Ipv6DualStackConfig).
///   - [`with_bind_socket`](ServerConfigBuilder::with_bind_socket): configures
///     binding directly to a custom-specified socket.
///
/// Only one of these options can be selected during the client configuration process.
///
/// #### Examples:
///
/// ```
/// use wtransport::ServerConfig;
///
/// // Configuration for accepting incoming connection on port 443
/// ServerConfig::builder().with_bind_default(443);
/// ```
///
/// ### 2. `WantsIdentity`
///
/// The caller must supply a TLS identity for the server.
///
/// - [`with_identity`](ServerConfigBuilder::with_identity): configures
///   a TLS [`Identity`] for the server.
/// - [`with_custom_tls`](ServerConfigBuilder::with_custom_tls): sets the TLS
///   server configuration manually.
#[cfg_attr(
    feature = "quinn",
    doc = " - [`with_custom_transport`](ServerConfigBuilder::with_custom_transport): sets the QUIC",
    doc = "   transport configuration manually (using default TLS).",
    doc = " - [`with_custom_tls_and_transport`](ServerConfigBuilder::with_custom_tls_and_transport):",
    doc = "   sets both a custom TLS and QUIC transport configuration.",
    doc = " - [`build_with_quic_config`](ServerConfigBuilder::build_with_quic_config): directly",
    doc = "   builds [`ServerConfig`] providing both TLS and QUIC transport configuration given by",
    doc = "   [`quic_config`](QuicServerConfig)."
)]
#[cfg_attr(
    not(feature = "quinn"),
    doc = " - With the `quinn` feature, `with_custom_transport`, `with_custom_tls_and_transport`",
    doc = "   and `build_with_quic_config` take a QUIC configuration of the caller's."
)]
///
/// #### Examples:
/// ```
/// # use anyhow::Result;
/// use wtransport::Identity;
/// use wtransport::ServerConfig;
///
/// # async fn run() -> Result<()> {
/// ServerConfig::builder()
///     .with_bind_default(443)
///     .with_identity(Identity::load_pemfiles("cert.pem", "key.pem").await?)?;
/// # Ok(())
/// # }
/// ```
///
/// ### 3. `WantsTransportConfigServer`
///
/// The caller can supply *additional* transport configurations.
/// Multiple options can be given at this stage. Once the configuration is completed, it is possible
/// to finalize with the method [`build()`](ServerConfigBuilder::build).
///
/// All these options can be omitted in the configuration; default values will be used.
///
/// - [`max_idle_timeout`](ServerConfigBuilder::max_idle_timeout)
/// - [`keep_alive_interval`](ServerConfigBuilder::keep_alive_interval)
/// - [`handshake_timeout`](ServerConfigBuilder::handshake_timeout)
/// - [`allow_migration`](ServerConfigBuilder::allow_migration)
/// - [`receive_window`](ServerConfigBuilder::receive_window)
/// - [`stream_receive_window`](ServerConfigBuilder::stream_receive_window)
/// - [`max_concurrent_bidi_streams`](ServerConfigBuilder::max_concurrent_bidi_streams)
/// - [`max_concurrent_uni_streams`](ServerConfigBuilder::max_concurrent_uni_streams)
///
/// #### Examples:
/// ```
/// # use anyhow::Result;
/// use wtransport::ServerConfig;
/// use wtransport::Identity;
/// use std::time::Duration;
///
/// # async fn run() -> Result<()> {
/// let server_config = ServerConfig::builder()
///     .with_bind_default(443)
///     .with_identity(Identity::load_pemfiles("cert.pem", "key.pem").await?)?
///     .keep_alive_interval(Some(Duration::from_secs(3)))
///     .build();
/// # Ok(())
/// # }
#[derive(Debug)]
pub struct ServerConfig {
    pub(crate) bind_address_config: BindAddressConfig,
    pub(crate) endpoint_config: quinn::EndpointConfig,
    pub(crate) quic_config: quinn::ServerConfig,
    pub(crate) handshake_timeout: Option<Duration>,
    pub(crate) accept_upper_case_header_names: bool,
    pre_session: Option<PreSessionTransport>,
}

/// The transport configuration a server endpoint gives a connection until the application
/// accepts its session, for a configuration whose own limits are larger (see
/// `TransportOptions::pre_session`).
#[derive(Debug)]
struct PreSessionTransport {
    transport: Arc<quinn::TransportConfig>,
    /// The transport configuration of the server configuration this was made for, which
    /// stops applying once the caller replaces it.
    session_transport: Arc<quinn::TransportConfig>,
    /// The limits of `session_transport`, which quinn does not give back.
    session_limits: SessionLimits,
}

/// The receive window and stream limits a server endpoint raises a connection to once the
/// application accepts its session.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct SessionLimits {
    receive_window: VarInt,
    max_concurrent_bidi_streams: u16,
    max_concurrent_uni_streams: u16,
}

impl SessionLimits {
    /// Raises the limits of `connection` to these, telling the client at once.
    pub(crate) fn raise(&self, connection: &quinn::Connection) {
        connection.set_receive_window(varint_w2q(self.receive_window));
        connection.set_max_concurrent_bi_streams(self.max_concurrent_bidi_streams.into());
        connection.set_max_concurrent_uni_streams(self.max_concurrent_uni_streams.into());
    }
}

impl ServerConfig {
    /// The QUIC configuration a server endpoint creates connections with, and the limits to
    /// raise a connection to once the application accepts its session, if it starts with
    /// smaller ones.
    pub(crate) fn pre_session_quic_config(&self) -> (quinn::ServerConfig, Option<SessionLimits>) {
        match &self.pre_session {
            Some(pre_session)
                if Arc::ptr_eq(&self.quic_config.transport, &pre_session.session_transport) =>
            {
                let mut quic_config = self.quic_config.clone();
                quic_config.transport_config(pre_session.transport.clone());
                (quic_config, Some(pre_session.session_limits))
            }
            _ => (self.quic_config.clone(), None),
        }
    }

    /// Creates a builder to build up the server configuration.
    ///
    /// For more information, see the [`ServerConfigBuilder`] documentation.
    pub fn builder() -> ServerConfigBuilder<states::WantsBindAddress> {
        ServerConfigBuilder::default()
    }

    /// Returns the handshake timeout.
    ///
    /// See [`ServerConfigBuilder::handshake_timeout`].
    pub fn handshake_timeout(&self) -> Option<Duration> {
        self.handshake_timeout
    }

    /// Sets the handshake timeout, `None` removing it.
    ///
    /// See [`ServerConfigBuilder::handshake_timeout`].
    #[cfg_attr(
        feature = "quinn",
        doc = " A configuration from \
            [`build_with_quic_config`](ServerConfigBuilder::build_with_quic_config) starts with \
            the default of 10 seconds."
    )]
    pub fn set_handshake_timeout(&mut self, timeout: Option<Duration>) {
        self.handshake_timeout = timeout;
    }

    /// Returns whether header field names with upper-case letters are accepted from clients.
    ///
    /// See [`ServerConfigBuilder::accept_upper_case_header_names`].
    pub fn accept_upper_case_header_names(&self) -> bool {
        self.accept_upper_case_header_names
    }

    /// Sets whether header field names with upper-case letters are accepted from clients.
    ///
    /// See [`ServerConfigBuilder::accept_upper_case_header_names`].
    pub fn set_accept_upper_case_header_names(&mut self, enabled: bool) {
        self.accept_upper_case_header_names = enabled;
    }

    /// Returns a reference to the inner QUIC endpoint configuration.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_endpoint_config(&self) -> &quinn::EndpointConfig {
        &self.endpoint_config
    }

    /// Returns a mutable reference to the inner QUIC endpoint configuration.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_endpoint_config_mut(&mut self) -> &mut quinn::EndpointConfig {
        &mut self.endpoint_config
    }

    /// Returns a reference to the inner QUIC configuration.
    ///
    /// Its transport configuration grants the whole
    /// [`receive_window`](ServerConfigBuilder::receive_window) and the configured stream limits
    /// from the start: the smaller window and stream limits a connection gets until its session
    /// is accepted are given only by an [`Endpoint`](crate::Endpoint) made from this
    /// configuration, so a quinn endpoint made from this QUIC configuration does not have
    /// them.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_config(&self) -> &quinn::ServerConfig {
        &self.quic_config
    }

    /// Returns a mutable reference to the inner QUIC configuration.
    ///
    /// A transport configuration set through it is used as given, so connections get its
    /// whole receive window and stream limits from the start rather than smaller ones until
    /// their session is accepted (see [`receive_window`](ServerConfigBuilder::receive_window)).
    ///
    /// Nor can a TLS configuration set through it be checked, as quinn holds it. If rustls
    /// cannot secure QUIC connections with it (see the errors of
    /// [`with_custom_tls`](ServerConfigBuilder::with_custom_tls)), quinn panics when the first
    /// client connects, while it holds the endpoint's lock, and the process aborts.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_config_mut(&mut self) -> &mut quinn::ServerConfig {
        &mut self.quic_config
    }
}

/// Server builder configuration.
///
/// The builder might have different state at compile time.
///
/// # Examples:
/// ```no_run
/// # async fn run() -> anyhow::Result<()> {
/// # use std::net::Ipv4Addr;
/// # use std::net::SocketAddr;
/// # use wtransport::Identity;
/// # use wtransport::ServerConfig;
/// let config = ServerConfig::builder()
///     .with_bind_default(4433)
///     .with_identity(Identity::load_pemfiles("cert.pem", "key.pem").await?)?;
/// # Ok(())
/// # }
/// ```
#[must_use]
pub struct ServerConfigBuilder<State>(State);

impl ServerConfigBuilder<states::WantsBindAddress> {
    /// Configures for accepting incoming connections binding ANY IP (allowing IP dual-stack).
    ///
    /// `listening_port` is the port where the server will accept incoming connections.
    ///
    /// This is equivalent to: [`Self::with_bind_config`] with [`IpBindConfig::InAddrAnyDual`].
    pub fn with_bind_default(
        self,
        listening_port: u16,
    ) -> ServerConfigBuilder<states::WantsIdentity> {
        self.with_bind_config(IpBindConfig::InAddrAnyDual, listening_port)
    }

    /// Sets the binding (local) socket address with a specific [`IpBindConfig`].
    ///
    /// `listening_port` is the port where the server will accept incoming connections.
    pub fn with_bind_config(
        self,
        ip_bind_config: IpBindConfig,
        listening_port: u16,
    ) -> ServerConfigBuilder<states::WantsIdentity> {
        let ip_address: IpAddr = ip_bind_config.into_ip();

        match ip_address {
            IpAddr::V4(ip) => self.with_bind_address(SocketAddr::new(ip.into(), listening_port)),
            IpAddr::V6(ip) => self.with_bind_address_v6(
                SocketAddrV6::new(ip, listening_port, 0, 0),
                ip_bind_config.into_dual_stack_config(),
            ),
        }
    }

    /// Sets the binding (local) socket address for the endpoint.
    pub fn with_bind_address(
        self,
        address: SocketAddr,
    ) -> ServerConfigBuilder<states::WantsIdentity> {
        ServerConfigBuilder(states::WantsIdentity {
            bind_address_config: BindAddressConfig::from(address),
        })
    }

    /// Sets the binding (local) socket address for the endpoint with Ipv6 address.
    ///
    /// `dual_stack_config` allows/denies dual stack port binding.
    pub fn with_bind_address_v6(
        self,
        address: SocketAddrV6,
        dual_stack_config: Ipv6DualStackConfig,
    ) -> ServerConfigBuilder<states::WantsIdentity> {
        ServerConfigBuilder(states::WantsIdentity {
            bind_address_config: BindAddressConfig::AddressV6(address, dual_stack_config),
        })
    }

    /// Configures the server to bind to a pre-existing [`UdpSocket`].
    ///
    /// This allows the server to use an already created socket, which may be beneficial
    /// for scenarios where socket reuse or specific socket configuration is needed.
    pub fn with_bind_socket(self, socket: UdpSocket) -> ServerConfigBuilder<states::WantsIdentity> {
        ServerConfigBuilder(states::WantsIdentity {
            bind_address_config: BindAddressConfig::Socket(socket),
        })
    }
}

impl ServerConfigBuilder<states::WantsIdentity> {
    /// Configures TLS with safe defaults and a TLS [`Identity`].
    ///
    /// # Errors
    ///
    /// Returns an [`InvalidIdentity`] error if the certificate chain and private key of
    /// `identity` fail the checks described in [`Identity::new`].
    ///
    /// # Example
    /// ```no_run
    /// use wtransport::Identity;
    /// use wtransport::ServerConfig;
    /// # use anyhow::Result;
    ///
    /// # async fn run() -> Result<()> {
    /// let identity = Identity::load_pemfiles("cert.pem", "key.pem").await?;
    ///
    /// let server_config = ServerConfig::builder()
    ///     .with_bind_default(4433)
    ///     .with_identity(identity)?
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_identity(
        self,
        identity: Identity,
    ) -> Result<ServerConfigBuilder<states::WantsTransportConfigServer>, InvalidIdentity> {
        use crate::tls::server::build_default_tls_config;

        let crypto = quic_server_crypto(build_default_tls_config(identity)?)
            .expect("the default TLS configuration secures QUIC");
        let quic_endpoint_config = quinn::EndpointConfig::default();
        let transport = TransportBuilder::Default(TransportOptions::default());

        Ok(self.with(crypto, quic_endpoint_config, transport))
    }

    /// Allows for manual configuration of a custom TLS setup using a provided
    /// [`rustls::ServerConfig`], which must be able to secure QUIC connections (see
    /// *Errors* below). A suitable configuration can be obtained using
    /// [`rustls::crypto::aws_lc_rs::default_provider`], whose first key exchange group is
    /// the hybrid post-quantum X25519MLKEM768, with a set of versions containing
    /// [`rustls::version::TLS13`].
    ///
    /// This method is provided for advanced users who need fine-grained control over the
    /// TLS configuration. It allows you to pass a preconfigured [`rustls::ServerConfig`]
    /// instance to customize the TLS settings according to your specific requirements.
    ///
    /// Generally, it is recommended to use the [`with_identity`](Self::with_identity) method
    /// to configure TLS with safe defaults and an TLS [`Identity`].
    ///
    /// # ALPN
    ///
    /// If `tls_config` has no [`alpn_protocols`](rustls::ServerConfig::alpn_protocols), they
    /// are set to [`WEBTRANSPORT_ALPN`], so the server refuses clients that do not offer
    /// HTTP/3. Protocols the caller set are kept as they are.
    /// Each has to be 1 to 255 bytes long, and together, with a length byte each, they may
    /// take at most 32,768 bytes, or the configuration is refused.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTlsConfig`] if `tls_config` cannot secure QUIC connections. It has to
    /// support TLS 1.3 with a cipher suite usable over QUIC, offer
    /// [`TLS13_AES_128_GCM_SHA256`](rustls::CipherSuite::TLS13_AES_128_GCM_SHA256), which
    /// protects QUIC's initial packets, and have a
    /// [`max_early_data_size`](rustls::ServerConfig::max_early_data_size) of either `0` or
    /// `u32::MAX`, as QUIC carries early data on streams. Its ALPN protocols have to be of a
    /// length TLS can carry (see *ALPN* above). The check makes a rustls QUIC connection from
    /// the configuration, so whatever rustls refuses over QUIC fails here rather than when the
    /// first client connects.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use wtransport::tls::rustls;
    /// use wtransport::ServerConfig;
    ///
    /// # fn run() -> anyhow::Result<()> {
    /// // Create a custom rustls::ServerConfig with specific TLS settings
    /// let custom_tls_config = rustls::ServerConfig::builder();
    /// // Customize TLS settings here...
    /// # let custom_tls_config = custom_tls_config
    /// #          .with_no_client_auth()
    /// #          .with_single_cert(todo!(), todo!()).unwrap();
    ///
    /// // Create a ServerConfigBuilder with the custom TLS configuration
    /// let server_config = ServerConfig::builder()
    ///     .with_bind_default(4433)
    ///     .with_custom_tls(custom_tls_config)?
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_custom_tls(
        self,
        mut tls_config: TlsServerConfig,
    ) -> Result<ServerConfigBuilder<states::WantsTransportConfigServer>, InvalidTlsConfig> {
        default_alpn(&mut tls_config.alpn_protocols);
        let crypto = quic_server_crypto(tls_config)?;
        let quic_endpoint_config = quinn::EndpointConfig::default();
        let transport = TransportBuilder::Default(TransportOptions::default());

        Ok(self.with(crypto, quic_endpoint_config, transport))
    }

    /// Configures the server with a custom QUIC transport configuration and a default TLS setup
    /// using the provided [`Identity`].
    ///
    /// This method is useful for scenarios where you need to customize the transport settings
    /// while relying on a default TLS configuration built from an [`Identity`]. It gives you
    /// control over the transport layer while maintaining safe and standard TLS settings.
    ///
    /// **See**: [`with_identity`](Self::with_identity)
    /// for a simpler configuration option that does not require custom transport settings.
    ///
    /// # Parameters
    ///
    /// - `identity`: A reference to an [`Identity`] that contains the server's certificate and
    ///   private key. This will be used to generate the default TLS configuration.
    /// - `quic_transport_config`: A custom [`QuicTransportConfig`] instance that allows you to specify
    ///   various QUIC transport-layer settings according to your requirements.
    ///
    /// # Receive limits
    ///
    /// `quic_transport_config` is used as given, so its limits are the caller's to set.
    /// [`QuicTransportConfig::default`] leaves the connection receive window unlimited, which
    /// lets a peer make this endpoint buffer a full stream receive window on every stream it may
    /// open (about 250 MB per connection with quinn's defaults) before the application reads
    /// anything. Bound it with [`QuicTransportConfig::receive_window`] or
    /// [`receive_window`](ServerConfigBuilder::receive_window), though not below 8/7 of the
    /// stream limits times the stream receive window: data on streams the application is not
    /// reading could then stall the stream it is reading (see
    /// [`receive_window`](ServerConfigBuilder::receive_window)). Each connection also allocates
    /// state in proportion to the stream limits when it is created. Connections get the whole
    /// receive window and stream limits from the start, not only once their session is
    /// accepted. The builder's own transport configuration keeps quinn's stream receive window
    /// but allows 16 streams of each kind rather than 100, and bounds the receive window at
    /// 45,714,286 bytes (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// # Datagrams
    ///
    /// quinn advertises the `datagram_receive_buffer_size` of `quic_transport_config`, up to
    /// 65,535 bytes, as the largest datagram this endpoint takes, but refuses one larger than
    /// that buffer less 32 bytes (on 64-bit targets), and closes the connection for it. Below
    /// about 1,500 bytes, a peer that keeps to the advertised limit, as
    /// [`Connection::max_datagram_size`](crate::Connection::max_datagram_size) does, can
    /// therefore close the connection with a datagram: keep the buffer at least 32 bytes larger
    /// than the largest datagram the peer may send.
    ///
    /// # Errors
    ///
    /// Returns an [`InvalidIdentity`] error if the certificate chain and private key of
    /// `identity` fail the checks described in [`Identity::new`].
    ///
    /// # Example
    ///
    /// ```
    /// use wtransport::config::QuicTransportConfig;
    /// use wtransport::Identity;
    /// use wtransport::ServerConfig;
    ///
    /// // Generate a server identity (self signed certificate and private key)
    /// let identity = Identity::self_signed(["localhost", "127.0.0.1", "::1"]).unwrap();
    ///
    /// // Create a custom QuicTransportConfig with specific settings
    /// let mut custom_transport_config = QuicTransportConfig::default();
    /// custom_transport_config.datagram_send_buffer_size(1024);
    ///
    /// // Create a ServerConfigBuilder with the custom transport configuration and default TLS settings
    /// let server_config = ServerConfig::builder()
    ///     .with_bind_default(4433)
    ///     .with_custom_transport(identity, custom_transport_config)
    ///     .unwrap()
    ///     .build();
    /// ```
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_custom_transport(
        self,
        identity: Identity,
        quic_transport_config: QuicTransportConfig,
    ) -> Result<ServerConfigBuilder<states::WantsTransportConfigServer>, InvalidIdentity> {
        use crate::tls::server::build_default_tls_config;

        let crypto = quic_server_crypto(build_default_tls_config(identity)?)
            .expect("the default TLS configuration secures QUIC");
        let quic_endpoint_config = quinn::EndpointConfig::default();

        Ok(self.with(
            crypto,
            quic_endpoint_config,
            TransportBuilder::Custom(quic_transport_config),
        ))
    }

    /// Configures the server with both a custom TLS configuration and a custom QUIC transport
    /// configuration.
    ///
    /// This method is designed for advanced users who require full control over both the TLS
    /// and transport settings. It allows you to pass a preconfigured [`TlsServerConfig`] and
    /// a custom [`QuicTransportConfig`] to fine-tune both layers of the server configuration.
    ///
    /// # Parameters
    ///
    /// - `tls_config`: A custom [`TlsServerConfig`] instance that allows you to specify
    ///   detailed TLS settings, such as ciphersuites, certificate verification, and more. It must
    ///   be able to secure QUIC connections (see the documentation of [`Self::with_custom_tls`]).
    /// - `quic_transport_config`: A custom [`QuicTransportConfig`] instance that allows you to specify
    ///   various QUIC transport-layer settings according to your requirements.
    ///
    /// # Receive limits
    ///
    /// `quic_transport_config` is used as given, so its limits are the caller's to set.
    /// [`QuicTransportConfig::default`] leaves the connection receive window unlimited, which
    /// lets a peer make this endpoint buffer a full stream receive window on every stream it may
    /// open (about 250 MB per connection with quinn's defaults) before the application reads
    /// anything. Bound it with [`QuicTransportConfig::receive_window`] or
    /// [`receive_window`](ServerConfigBuilder::receive_window), though not below 8/7 of the
    /// stream limits times the stream receive window: data on streams the application is not
    /// reading could then stall the stream it is reading (see
    /// [`receive_window`](ServerConfigBuilder::receive_window)). Each connection also allocates
    /// state in proportion to the stream limits when it is created. Connections get the whole
    /// receive window and stream limits from the start, not only once their session is
    /// accepted. The builder's own transport configuration keeps quinn's stream receive window
    /// but allows 16 streams of each kind rather than 100, and bounds the receive window at
    /// 45,714,286 bytes (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// # Datagrams
    ///
    /// quinn advertises the `datagram_receive_buffer_size` of `quic_transport_config`, up to
    /// 65,535 bytes, as the largest datagram this endpoint takes, but refuses one larger than
    /// that buffer less 32 bytes (on 64-bit targets), and closes the connection for it. Below
    /// about 1,500 bytes, a peer that keeps to the advertised limit, as
    /// [`Connection::max_datagram_size`](crate::Connection::max_datagram_size) does, can
    /// therefore close the connection with a datagram: keep the buffer at least 32 bytes larger
    /// than the largest datagram the peer may send.
    ///
    /// # ALPN
    ///
    /// If `tls_config` has no [`alpn_protocols`](rustls::ServerConfig::alpn_protocols), they
    /// are set to [`WEBTRANSPORT_ALPN`], so the server refuses clients that do not offer
    /// HTTP/3. Protocols the caller set are kept as they are.
    /// Each has to be 1 to 255 bytes long, and together, with a length byte each, they may
    /// take at most 32,768 bytes, or the configuration is refused.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTlsConfig`] if `tls_config` cannot secure QUIC connections, as
    /// [`with_custom_tls`](Self::with_custom_tls) does.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_custom_tls_and_transport(
        self,
        mut tls_config: TlsServerConfig,
        quic_transport_config: QuicTransportConfig,
    ) -> Result<ServerConfigBuilder<states::WantsTransportConfigServer>, InvalidTlsConfig> {
        default_alpn(&mut tls_config.alpn_protocols);
        let crypto = quic_server_crypto(tls_config)?;
        let quic_endpoint_config = quinn::EndpointConfig::default();

        Ok(self.with(
            crypto,
            quic_endpoint_config,
            TransportBuilder::Custom(quic_transport_config),
        ))
    }

    /// Directly builds [`ServerConfig`] skipping TLS and transport configuration.
    ///
    /// Both TLS and transport configuration is given by [`quic_config`](QuicServerConfig). Its
    /// TLS configuration is used as given, so it has to name the ALPN protocols itself.
    ///
    /// Nor can its TLS configuration be checked, as quinn holds it. If rustls cannot secure
    /// QUIC connections with it (see the errors of [`with_custom_tls`](Self::with_custom_tls)),
    /// quinn panics when the first client connects, while it holds the endpoint's lock, and the
    /// process aborts.
    ///
    /// # Receive limits
    ///
    /// The transport configuration of `quic_config` is used as given, so its limits are the
    /// caller's to set. [`QuicTransportConfig::default`], which [`QuicServerConfig`] uses unless
    /// given another, leaves the connection receive window unlimited: a peer can then make this
    /// endpoint buffer a full stream receive window on every stream it may open (about 250 MB
    /// per connection with quinn's defaults) before the application reads anything. Bound it
    /// with [`QuicTransportConfig::receive_window`], though not below 8/7 of
    /// the stream limits times the stream receive window (see
    /// [`receive_window`](ServerConfigBuilder::receive_window)). Each connection also allocates
    /// state in proportion to the stream limits when it is created. Connections get the whole
    /// receive window and stream limits from the start, not only once their session is
    /// accepted. The builder's own transport configuration keeps quinn's stream receive window
    /// but allows 16 streams of each kind rather than 100, and bounds the receive window at
    /// 45,714,286 bytes (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// # Datagrams
    ///
    /// quinn advertises the `datagram_receive_buffer_size` of the transport configuration of
    /// `quic_config`, up to 65,535 bytes, as the largest datagram this endpoint takes, but
    /// refuses one larger than that buffer less 32 bytes (on 64-bit targets), and closes the
    /// connection for it. Below about 1,500 bytes, a peer that keeps to the advertised limit, as
    /// [`Connection::max_datagram_size`](crate::Connection::max_datagram_size) does, can
    /// therefore close the connection with a datagram: keep the buffer at least 32 bytes larger
    /// than the largest datagram the peer may send.
    ///
    /// # Handshake timeout
    ///
    /// The configuration gets the default
    /// [`handshake_timeout`](ServerConfigBuilder::handshake_timeout) of 10 seconds. Change it with
    /// [`ServerConfig::set_handshake_timeout`].
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn build_with_quic_config(self, quic_config: QuicServerConfig) -> ServerConfig {
        ServerConfig {
            bind_address_config: self.0.bind_address_config,
            endpoint_config: quinn::EndpointConfig::default(),
            quic_config,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            accept_upper_case_header_names: false,
            pre_session: None,
        }
    }

    fn with(
        self,
        crypto: Arc<quinn::crypto::rustls::QuicServerConfig>,
        endpoint_config: quinn::EndpointConfig,
        transport: TransportBuilder,
    ) -> ServerConfigBuilder<states::WantsTransportConfigServer> {
        ServerConfigBuilder(states::WantsTransportConfigServer {
            bind_address_config: self.0.bind_address_config,
            crypto,
            endpoint_config,
            transport,
            migration: true,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            accept_upper_case_header_names: false,
        })
    }
}

impl ServerConfigBuilder<states::WantsTransportConfigServer> {
    /// Completes configuration process.
    ///
    /// The TLS configuration was checked when it was given, so this cannot fail.
    #[must_use]
    pub fn build(self) -> ServerConfig {
        let mut quic_config = quinn::ServerConfig::with_crypto(self.0.crypto);

        let (transport, pre_session) = match self.0.transport {
            TransportBuilder::Default(options) => {
                let transport = Arc::new(options.transport_config());
                let pre_session =
                    options
                        .pre_session()
                        .map(|(staged, session_limits)| PreSessionTransport {
                            transport: Arc::new(staged.transport_config()),
                            session_transport: transport.clone(),
                            session_limits,
                        });
                (transport, pre_session)
            }
            TransportBuilder::Custom(transport) => (Arc::new(transport), None),
        };
        quic_config.transport_config(transport);
        quic_config.migration(self.0.migration);

        ServerConfig {
            bind_address_config: self.0.bind_address_config,
            endpoint_config: self.0.endpoint_config,
            quic_config,
            handshake_timeout: self.0.handshake_timeout,
            accept_upper_case_header_names: self.0.accept_upper_case_header_names,
            pre_session,
        }
    }

    /// Maximum duration of inactivity to accept before timing out the connection.
    ///
    /// The true idle timeout is the minimum of this and the peer's own max idle timeout. `None`
    /// represents an infinite timeout.
    ///
    /// **WARNING**: If a peer or its network path malfunctions or acts maliciously, an infinite
    /// idle timeout can result in permanently hung futures!
    pub fn max_idle_timeout(
        mut self,
        idle_timeout: Option<Duration>,
    ) -> Result<Self, InvalidIdleTimeout> {
        let idle_timeout = idle_timeout
            .map(quinn::IdleTimeout::try_from)
            .transpose()
            .map_err(|_| InvalidIdleTimeout)?;

        self.0.transport.max_idle_timeout(idle_timeout);

        Ok(self)
    }

    /// Period of inactivity before sending a keep-alive packet
    ///
    /// Keep-alive packets prevent an inactive but otherwise healthy connection from timing out.
    ///
    /// `None` to disable, which is the default. Only one side of any given connection needs keep-alive
    /// enabled for the connection to be preserved. Must be set lower than the
    /// [`max_idle_timeout`](Self::max_idle_timeout) of both peers to be effective.
    pub fn keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.0.transport.keep_alive_interval(interval);
        self
    }

    /// Maximum time a client has to request its WebTransport session, and that each answer to
    /// the request may take.
    ///
    /// The deadline starts when an [`IncomingSession`](crate::endpoint::IncomingSession) is
    /// awaited and ends when it yields the [`SessionRequest`](crate::endpoint::SessionRequest):
    /// within it the client has to complete the QUIC handshake, then send its HTTP/3 SETTINGS and
    /// its session request. Once it passes, the future resolves to
    /// [`ConnectionError::TimedOut`](crate::error::ConnectionError::TimedOut) and the server
    /// closes the connection: if the QUIC handshake has completed, with `H3_MISSING_SETTINGS` if
    /// the SETTINGS never came and `H3_NO_ERROR` if they did; if not, quinn abandons the
    /// connection, which the client sees closed with no HTTP/3 error code.
    /// The [`max_idle_timeout`](Self::max_idle_timeout) does not bound this phase: any packet from
    /// the client, a keep-alive included, restarts it.
    ///
    /// Each of the [`SessionRequest`](crate::endpoint::SessionRequest) methods that answer the
    /// request then gets the same time again, counted from the first poll of its future, to
    /// deliver the answer, which a client could otherwise hold up by withholding flow control
    /// credit or acknowledgements. Between the two the application holds the
    /// [`SessionRequest`](crate::endpoint::SessionRequest), and no deadline applies.
    ///
    /// The default is 10 seconds. `None` removes the deadline: a client can then hold a
    /// connection, and the task awaiting it, for as long as it keeps the connection alive.
    pub fn handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.handshake_timeout = timeout;
        self
    }

    /// Whether to accept header field names with upper-case letters from clients, lower-casing
    /// them, rather than refuse the request as malformed. Off by default, as RFC 9114 §4.2
    /// requires.
    ///
    /// Releases of this crate from before it checked headers sent names as the application
    /// wrote them, `Authorization` for example. A server that refuses such names, as this one
    /// does by default, cannot serve those clients: it stops their request stream with
    /// `H3_MESSAGE_ERROR`, and logs at debug level which rule the request broke. Turn this on
    /// where such clients must still be served, and off again once they are gone.
    ///
    /// It lets a deployment move to this release without an outage:
    /// 1. upgrade the servers, with this on: they serve old clients and new ones, and send
    ///    names in lower case, which old clients accept;
    /// 2. upgrade the clients;
    /// 3. turn this off.
    ///
    /// Old clients look response headers up by exact name, so one that looks up a name with
    /// upper-case letters stops finding it at step 1, and has to look up the lower-case name.
    ///
    /// Only regular field names are lower-cased, before fields with the same name are joined.
    /// Every other rule still applies, so a request with an upper-case pseudo-header name, a
    /// pseudo-header field after a regular one, a connection-specific field, or a value with a
    /// control character other than horizontal tab (U+0000 to U+001F but U+0009, U+007F, or
    /// U+0080 to U+009F) is refused.
    pub fn accept_upper_case_header_names(mut self, enabled: bool) -> Self {
        self.0.accept_upper_case_header_names = enabled;
        self
    }

    /// Maximum number of bytes a client may send across all streams of a connection before it
    /// has to wait for the application to read some of them.
    ///
    /// This bounds the stream data each connection buffers: a client can make this endpoint
    /// hold up to this many bytes of it per connection before the application reads anything,
    /// including data on streams the application has not accepted. It also limits a
    /// connection's throughput to about this many bytes per round trip.
    ///
    /// The memory behind that data can be more. quinn keeps each received packet whole while
    /// any stream data it carries is unread, and compacts a stream once the packets it keeps
    /// exceed its data by more than 32 KB and by more than half as much again. A client that
    /// sends its data in small pieces, each in a packet of its own, can thus make a stream hold
    /// its data and 32 KB more, or 2.5 times its data if that is more.
    ///
    /// Until the application accepts a connection's session, with
    /// [`SessionRequest::accept`](crate::endpoint::SessionRequest::accept) or
    /// [`accept_with_headers`](crate::endpoint::SessionRequest::accept_with_headers), an
    /// [`Endpoint`](crate::Endpoint) grants the connection at most 65,536 bytes of this window,
    /// and lets the client have at most 8 unidirectional and 3 bidirectional streams open (or
    /// as many as [`max_concurrent_uni_streams`](Self::max_concurrent_uni_streams) and
    /// [`max_concurrent_bidi_streams`](Self::max_concurrent_bidi_streams) allow, if fewer):
    /// its HTTP/3 control and QPACK streams, its session request, the streams the endpoint
    /// takes in for the session meanwhile, and one more of each kind. Accepting the session
    /// raises the window and the stream limits to the configured ones, and a client that sends
    /// stream data ahead of the response, or opens more streams, gets the rest about a round
    /// trip later.
    ///
    /// A client the application never accepts can thus make this endpoint hold about 0.4 MB
    /// per connection for its streams. One that sent a byte on each stream it could open in
    /// each of its packets, each packet filled out with a datagram the endpoint drops, held
    /// 0.38 MB of heap per connection on macOS, of which 0.10 MB was the connection itself,
    /// and 6.3 MB with 100 streams of each kind allowed from the start, as quinn's default
    /// transport configuration allows them when the caller supplies it. Where quinn receives
    /// with UDP GRO, as on Linux, packets that arrive together share one buffer of up to 64 KB
    /// that quinn counts per packet, so a stream may hold more there; that was not measured.
    /// About 1,250,000 bytes of datagrams come on top once the session request has arrived.
    ///
    /// This takes the transport configuration the builder makes: with one the caller supplied,
    /// set through `ServerConfig::quic_config_mut` included, and on a quinn endpoint made from
    /// `ServerConfig::quic_config`, connections get the whole window and the configured stream
    /// limits from the start.
    ///
    /// By default the window has room for a full
    /// [`stream_receive_window`](Self::stream_receive_window) on every stream the client may
    /// have open, and a seventh more:
    /// ([`max_concurrent_bidi_streams`](Self::max_concurrent_bidi_streams) +
    /// [`max_concurrent_uni_streams`](Self::max_concurrent_uni_streams)) ×
    /// `stream_receive_window` × 8/7, rounded up and at most [`VarInt::MAX`], which is
    /// 45,714,286 bytes with the defaults. The seventh is there because quinn returns the
    /// credit the application frees to the client only once it amounts to an eighth of this
    /// window. Data the client sends on streams the application is not reading then cannot
    /// keep the stream it is reading from getting credit, so the application may read streams
    /// one at a time. That holds for the streams the client opens: on bidirectional streams
    /// this endpoint opens, the client's replies take from the same window, so the application
    /// has to read them or stop them. [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits) gives what other stream
    /// windows and limits cost and allow.
    ///
    /// Setting this replaces the derived window. Below 8/7 of the streams' windows it is a
    /// hazard: once data on streams the application is not reading, streams it has not yet
    /// taken from [`Connection::accept_uni`](crate::Connection::accept_uni) or
    /// [`Connection::accept_bi`](crate::Connection::accept_bi) among them, holds more than 7/8
    /// of the window, the client gets no more credit for the stream the application is
    /// reading. Neither side can then make progress, until the connection's idle timeout ends
    /// it, or for ever with keep-alive on. With a smaller window, every stream has to be read
    /// concurrently or stopped. [`VarInt::MAX`] removes the bound, as quinn's own default
    /// does.
    ///
    /// Values below 1,024 bytes are raised to 1,024: with a window of `0` the client could not
    /// send even its SETTINGS, and every connection would end in the
    /// [`handshake_timeout`](Self::handshake_timeout).
    ///
    /// Nothing is derived for a transport configuration the caller supplied: this sets its
    /// window, and if not called, its own window applies.
    pub fn receive_window(mut self, value: VarInt) -> Self {
        self.0
            .transport
            .receive_window(value.max(VarInt::from_u32(MIN_RECEIVE_WINDOW)));
        self
    }

    /// Maximum number of bytes a client may send on any one stream before it has to wait for
    /// the application to read from that stream.
    ///
    /// A client can make this endpoint buffer up to this many bytes on each stream it opens,
    /// and in reply on each stream this endpoint opens, within the connection's
    /// [`receive_window`](Self::receive_window).
    ///
    /// It also bounds what a client sends on one stream, however fast the path, to about 0.95
    /// of this window per round trip: quinn returns the credit as the application reads, an
    /// eighth of the window at a time. A smaller window lowers the stream data a client can
    /// make this endpoint hold, through the derived [`receive_window`](Self::receive_window),
    /// and slows each stream in proportion: [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits) gives what the default and
    /// smaller windows measured.
    ///
    /// The default is 1,250,000 bytes. HTTP/3 expects at least 1,024 bytes (RFC 9114, section
    /// 6.2), so smaller values are raised to 1,024: with a window of `0` the client could not
    /// send even its SETTINGS, and every connection would end in the
    /// [`handshake_timeout`](Self::handshake_timeout).
    pub fn stream_receive_window(mut self, value: VarInt) -> Self {
        self.0
            .transport
            .stream_receive_window(value.max(VarInt::from_u32(MIN_RECEIVE_WINDOW)));
        self
    }

    /// Maximum number of bidirectional streams a client may have open at once.
    ///
    /// A stream counts from the moment the client opens it until it is closed, whether or not
    /// the application has accepted it. Every WebTransport session takes one for its request,
    /// so a value of `0` is raised to `1`. With
    /// [`stream_receive_window`](Self::stream_receive_window) and the unidirectional limit it
    /// sets the default [`receive_window`](Self::receive_window), to which each stream allowed
    /// adds 8/7 of the stream window (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// An [`Endpoint`](crate::Endpoint) lets a client have at most 3 bidirectional streams
    /// open until the application accepts its session, and raises the limit to this value
    /// then (see [`receive_window`](Self::receive_window)). Each connection allocates state
    /// for each stream its limit allows, so with a transport configuration of the caller's,
    /// which gets this limit from the start, each connection attempt, even an unauthenticated
    /// one, costs memory and time in proportion to this value before its handshake.
    ///
    /// The default is 16, which leaves the session 15 bidirectional streams the client may
    /// open at once.
    pub fn max_concurrent_bidi_streams(mut self, value: u16) -> Self {
        self.0
            .transport
            .max_concurrent_bidi_streams(value.max(MIN_SERVER_BIDI_STREAMS));
        self
    }

    /// Maximum number of unidirectional streams a client may have open at once.
    ///
    /// A stream counts from the moment the client opens it until it is closed, whether or not
    /// the application has accepted it. A client's HTTP/3 control stream takes one for the
    /// whole connection, and its QPACK streams, which browsers open, two more, so HTTP/3
    /// requires allowing at least 3 (RFC 9114, section 6.2) and smaller values are raised to
    /// 3. With [`stream_receive_window`](Self::stream_receive_window) and the bidirectional
    /// limit it sets the default [`receive_window`](Self::receive_window), to which each stream
    /// allowed adds 8/7 of the stream window (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// An [`Endpoint`](crate::Endpoint) lets a client have at most 8 unidirectional streams
    /// open until the application accepts its session, and raises the limit to this value
    /// then (see [`receive_window`](Self::receive_window)). Each connection allocates state
    /// for each stream its limit allows, so with a transport configuration of the caller's,
    /// which gets this limit from the start, each connection attempt, even an unauthenticated
    /// one, costs memory and time in proportion to this value before its handshake.
    ///
    /// The default is 16, which leaves the session 15 unidirectional streams a client of this
    /// crate may open at once, and 13 for a browser.
    pub fn max_concurrent_uni_streams(mut self, value: u16) -> Self {
        self.0
            .transport
            .max_concurrent_uni_streams(value.max(MIN_UNI_STREAMS));
        self
    }

    /// Whether to allow clients to migrate to new addresses.
    ///
    /// Improves behavior for clients that move between different internet connections or suffer NAT
    /// rebinding. Enabled by default.
    pub fn allow_migration(mut self, value: bool) -> Self {
        self.0.migration = value;
        self
    }
}

/// Client configuration.
///
///
/// You can create an instance of `ClientConfig` using its builder pattern by calling
/// the [`builder()`](Self::builder) method.
/// Once you have an instance, you can further customize it by chaining method calls
/// to set various configuration options.
///
/// ## Configuration Builder States
///
/// The configuration process follows a *state-based builder pattern*, where the client
/// configuration progresses through *3* states.
///
/// ### 1. `WantsBindAddress`
///
/// The caller must supply a binding address for the client.
/// The following options are mutually exclusive:
///
///   - [`with_bind_default`](ClientConfigBuilder::with_bind_default): configures to use
///     the default bind address. This is generally the *default* choice for a client.
///   - [`with_bind_config`](ClientConfigBuilder::with_bind_config): configures
///     binding to an address determined by a configuration preset.
///   - [`with_bind_address`](ClientConfigBuilder::with_bind_address): configures
///     binding to a custom-specified socket address.
///   - [`with_bind_address_v6`](ClientConfigBuilder::with_bind_address_v6): configures
///     binding to a custom-specified socket address for *IPv6*, along with the [dual stack
///     configuration](Ipv6DualStackConfig).
///   - [`with_bind_socket`](ClientConfigBuilder::with_bind_socket): configures
///     binding directly to a custom-specified socket.
///
/// Only one of these options can be selected during the client configuration process.
///
/// #### Examples:
///
/// ```
/// use wtransport::ClientConfig;
///
/// ClientConfig::builder().with_bind_default();
/// ```
///
/// ### 2. `WantsRootStore`
///
/// The caller must supply a TLS root store configuration for server certificate validation.
/// The following options are mutually exclusive:
///
/// - [`with_native_certs`](ClientConfigBuilder::with_native_certs): configures to use
///   root certificates found in the platform's native certificate store, or in the files the
///   `SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables name if either is set. This is
///   the *default* configuration as it uses root store installed on the current machine.
/// - [`with_server_certificate_hashes`][cert_hashes]: configures the client to accept
///   *some* certificates mapped to hashes. This can be used to connect to self signed
///   certificates securely, where the hash of the certificate is shared in advance
///   through some other mechanism (such as an invite link).
#[cfg_attr(
    feature = "dangerous-configuration",
    doc = " - (**insecure**) [`with_no_cert_validation`](ClientConfigBuilder::with_no_cert_validation):",
    doc = "   configure to skip server certificate validation. This might be handy for testing purpose",
    doc = "   to accept *self-signed* certificate, but you should almost always prefer",
    doc = "   [`with_server_certificate_hashes`][cert_hashes] for that use case."
)]
/// - [`with_custom_tls`](ClientConfigBuilder::with_custom_tls): sets the TLS client
///   configuration manually.
#[cfg_attr(
    feature = "quinn",
    doc = " - [`with_custom_transport`](ClientConfigBuilder::with_custom_transport): sets the QUIC",
    doc = "   transport configuration manually (using default TLS).",
    doc = " - [`with_custom_tls_and_transport`](ClientConfigBuilder::with_custom_tls_and_transport):",
    doc = "   sets both a custom TLS and QUIC transport configuration.",
    doc = " - [`build_with_quic_config`](ClientConfigBuilder::build_with_quic_config): directly",
    doc = "   builds [`ClientConfig`] providing both TLS and QUIC transport configuration given by",
    doc = "   [`quic_config`](QuicClientConfig)."
)]
#[cfg_attr(
    not(feature = "quinn"),
    doc = " - With the `quinn` feature, `with_custom_transport`, `with_custom_tls_and_transport`",
    doc = "   and `build_with_quic_config` take a QUIC configuration of the caller's."
)]
///
/// Only one of these options can be selected during the client configuration process.
///
/// [cert_hashes]: ClientConfigBuilder::with_server_certificate_hashes
///
/// #### Examples:
/// ```
/// use wtransport::ClientConfig;
///
/// ClientConfig::builder()
///     .with_bind_default()
///     .with_native_certs();
/// ```
///
/// ### 3. `WantsTransportConfigClient`
///
/// The caller can supply *additional* transport configurations.
/// Multiple options can be given at this stage. Once the configuration is completed, it is possible
/// to finalize with the method [`build()`](ClientConfigBuilder::build).
///
/// All these options can be omitted in the configuration; default values will be used.
///
/// - [`max_idle_timeout`](ClientConfigBuilder::max_idle_timeout)
/// - [`keep_alive_interval`](ClientConfigBuilder::keep_alive_interval)
/// - [`handshake_timeout`](ClientConfigBuilder::handshake_timeout)
/// - [`receive_window`](ClientConfigBuilder::receive_window)
/// - [`stream_receive_window`](ClientConfigBuilder::stream_receive_window)
/// - [`max_concurrent_bidi_streams`](ClientConfigBuilder::max_concurrent_bidi_streams)
/// - [`max_concurrent_uni_streams`](ClientConfigBuilder::max_concurrent_uni_streams)
/// - [`dns_resolver`](ClientConfigBuilder::dns_resolver)
///
/// #### Examples:
/// ```
/// use std::time::Duration;
/// use wtransport::ClientConfig;
///
/// let client_config = ClientConfig::builder()
///     .with_bind_default()
///     .with_native_certs()
///     .max_idle_timeout(Some(Duration::from_secs(30)))
///     .unwrap()
///     .keep_alive_interval(Some(Duration::from_secs(3)))
///     .build();
/// ```
#[derive(Debug)]
pub struct ClientConfig {
    pub(crate) bind_address_config: BindAddressConfig,
    pub(crate) endpoint_config: quinn::EndpointConfig,
    pub(crate) quic_config: quinn::ClientConfig,
    pub(crate) dns_resolver: Arc<dyn DnsResolver + Send + Sync>,
    pub(crate) handshake_timeout: Option<Duration>,
    pub(crate) accept_upper_case_header_names: bool,
}

impl ClientConfig {
    /// Creates a builder to build up the client configuration.
    ///
    /// For more information, see the [`ClientConfigBuilder`] documentation.
    pub fn builder() -> ClientConfigBuilder<states::WantsBindAddress> {
        ClientConfigBuilder::default()
    }

    /// Allows setting a custom [`DnsResolver`] for this configuration.
    ///
    /// Default resolver is [`TokioDnsResolver`].
    pub fn set_dns_resolver<R>(&mut self, dns_resolver: R)
    where
        R: DnsResolver + Send + Sync + 'static,
    {
        self.dns_resolver = Arc::new(dns_resolver);
    }

    /// Returns the handshake timeout.
    ///
    /// See [`ClientConfigBuilder::handshake_timeout`].
    pub fn handshake_timeout(&self) -> Option<Duration> {
        self.handshake_timeout
    }

    /// Sets the handshake timeout, `None` removing it.
    ///
    /// See [`ClientConfigBuilder::handshake_timeout`].
    #[cfg_attr(
        feature = "quinn",
        doc = " A configuration from \
            [`build_with_quic_config`](ClientConfigBuilder::build_with_quic_config) starts with \
            the default of 10 seconds."
    )]
    pub fn set_handshake_timeout(&mut self, timeout: Option<Duration>) {
        self.handshake_timeout = timeout;
    }

    /// Returns whether header field names with upper-case letters are accepted from servers.
    ///
    /// See [`ClientConfigBuilder::accept_upper_case_header_names`].
    pub fn accept_upper_case_header_names(&self) -> bool {
        self.accept_upper_case_header_names
    }

    /// Sets whether header field names with upper-case letters are accepted from servers.
    ///
    /// See [`ClientConfigBuilder::accept_upper_case_header_names`].
    pub fn set_accept_upper_case_header_names(&mut self, enabled: bool) {
        self.accept_upper_case_header_names = enabled;
    }

    /// Returns a reference to the inner QUIC endpoint configuration.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_endpoint_config(&self) -> &quinn::EndpointConfig {
        &self.endpoint_config
    }

    /// Returns a mutable reference to the inner QUIC endpoint configuration.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_endpoint_config_mut(&mut self) -> &mut quinn::EndpointConfig {
        &mut self.endpoint_config
    }

    /// Returns a reference to the inner QUIC configuration.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_config(&self) -> &quinn::ClientConfig {
        &self.quic_config
    }

    /// Returns a mutable reference to the inner QUIC configuration.
    ///
    /// A TLS configuration set through it cannot be checked, as quinn holds it. If rustls
    /// cannot secure QUIC connections with it (see the errors of
    /// [`with_custom_tls`](ClientConfigBuilder::with_custom_tls)), quinn panics in
    /// [`Endpoint::connect`](crate::Endpoint::connect), while it holds the endpoint's lock,
    /// and the process aborts.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn quic_config_mut(&mut self) -> &mut quinn::ClientConfig {
        &mut self.quic_config
    }
}

impl Default for ClientConfig {
    /// A client configuration bound to any address that trusts the root certificates
    /// [`with_native_certs`](ClientConfigBuilder::with_native_certs) loads, which are the files
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` name instead of the platform's store if either is set.
    fn default() -> Self {
        ClientConfig::builder()
            .with_bind_default()
            .with_native_certs()
            .build()
    }
}

/// Client builder configuration.
///
/// The builder might have different state at compile time.
///
/// # Example
/// ```no_run
/// # use std::net::Ipv4Addr;
/// # use std::net::SocketAddr;
/// # use wtransport::ClientConfig;
/// let config = ClientConfig::builder().with_bind_default();
/// ```
#[must_use]
pub struct ClientConfigBuilder<State>(State);

impl ClientConfigBuilder<states::WantsBindAddress> {
    /// Configures for connecting binding ANY IP (allowing IP dual-stack).
    ///
    /// Bind port will be randomly picked.
    ///
    /// This is equivalent to: [`Self::with_bind_config`] with [`IpBindConfig::InAddrAnyDual`].
    pub fn with_bind_default(self) -> ClientConfigBuilder<states::WantsRootStore> {
        self.with_bind_config(IpBindConfig::InAddrAnyDual)
    }

    /// Sets the binding (local) socket address with a specific [`IpBindConfig`].
    ///
    /// Bind port will be randomly picked.
    pub fn with_bind_config(
        self,
        ip_bind_config: IpBindConfig,
    ) -> ClientConfigBuilder<states::WantsRootStore> {
        let ip_address: IpAddr = ip_bind_config.into_ip();

        match ip_address {
            IpAddr::V4(ip) => self.with_bind_address(SocketAddr::new(ip.into(), 0)),
            IpAddr::V6(ip) => self.with_bind_address_v6(
                SocketAddrV6::new(ip, 0, 0, 0),
                ip_bind_config.into_dual_stack_config(),
            ),
        }
    }

    /// Sets the binding (local) socket address for the endpoint.
    pub fn with_bind_address(
        self,
        address: SocketAddr,
    ) -> ClientConfigBuilder<states::WantsRootStore> {
        ClientConfigBuilder(states::WantsRootStore {
            bind_address_config: BindAddressConfig::from(address),
        })
    }

    /// Sets the binding (local) socket address for the endpoint.
    ///
    /// `dual_stack_config` allows/denies dual stack port binding.
    pub fn with_bind_address_v6(
        self,
        address: SocketAddrV6,
        dual_stack_config: Ipv6DualStackConfig,
    ) -> ClientConfigBuilder<states::WantsRootStore> {
        ClientConfigBuilder(states::WantsRootStore {
            bind_address_config: BindAddressConfig::AddressV6(address, dual_stack_config),
        })
    }

    /// Configures the client to bind to a pre-existing [`UdpSocket`].
    ///
    /// This allows the client to use an already created socket, which can be useful in cases
    /// where socket reuse or specific socket configurations are necessary.
    pub fn with_bind_socket(
        self,
        socket: UdpSocket,
    ) -> ClientConfigBuilder<states::WantsRootStore> {
        ClientConfigBuilder(states::WantsRootStore {
            bind_address_config: BindAddressConfig::Socket(socket),
        })
    }
}

impl ClientConfigBuilder<states::WantsRootStore> {
    /// Configures the client to use native (local) root certificates for server validation.
    ///
    /// This method loads trusted root certificates from the system's certificate store,
    /// ensuring that your client can trust certificates signed by well-known authorities.
    ///
    /// It configures safe default TLS configuration.
    ///
    /// # Environment variables
    ///
    /// If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, the root certificates are loaded only from
    /// the PEM file and the directories they name, and the system's store is not consulted
    /// (see [`build_native_cert_store`]). A variable left over in the environment therefore
    /// decides what the client trusts: one that names a narrower bundle, or a file that is
    /// missing or unreadable, leaves fewer or no root certificates, and every connection to a
    /// server outside them fails certificate verification, while one that names a wider bundle
    /// widens what the client trusts. This method does not fail in either case: each error met
    /// while loading certificates is logged as a warning with `tracing`, and so is a store left
    /// empty, naming the variables in effect.
    pub fn with_native_certs(self) -> ClientConfigBuilder<states::WantsTransportConfigClient> {
        use crate::tls::client::build_default_tls_config;

        let tls_config = build_default_tls_config(Arc::new(build_native_cert_store()), None);
        let endpoint_config = quinn::EndpointConfig::default();
        let transport = TransportBuilder::Default(TransportOptions::default());

        self.with(
            default_client_crypto(tls_config),
            endpoint_config,
            transport,
        )
    }

    /// Configures the client to skip server certificate validation, potentially
    /// compromising security.
    ///
    /// This method is intended for advanced users and should be used with caution. It
    /// configures the client to bypass server certificate validation during the TLS
    /// handshake, effectively trusting any server certificate presented, even if it is
    /// not signed by a trusted certificate authority (CA). Using this method can expose
    /// your application to security risks.
    ///
    /// # Safety Note
    ///
    /// Using [`with_no_cert_validation`] should only be considered when you have a
    /// specific need to disable certificate validation. In most cases, it is strongly
    /// recommended to validate server certificates using trusted root certificates
    /// (e.g., [`with_native_certs`]) to ensure secure communication.
    ///
    /// However, this method can be useful in testing environments or situations where
    /// you intentionally want to skip certificate validation for specific use cases.
    ///
    /// [`with_native_certs`]: #method.with_native_certs
    /// [`with_no_cert_validation`]: #method.with_no_cert_validation
    #[cfg(feature = "dangerous-configuration")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-configuration")))]
    pub fn with_no_cert_validation(
        self,
    ) -> ClientConfigBuilder<states::WantsTransportConfigClient> {
        use crate::tls::client::build_default_tls_config;
        use crate::tls::client::NoServerVerification;
        use rustls::RootCertStore;

        let tls_config = build_default_tls_config(
            Arc::new(RootCertStore::empty()),
            Some(Arc::new(NoServerVerification::new())),
        );

        let endpoint_config = quinn::EndpointConfig::default();
        let transport = TransportBuilder::Default(TransportOptions::default());

        self.with(
            default_client_crypto(tls_config),
            endpoint_config,
            transport,
        )
    }

    /// Configures the client to skip *some* server certificates validation.
    ///
    /// This method configures the client to accept server certificates
    /// whose digests match the specified *SHA-256* hashes and fulfill
    /// some additional constraints (*see notes below*).
    ///
    /// This is useful for scenarios where clients need to accept known
    /// self-signed certificates or certificates from non-standard authorities.
    ///
    /// This method configuration is similar to the
    /// [browser W3C WebTransport API](https://www.w3.org/TR/webtransport/#dom-webtransportoptions-servercertificatehashes).
    ///
    /// # Notes
    ///
    /// - The current time MUST be within the validity period of the certificate.
    /// - The total length of the validity period MUST NOT exceed *two* weeks.
    /// - Only certificates for which the public key algorithm is *ECDSA* with the *secp256r1* are accepted.
    pub fn with_server_certificate_hashes<I>(
        self,
        hashes: I,
    ) -> ClientConfigBuilder<states::WantsTransportConfigClient>
    where
        I: IntoIterator<Item = crate::tls::Sha256Digest>,
    {
        use crate::tls::client::build_default_tls_config;
        use crate::tls::client::ServerHashVerification;
        use rustls::RootCertStore;

        let tls_config = build_default_tls_config(
            Arc::new(RootCertStore::empty()),
            Some(Arc::new(ServerHashVerification::new(hashes))),
        );

        let endpoint_config = quinn::EndpointConfig::default();
        let transport = TransportBuilder::Default(TransportOptions::default());

        self.with(
            default_client_crypto(tls_config),
            endpoint_config,
            transport,
        )
    }

    /// Allows for manual configuration of a custom TLS setup using a provided
    /// [`rustls::ClientConfig`], which must be able to secure QUIC connections (see
    /// *Errors* below). A suitable configuration can be obtained using
    /// [`rustls::crypto::aws_lc_rs::default_provider`], whose first key exchange group is
    /// the hybrid post-quantum X25519MLKEM768, with a set of versions containing
    /// [`rustls::version::TLS13`].
    ///
    /// This method is provided for advanced users who need fine-grained control over the
    /// TLS configuration. It allows you to pass a preconfigured [`rustls::ClientConfig`]
    /// instance to customize the TLS settings according to your specific requirements.
    ///
    /// For most use cases, it is recommended to use the [`with_native_certs`](Self::with_native_certs)
    /// method to configure TLS with safe defaults.
    ///
    /// # ALPN
    ///
    /// If `tls_config` has no [`alpn_protocols`](rustls::ClientConfig::alpn_protocols), they
    /// are set to [`WEBTRANSPORT_ALPN`], so the client offers HTTP/3 and refuses servers that
    /// do not select it. Protocols the caller set are kept as they are.
    /// Each has to be 1 to 255 bytes long, and together, with a length byte each, they may
    /// take at most 32,768 bytes, or the configuration is refused.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTlsConfig`] if `tls_config` cannot secure QUIC connections. It has to
    /// support TLS 1.3 with a cipher suite usable over QUIC and offer
    /// [`TLS13_AES_128_GCM_SHA256`](rustls::CipherSuite::TLS13_AES_128_GCM_SHA256), which
    /// protects QUIC's initial packets, and its ALPN protocols have to be of a length TLS can
    /// carry (see *ALPN* above). The check makes a rustls QUIC connection from the
    /// configuration, so whatever rustls refuses over QUIC fails here rather than in
    /// [`Endpoint::connect`](crate::Endpoint::connect).
    pub fn with_custom_tls(
        self,
        mut tls_config: TlsClientConfig,
    ) -> Result<ClientConfigBuilder<states::WantsTransportConfigClient>, InvalidTlsConfig> {
        default_alpn(&mut tls_config.alpn_protocols);
        let crypto = quic_client_crypto(tls_config)?;
        let endpoint_config = quinn::EndpointConfig::default();
        let transport = TransportBuilder::Default(TransportOptions::default());

        Ok(self.with(crypto, endpoint_config, transport))
    }

    /// Similar to [`with_native_certs`](Self::with_native_certs), but it allows specifying a custom
    /// QUIC transport configuration.
    ///
    /// # Parameters
    ///
    /// - `quic_transport_config`: A custom [`QuicTransportConfig`] instance that allows you to specify
    ///   various QUIC transport-layer settings according to your requirements.
    ///
    /// # Receive limits
    ///
    /// `quic_transport_config` is used as given, so its limits are the caller's to set.
    /// [`QuicTransportConfig::default`] leaves the connection receive window unlimited, which
    /// lets a server make this endpoint buffer a full stream receive window on every stream it
    /// may open (about 250 MB per connection with quinn's defaults) before the application reads
    /// anything. Bound it with [`QuicTransportConfig::receive_window`] or
    /// [`receive_window`](ClientConfigBuilder::receive_window), though not below 8/7 of the
    /// stream limits times the stream receive window: data on streams the application is not
    /// reading could then stall the stream it is reading (see
    /// [`receive_window`](ClientConfigBuilder::receive_window)). Each connection also allocates
    /// state in proportion to the stream limits when it is created. The builder's own transport
    /// configuration keeps quinn's stream receive window but allows 16 streams of each kind
    /// rather than 100, and bounds the receive window at 45,714,286 bytes (see [Receive windows
    /// and stream limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// # Datagrams
    ///
    /// quinn advertises the `datagram_receive_buffer_size` of `quic_transport_config`, up to
    /// 65,535 bytes, as the largest datagram this endpoint takes, but refuses one larger than
    /// that buffer less 32 bytes (on 64-bit targets), and closes the connection for it. Below
    /// about 1,500 bytes, a peer that keeps to the advertised limit, as
    /// [`Connection::max_datagram_size`](crate::Connection::max_datagram_size) does, can
    /// therefore close the connection with a datagram: keep the buffer at least 32 bytes larger
    /// than the largest datagram the peer may send.
    ///
    /// # Example
    ///
    /// ```
    /// use wtransport::config::QuicTransportConfig;
    /// use wtransport::ClientConfig;
    ///
    /// // Create a custom QuicTransportConfig with specific settings
    /// let mut custom_transport_config = QuicTransportConfig::default();
    /// custom_transport_config.datagram_send_buffer_size(1024);
    ///
    /// // Create a ClientConfigBuilder with the custom transport configuration and default TLS settings
    /// let client_config = ClientConfig::builder()
    ///     .with_bind_default()
    ///     .with_custom_transport(custom_transport_config)
    ///     .build();
    /// ```
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_custom_transport(
        self,
        quic_transport_config: QuicTransportConfig,
    ) -> ClientConfigBuilder<states::WantsTransportConfigClient> {
        use crate::tls::client::build_default_tls_config;

        let tls_config = build_default_tls_config(Arc::new(build_native_cert_store()), None);
        let quic_endpoint_config = quinn::EndpointConfig::default();

        self.with(
            default_client_crypto(tls_config),
            quic_endpoint_config,
            TransportBuilder::Custom(quic_transport_config),
        )
    }

    /// Configures the client with both a custom TLS configuration and a custom QUIC transport
    /// configuration.
    ///
    /// This method is designed for advanced users who require full control over both the TLS
    /// and transport settings. It allows you to pass a preconfigured [`TlsClientConfig`] and
    /// a custom [`QuicTransportConfig`] to fine-tune both layers of the server configuration.
    ///
    /// # Parameters
    ///
    /// - `tls_config`: A custom [`TlsClientConfig`] instance that allows you to specify
    ///   detailed TLS settings, such as ciphersuites, certificate verification, and more. It must
    ///   be able to secure QUIC connections (see the documentation of [`Self::with_custom_tls`]).
    /// - `quic_transport_config`: A custom [`QuicTransportConfig`] instance that allows you to specify
    ///   various QUIC transport-layer settings according to your requirements.
    ///
    /// # Receive limits
    ///
    /// `quic_transport_config` is used as given, so its limits are the caller's to set.
    /// [`QuicTransportConfig::default`] leaves the connection receive window unlimited, which
    /// lets a server make this endpoint buffer a full stream receive window on every stream it
    /// may open (about 250 MB per connection with quinn's defaults) before the application reads
    /// anything. Bound it with [`QuicTransportConfig::receive_window`] or
    /// [`receive_window`](ClientConfigBuilder::receive_window), though not below 8/7 of the
    /// stream limits times the stream receive window: data on streams the application is not
    /// reading could then stall the stream it is reading (see
    /// [`receive_window`](ClientConfigBuilder::receive_window)). Each connection also allocates
    /// state in proportion to the stream limits when it is created. The builder's own transport
    /// configuration keeps quinn's stream receive window but allows 16 streams of each kind
    /// rather than 100, and bounds the receive window at 45,714,286 bytes (see [Receive windows
    /// and stream limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// # Datagrams
    ///
    /// quinn advertises the `datagram_receive_buffer_size` of `quic_transport_config`, up to
    /// 65,535 bytes, as the largest datagram this endpoint takes, but refuses one larger than
    /// that buffer less 32 bytes (on 64-bit targets), and closes the connection for it. Below
    /// about 1,500 bytes, a peer that keeps to the advertised limit, as
    /// [`Connection::max_datagram_size`](crate::Connection::max_datagram_size) does, can
    /// therefore close the connection with a datagram: keep the buffer at least 32 bytes larger
    /// than the largest datagram the peer may send.
    ///
    /// # ALPN
    ///
    /// If `tls_config` has no [`alpn_protocols`](rustls::ClientConfig::alpn_protocols), they
    /// are set to [`WEBTRANSPORT_ALPN`], so the client offers HTTP/3 and refuses servers that
    /// do not select it. Protocols the caller set are kept as they are.
    /// Each has to be 1 to 255 bytes long, and together, with a length byte each, they may
    /// take at most 32,768 bytes, or the configuration is refused.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTlsConfig`] if `tls_config` cannot secure QUIC connections, as
    /// [`with_custom_tls`](Self::with_custom_tls) does.
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn with_custom_tls_and_transport(
        self,
        mut tls_config: TlsClientConfig,
        quic_transport_config: QuicTransportConfig,
    ) -> Result<ClientConfigBuilder<states::WantsTransportConfigClient>, InvalidTlsConfig> {
        default_alpn(&mut tls_config.alpn_protocols);
        let crypto = quic_client_crypto(tls_config)?;
        let quic_endpoint_config = quinn::EndpointConfig::default();

        Ok(self.with(
            crypto,
            quic_endpoint_config,
            TransportBuilder::Custom(quic_transport_config),
        ))
    }

    /// Directly builds [`ClientConfig`] skipping TLS and transport configuration.
    ///
    /// Both TLS and transport configuration is given by [`quic_config`](QuicClientConfig). Its
    /// TLS configuration is used as given, so it has to name the ALPN protocols itself.
    ///
    /// Nor can its TLS configuration be checked, as quinn holds it. If rustls cannot secure
    /// QUIC connections with it (see the errors of [`with_custom_tls`](Self::with_custom_tls)),
    /// quinn panics in [`Endpoint::connect`](crate::Endpoint::connect), while it holds the
    /// endpoint's lock, and the process aborts.
    ///
    /// # Receive limits
    ///
    /// The transport configuration of `quic_config` is used as given, so its limits are the
    /// caller's to set. [`QuicTransportConfig::default`], which [`QuicClientConfig`] uses unless
    /// given another, leaves the connection receive window unlimited: a server can then make
    /// this endpoint buffer a full stream receive window on every stream it may open (about
    /// 250 MB per connection with quinn's defaults) before the application reads anything.
    /// Bound it with [`QuicTransportConfig::receive_window`], though not below 8/7 of the
    /// stream limits times the stream receive window (see
    /// [`receive_window`](ClientConfigBuilder::receive_window)). Each connection also allocates
    /// state in proportion to the stream limits when it is created. The builder's own transport
    /// configuration keeps quinn's stream receive window but allows 16 streams of each kind
    /// rather than 100, and bounds the receive window at 45,714,286 bytes (see [Receive windows
    /// and stream limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// # Datagrams
    ///
    /// quinn advertises the `datagram_receive_buffer_size` of the transport configuration of
    /// `quic_config`, up to 65,535 bytes, as the largest datagram this endpoint takes, but
    /// refuses one larger than that buffer less 32 bytes (on 64-bit targets), and closes the
    /// connection for it. Below about 1,500 bytes, a peer that keeps to the advertised limit, as
    /// [`Connection::max_datagram_size`](crate::Connection::max_datagram_size) does, can
    /// therefore close the connection with a datagram: keep the buffer at least 32 bytes larger
    /// than the largest datagram the peer may send.
    ///
    /// # Handshake timeout
    ///
    /// The configuration gets the default
    /// [`handshake_timeout`](ClientConfigBuilder::handshake_timeout) of 10 seconds. Change it with
    /// [`ClientConfig::set_handshake_timeout`].
    #[cfg(feature = "quinn")]
    #[cfg_attr(docsrs, doc(cfg(feature = "quinn")))]
    pub fn build_with_quic_config(self, quic_config: QuicClientConfig) -> ClientConfig {
        ClientConfig {
            bind_address_config: self.0.bind_address_config,
            endpoint_config: quinn::EndpointConfig::default(),
            quic_config,
            dns_resolver: Arc::<TokioDnsResolver>::default(),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            accept_upper_case_header_names: false,
        }
    }

    fn with(
        self,
        crypto: Arc<quinn::crypto::rustls::QuicClientConfig>,
        endpoint_config: quinn::EndpointConfig,
        transport: TransportBuilder,
    ) -> ClientConfigBuilder<states::WantsTransportConfigClient> {
        ClientConfigBuilder(states::WantsTransportConfigClient {
            bind_address_config: self.0.bind_address_config,
            crypto,
            endpoint_config,
            transport,
            dns_resolver: Arc::<TokioDnsResolver>::default(),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            accept_upper_case_header_names: false,
        })
    }
}

impl ClientConfigBuilder<states::WantsTransportConfigClient> {
    /// Completes configuration process.
    ///
    /// The TLS configuration was checked when it was given, so this cannot fail.
    #[must_use]
    pub fn build(self) -> ClientConfig {
        let mut quic_config = quinn::ClientConfig::new(self.0.crypto);
        quic_config.transport_config(Arc::new(self.0.transport.build()));

        ClientConfig {
            bind_address_config: self.0.bind_address_config,
            endpoint_config: self.0.endpoint_config,
            quic_config,
            dns_resolver: self.0.dns_resolver,
            handshake_timeout: self.0.handshake_timeout,
            accept_upper_case_header_names: self.0.accept_upper_case_header_names,
        }
    }

    /// Maximum duration of inactivity to accept before timing out the connection.
    ///
    /// The true idle timeout is the minimum of this and the peer's own max idle timeout. `None`
    /// represents an infinite timeout.
    ///
    /// **WARNING**: If a peer or its network path malfunctions or acts maliciously, an infinite
    /// idle timeout can result in permanently hung futures!
    pub fn max_idle_timeout(
        mut self,
        idle_timeout: Option<Duration>,
    ) -> Result<Self, InvalidIdleTimeout> {
        let idle_timeout = idle_timeout
            .map(quinn::IdleTimeout::try_from)
            .transpose()
            .map_err(|_| InvalidIdleTimeout)?;

        self.0.transport.max_idle_timeout(idle_timeout);

        Ok(self)
    }

    /// Period of inactivity before sending a keep-alive packet
    ///
    /// Keep-alive packets prevent an inactive but otherwise healthy connection from timing out.
    ///
    /// `None` to disable, which is the default. Only one side of any given connection needs keep-alive
    /// enabled for the connection to be preserved. Must be set lower than the
    /// [`max_idle_timeout`](Self::max_idle_timeout) of both peers to be effective.
    pub fn keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.0.transport.keep_alive_interval(interval);
        self
    }

    /// Maximum time [`Endpoint::connect`](crate::Endpoint::connect) may take once it has parsed
    /// the URL.
    ///
    /// The deadline covers resolving the server's name, the QUIC handshakes of every address
    /// `connect` tries (see "Addresses tried" in [`Endpoint::connect`](crate::Endpoint::connect)),
    /// the server's HTTP/3 SETTINGS and its answer to the session request. Once it passes, the
    /// attempts still in their QUIC handshake are abandoned, and quinn closes them without an
    /// HTTP/3 error code; the client closes the connection whose handshake completed, if there
    /// is one, with `H3_MISSING_SETTINGS` if the SETTINGS never came and `H3_NO_ERROR` if they
    /// did; and `connect` returns
    /// [`ConnectingError::ConnectionError`](crate::error::ConnectingError::ConnectionError) with
    /// [`ConnectionError::TimedOut`](crate::error::ConnectionError::TimedOut), unless no
    /// attempt has completed its QUIC handshake and one has failed other than by timing out,
    /// as when the client refused the certificate of the server at one address while nothing
    /// answered at another: it then returns the error of the earliest address whose attempt
    /// failed that way. The [`max_idle_timeout`](Self::max_idle_timeout) does not bound this
    /// phase: any packet from the server, a keep-alive included, restarts it.
    ///
    /// The default is 10 seconds. `None` removes the deadline: a server can then hold `connect`
    /// for as long as it keeps the connection alive, and if no attempt completes its QUIC
    /// handshake, `connect` ends only once every attempt has failed, an attempt to an address
    /// where nothing answers once the `max_idle_timeout`, or three probe timeouts, about 3
    /// seconds, if that is longer, has passed, and never if there is no idle timeout either.
    pub fn handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.handshake_timeout = timeout;
        self
    }

    /// Whether to accept header field names with upper-case letters in the server's response,
    /// lower-casing them, rather than close the connection with `H3_MESSAGE_ERROR`. Off by
    /// default, as RFC 9114 §4.2 requires.
    ///
    /// Releases of this crate from before it checked headers sent names as the application
    /// wrote them, and a client that refuses such names, as this one does by default, cannot
    /// connect to a server that answers with them. Turn this on where such servers must still
    /// be reached, and off again once they are gone.
    ///
    /// Upgrading the servers first, as
    /// [`ServerConfigBuilder::accept_upper_case_header_names`] describes, needs no client to
    /// turn this on: it is for clients that have to move to this release before their servers.
    ///
    /// It covers the response only. Request header names always reach the server in lower
    /// case, however they were given to
    /// [`ConnectRequestBuilder::add_header`](crate::endpoint::ConnectRequestBuilder::add_header):
    /// a server on an older release that looks a header up by a spelling with upper-case
    /// letters, such as `Authorization`, does not find it, and nothing fails on the client.
    /// Change such a server to look up the lower-case name, or upgrade it, before its clients
    /// move to this release.
    ///
    /// Only regular field names are lower-cased, before fields with the same name are joined.
    /// Every other rule still applies, so a response with an upper-case pseudo-header name, a
    /// pseudo-header field after a regular one, a connection-specific field, or a value with a
    /// control character other than horizontal tab (U+0000 to U+001F but U+0009, U+007F, or
    /// U+0080 to U+009F) is refused.
    pub fn accept_upper_case_header_names(mut self, enabled: bool) -> Self {
        self.0.accept_upper_case_header_names = enabled;
        self
    }

    /// Maximum number of bytes a server may send across all streams of a connection before it
    /// has to wait for the application to read some of them.
    ///
    /// This bounds the stream data each connection buffers: a server can make this endpoint
    /// hold up to this many bytes per connection before the application reads anything,
    /// including data on streams the application has not accepted. It also limits a
    /// connection's throughput to about this many bytes per round trip.
    ///
    /// By default the window has room for a full
    /// [`stream_receive_window`](Self::stream_receive_window) on every stream the server may
    /// have open, and a seventh more:
    /// ([`max_concurrent_bidi_streams`](Self::max_concurrent_bidi_streams) +
    /// [`max_concurrent_uni_streams`](Self::max_concurrent_uni_streams)) ×
    /// `stream_receive_window` × 8/7, rounded up and at most [`VarInt::MAX`], which is
    /// 45,714,286 bytes with the defaults. The seventh is there because quinn returns the
    /// credit the application frees to the server only once it amounts to an eighth of this
    /// window. Data the server sends on streams the application is not reading then cannot
    /// keep the stream it is reading from getting credit, so the application may read streams
    /// one at a time. That holds for the streams the server opens: on bidirectional streams
    /// this endpoint opens, the request stream of the session among them, the server's replies
    /// take from the same window, so the application has to read them or stop them. [Receive
    /// windows and stream limits](crate::config#receive-windows-and-stream-limits) gives what
    /// other stream windows and limits cost and allow.
    ///
    /// Setting this replaces the derived window. Below 8/7 of the streams' windows it is a
    /// hazard: once data on streams the application is not reading, streams it has not yet
    /// taken from [`Connection::accept_uni`](crate::Connection::accept_uni) or
    /// [`Connection::accept_bi`](crate::Connection::accept_bi) among them, holds more than 7/8
    /// of the window, the server gets no more credit for the stream the application is
    /// reading. Neither side can then make progress, until the connection's idle timeout ends
    /// it, or for ever with keep-alive on. With a smaller window, every stream has to be read
    /// concurrently or stopped. [`VarInt::MAX`] removes the bound, as quinn's own default
    /// does.
    ///
    /// Values below 1,024 bytes are raised to 1,024: with a window of `0` the server could not
    /// send even its SETTINGS, and every connection would end in the
    /// [`handshake_timeout`](Self::handshake_timeout).
    ///
    /// Nothing is derived for a transport configuration the caller supplied: this sets its
    /// window, and if not called, its own window applies.
    pub fn receive_window(mut self, value: VarInt) -> Self {
        self.0
            .transport
            .receive_window(value.max(VarInt::from_u32(MIN_RECEIVE_WINDOW)));
        self
    }

    /// Maximum number of bytes a server may send on any one stream before it has to wait for
    /// the application to read from that stream.
    ///
    /// A server can make this endpoint buffer up to this many bytes on each stream it opens,
    /// and in reply on each stream this endpoint opens, within the connection's
    /// [`receive_window`](Self::receive_window).
    ///
    /// It also bounds what a server sends on one stream, the response to a request this
    /// endpoint sends included, however fast the path, to about 0.95 of this window per round
    /// trip: quinn returns the credit as the application reads, an eighth of the window at a
    /// time. A smaller window lowers the stream data a server can make this endpoint hold,
    /// through the derived [`receive_window`](Self::receive_window), and slows each stream in
    /// proportion: [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits) gives what the default and
    /// smaller windows measured.
    ///
    /// The default is 1,250,000 bytes. HTTP/3 expects at least 1,024 bytes (RFC 9114, section
    /// 6.2), so smaller values are raised to 1,024: with a window of `0` the server could not
    /// send even its SETTINGS, and every connection would end in the
    /// [`handshake_timeout`](Self::handshake_timeout).
    pub fn stream_receive_window(mut self, value: VarInt) -> Self {
        self.0
            .transport
            .stream_receive_window(value.max(VarInt::from_u32(MIN_RECEIVE_WINDOW)));
        self
    }

    /// Maximum number of bidirectional streams a server may have open at once.
    ///
    /// A stream counts from the moment the server opens it until it is closed, whether or not
    /// the application has accepted it. Streams this endpoint opens, including the request
    /// stream of each session, do not count, and HTTP/3 does not need the server to open any,
    /// so `0` refuses every bidirectional stream the server opens. With
    /// [`stream_receive_window`](Self::stream_receive_window) and the unidirectional limit it
    /// sets the default [`receive_window`](Self::receive_window), to which each stream allowed
    /// adds 8/7 of the stream window (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// Every connection allocates state for each stream this allows when it is created, before
    /// its handshake, so each connection costs memory and time in proportion to this value.
    ///
    /// The default is 16, all of which the server may open for the session.
    pub fn max_concurrent_bidi_streams(mut self, value: u16) -> Self {
        self.0.transport.max_concurrent_bidi_streams(value);
        self
    }

    /// Maximum number of unidirectional streams a server may have open at once.
    ///
    /// A stream counts from the moment the server opens it until it is closed, whether or not
    /// the application has accepted it. A server's HTTP/3 control stream takes one for the
    /// whole connection, and its QPACK streams, if it opens them, two more, so HTTP/3 requires
    /// allowing at least 3 (RFC 9114, section 6.2) and smaller values are raised to 3. With
    /// [`stream_receive_window`](Self::stream_receive_window) and the bidirectional limit it
    /// sets the default [`receive_window`](Self::receive_window), to which each stream allowed
    /// adds 8/7 of the stream window (see [Receive windows and stream
    /// limits](crate::config#receive-windows-and-stream-limits)).
    ///
    /// Every connection allocates state for each stream this allows when it is created, before
    /// its handshake, so each connection costs memory and time in proportion to this value.
    ///
    /// The default is 16, which leaves the session 15 unidirectional streams a server of this
    /// crate may open at once, and 13 for a server that opens QPACK streams.
    pub fn max_concurrent_uni_streams(mut self, value: u16) -> Self {
        self.0
            .transport
            .max_concurrent_uni_streams(value.max(MIN_UNI_STREAMS));
        self
    }

    /// Sets the *DNS* resolver used during [`Endpoint::connect`](crate::Endpoint::connect).
    ///
    /// Default configuration uses [`TokioDnsResolver`].
    pub fn dns_resolver<R>(mut self, dns_resolver: R) -> Self
    where
        R: DnsResolver + Send + Sync + 'static,
    {
        self.0.dns_resolver = Arc::new(dns_resolver);
        self
    }
}

impl Default for ServerConfigBuilder<states::WantsBindAddress> {
    fn default() -> Self {
        Self(states::WantsBindAddress {})
    }
}

impl Default for ClientConfigBuilder<states::WantsBindAddress> {
    fn default() -> Self {
        Self(states::WantsBindAddress {})
    }
}

#[derive(Debug)]
pub(crate) enum BindAddressConfig {
    AddressV4(SocketAddrV4),
    AddressV6(SocketAddrV6, Ipv6DualStackConfig),
    Socket(UdpSocket),
}

impl BindAddressConfig {
    pub(crate) fn bind_socket(self) -> std::io::Result<UdpSocket> {
        let (bind_address, dual_stack_config) = match self {
            BindAddressConfig::AddressV4(address) => {
                (SocketAddr::from(address), Ipv6DualStackConfig::OsDefault)
            }
            BindAddressConfig::AddressV6(address, ipv6_dual_stack_config) => {
                (SocketAddr::from(address), ipv6_dual_stack_config)
            }
            BindAddressConfig::Socket(socket) => {
                return Ok(socket);
            }
        };

        let domain = match bind_address {
            SocketAddr::V4(_) => SocketDomain::IPV4,
            SocketAddr::V6(_) => SocketDomain::IPV6,
        };

        let socket = Socket::new(domain, SocketType::DGRAM, Some(SocketProtocol::UDP))?;

        match dual_stack_config {
            Ipv6DualStackConfig::OsDefault => {}
            Ipv6DualStackConfig::Deny => socket.set_only_v6(true)?,
            Ipv6DualStackConfig::Allow => socket.set_only_v6(false)?,
        }

        socket.bind(&bind_address.into())?;

        Ok(UdpSocket::from(socket))
    }
}

impl From<SocketAddr> for BindAddressConfig {
    fn from(value: SocketAddr) -> Self {
        match value {
            SocketAddr::V4(address) => BindAddressConfig::AddressV4(address),
            SocketAddr::V6(address) => {
                BindAddressConfig::AddressV6(address, Ipv6DualStackConfig::OsDefault)
            }
        }
    }
}

/// State-types for client/server builder.
pub mod states {
    use super::*;

    /// Config builder state where the caller must supply binding address.
    pub struct WantsBindAddress {}

    /// Config builder state where the caller must supply TLS certificate.
    pub struct WantsIdentity {
        pub(super) bind_address_config: BindAddressConfig,
    }

    /// Config builder state where the caller must supply TLS root store.
    pub struct WantsRootStore {
        pub(super) bind_address_config: BindAddressConfig,
    }

    /// Config builder state where transport properties can be set.
    pub struct WantsTransportConfigServer {
        pub(super) bind_address_config: BindAddressConfig,
        pub(super) crypto: Arc<quinn::crypto::rustls::QuicServerConfig>,
        pub(super) endpoint_config: quinn::EndpointConfig,
        pub(super) transport: TransportBuilder,
        pub(super) migration: bool,
        pub(super) handshake_timeout: Option<Duration>,
        pub(super) accept_upper_case_header_names: bool,
    }

    /// Config builder state where transport properties can be set.
    pub struct WantsTransportConfigClient {
        pub(super) bind_address_config: BindAddressConfig,
        pub(super) crypto: Arc<quinn::crypto::rustls::QuicClientConfig>,
        pub(super) endpoint_config: quinn::EndpointConfig,
        pub(super) transport: TransportBuilder,
        pub(super) dns_resolver: Arc<dyn DnsResolver + Send + Sync>,
        pub(super) handshake_timeout: Option<Duration>,
        pub(super) accept_upper_case_header_names: bool,
    }
}

/// Future resolving domain name.
///
/// See [`DnsResolver::resolve`].
pub trait DnsLookupFuture: Future<Output = std::io::Result<Option<SocketAddr>>> + Send {}

impl<F> DnsLookupFuture for F where F: Future<Output = std::io::Result<Option<SocketAddr>>> + Send {}

/// Future resolving domain name to every IP address it has.
///
/// See [`DnsResolver::resolve_all`].
pub trait DnsLookupAllFuture: Future<Output = std::io::Result<Vec<SocketAddr>>> + Send {}

impl<F> DnsLookupAllFuture for F where F: Future<Output = std::io::Result<Vec<SocketAddr>>> + Send {}

/// A trait for asynchronously resolving domain names to IP addresses using DNS.
///
/// [`Endpoint::connect`](crate::Endpoint::connect) calls
/// [`resolve_all`](Self::resolve_all), and tries the addresses it returns of an address family
/// the client's socket can send to: an IPv4 socket cannot send to IPv6 addresses, nor an IPv6
/// socket that is IPv6-only, or bound to a given IPv6 address, to IPv4 or IPv4-mapped ones. A
/// socket bound to the unspecified IPv6 address and open to IPv4 too, as the default binding
/// is, sends to both. If no address is of such a family, `connect` fails at once with
/// [`ConnectingError::InvalidRemoteAddress`](crate::error::ConnectingError::InvalidRemoteAddress).
///
/// It tries each of those addresses once, at most 8 of them, in the order returned but with
/// the address families alternating, starting with the family of the first address. It
/// starts a QUIC connection attempt to the first, then one to the next each time 250 ms pass
/// without any attempt having completed its QUIC handshake, or at once when an attempt fails,
/// and goes on with the first attempt to complete its QUIC handshake, as RFC 8305 (Happy
/// Eyeballs) has it: the section "Addresses tried" of
/// [`Endpoint::connect`](crate::Endpoint::connect) has the details. An address where nothing
/// answers, as when the packets sent to it are dropped, so delays the connection by 250 ms if
/// it comes before one that answers.
///
/// If no attempt completes its QUIC handshake, `connect` waits for the addresses that have not
/// answered, though an attempt to another address has failed, until the
/// [`handshake_timeout`](ClientConfigBuilder::handshake_timeout) passes or every attempt has
/// failed. It then fails with the error of the earliest address, in the order tried, whose
/// attempt failed other than by timing out, such as one whose server's certificate the client
/// refused, or with [`ConnectionError::TimedOut`](crate::error::ConnectionError::TimedOut) if
/// there is none, as when no address answers. With no handshake timeout, it ends only once
/// every attempt has failed, an attempt to an address where nothing answers once the
/// [`max_idle_timeout`](ClientConfigBuilder::max_idle_timeout), or three probe timeouts, about
/// 3 seconds, if that is longer, has passed, and never if there is no idle timeout either. Only
/// the QUIC handshake is raced: a rejection of the session request, a protocol error or the
/// handshake timeout on the connection to the server at one address is final, with no other
/// address tried.
pub trait DnsResolver: Debug {
    /// Resolves a domain name to one IP address.
    fn resolve(&self, host: &str) -> Pin<Box<dyn DnsLookupFuture>>;

    /// Resolves a domain name to every IP address it has, in the order to prefer them.
    ///
    /// [`Endpoint::connect`](crate::Endpoint::connect) tries them in that order, but with the
    /// address families alternating, starting with the family of the first, and tries at most
    /// 8 of them.
    ///
    /// The default returns the one address [`resolve`](Self::resolve) gives, the only one
    /// `connect` then tries: if nothing answers there, `connect` waits out the whole
    /// [`handshake_timeout`](ClientConfigBuilder::handshake_timeout), and that address may be
    /// of a family the client's socket cannot send to while the name has addresses of the
    /// other.
    fn resolve_all(&self, host: &str) -> Pin<Box<dyn DnsLookupAllFuture>> {
        let lookup = self.resolve(host);

        Box::pin(async move { Ok(lookup.await?.into_iter().collect()) })
    }
}

/// A DNS resolver implementation using the *Tokio* asynchronous runtime.
///
/// Internally, it uses [`tokio::net::lookup_host`], whose first address
/// [`resolve`](DnsResolver::resolve) returns, and all of whose addresses, in the order the
/// system resolver gives them, [`resolve_all`](DnsResolver::resolve_all) does.
#[derive(Default)]
pub struct TokioDnsResolver;

impl DnsResolver for TokioDnsResolver {
    fn resolve(&self, host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
        let host = host.to_string();

        Box::pin(async move { Ok(tokio::net::lookup_host(host).await?.next()) })
    }

    fn resolve_all(&self, host: &str) -> Pin<Box<dyn DnsLookupAllFuture>> {
        let host = host.to_string();

        Box::pin(async move { Ok(tokio::net::lookup_host(host).await?.collect()) })
    }
}

impl Debug for TokioDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokioDnsResolver").finish()
    }
}

impl std::error::Error for InvalidIdleTimeout {}

impl Debug for InvalidIdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("idle timeout value configuration is invalid")
    }
}

impl Display for InvalidIdleTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(self, f)
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::endpoint::endpoint_side;
    use crate::endpoint::SessionRequest;
    use crate::error::ConnectionError;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::send_session_request;
    use crate::tls::Sha256Digest;
    use crate::Endpoint;
    use std::future::IntoFuture;
    use std::task::Poll;
    use tokio::task::JoinHandle;
    use tokio::task::JoinSet;
    use wtransport_proto::frame::Frame;
    use wtransport_proto::ids::SessionId;
    use wtransport_proto::ids::StreamId;
    use wtransport_proto::stream_header::StreamHeader;

    const STREAM_RECEIVE_WINDOW: u64 = DEFAULT_STREAM_RECEIVE_WINDOW as u64;

    /// The connection receive window the builders derive from their defaults.
    const RECEIVE_WINDOW: u64 = 45_714_286;

    /// The number of streams of each kind a peer may open by default.
    const STREAMS: usize = DEFAULT_MAX_CONCURRENT_STREAMS as usize;

    /// More than any stream receive window under test.
    const NEVER_BLOCKS_AFTER: u64 = 2_000_000;

    fn localhost() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    fn self_signed_server() -> (
        ServerConfigBuilder<states::WantsTransportConfigServer>,
        Sha256Digest,
    ) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let builder = ServerConfig::builder()
            .with_bind_address(localhost())
            .with_identity(identity)
            .unwrap();
        (builder, hash)
    }

    fn client_pinning(
        hash: Sha256Digest,
    ) -> ClientConfigBuilder<states::WantsTransportConfigClient> {
        ClientConfig::builder()
            .with_bind_address(localhost())
            .with_server_certificate_hashes([hash])
    }

    /// A transport configuration whose send buffer holds more than any receive window under
    /// test, so its writes block only on the flow control credit the peer grants.
    fn unbounded_sender() -> quinn::TransportConfig {
        let mut transport_config = quinn::TransportConfig::default();
        transport_config.send_window(1 << 30);
        transport_config
    }

    /// Runs a handshake between plain QUIC endpoints with `server_config` and `client_config`,
    /// returning its outcome on the server's and on the client's side.
    async fn try_quic_pair(
        server_config: quinn::ServerConfig,
        client_config: quinn::ClientConfig,
    ) -> (
        Result<quinn::Connection, quinn::ConnectionError>,
        Result<quinn::Connection, quinn::ConnectionError>,
    ) {
        let server = quinn::Endpoint::server(server_config, localhost()).unwrap();
        let client = quinn::Endpoint::client(localhost()).unwrap();
        let connecting = client
            .connect_with(client_config, server.local_addr().unwrap(), "localhost")
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(async { server.accept().await.unwrap().await }, connecting)
        })
        .await
        .expect("the handshake ends")
    }

    /// Connects plain QUIC endpoints that use the QUIC configurations of `server_config` and
    /// `client_config`, returning the server's and the client's side of the connection.
    async fn quic_pair(
        server_config: ServerConfig,
        client_config: ClientConfig,
    ) -> (quinn::Connection, quinn::Connection) {
        let (server_connection, client_connection) =
            try_quic_pair(server_config.quic_config, client_config.quic_config).await;
        (server_connection.unwrap(), client_connection.unwrap())
    }

    fn alpn(connection: &quinn::Connection) -> Option<Vec<u8>> {
        connection
            .handshake_data()
            .unwrap()
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .unwrap()
            .protocol
    }

    fn server_tls(identity: Identity, alpn_protocols: &[&[u8]]) -> TlsServerConfig {
        let mut tls_config = crate::tls::server::build_default_tls_config(identity).unwrap();
        tls_config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
        tls_config
    }

    fn client_tls(server_hash: Sha256Digest, alpn_protocols: &[&[u8]]) -> TlsClientConfig {
        let mut tls_config = crate::tls::client::build_default_tls_config(
            Arc::new(rustls::RootCertStore::empty()),
            Some(Arc::new(crate::tls::client::ServerHashVerification::new([
                server_hash,
            ]))),
        );
        tls_config.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
        tls_config
    }

    /// Opens `uni` unidirectional and `bidi` bidirectional streams on `connection`, starts
    /// each as a stream of WebTransport session 0 and writes to all of them until every write
    /// would wait, returning how many bytes each stream's writes accepted (see
    /// [`write_until_blocked`]).
    ///
    /// Nothing reads the peer's side of these streams, so what the writes accepted is what the
    /// peer holds. Panics if the peer's stream limits do not let a stream open within a second.
    async fn fill_streams(connection: &quinn::Connection, uni: usize, bidi: usize) -> Vec<u64> {
        let session_id =
            SessionId::try_from_session_stream(StreamId::new(VarInt::from_u32(0))).unwrap();
        let mut uni_prefix = Vec::new();
        StreamHeader::new_webtransport(session_id)
            .write(&mut uni_prefix)
            .unwrap();
        let mut bi_prefix = Vec::new();
        Frame::new_webtransport(session_id)
            .write(&mut bi_prefix)
            .unwrap();

        let mut writers = JoinSet::new();
        let mut receivers = Vec::new();
        for _ in 0..uni {
            let stream = opened(connection.open_uni()).await.unwrap();
            writers.spawn(write_until_blocked(stream, uni_prefix.clone()));
        }
        for _ in 0..bidi {
            let (stream, receiver) = opened(connection.open_bi()).await.unwrap();
            receivers.push(receiver);
            writers.spawn(write_until_blocked(stream, bi_prefix.clone()));
        }

        let mut accepted = Vec::new();
        let mut senders = Vec::new();
        while let Some(writer) = writers.join_next().await {
            let (bytes, sender) = writer.unwrap();
            accepted.push(bytes);
            senders.push(sender);
        }
        accepted
    }

    /// The stream `open` opens. Panics if the peer's stream limits do not let it open within a
    /// second.
    async fn opened<F: Future>(open: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(1), open)
            .await
            .expect("the peer lets the stream open")
    }

    /// Writes `prefix` and then filler to `stream` until a write would wait, returning how many
    /// bytes the writes accepted.
    ///
    /// quinn holds a write back only once the stream has used the flow control credit the
    /// peer granted it, or the connection all the credit granted to it, or the sender's send
    /// window is full, and it buffers what it takes without waiting for the network. So with a
    /// send window larger than all the writes, the count is all that the peer lets the stream
    /// take, if the peer's grants have all arrived: those of the handshake, and any it made
    /// since, which the caller has to have waited for.
    async fn write_until_blocked(
        mut stream: quinn::SendStream,
        prefix: Vec<u8>,
    ) -> (u64, quinn::SendStream) {
        let filler = [0xAA; 16 * 1024];
        let mut accepted = 0;
        let mut pending = prefix.as_slice();

        loop {
            if pending.is_empty() {
                assert!(
                    accepted < NEVER_BLOCKS_AFTER,
                    "a stream took {accepted} bytes without blocking"
                );
                pending = &filler;
            }

            match poll_once(stream.write(pending)).await {
                Poll::Ready(written) => {
                    let written = written.unwrap();
                    accepted += written as u64;
                    pending = &pending[written..];
                }
                Poll::Pending => return (accepted, stream),
            }
        }
    }

    /// Waits until `connection`, a client's, has received a `MAX_DATA` frame: the one that
    /// raises the connection receive window as the server accepts the session. Before then,
    /// the server reads too little of the client's streams for quinn to send one.
    async fn connection_window_raised(connection: &quinn::Connection) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while connection.stats().frame_rx.max_data == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the server raises the connection receive window");
    }

    /// Whether `future` is pending when first polled.
    async fn is_pending(future: impl Future) -> bool {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx).is_pending())).await
    }

    #[tokio::test]
    async fn tokio_resolver_gives_every_address_of_a_name() {
        let expected: Vec<SocketAddr> = tokio::net::lookup_host("localhost:4433")
            .await
            .unwrap()
            .collect();

        let resolved = TokioDnsResolver
            .resolve_all("localhost:4433")
            .await
            .unwrap();
        assert_eq!(resolved, expected);

        let first = TokioDnsResolver.resolve("localhost:4433").await.unwrap();
        assert_eq!(first, expected.first().copied());
    }

    #[derive(Debug)]
    struct OneAddressResolver;

    impl DnsResolver for OneAddressResolver {
        fn resolve(&self, _host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
            Box::pin(async { Ok(Some(SocketAddr::from(([192, 0, 2, 1], 4433)))) })
        }
    }

    #[tokio::test]
    async fn resolver_without_resolve_all_gives_its_one_address() {
        let resolved = OneAddressResolver.resolve_all("example.com:4433").await;
        assert_eq!(
            resolved.unwrap(),
            [SocketAddr::from(([192, 0, 2, 1], 4433))]
        );
    }

    #[test]
    fn upper_case_header_names_are_refused_unless_configured() {
        let server = |accept| {
            ServerConfig::builder()
                .with_bind_address(localhost())
                .with_identity(Identity::self_signed(["localhost"]).unwrap())
                .unwrap()
                .accept_upper_case_header_names(accept)
                .build()
        };
        let client = |accept| {
            ClientConfig::builder()
                .with_bind_address(localhost())
                .with_server_certificate_hashes([])
                .accept_upper_case_header_names(accept)
                .build()
        };

        let mut server_config = ServerConfig::builder()
            .with_bind_address(localhost())
            .with_identity(Identity::self_signed(["localhost"]).unwrap())
            .unwrap()
            .build();
        assert!(!server_config.accept_upper_case_header_names());
        server_config.set_accept_upper_case_header_names(true);
        assert!(server_config.accept_upper_case_header_names());
        assert!(server(true).accept_upper_case_header_names());
        assert!(!server(false).accept_upper_case_header_names());

        let mut client_config = ClientConfig::builder()
            .with_bind_address(localhost())
            .with_server_certificate_hashes([])
            .build();
        assert!(!client_config.accept_upper_case_header_names());
        client_config.set_accept_upper_case_header_names(true);
        assert!(client_config.accept_upper_case_header_names());
        assert!(client(true).accept_upper_case_header_names());
        assert!(!client(false).accept_upper_case_header_names());
    }

    #[test]
    fn builders_without_a_caller_transport_use_the_default_transport() {
        let identity = || Identity::self_signed(["localhost"]).unwrap();
        let server = || ServerConfig::builder().with_bind_address(localhost());
        let client = || ClientConfig::builder().with_bind_address(localhost());
        let client_tls = crate::tls::client::build_default_tls_config(
            Arc::new(rustls::RootCertStore::empty()),
            None,
        );

        let assert_default = |transport: TransportBuilder| {
            assert!(matches!(
                transport,
                TransportBuilder::Default(options) if options == TransportOptions::default()
            ));
        };

        assert_default(server().with_identity(identity()).unwrap().0.transport);
        assert_default(
            server()
                .with_custom_tls(crate::tls::server::build_default_tls_config(identity()).unwrap())
                .unwrap()
                .0
                .transport,
        );
        assert_default(client().with_native_certs().0.transport);
        assert_default(client().with_server_certificate_hashes([]).0.transport);
        assert_default(client().with_custom_tls(client_tls).unwrap().0.transport);
        #[cfg(feature = "dangerous-configuration")]
        assert_default(client().with_no_cert_validation().0.transport);
    }

    #[test]
    fn default_transport_has_room_for_a_full_window_on_every_stream() {
        let options = TransportOptions::default();
        let mut expected = quinn::TransportConfig::default();
        expected
            .receive_window(quinn::VarInt::from_u32(45_714_286))
            .stream_receive_window(quinn::VarInt::from_u32(1_250_000))
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(16))
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(16));

        // 32 streams × 1,250,000 bytes, and a seventh more, rounded up.
        assert_eq!(options.receive_window(), VarInt::from_u32(45_714_286));
        assert_eq!(
            format!("{:?}", options.transport_config()),
            format!("{expected:?}")
        );
    }

    #[test]
    fn receive_window_follows_the_stream_options_unless_set() {
        let mut transport = TransportBuilder::Default(TransportOptions::default());
        transport.stream_receive_window(VarInt::from_u32(20_000));
        transport.max_concurrent_bidi_streams(4);
        transport.max_concurrent_uni_streams(6);
        let TransportBuilder::Default(options) = &transport else {
            unreachable!()
        };
        // 200,000 and a seventh of it, rounded up.
        assert_eq!(options.receive_window(), VarInt::from_u32(228_572));

        transport.receive_window(VarInt::from_u32(70_000));
        let TransportBuilder::Default(options) = &transport else {
            unreachable!()
        };
        assert_eq!(options.receive_window(), VarInt::from_u32(70_000));

        let largest = TransportOptions {
            stream_receive_window: VarInt::MAX,
            max_concurrent_bidi_streams: u16::MAX,
            max_concurrent_uni_streams: u16::MAX,
            ..TransportOptions::default()
        };
        assert_eq!(largest.receive_window(), VarInt::MAX);
    }

    fn default_server_config(identity: Identity) -> ServerConfig {
        ServerConfig::builder()
            .with_bind_address(localhost())
            .with_identity(identity)
            .unwrap()
            .build()
    }

    /// A plain QUIC client connected to a server endpoint with the default configuration, and
    /// the server's handshake of the connection, awaited in a task of its own.
    struct DefaultServerHandshake {
        _server: Endpoint<endpoint_side::Server>,
        _client: quinn::Endpoint,
        connection: quinn::Connection,
        server_side: JoinHandle<Result<SessionRequest, ConnectionError>>,
        /// The client's control and request streams, kept open: the server takes the end of
        /// either for the end of the session.
        session_streams: Option<(quinn::SendStream, (quinn::SendStream, quinn::RecvStream))>,
    }

    impl DefaultServerHandshake {
        /// [`start_reloaded`](Self::start_reloaded) if `reloaded`, else [`start`](Self::start).
        async fn new(reloaded: bool) -> Self {
            if reloaded {
                Self::start_reloaded().await
            } else {
                Self::start().await
            }
        }

        /// Connects a client whose writes block only on the flow control credit the server
        /// grants.
        async fn start() -> Self {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let client = plain_quic_client(identity.certificate_chain(), unbounded_sender());
            let server = Endpoint::server(default_server_config(identity)).unwrap();
            Self::connect(server, client).await
        }

        /// Connects such a client to a server endpoint whose configuration was reloaded with
        /// the default one, from one with the transport configuration of a caller's.
        async fn start_reloaded() -> Self {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let client = plain_quic_client(identity.certificate_chain(), unbounded_sender());
            let mut config = default_server_config(identity.clone_identity());
            config
                .quic_config
                .transport_config(Arc::new(quinn::TransportConfig::default()));
            let server = Endpoint::server(config).unwrap();
            let rebound = default_server_config(identity);
            server.reload_config(rebound, false).unwrap();
            Self::connect(server, client).await
        }

        async fn connect(server: Endpoint<endpoint_side::Server>, client: quinn::Endpoint) -> Self {
            let connecting = client
                .connect(server.local_addr().unwrap(), "localhost")
                .unwrap();
            let server_side = tokio::spawn(server.accept().await.unwrap().into_future());
            let connection = connecting.await.unwrap();

            Self {
                _server: server,
                _client: client,
                connection,
                server_side,
                session_streams: None,
            }
        }

        /// Requests session 0 and waits for the server's handshake to yield the request.
        async fn session_request(&mut self) -> SessionRequest {
            let control = open_client_control_stream(&self.connection).await;
            let request = send_session_request(&self.connection, "https://localhost/").await;
            self.session_streams = Some((control, request));
            tokio::time::timeout(Duration::from_secs(2), &mut self.server_side)
                .await
                .expect("the server's handshake ends")
                .unwrap()
                .unwrap()
        }
    }

    #[test]
    fn only_the_builders_own_transport_starts_with_pre_session_limits() {
        let session_limits = |config: &ServerConfig| config.pre_session_quic_config().1;
        let limits = |receive_window, bidi, uni| {
            Some(SessionLimits {
                receive_window: VarInt::from_u32(receive_window),
                max_concurrent_bidi_streams: bidi,
                max_concurrent_uni_streams: uni,
            })
        };

        let (builder, _) = self_signed_server();
        let mut config = builder.build();
        assert_eq!(session_limits(&config), limits(45_714_286, 16, 16));
        let mut pre_session = quinn::TransportConfig::default();
        pre_session
            .receive_window(quinn::VarInt::from_u32(PRE_SESSION_RECEIVE_WINDOW))
            .stream_receive_window(quinn::VarInt::from_u32(1_250_000))
            .max_concurrent_bidi_streams(quinn::VarInt::from_u32(3))
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(8));
        assert_eq!(
            format!("{:?}", config.pre_session_quic_config().0.transport),
            format!("{pre_session:?}")
        );
        config
            .quic_config
            .transport_config(Arc::new(quinn::TransportConfig::default()));
        assert_eq!(session_limits(&config), None);

        // Each limit above what a connection starts with is staged alone.
        let staged = |receive_window: u32, bidi: u16, uni: u16| {
            let (builder, _) = self_signed_server();
            let config = builder
                .receive_window(VarInt::from_u32(receive_window))
                .max_concurrent_bidi_streams(bidi)
                .max_concurrent_uni_streams(uni)
                .build();
            session_limits(&config)
        };
        let window = PRE_SESSION_RECEIVE_WINDOW;
        let bidi = PRE_SESSION_BIDI_STREAMS;
        let uni = PRE_SESSION_UNI_STREAMS;
        assert_eq!(staged(window, bidi, uni), None);
        assert_eq!(staged(window + 1, bidi, uni), limits(window + 1, bidi, uni));
        assert_eq!(staged(window, bidi + 1, uni), limits(window, bidi + 1, uni));
        assert_eq!(staged(window, bidi, uni + 1), limits(window, bidi, uni + 1));

        // The derived window follows the configured stream limits, not the staged ones.
        let (builder, _) = self_signed_server();
        let config = builder
            .max_concurrent_bidi_streams(bidi)
            .max_concurrent_uni_streams(uni)
            .build();
        // 11 streams × 1,250,000 bytes, and a seventh more, rounded up.
        assert_eq!(session_limits(&config), limits(15_714_286, bidi, uni));

        #[cfg(feature = "quinn")]
        {
            let config = ServerConfig::builder()
                .with_bind_address(localhost())
                .with_custom_transport(
                    Identity::self_signed(["localhost"]).unwrap(),
                    QuicTransportConfig::default(),
                )
                .unwrap()
                .build();
            assert_eq!(session_limits(&config), None);
        }
    }

    #[tokio::test]
    async fn server_grants_little_to_a_connection_whose_session_is_not_accepted() {
        for reloaded in [false, true] {
            let handshake = DefaultServerHandshake::new(reloaded).await;

            // Every stream the client may open before its session is accepted, which take
            // 13.75 MB if the stream windows alone bound them.
            let uni = usize::from(PRE_SESSION_UNI_STREAMS);
            let bidi = usize::from(PRE_SESSION_BIDI_STREAMS);
            let accepted: u64 = fill_streams(&handshake.connection, uni, bidi)
                .await
                .iter()
                .sum();

            assert!(
                accepted <= u64::from(PRE_SESSION_RECEIVE_WINDOW),
                "reloaded: {reloaded}, {accepted}"
            );
        }
    }

    #[tokio::test]
    async fn default_server_transport_gives_every_stream_its_window_within_the_bound() {
        for reloaded in [false, true] {
            let mut handshake = DefaultServerHandshake::new(reloaded).await;
            let _session = handshake.session_request().await.accept().await.unwrap();
            connection_window_raised(&handshake.connection).await;

            // The control stream and the session's request stream take one of each.
            let accepted = fill_streams(&handshake.connection, STREAMS - 1, STREAMS - 1).await;

            assert!(
                accepted.iter().all(|&bytes| bytes == STREAM_RECEIVE_WINDOW),
                "reloaded: {reloaded}, {accepted:?}"
            );
            assert!(accepted.iter().sum::<u64>() <= RECEIVE_WINDOW);
        }
    }

    /// Opens streams of one kind on `connection` for as long as the peer's limit lets one open
    /// at once, up to `most`, returning their sending sides.
    async fn open_while_allowed(
        connection: &quinn::Connection,
        bidi: bool,
        most: usize,
    ) -> Vec<quinn::SendStream> {
        let mut open = Vec::new();
        while open.len() < most {
            let opened = if bidi {
                poll_once(connection.open_bi())
                    .await
                    .map(|stream| stream.unwrap().0)
            } else {
                poll_once(connection.open_uni()).await.map(Result::unwrap)
            };
            match opened {
                Poll::Ready(stream) => open.push(stream),
                Poll::Pending => break,
            }
        }
        open
    }

    #[tokio::test]
    async fn server_allows_the_configured_streams_once_the_session_is_accepted() {
        for reloaded in [false, true] {
            let mut handshake = DefaultServerHandshake::new(reloaded).await;
            let request = handshake.session_request().await;
            let connection = &handshake.connection;

            // The control stream and the session's request stream take one of each.
            let mut uni = open_while_allowed(connection, false, STREAMS).await;
            let mut bidi = open_while_allowed(connection, true, STREAMS).await;
            assert_eq!(
                (uni.len() + 1, bidi.len() + 1),
                (
                    usize::from(PRE_SESSION_UNI_STREAMS),
                    usize::from(PRE_SESSION_BIDI_STREAMS)
                ),
                "reloaded: {reloaded}"
            );

            let _session = request.accept().await.unwrap();

            while uni.len() + 1 < STREAMS {
                uni.push(opened(connection.open_uni()).await.unwrap());
            }
            while bidi.len() + 1 < STREAMS {
                bidi.push(opened(connection.open_bi()).await.unwrap().0);
            }
            assert!(is_pending(connection.open_uni()).await);
            assert!(is_pending(connection.open_bi()).await);
        }
    }

    #[tokio::test]
    async fn client_writing_ahead_of_the_session_response_is_only_delayed() {
        const WRITERS: usize = 3;
        const STREAM_LENGTH: usize = PRE_SESSION_RECEIVE_WINDOW as usize;
        let mut handshake = DefaultServerHandshake::start().await;
        let request = handshake.session_request().await;

        let session_id =
            SessionId::try_from_session_stream(StreamId::new(VarInt::from_u32(0))).unwrap();
        let mut writers = JoinSet::new();
        for index in 0..WRITERS {
            let mut data = Vec::new();
            StreamHeader::new_webtransport(session_id)
                .write(&mut data)
                .unwrap();
            data.extend(stream_payload(index, STREAM_LENGTH));
            let mut stream = handshake.connection.open_uni().await.unwrap();
            let mut written = 0;
            while let Poll::Ready(result) = poll_once(stream.write(&data[written..])).await {
                written += result.unwrap();
            }
            writers.spawn(async move {
                stream.write_all(&data[written..]).await.unwrap();
                stream.finish().unwrap();
                stream.stopped().await.unwrap();
            });
        }

        let received = tokio::time::timeout(Duration::from_secs(2), async {
            let session = request.accept().await.unwrap();
            let mut received = Vec::new();
            for _ in 0..WRITERS {
                received.push(read_to_end(&mut session.accept_uni().await.unwrap()).await);
            }
            while let Some(writer) = writers.join_next().await {
                writer.unwrap();
            }
            received
        })
        .await
        .expect("every stream is read");

        let mut expected: Vec<Vec<u8>> = (0..WRITERS)
            .map(|index| stream_payload(index, STREAM_LENGTH))
            .collect();
        for data in &received {
            let index = expected
                .iter()
                .position(|payload| payload == data)
                .expect("a stream arrives whole and once");
            expected.swap_remove(index);
        }
    }

    #[tokio::test]
    async fn default_client_transport_gives_every_stream_its_window_within_the_bound() {
        let (server_builder, hash) = self_signed_server();
        let mut server_config = server_builder.build();
        server_config
            .quic_config
            .transport_config(Arc::new(unbounded_sender()));
        let (server_connection, _client_connection) =
            quic_pair(server_config, client_pinning(hash).build()).await;

        let accepted = fill_streams(&server_connection, STREAMS, STREAMS).await;

        assert!(
            accepted.iter().all(|&bytes| bytes == STREAM_RECEIVE_WINDOW),
            "{accepted:?}"
        );
        assert!(accepted.iter().sum::<u64>() <= RECEIVE_WINDOW);
    }

    #[tokio::test]
    async fn receive_window_options_bound_data_held() {
        const RECEIVE_WINDOW: u32 = 1_000_000;
        const STREAM_WINDOW: u32 = 200_000;

        let (server_builder, hash) = self_signed_server();
        let small_server = server_builder
            .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
            .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
            .build();
        let (_server_connection, client_connection) =
            quic_pair(small_server, client_pinning(hash).build()).await;
        let from_client = fill_streams(&client_connection, 5, 5).await;

        let (server_builder, hash) = self_signed_server();
        let small_client = client_pinning(hash)
            .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
            .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
            .build();
        let (server_connection, _client_connection) =
            quic_pair(server_builder.build(), small_client).await;
        let from_server = fill_streams(&server_connection, 5, 5).await;

        // Ten streams take 2 MB if only the stream windows bound them.
        for accepted in [from_client, from_server] {
            assert!(accepted
                .iter()
                .all(|&bytes| bytes <= u64::from(STREAM_WINDOW)));
            let total: u64 = accepted.iter().sum();
            assert!(total <= u64::from(RECEIVE_WINDOW), "{total}");
            assert!(total > u64::from(STREAM_WINDOW), "{total}");
        }
    }

    #[tokio::test]
    async fn stream_count_options_bound_streams_the_peer_opens() {
        let (server_builder, hash) = self_signed_server();
        let server_config = server_builder
            .max_concurrent_bidi_streams(1)
            .max_concurrent_uni_streams(3)
            .build();
        let client_config = client_pinning(hash)
            .max_concurrent_bidi_streams(1)
            .max_concurrent_uni_streams(3)
            .build();
        let (server_connection, client_connection) = quic_pair(server_config, client_config).await;

        for connection in [&client_connection, &server_connection] {
            let mut open = Vec::new();
            for _ in 0..3 {
                open.push(connection.open_uni().await.unwrap());
            }
            let _bi = connection.open_bi().await.unwrap();

            assert!(is_pending(connection.open_uni()).await);
            assert!(is_pending(connection.open_bi()).await);
        }
    }

    /// Opens unidirectional or bidirectional streams on `connection` for as long as the peer's
    /// limit lets one open at once, up to `most`, returning how many opened.
    async fn streams_open_at_once(
        connection: &quinn::Connection,
        bidi: bool,
        most: usize,
    ) -> usize {
        let mut open = Vec::new();
        for _ in 0..most {
            let opened = if bidi {
                poll_once(connection.open_bi())
                    .await
                    .map(|stream| stream.unwrap().0)
            } else {
                poll_once(connection.open_uni()).await.map(Result::unwrap)
            };
            match opened {
                Poll::Ready(stream) => open.push(stream),
                Poll::Pending => break,
            }
        }
        open.len()
    }

    async fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    #[tokio::test]
    async fn stream_count_options_keep_what_http3_needs() {
        let (server_builder, hash) = self_signed_server();
        let server_config = server_builder
            .max_concurrent_bidi_streams(0)
            .max_concurrent_uni_streams(0)
            .build();
        let client_config = client_pinning(hash)
            .max_concurrent_bidi_streams(0)
            .max_concurrent_uni_streams(0)
            .build();
        let (server_connection, client_connection) = quic_pair(server_config, client_config).await;

        assert_eq!(streams_open_at_once(&client_connection, false, 10).await, 3);
        assert_eq!(streams_open_at_once(&client_connection, true, 10).await, 1);
        assert_eq!(streams_open_at_once(&server_connection, false, 10).await, 3);
        assert_eq!(streams_open_at_once(&server_connection, true, 10).await, 0);
    }

    #[test]
    fn window_options_keep_what_http3_needs() {
        let floor = VarInt::from_u32(MIN_RECEIVE_WINDOW);
        let options = |transport: TransportBuilder| match transport {
            TransportBuilder::Default(options) => {
                (options.stream_receive_window, options.receive_window)
            }
            TransportBuilder::Custom(_) => unreachable!(),
        };
        let (server_builder, hash) = self_signed_server();

        for value in [0, MIN_RECEIVE_WINDOW - 1] {
            let value = VarInt::from_u32(value);
            let (server_builder, _) = self_signed_server();
            let server = server_builder
                .stream_receive_window(value)
                .receive_window(value);
            let client = client_pinning(hash.clone())
                .stream_receive_window(value)
                .receive_window(value);
            assert_eq!(options(server.0.transport), (floor, Some(floor)));
            assert_eq!(options(client.0.transport), (floor, Some(floor)));
        }

        let above = VarInt::from_u32(MIN_RECEIVE_WINDOW + 1);
        let server = server_builder
            .stream_receive_window(above)
            .receive_window(above);
        assert_eq!(options(server.0.transport), (above, Some(above)));

        #[cfg(feature = "quinn")]
        {
            let mut expected = quinn::TransportConfig::default();
            expected
                .stream_receive_window(varint_w2q(floor))
                .receive_window(varint_w2q(floor));
            let custom = |transport: TransportBuilder| match transport {
                TransportBuilder::Custom(transport_config) => format!("{transport_config:?}"),
                TransportBuilder::Default(_) => unreachable!(),
            };

            let server = ServerConfig::builder()
                .with_bind_address(localhost())
                .with_custom_transport(
                    Identity::self_signed(["localhost"]).unwrap(),
                    QuicTransportConfig::default(),
                )
                .unwrap()
                .stream_receive_window(VarInt::from_u32(0))
                .receive_window(VarInt::from_u32(0));
            let client = ClientConfig::builder()
                .with_bind_address(localhost())
                .with_custom_transport(QuicTransportConfig::default())
                .stream_receive_window(VarInt::from_u32(0))
                .receive_window(VarInt::from_u32(0));
            assert_eq!(custom(server.0.transport), format!("{expected:?}"));
            assert_eq!(custom(client.0.transport), format!("{expected:?}"));
        }
    }

    #[tokio::test]
    async fn zero_windows_still_carry_sessions() {
        type Server = fn(
            ServerConfigBuilder<states::WantsTransportConfigServer>,
        ) -> ServerConfigBuilder<states::WantsTransportConfigServer>;
        type Client = fn(
            ClientConfigBuilder<states::WantsTransportConfigClient>,
        ) -> ClientConfigBuilder<states::WantsTransportConfigClient>;
        const LENGTH: usize = 4 * MIN_RECEIVE_WINDOW as usize;

        // Each of these windows at 0 would leave the peer unable to send its SETTINGS.
        let cases: [(Server, Client); 4] = [
            (
                |server| server.stream_receive_window(VarInt::from_u32(0)),
                |client| client,
            ),
            (
                |server| server.receive_window(VarInt::from_u32(0)),
                |client| client,
            ),
            (
                |server| server,
                |client| client.stream_receive_window(VarInt::from_u32(0)),
            ),
            (
                |server| server,
                |client| client.receive_window(VarInt::from_u32(0)),
            ),
        ];
        for (configure_server, configure_client) in cases {
            let (server_builder, hash) = self_signed_server();
            let (server, client) = session_between(
                configure_server(server_builder).build(),
                configure_client(client_pinning(hash)).build(),
            )
            .await;

            for (writer, reader) in [(&client, &server), (&server, &client)] {
                let write = async {
                    let mut stream = writer.open_uni().await.unwrap().await.unwrap();
                    stream.write_all(&stream_payload(1, LENGTH)).await.unwrap();
                    stream.finish().await.unwrap();
                };
                let read = async { read_to_end(&mut reader.accept_uni().await.unwrap()).await };
                let ((), received) = tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(write, read)
                })
                .await
                .expect("the stream is read");
                assert!(received == stream_payload(1, LENGTH));
            }
        }
    }

    /// The bytes of stream `index` of `length` bytes, which name the stream in every byte.
    fn stream_payload(index: usize, length: usize) -> Vec<u8> {
        (0..length)
            .map(|offset| (index * 31 + offset % 251) as u8)
            .collect()
    }

    async fn read_to_end(stream: &mut crate::RecvStream) -> Vec<u8> {
        let mut data = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(stream, &mut data)
            .await
            .unwrap();
        data
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reader_taking_streams_one_at_a_time_gets_every_stream() {
        // The streams after the first can hold 11.25 MB, a full stream receive window each,
        // before the first has any data: under a connection window of 10 MB they would take
        // all of it.
        const WRITERS: usize = 10;
        const STREAM_LENGTH: usize = 2_000_000;
        let (server, client) = crate::test_utils::session_pair(None, None).await;

        let read_every_stream = async {
            let mut first = client.open_uni().await.unwrap().await.unwrap();
            let mut reading = server.accept_uni().await.unwrap();

            // Each other writer writes what flow control lets it write at once, then waits
            // for the reader; the first writes once all of them are waiting.
            let (blocked, mut all_blocked) = tokio::sync::mpsc::unbounded_channel();
            let mut writers = JoinSet::new();
            for index in 1..WRITERS {
                let client = client.clone();
                let blocked = blocked.clone();
                writers.spawn(async move {
                    let payload = stream_payload(index, STREAM_LENGTH);
                    let mut stream = client.open_uni().await.unwrap().await.unwrap();
                    let mut written = 0;
                    while written < payload.len() {
                        match poll_once(stream.write(&payload[written..])).await {
                            Poll::Ready(result) => written += result.unwrap(),
                            Poll::Pending => break,
                        }
                    }
                    blocked.send(()).unwrap();
                    stream.write_all(&payload[written..]).await.unwrap();
                    stream.finish().await.unwrap();
                });
            }
            for _ in 1..WRITERS {
                all_blocked.recv().await.unwrap();
            }
            writers.spawn(async move {
                first
                    .write_all(&stream_payload(0, STREAM_LENGTH))
                    .await
                    .unwrap();
                first.finish().await.unwrap();
            });

            let mut received = vec![read_to_end(&mut reading).await];
            for _ in 1..WRITERS {
                let mut stream = server.accept_uni().await.unwrap();
                received.push(read_to_end(&mut stream).await);
            }
            while let Some(writer) = writers.join_next().await {
                writer.unwrap();
            }
            received
        };
        let received = tokio::time::timeout(Duration::from_secs(10), read_every_stream)
            .await
            .expect("every stream is read");

        assert!(received[0] == stream_payload(0, STREAM_LENGTH));
        let mut expected: Vec<Vec<u8>> = (1..WRITERS)
            .map(|index| stream_payload(index, STREAM_LENGTH))
            .collect();
        for data in &received[1..] {
            let index = expected
                .iter()
                .position(|payload| payload == data)
                .expect("a stream arrives whole and once");
            expected.swap_remove(index);
        }
    }

    /// How long the reader of [`read_streams_one_at_a_time`] may wait for a stream or for data
    /// before it counts as stalled. A stall lasts for ever, while over loopback data comes
    /// within milliseconds, and a heavily loaded machine has been seen to take half a second:
    /// this is twenty times that, so only a test that stalls waits it out.
    const STALLED_AFTER: Duration = Duration::from_secs(10);

    /// Establishes a session between endpoints made from `server_config` and `client_config`,
    /// returning the server's and the client's side of it.
    async fn session_between(
        server_config: ServerConfig,
        client_config: ClientConfig,
    ) -> (crate::Connection, crate::Connection) {
        let server = Endpoint::server(server_config).unwrap();
        let client = Endpoint::client(client_config).unwrap();
        let url = format!("https://{}/", server.local_addr().unwrap());

        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                async { server.accept().await.unwrap().await.unwrap().accept().await },
                client.connect(url)
            )
        })
        .await
        .map(|(server_side, client_side)| (server_side.unwrap(), client_side.unwrap()))
        .expect("the session is established")
    }

    /// Has `writer` open `uni` unidirectional and `bidi` bidirectional streams, while `reader`
    /// reads them one at a time, each to its end before it takes the next. Each stream's bytes
    /// are its index.
    ///
    /// Every stream but the first carries `window` bytes with its header, which fills the
    /// reader's stream receive window when `window` is that window. The first is
    /// unidirectional, the first the reader takes, and carries `first_length` bytes, which go
    /// out only after the others' bytes: it is read while each of the others holds all of its
    /// own.
    ///
    /// Panics if the reader waits [`STALLED_AFTER`] for a stream or for data.
    async fn read_streams_one_at_a_time(
        writer: &crate::Connection,
        reader: &crate::Connection,
        (uni, bidi): (usize, usize),
        first_length: usize,
        window: usize,
    ) {
        let streams = uni + bidi;
        assert!(uni > 0 && streams <= 256);
        let session_id = writer.session_id();
        let mut uni_header = Vec::new();
        StreamHeader::new_webtransport(session_id)
            .write(&mut uni_header)
            .unwrap();
        let mut bi_header = Vec::new();
        Frame::new_webtransport(session_id)
            .write(&mut bi_header)
            .unwrap();
        let uni_length = window - uni_header.len();
        let bi_length = window - bi_header.len();

        let mut first = opened(async { writer.open_uni().await.unwrap().await.unwrap() }).await;
        first.set_priority(-1).unwrap();
        let mut reading = tokio::time::timeout(STALLED_AFTER, reader.accept_uni())
            .await
            .expect("the first stream arrives")
            .unwrap();

        // Each stream opens before any writes: an opening stream writes its header, which has
        // to wait for the others' data to be acknowledged once that fills the send window.
        let mut others = Vec::new();
        for index in 1..streams {
            others.push(
                opened(async {
                    if index < uni {
                        (writer.open_uni().await.unwrap().await.unwrap(), uni_length)
                    } else {
                        (writer.open_bi().await.unwrap().await.unwrap().0, bi_length)
                    }
                })
                .await,
            );
        }

        let (written, mut all_written) = tokio::sync::mpsc::unbounded_channel();
        let mut writers = JoinSet::new();
        for (index, (mut stream, length)) in others.into_iter().enumerate() {
            let written = written.clone();
            writers.spawn(async move {
                let byte = (index + 1) as u8;
                stream.write_all(&vec![byte; length]).await.unwrap();
                written.send(()).unwrap();
                stream.finish().await.unwrap();
            });
        }
        for _ in 1..streams {
            tokio::time::timeout(STALLED_AFTER, all_written.recv())
                .await
                .expect("every other stream takes its bytes");
        }
        writers.spawn(async move {
            first.write_all(&vec![0; first_length]).await.unwrap();
            first.finish().await.unwrap();
        });

        let mut progress = (0, 0);
        let mut indices = vec![read_whole_stream(&mut reading, first_length, &mut progress).await];
        for _ in 1..streams {
            let accepted = tokio::time::timeout(STALLED_AFTER, async {
                tokio::select! {
                    stream = reader.accept_uni() => (stream.unwrap(), uni_length),
                    stream = reader.accept_bi() => (stream.unwrap().1, bi_length),
                }
            })
            .await;
            let Ok((mut stream, length)) = accepted else {
                panic!("no stream arrives after {progress:?} (streams, bytes) were read");
            };
            indices.push(read_whole_stream(&mut stream, length, &mut progress).await);
        }
        tokio::time::timeout(STALLED_AFTER, async {
            while let Some(writer) = writers.join_next().await {
                writer.unwrap();
            }
        })
        .await
        .expect("the peer acknowledges every stream");

        indices.sort_unstable();
        assert!(indices
            .iter()
            .copied()
            .eq((0..streams).map(|index| index as u8)));
    }

    /// Reads `stream` to its end and returns the one byte it holds `length` of, counting the
    /// stream and its bytes into `progress`. Panics if the stream stalls.
    async fn read_whole_stream(
        stream: &mut crate::RecvStream,
        length: usize,
        progress: &mut (usize, usize),
    ) -> u8 {
        const CHUNK: usize = 64 * 1024;
        let mut buffer = vec![0; CHUNK];
        let mut expected: Option<Vec<u8>> = None;
        let mut received = 0;
        loop {
            let read = tokio::time::timeout(STALLED_AFTER, stream.read(&mut buffer)).await;
            let Ok(read) = read else {
                panic!(
                    "a stream stalls after {received} bytes, with {progress:?} (streams, bytes) \
                     read"
                );
            };
            let Some(read) = read.unwrap() else { break };
            let expected = expected.get_or_insert_with(|| vec![buffer[0]; CHUNK]);
            assert!(buffer[..read] == expected[..read], "a stream mixes bytes");
            received += read;
            progress.1 += read;
        }
        progress.0 += 1;

        assert_eq!(received, length);
        expected.expect("the stream holds bytes")[0]
    }

    /// The length of the first stream [`read_streams_one_at_a_time`] has the reader take under
    /// the default configuration. Beside a full window on every other stream a peer of this
    /// crate may open, the derived window leaves that stream 6.6 to 7.6 stream windows, so
    /// reading 8 to its end takes connection credit that quinn grants while they hold theirs.
    const DEFAULT_FIRST_LENGTH: usize = 8 * STREAM_RECEIVE_WINDOW as usize;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_reading_streams_one_at_a_time_gets_every_stream_the_client_may_open() {
        // The client's control stream and its session's request stream take one of each kind.
        const UNI: usize = STREAMS - 1;
        const BIDI: usize = STREAMS - 1;
        let (server_builder, hash) = self_signed_server();
        let (server, client) =
            session_between(server_builder.build(), client_pinning(hash).build()).await;

        read_streams_one_at_a_time(
            &client,
            &server,
            (UNI, BIDI),
            DEFAULT_FIRST_LENGTH,
            STREAM_RECEIVE_WINDOW as usize,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_reading_streams_one_at_a_time_gets_every_stream_the_server_may_open() {
        // The server's control stream takes one unidirectional stream.
        const UNI: usize = STREAMS - 1;
        const BIDI: usize = STREAMS;
        let (server_builder, hash) = self_signed_server();
        let (server, client) =
            session_between(server_builder.build(), client_pinning(hash).build()).await;

        read_streams_one_at_a_time(
            &server,
            &client,
            (UNI, BIDI),
            DEFAULT_FIRST_LENGTH,
            STREAM_RECEIVE_WINDOW as usize,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reader_taking_streams_one_at_a_time_gets_every_stream_with_raised_limits() {
        // 200 streams in all: above 24, streams × stream window alone stalls a reader once
        // every stream a peer of this crate may open holds a full window. The derived window
        // leaves the first stream about 31 stream windows beside them.
        const LIMIT: u16 = 100;
        const WINDOW: u32 = 20_000;
        const FIRST_LENGTH: usize = 40 * WINDOW as usize;
        let (server_builder, hash) = self_signed_server();
        let server_config = server_builder
            .stream_receive_window(VarInt::from_u32(WINDOW))
            .max_concurrent_bidi_streams(LIMIT)
            .max_concurrent_uni_streams(LIMIT)
            .build();
        let client_config = client_pinning(hash)
            .stream_receive_window(VarInt::from_u32(WINDOW))
            .max_concurrent_bidi_streams(LIMIT)
            .max_concurrent_uni_streams(LIMIT)
            .build();
        let (server, client) = session_between(server_config, client_config).await;
        let streams = usize::from(LIMIT);
        let window = WINDOW as usize;

        let from_client = (streams - 1, streams - 1);
        read_streams_one_at_a_time(&client, &server, from_client, FIRST_LENGTH, window).await;
        let from_server = (streams - 1, streams);
        read_streams_one_at_a_time(&server, &client, from_server, FIRST_LENGTH, window).await;
    }

    #[tokio::test]
    async fn custom_tls_gets_the_webtransport_alpn_only_when_it_names_none() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server = || ServerConfig::builder().with_bind_address(localhost());
        let client = || ClientConfig::builder().with_bind_address(localhost());
        let plain_server = |alpn_protocols: &[&[u8]]| {
            let tls_config = server_tls(identity.clone_identity(), alpn_protocols);
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).unwrap(),
            ))
        };
        let plain_client = |alpn_protocols: &[&[u8]]| {
            let tls_config = client_tls(hash.clone(), alpn_protocols);
            quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
            ))
        };

        // The protocols a configuration names, those its peer names, and the one they agree
        // on: a server or client that names none agrees on none, and one that names no
        // protocol its peer names fails the handshake.
        type Protocols = &'static [&'static [u8]];
        let webtransport: Protocols = &[WEBTRANSPORT_ALPN];
        let cases: [(Protocols, Protocols, &[u8]); 2] = [
            (&[], webtransport, WEBTRANSPORT_ALPN),
            (&[b"custom", b"h3"], &[b"custom"], b"custom"),
        ];
        for (configured, peer, agreed) in cases {
            let server_tls = || server_tls(identity.clone_identity(), configured);
            let client_tls = || client_tls(hash.clone(), configured);

            #[allow(unused_mut)]
            let mut servers = vec![server().with_custom_tls(server_tls()).unwrap().build()];
            #[allow(unused_mut)]
            let mut clients = vec![client().with_custom_tls(client_tls()).unwrap().build()];
            #[cfg(feature = "quinn")]
            {
                servers.push(
                    server()
                        .with_custom_tls_and_transport(server_tls(), QuicTransportConfig::default())
                        .unwrap()
                        .build(),
                );
                clients.push(
                    client()
                        .with_custom_tls_and_transport(client_tls(), QuicTransportConfig::default())
                        .unwrap()
                        .build(),
                );
            }

            for server_config in servers {
                let (server_connection, _) =
                    try_quic_pair(server_config.quic_config, plain_client(peer)).await;
                assert_eq!(alpn(&server_connection.unwrap()).as_deref(), Some(agreed));
            }
            for client_config in clients {
                let (_, client_connection) =
                    try_quic_pair(plain_server(peer), client_config.quic_config).await;
                assert_eq!(alpn(&client_connection.unwrap()).as_deref(), Some(agreed));
            }
        }
    }

    /// The crypto provider of the crate's own TLS configurations without
    /// `TLS13_AES_128_GCM_SHA256`, so with TLS 1.3 cipher suites that QUIC can use for anything
    /// but its initial packets.
    fn provider_without_quic_initial_suite() -> Arc<rustls::crypto::CryptoProvider> {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let mut provider = server_tls(identity, &[]).crypto_provider().as_ref().clone();
        provider
            .cipher_suites
            .retain(|suite| suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        Arc::new(provider)
    }

    /// What refused the configuration `error` is for: the rustls error that is its source, or
    /// else its message.
    fn refusal(error: InvalidTlsConfig) -> Result<rustls::Error, String> {
        match std::error::Error::source(&error) {
            Some(source) => Ok(source.downcast_ref::<rustls::Error>().unwrap().clone()),
            None => Err(error.to_string()),
        }
    }

    #[test]
    fn custom_tls_that_cannot_secure_quic_is_refused() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server = || ServerConfig::builder().with_bind_address(localhost());
        let client = || ClientConfig::builder().with_bind_address(localhost());
        let no_initial_suite = Err(String::from(
            "TLS configuration cannot secure QUIC connections: no TLS13_AES_128_GCM_SHA256 \
             cipher suite, which protects QUIC initial packets",
        ));

        // The first configuration of each side passes quinn's check and is refused by the rustls
        // connection made from it; the second is refused by quinn's check.
        let mut tcp_early_data = server_tls(identity.clone_identity(), &[]);
        tcp_early_data.max_early_data_size = 16_384;
        let no_initial_suite_server =
            rustls::ServerConfig::builder_with_provider(provider_without_quic_initial_suite())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(tcp_early_data.cert_resolver.clone());
        let mut bad_fragment_size = client_tls(hash, &[]);
        bad_fragment_size.max_fragment_size = Some(1);
        let no_initial_suite_client =
            rustls::ClientConfig::builder_with_provider(provider_without_quic_initial_suite())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        assert!(quinn::crypto::rustls::QuicServerConfig::try_from(tcp_early_data.clone()).is_ok());
        assert!(
            quinn::crypto::rustls::QuicClientConfig::try_from(bad_fragment_size.clone()).is_ok()
        );

        let servers = [
            (
                tcp_early_data,
                Ok(rustls::Error::General(
                    "QUIC sessions must set a max early data of 0 or 2^32-1".into(),
                )),
            ),
            (no_initial_suite_server, no_initial_suite.clone()),
        ];
        for (refused, expected) in servers {
            let error = server().with_custom_tls(refused.clone()).err().unwrap();
            assert_eq!(refusal(error), expected);
            #[cfg(feature = "quinn")]
            {
                let error = server()
                    .with_custom_tls_and_transport(refused, QuicTransportConfig::default())
                    .err()
                    .unwrap();
                assert_eq!(refusal(error), expected);
            }
        }

        let clients = [
            (bad_fragment_size, Ok(rustls::Error::BadMaxFragmentSize)),
            (no_initial_suite_client, no_initial_suite),
        ];
        for (refused, expected) in clients {
            let error = client().with_custom_tls(refused.clone()).err().unwrap();
            assert_eq!(refusal(error), expected);
            #[cfg(feature = "quinn")]
            {
                let error = client()
                    .with_custom_tls_and_transport(refused, QuicTransportConfig::default())
                    .err()
                    .unwrap();
                assert_eq!(refusal(error), expected);
            }
        }
    }

    #[tokio::test]
    async fn alpn_protocols_tls_cannot_carry_are_refused() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server = || ServerConfig::builder().with_bind_address(localhost());
        let client = || ClientConfig::builder().with_bind_address(localhost());
        let longest = vec![b'a'; 255];
        // 128 protocols of 255 bytes, with a length byte each.
        let most = vec![longest.clone(); 128];
        let mut too_many = most.clone();
        too_many.push(b"h3".to_vec());

        let refused = |reason: &str| {
            Some(format!(
                "TLS configuration cannot secure QUIC connections: {reason}"
            ))
        };
        let cases = [
            (
                vec![Vec::new()],
                refused("ALPN protocol 0 is 0 bytes long, where TLS takes 1 to 255 bytes"),
            ),
            (
                vec![b"h3".to_vec(), Vec::new()],
                refused("ALPN protocol 1 is 0 bytes long, where TLS takes 1 to 255 bytes"),
            ),
            (
                vec![vec![b'a'; 256]],
                refused("ALPN protocol 0 is 256 bytes long, where TLS takes 1 to 255 bytes"),
            ),
            (
                too_many,
                refused(
                    "the ALPN protocols take 32771 bytes with their lengths, more than the 32768 \
                     a client hello leaves them",
                ),
            ),
            (vec![longest.clone()], None),
            (most.clone(), None),
        ];
        for (protocols, expected) in cases {
            let mut server_tls = server_tls(identity.clone_identity(), &[]);
            server_tls.alpn_protocols = protocols.clone();
            let mut client_tls = client_tls(hash.clone(), &[]);
            client_tls.alpn_protocols = protocols;
            let outcome = |error: Option<InvalidTlsConfig>| {
                error.map(|error| {
                    assert!(std::error::Error::source(&error).is_none());
                    error.to_string()
                })
            };

            assert_eq!(
                outcome(server().with_custom_tls(server_tls.clone()).err()),
                expected
            );
            assert_eq!(
                outcome(client().with_custom_tls(client_tls.clone()).err()),
                expected
            );
            #[cfg(feature = "quinn")]
            {
                let transport = QuicTransportConfig::default;
                let server = server().with_custom_tls_and_transport(server_tls, transport());
                assert_eq!(outcome(server.err()), expected);
                let client = client().with_custom_tls_and_transport(client_tls, transport());
                assert_eq!(outcome(client.err()), expected);
            }
        }

        // The most that is taken still makes a handshake.
        let mut client_tls = client_tls(hash, &[]);
        client_tls.alpn_protocols = most;
        let client_config = client().with_custom_tls(client_tls).unwrap().build();
        let server_config = server()
            .with_custom_tls(server_tls(identity, &[&longest]))
            .unwrap()
            .build();
        let (server_connection, client_connection) = quic_pair(server_config, client_config).await;
        assert_eq!(alpn(&server_connection), Some(longest.clone()));
        assert_eq!(alpn(&client_connection), Some(longest));
    }

    #[test]
    fn rustls_refusal_is_the_source_of_invalid_tls_config_and_not_in_its_message() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let mut tcp_early_data = server_tls(identity, &[]);
        tcp_early_data.max_early_data_size = 16_384;

        let error = ServerConfig::builder()
            .with_bind_address(localhost())
            .with_custom_tls(tcp_early_data)
            .err()
            .unwrap();

        let source = std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<rustls::Error>());
        let Some(rustls::Error::General(reason)) = source else {
            panic!("{error:?}");
        };
        assert_eq!(
            reason,
            "QUIC sessions must set a max early data of 0 or 2^32-1"
        );
        assert_eq!(
            error.to_string(),
            "TLS configuration cannot secure QUIC connections: rustls refuses it for QUIC"
        );
    }

    #[tokio::test]
    async fn custom_tls_with_quic_early_data_takes_clients() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        // How a QUIC server takes early data.
        let mut tls_config = server_tls(identity, &[]);
        tls_config.max_early_data_size = u32::MAX;

        let server_config = ServerConfig::builder()
            .with_bind_address(localhost())
            .with_custom_tls(tls_config)
            .unwrap()
            .build();

        let (server_connection, client_connection) =
            quic_pair(server_config, client_pinning(hash).build()).await;
        assert_eq!(
            alpn(&server_connection).as_deref(),
            Some(WEBTRANSPORT_ALPN.as_slice())
        );
        assert_eq!(
            alpn(&client_connection).as_deref(),
            Some(WEBTRANSPORT_ALPN.as_slice())
        );
    }

    #[tokio::test]
    async fn server_with_custom_tls_without_alpn_takes_only_webtransport_clients() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server_config = || {
            ServerConfig::builder()
                .with_bind_address(localhost())
                .with_custom_tls(server_tls(identity.clone_identity(), &[]))
                .unwrap()
                .build()
                .quic_config
        };
        let client_config = |alpn_protocols: &[&[u8]]| {
            let tls_config = client_tls(hash.clone(), alpn_protocols);
            quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
            ))
        };

        for refused in [&[][..], &[b"h2".as_slice()][..]] {
            let (server_connection, client_connection) =
                try_quic_pair(server_config(), client_config(refused)).await;
            assert!(server_connection.is_err());
            assert!(client_connection.is_err());
        }

        let (server_connection, client_connection) =
            try_quic_pair(server_config(), client_config(&[WEBTRANSPORT_ALPN])).await;
        assert_eq!(
            alpn(&server_connection.unwrap()).as_deref(),
            Some(WEBTRANSPORT_ALPN.as_slice())
        );
        assert_eq!(
            alpn(&client_connection.unwrap()).as_deref(),
            Some(WEBTRANSPORT_ALPN.as_slice())
        );
    }

    #[tokio::test]
    async fn client_with_custom_tls_without_alpn_offers_webtransport() {
        let (server_builder, hash) = self_signed_server();
        let client_config = ClientConfig::builder()
            .with_bind_address(localhost())
            .with_custom_tls(client_tls(hash, &[]))
            .unwrap()
            .build();

        let (server_connection, client_connection) =
            quic_pair(server_builder.build(), client_config).await;

        assert_eq!(
            alpn(&server_connection).as_deref(),
            Some(WEBTRANSPORT_ALPN.as_slice())
        );
        assert_eq!(
            alpn(&client_connection).as_deref(),
            Some(WEBTRANSPORT_ALPN.as_slice())
        );
    }
}
