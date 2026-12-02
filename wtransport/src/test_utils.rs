use crate::config::ClientConfig;
use crate::config::ServerConfig;
use crate::tls::client::build_default_tls_config;
use crate::tls::CertificateChain;
use crate::tls::Identity;
use crate::Connection;
use crate::Endpoint;
use crate::VarInt;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use wtransport_proto::bytes::BytesWriter;
use wtransport_proto::frame::Frame;
use wtransport_proto::session::SessionRequest;
use wtransport_proto::settings::Settings;
use wtransport_proto::stream_header::StreamHeader;

/// Creates a plain QUIC client endpoint, bound to the loopback address, that trusts the
/// certificates of `certificate_chain` and connects with `transport_config`.
///
/// The endpoint runs on the Tokio runtime it is created on, and each connection on the one
/// that `connect` is called on.
pub(crate) fn plain_quic_client(
    certificate_chain: &CertificateChain,
    transport_config: quinn::TransportConfig,
) -> quinn::Endpoint {
    let mut root_store = RootCertStore::empty();
    for certificate in certificate_chain.as_slice() {
        root_store
            .add(CertificateDer::from(certificate.der().to_vec()))
            .unwrap();
    }

    let tls_config = build_default_tls_config(Arc::new(root_store), None);
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
    ));
    client_config.transport_config(Arc::new(transport_config));

    let mut client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(client_config);
    client
}

/// Connects a plain QUIC client to a server [`Endpoint`], returning the server's and
/// the client's side of the connection.
///
/// The server's side is accepted straight from the endpoint's quinn configuration, the one it
/// gives a connection until its session is accepted, and not through [`IncomingSession`],
/// which alone raises the window: it stays at the pre-session receive window of 65,536 bytes,
/// and lets the client have at most 8 unidirectional and 3 bidirectional streams open, for as
/// long as it lasts, a session accepted on it included. Only the client's side has
/// `transport_config`.
///
/// [`IncomingSession`]: crate::endpoint::IncomingSession
pub(crate) async fn quic_connection_pair(
    transport_config: quinn::TransportConfig,
) -> (quinn::Connection, quinn::Connection) {
    let identity = Identity::self_signed(["localhost"]).unwrap();
    let client = plain_quic_client(identity.certificate_chain(), transport_config);

    let server = Endpoint::server(
        ServerConfig::builder()
            .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_identity(identity)
            .unwrap()
            .build(),
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();

    let connecting = client.connect(server_address, "localhost").unwrap();
    let quic_connection = server.accept().await.unwrap().0.await.unwrap();
    let client_connection = connecting.await.unwrap();

    (quic_connection, client_connection)
}

/// Opens the client's control stream on `connection` and sends SETTINGS that enable
/// WebTransport and HTTP/3 datagrams.
///
/// The stream is returned so the caller can keep it open: the server treats the end of a
/// control stream as a connection error.
pub(crate) async fn open_client_control_stream(
    connection: &quinn::Connection,
) -> quinn::SendStream {
    let mut buffer = Vec::new();
    StreamHeader::new_control().write(&mut buffer).unwrap();
    Settings::builder()
        .enable_webtransport()
        .enable_h3_datagrams()
        .build()
        .generate_frame()
        .write(&mut buffer)
        .unwrap();

    let mut control = connection.open_uni().await.unwrap();
    control.write_all(&buffer).await.unwrap();
    control
}

/// Sends a WebTransport session request for `url` on a new bidirectional stream of
/// `connection`, returning the stream.
pub(crate) async fn send_session_request(
    connection: &quinn::Connection,
    url: &str,
) -> (quinn::SendStream, quinn::RecvStream) {
    let mut buffer = Vec::new();
    SessionRequest::new(url)
        .unwrap()
        .headers()
        .generate_frame()
        .write(&mut buffer)
        .unwrap();

    let (mut request, response) = connection.open_bi().await.unwrap();
    request.write_all(&buffer).await.unwrap();
    (request, response)
}

/// A DATA frame holding a `CLOSE_WEBTRANSPORT_SESSION` capsule with `code` and `reason`, to
/// write on a CONNECT stream.
pub(crate) fn close_session_frame(code: u32, reason: &str) -> Vec<u8> {
    let mut capsule = Vec::new();
    capsule.put_varint(VarInt::from_u32(0x2843)).unwrap();
    capsule
        .put_varint(VarInt::from_u32(4 + reason.len() as u32))
        .unwrap();
    capsule.put_bytes(&code.to_be_bytes()).unwrap();
    capsule.put_bytes(reason.as_bytes()).unwrap();

    let mut frame = Vec::new();
    Frame::new_data(Cow::Owned(capsule))
        .write(&mut frame)
        .unwrap();
    frame
}

/// Establishes a WebTransport session between a server [`Endpoint`] and a client
/// [`Endpoint`] that pins the server's certificate hash, returning the server's and the
/// client's side of the session.
///
/// A `None` transport configuration keeps the one the configuration builder sets.
pub(crate) async fn session_pair(
    server_transport: Option<quinn::TransportConfig>,
    client_transport: Option<quinn::TransportConfig>,
) -> (Connection, Connection) {
    let identity = Identity::self_signed(["localhost"]).unwrap();
    let hash = identity.certificate_chain().as_slice()[0].hash();

    let mut server_config = ServerConfig::builder()
        .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
        .with_identity(identity)
        .unwrap()
        .build();
    if let Some(transport) = server_transport {
        server_config
            .quic_config
            .transport_config(Arc::new(transport));
    }
    let server = Endpoint::server(server_config).unwrap();
    let url = format!("https://{}/", server.local_addr().unwrap());

    let mut client_config = ClientConfig::builder()
        .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
        .with_server_certificate_hashes([hash])
        .build();
    if let Some(transport) = client_transport {
        client_config
            .quic_config
            .transport_config(Arc::new(transport));
    }
    let client = Endpoint::client(client_config).unwrap();

    let (server_connection, client_connection) =
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                async { server.accept().await.unwrap().await.unwrap().accept().await },
                client.connect(url)
            )
        })
        .await
        .expect("the session is established");

    (server_connection.unwrap(), client_connection.unwrap())
}

mod tests {
    use super::*;
    use crate::error::ConnectionError;

    #[tokio::test]
    async fn session_pair_applies_transport_configs() {
        let short_idle_timeout = || {
            let mut transport = quinn::TransportConfig::default();
            transport.max_idle_timeout(Some(Duration::from_millis(200).try_into().unwrap()));
            transport
        };

        // The builders' default idle timeout is far longer than the test's timeout, so the
        // session only times out if the given configuration was applied.
        for (server_transport, client_transport) in [
            (Some(short_idle_timeout()), None),
            (None, Some(short_idle_timeout())),
        ] {
            let (server_connection, client_connection) =
                session_pair(server_transport, client_transport).await;

            let (server_reason, client_reason) =
                tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(server_connection.closed(), client_connection.closed())
                })
                .await
                .unwrap();
            assert!(matches!(server_reason, ConnectionError::TimedOut));
            assert!(matches!(client_reason, ConnectionError::TimedOut));
        }
    }
}
