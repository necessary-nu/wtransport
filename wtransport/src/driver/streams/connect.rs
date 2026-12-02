use wtransport_proto::bytes::IoReadError;
use wtransport_proto::capsule::capsules::CloseWebTransportSession;
use wtransport_proto::capsule::Capsule;
use wtransport_proto::capsule::CapsuleKind;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::varint::VarInt;

use super::session::StreamSession;
use super::ProtoReadError;
use crate::driver::DriverError;
use crate::error::ApplicationClose;
use std::future::pending;

pub struct ConnectStream {
    stream: Option<StreamSession>,
}

impl ConnectStream {
    pub fn empty() -> Self {
        Self { stream: None }
    }

    pub fn is_empty(&self) -> bool {
        self.stream.is_none()
    }

    pub fn set_stream(&mut self, stream: StreamSession) {
        self.stream = Some(stream);
    }

    /// Reads the CONNECT stream until the session ends, and returns how it ended.
    ///
    /// Cancel-safe: the progress through the stream is kept in it, not in the future.
    pub async fn run(&mut self) -> DriverError {
        let stream = match self.stream.as_mut() {
            Some(stream) => stream,
            None => pending().await,
        };

        let capsule = match stream.read_capsule().await {
            Ok(capsule) => capsule,
            Err(ProtoReadError::H3(error_code)) => return DriverError::Proto(error_code),
            Err(ProtoReadError::IO(io_error)) => {
                return match io_error {
                    // Cleanly terminating a CONNECT stream without a CLOSE_WEBTRANSPORT_SESSION
                    // capsule SHALL be semantically equivalent to terminating it with a
                    // CLOSE_WEBTRANSPORT_SESSION capsule that has an error code of 0 and an empty error string.
                    IoReadError::ImmediateFin => DriverError::ApplicationClosed(
                        ApplicationClose::new(VarInt::from_u32(0), Box::new([])),
                    ),
                    IoReadError::UnexpectedFin | IoReadError::Reset => {
                        DriverError::Proto(ErrorCode::ClosedCriticalStream)
                    }
                    IoReadError::NotConnected => DriverError::NotConnected,
                };
            }
        };

        match capsule.kind() {
            CapsuleKind::CloseWebTransportSession => {
                let close_session = match CloseWebTransportSession::with_capsule(&capsule) {
                    Ok(close_session) => close_session,
                    Err(error_code) => return DriverError::Proto(error_code),
                };

                // reset right away to avoid receiving additional data which requires resetting with ErrorCode::Message.
                self.stream
                    .take()
                    .expect("A capsule was read from the stream")
                    .reset(ErrorCode::NoError.to_code());

                DriverError::ApplicationClosed(ApplicationClose::new(
                    close_session.error_code(),
                    close_session
                        .reason()
                        .as_bytes()
                        .to_vec()
                        .into_boxed_slice(),
                ))
            }
        }
    }
}

impl StreamSession {
    async fn read_capsule(&mut self) -> Result<Capsule, ProtoReadError> {
        self.proto.read_capsule_async(&mut self.stream.1).await
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use crate::config::ServerConfig;
    use crate::driver::utils::varint_w2q;
    use crate::driver::Driver;
    use crate::endpoint::endpoint_side::Server;
    use crate::error::ApplicationClose;
    use crate::error::ConnectionError;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::send_session_request;
    use crate::tls::Identity;
    use crate::Endpoint;
    use std::borrow::Cow;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;
    use wtransport_proto::bytes::BytesWriter;
    use wtransport_proto::error::ErrorCode;
    use wtransport_proto::frame::Frame;
    use wtransport_proto::varint::VarInt;

    /// A server endpoint, holding at most 64 KiB of what a client has sent on a stream and
    /// it has not read, and a plain QUIC client that trusts it.
    fn server_and_client() -> (Endpoint<Server>, quinn::Endpoint) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let client = plain_quic_client(identity.certificate_chain(), Default::default());
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_identity(identity)
                .unwrap()
                .stream_receive_window(VarInt::from_u32(64 * 1024))
                .build(),
        )
        .unwrap();

        (server, client)
    }

    /// Has `client` establish a session with `server`, then write `data` on the CONNECT
    /// stream and finish it. Returns the error the server's side of the session then
    /// reports, and the client's connection.
    async fn end_session_with(
        server: &Endpoint<Server>,
        client: &quinn::Endpoint,
        data: &[u8],
    ) -> (ConnectionError, quinn::Connection) {
        let address = server.local_addr().unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            let (session, (client_connection, _control, mut request, _response)) = tokio::join!(
                async {
                    let request = server.accept().await.unwrap().await.unwrap();
                    request.accept().await.unwrap()
                },
                async {
                    let connection = client.connect(address, "localhost").unwrap().await.unwrap();
                    let control = open_client_control_stream(&connection).await;
                    let (request, response) =
                        send_session_request(&connection, "https://localhost/").await;
                    (connection, control, request, response)
                },
            );

            let (error, ()) = tokio::join!(
                async {
                    match session.accept_bi().await {
                        Ok(_) => panic!("the client opened no stream"),
                        Err(error) => error,
                    }
                },
                async {
                    // Refused part way through once the server has what it needs.
                    let _ = request.write_all(data).await;
                    let _ = request.finish();
                },
            );

            (error, client_connection)
        })
        .await
        .expect("the session ends")
    }

    fn data_frame(payload: &[u8]) -> Vec<u8> {
        let mut buffer = Vec::new();
        Frame::new_data(Cow::Borrowed(payload))
            .write(&mut buffer)
            .unwrap();
        buffer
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

    fn closed_with(code: u32, reason: &str) -> ConnectionError {
        ConnectionError::ApplicationClosed(ApplicationClose::new(
            VarInt::from_u32(code),
            reason.as_bytes().into(),
        ))
    }

    #[tokio::test]
    async fn close_capsule_alone() {
        let (server, client) = server_and_client();
        let data = data_frame(&close_capsule(42, "ledger locked"));

        let (error, _) = end_session_with(&server, &client, &data).await;
        assert_eq!(error, closed_with(42, "ledger locked"));
    }

    #[tokio::test]
    async fn close_capsule_after_drain_in_one_frame() {
        let (server, client) = server_and_client();
        let data = data_frame(&[drain_capsule(), close_capsule(42, "ledger locked")].concat());

        let (error, _) = end_session_with(&server, &client, &data).await;
        assert_eq!(error, closed_with(42, "ledger locked"));
    }

    #[tokio::test]
    async fn close_capsule_split_across_frames() {
        let (server, client) = server_and_client();
        let close = close_capsule(42, "ledger locked");

        for split in 1..close.len() {
            let data = [data_frame(&close[..split]), data_frame(&close[split..])].concat();

            let (error, _) = end_session_with(&server, &client, &data).await;
            assert_eq!(error, closed_with(42, "ledger locked"), "split at {split}");
        }
    }

    #[tokio::test]
    async fn close_capsule_after_large_unknown_capsule() {
        let (server, client) = server_and_client();
        // Sixteen times what the server holds unread, so it must skip the capsule as it
        // arrives for the client to get it all out.
        let data = data_frame(
            &[
                capsule(0x29, &vec![0xab; 1 << 20]),
                close_capsule(42, "ledger locked"),
            ]
            .concat(),
        );

        let (error, _) = end_session_with(&server, &client, &data).await;
        assert_eq!(error, closed_with(42, "ledger locked"));
    }

    #[tokio::test]
    async fn close_capsule_followed_by_more_data() {
        let (server, client) = server_and_client();
        let close = close_capsule(42, "ledger locked");
        let data = [
            data_frame(&[close.as_slice(), &close_capsule(7, "late")[..3]].concat()),
            data_frame(b"more"),
        ]
        .concat();

        let (error, _) = end_session_with(&server, &client, &data).await;
        assert_eq!(error, closed_with(42, "ledger locked"));
    }

    #[tokio::test]
    async fn fin_inside_capsule() {
        let (server, client) = server_and_client();
        let data = data_frame(&close_capsule(42, "ledger locked")[..5]);

        let (error, client_connection) = end_session_with(&server, &client, &data).await;
        assert_eq!(error, ConnectionError::local_h3_error(ErrorCode::Message));

        let reason = tokio::time::timeout(Duration::from_secs(2), client_connection.closed())
            .await
            .unwrap();
        assert!(
            matches!(
                &reason,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == varint_w2q(ErrorCode::Message.to_code())
            ),
            "{reason:?}"
        );
    }

    #[tokio::test]
    async fn clean_fin_without_capsule() {
        let (server, client) = server_and_client();

        let (error, _) = end_session_with(&server, &client, &[]).await;
        assert_eq!(error, closed_with(0, ""));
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
            let _driver = Driver::init(quic_connection);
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
