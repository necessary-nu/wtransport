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
                    // Either side may end a session by closing its CONNECT stream abruptly
                    // (draft-ietf-webtrans-http3, Session Termination): not a protocol error.
                    IoReadError::Reset => match stream.stream.1.reset_code() {
                        Some(code) => DriverError::SessionReset(code),
                        // quinn fails a read so without a code only on a stream opened in 0-RTT,
                        // which no session uses.
                        None => DriverError::Proto(ErrorCode::ClosedCriticalStream),
                    },
                    // A frame cut short (RFC 9114 §7.1).
                    IoReadError::UnexpectedFin => DriverError::Proto(ErrorCode::Frame),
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
                    close_session.reason().into(),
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
    use crate::config::ClientConfig;
    use crate::config::ServerConfig;
    use crate::driver::utils::varint_w2q;
    use crate::endpoint::endpoint_side::Server;
    use crate::error::ApplicationClose;
    use crate::error::ConnectionError;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::test_utils::send_session_request;
    use crate::tls::Identity;
    use crate::Connection;
    use crate::Endpoint;
    use std::borrow::Cow;
    use std::net::SocketAddr;
    use std::time::Duration;
    use wtransport_proto::bytes::BytesWriter;
    use wtransport_proto::error::ErrorCode;
    use wtransport_proto::frame::Frame;
    use wtransport_proto::session::SessionResponse;
    use wtransport_proto::varint::VarInt;

    fn loopback() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    /// A server endpoint, holding at most 64 KiB of what a client has sent on a stream and
    /// it has not read, and a plain QUIC client that trusts it.
    fn server_and_client() -> (Endpoint<Server>, quinn::Endpoint) {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let client = plain_quic_client(identity.certificate_chain(), Default::default());
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(loopback())
                .with_identity(identity)
                .unwrap()
                .stream_receive_window(VarInt::from_u32(64 * 1024))
                .build(),
        )
        .unwrap();

        (server, client)
    }

    /// What a plain QUIC client keeps of a session it established with a server.
    struct ClientSide {
        connection: quinn::Connection,
        _control: quinn::SendStream,
        request: quinn::SendStream,
        _response: quinn::RecvStream,
    }

    /// Has `client` establish a session with `server`, returning the server's side of it and
    /// the client's.
    async fn establish(
        server: &Endpoint<Server>,
        client: &quinn::Endpoint,
    ) -> (Connection, ClientSide) {
        let address = server.local_addr().unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                async {
                    let request = server.accept().await.unwrap().await.unwrap();
                    request.accept().await.unwrap()
                },
                async {
                    let connection = client.connect(address, "localhost").unwrap().await.unwrap();
                    let control = open_client_control_stream(&connection).await;
                    let (request, response) =
                        send_session_request(&connection, "https://localhost/").await;
                    ClientSide {
                        connection,
                        _control: control,
                        request,
                        _response: response,
                    }
                },
            )
        })
        .await
        .expect("the session is established")
    }

    /// The error the server's side of `session` reports once its client has ended it.
    async fn reported(session: &Connection) -> ConnectionError {
        let accepted = tokio::time::timeout(Duration::from_secs(2), session.accept_bi())
            .await
            .expect("the session ends");
        match accepted {
            Ok(_) => panic!("the client opened no stream"),
            Err(error) => error,
        }
    }

    /// Has `client` establish a session with `server`, then write `data` on the CONNECT
    /// stream and finish it. Returns the error the server's side of the session then
    /// reports, and the client's connection.
    async fn end_session_with(
        server: &Endpoint<Server>,
        client: &quinn::Endpoint,
        data: &[u8],
    ) -> (ConnectionError, quinn::Connection) {
        let (session, mut client_side) = establish(server, client).await;

        let (error, ()) = tokio::join!(reported(&session), async {
            // Refused part way through once the server has what it needs.
            let _ = client_side.request.write_all(data).await;
            let _ = client_side.request.finish();
        });

        (error, client_side.connection)
    }

    /// Waits for `connection` to be closed, and checks that it was with `code`.
    async fn assert_closed_with(connection: &quinn::Connection, code: ErrorCode) {
        let reason = tokio::time::timeout(Duration::from_secs(2), connection.closed())
            .await
            .unwrap();
        assert!(
            matches!(
                &reason,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == varint_w2q(code.to_code())
            ),
            "{reason:?}"
        );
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
    async fn close_capsule_with_a_reason_that_is_not_utf8() {
        let (server, client) = server_and_client();
        let reason = b"caf\xe9 \x1b[31m";
        let data = data_frame(&capsule(
            0x2843,
            &[&42u32.to_be_bytes()[..], reason].concat(),
        ));

        let (error, client_connection) = end_session_with(&server, &client, &data).await;
        assert_eq!(
            error,
            ConnectionError::ApplicationClosed(ApplicationClose::new(
                VarInt::from_u32(42),
                reason.as_slice().into(),
            ))
        );
        assert_closed_with(&client_connection, ErrorCode::NoError).await;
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
        assert_closed_with(&client_connection, ErrorCode::Message).await;
    }

    #[tokio::test]
    async fn fin_inside_frame() {
        let (server, client) = server_and_client();
        let data = data_frame(&close_capsule(42, "ledger locked"));

        let (error, client_connection) =
            end_session_with(&server, &client, &data[..data.len() - 1]).await;
        assert_eq!(error, ConnectionError::local_h3_error(ErrorCode::Frame));
        assert_closed_with(&client_connection, ErrorCode::Frame).await;
    }

    #[tokio::test]
    async fn client_resets_its_connect_stream() {
        // H3_REQUEST_CANCELLED, as a client cancels a request (RFC 9114 §4.1.1).
        let cancelled = VarInt::from_u32(0x10c);
        let (server, client) = server_and_client();
        let (session, mut client_side) = establish(&server, &client).await;

        client_side.request.reset(varint_w2q(cancelled)).unwrap();

        assert_eq!(
            reported(&session).await,
            ConnectionError::SessionReset(cancelled)
        );
        assert_closed_with(&client_side.connection, ErrorCode::NoError).await;
    }

    #[tokio::test]
    async fn server_resets_its_connect_stream() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server_config = ServerConfig::builder()
            .with_bind_address(loopback())
            .with_identity(identity)
            .unwrap()
            .build();
        let server = quinn::Endpoint::server(server_config.quic_config, loopback()).unwrap();
        let url = format!("https://{}/", server.local_addr().unwrap());
        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_address(loopback())
                .with_server_certificate_hashes([hash])
                .build(),
        )
        .unwrap();

        let (session, (server_connection, _control, mut response, _request)) =
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(client.connect(url), async {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    let control = open_client_control_stream(&connection).await;
                    let (mut response, request) = connection.accept_bi().await.unwrap();

                    let mut buffer = Vec::new();
                    SessionResponse::ok()
                        .headers()
                        .generate_frame()
                        .write(&mut buffer)
                        .unwrap();
                    response.write_all(&buffer).await.unwrap();
                    (connection, control, response, request)
                })
            })
            .await
            .expect("the session is established");
        let session = session.unwrap();

        response.reset(quinn::VarInt::from_u32(0x1234)).unwrap();

        let error = tokio::time::timeout(Duration::from_secs(2), session.closed())
            .await
            .unwrap();
        assert_eq!(
            error,
            ConnectionError::SessionReset(VarInt::from_u32(0x1234))
        );
        assert_closed_with(&server_connection, ErrorCode::NoError).await;
    }

    #[tokio::test]
    async fn clean_fin_without_capsule() {
        let (server, client) = server_and_client();

        let (error, _) = end_session_with(&server, &client, &[]).await;
        assert_eq!(error, closed_with(0, ""));
    }
}
