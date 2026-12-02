use tracing::debug;
use wtransport_proto::bytes::IoReadError;
use wtransport_proto::capsule::capsules;
use wtransport_proto::capsule::Capsule;
use wtransport_proto::capsule::{self};
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::FrameKind;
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

    pub async fn run(&mut self) -> DriverError {
        let stream = match self.stream.as_mut() {
            Some(stream) => stream,
            None => pending().await,
        };

        loop {
            return match stream.read_frame().await {
                Ok(frame) => {
                    if !matches!(frame.kind(), FrameKind::Data) {
                        debug!("Skipping non-data frame of kind {:?}", frame.kind());
                        continue;
                    }

                    let capsule = match Capsule::with_frame(&frame) {
                        Some(capsule)
                            if matches!(
                                capsule.kind(),
                                capsule::CapsuleKind::CloseWebTransportSession
                            ) =>
                        {
                            capsule
                        }
                        // Unknown capsule, skip it
                        _ => {
                            debug!(
                                "Unknown capsule of kind {:?} of {}B",
                                frame.kind(),
                                frame.payload().len()
                            );

                            continue;
                        }
                    };

                    let close_session =
                        match capsules::CloseWebTransportSession::with_capsule(&capsule) {
                            Ok(close_session) => close_session,
                            Err(error_code) => return DriverError::Proto(error_code),
                        };

                    // reset right away to avoid receiving additional data which requires resetting with ErrorCode::Message.
                    self.stream
                        .take()
                        .unwrap()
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
                Err(ProtoReadError::H3(error_code)) => DriverError::Proto(error_code),
                Err(ProtoReadError::IO(io_error)) => match io_error {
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
                },
            };
        }
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use crate::config::ServerConfig;
    use crate::driver::utils::varint_w2q;
    use crate::driver::Driver;
    use crate::test_utils::open_client_control_stream;
    use crate::test_utils::plain_quic_client;
    use crate::tls::Identity;
    use crate::Endpoint;
    use std::net::SocketAddr;
    use std::time::Duration;
    use wtransport_proto::error::ErrorCode;

    /// A unidirectional stream that ends inside its header is ignored, as one reset there
    /// is (RFC 9114 §6.2), rather than taken for a connection error.
    #[tokio::test]
    async fn uni_stream_ended_inside_its_header_is_ignored() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let client = plain_quic_client(identity.certificate_chain(), Default::default());
        // Room for the client's control stream and one more.
        let server = Endpoint::server(
            ServerConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_identity(identity)
                .unwrap()
                .max_concurrent_uni_streams(2)
                .build(),
        )
        .unwrap();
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
