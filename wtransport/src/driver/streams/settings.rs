use crate::driver::streams::unilocal::StreamUniLocalH3;
use crate::driver::streams::uniremote::StreamUniRemoteH3;
use crate::driver::streams::ProtoReadError;
use crate::driver::streams::ProtoWriteError;
use crate::driver::DriverError;
use crate::error::StreamWriteError;
use crate::VarInt;
use std::future::pending;
use tokio::sync::watch;
use wtransport_proto::bytes;
use wtransport_proto::error::ErrorCode;
use wtransport_proto::frame::Frame;
use wtransport_proto::frame::FrameKind;
use wtransport_proto::headers::MAX_FIELD_SECTION_SIZE;
use wtransport_proto::settings::Settings;
use wtransport_proto::stream_header::StreamKind;

const _: () = assert!(MAX_FIELD_SECTION_SIZE <= u32::MAX as usize);

pub struct LocalSettingsStream {
    stream: Option<StreamUniLocalH3>,
    settings: Settings,
}

impl LocalSettingsStream {
    pub fn empty() -> Self {
        let settings = Settings::builder()
            .qpack_max_table_capacity(VarInt::from_u32(0))
            .qpack_blocked_streams(VarInt::from_u32(0))
            .max_field_section_size(VarInt::from_u32(MAX_FIELD_SECTION_SIZE as u32))
            .enable_connect_protocol() // TODO(biagio): it would be nice to have this only for server
            .enable_webtransport()
            .enable_h3_datagrams()
            .webtransport_max_sessions(VarInt::from_u32(1))
            .build();

        Self {
            stream: None,
            settings,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.stream.is_none()
    }

    pub fn set_stream(&mut self, stream: StreamUniLocalH3) {
        assert!(matches!(stream.kind(), StreamKind::Control));
        self.stream = Some(stream);
    }

    pub async fn send_settings(&mut self) -> Result<(), DriverError> {
        match self
            .stream
            .as_mut()
            .expect("Cannot send settings on empty stream")
            .write_frame(self.settings.generate_frame())
            .await
        {
            Ok(()) => Ok(()),
            Err(ProtoWriteError::NotConnected) => Err(DriverError::NotConnected),
            Err(ProtoWriteError::Stopped) => {
                Err(DriverError::Proto(ErrorCode::ClosedCriticalStream))
            }
        }
    }

    pub async fn run(&mut self) -> DriverError {
        match self.stream.as_mut() {
            Some(stream) => match stream.stopped().await {
                StreamWriteError::NotConnected => DriverError::NotConnected,
                StreamWriteError::Closed | StreamWriteError::Stopped(_) => {
                    DriverError::Proto(ErrorCode::ClosedCriticalStream)
                }
                StreamWriteError::QuicProto => DriverError::Proto(ErrorCode::ClosedCriticalStream),
            },
            None => pending().await,
        }
    }
}

pub struct RemoteSettingsStream {
    stream: Option<StreamUniRemoteH3>,
    settings: watch::Sender<Option<Settings>>,
}

impl RemoteSettingsStream {
    pub fn empty() -> Self {
        Self {
            stream: None,
            settings: watch::channel(None).0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.stream.is_none()
    }

    pub fn set_stream(&mut self, stream: StreamUniRemoteH3) {
        assert!(matches!(stream.kind(), StreamKind::Control));
        self.stream = Some(stream);
    }

    pub fn subscribe(&self) -> RemoteSettingsWatcher {
        RemoteSettingsWatcher(self.settings.subscribe())
    }

    pub async fn run(&mut self) -> DriverError {
        loop {
            let frame = match self.read_frame().await {
                Ok(frame) => frame,
                Err(driver_error) => return driver_error,
            };

            if self.settings.borrow().is_none() {
                if !matches!(frame.kind(), FrameKind::Settings) {
                    return DriverError::Proto(ErrorCode::MissingSettings);
                }

                let settings = match Settings::with_frame(&frame) {
                    Ok(settings) => settings,
                    Err(error_code) => return DriverError::Proto(error_code),
                };

                self.settings.send_replace(Some(settings));
            } else if !matches!(frame.kind(), FrameKind::Exercise(_)) {
                return DriverError::Proto(ErrorCode::FrameUnexpected);
            }
        }
    }

    async fn read_frame<'a>(&mut self) -> Result<Frame<'a>, DriverError> {
        let Some(stream) = self.stream.as_mut() else {
            return pending().await;
        };

        match stream.read_frame().await {
            Ok(frame) => Ok(frame),
            Err(ProtoReadError::H3(error_code)) => Err(DriverError::Proto(error_code)),
            Err(ProtoReadError::IO(io_error)) => match io_error {
                bytes::IoReadError::ImmediateFin
                | bytes::IoReadError::UnexpectedFin
                | bytes::IoReadError::Reset => {
                    Err(DriverError::Proto(ErrorCode::ClosedCriticalStream))
                }
                bytes::IoReadError::NotConnected => Err(DriverError::NotConnected),
            },
        }
    }
}

pub struct RemoteSettingsWatcher(watch::Receiver<Option<Settings>>);

impl RemoteSettingsWatcher {
    pub async fn accept_settings(&mut self) -> Option<Settings> {
        self.0.changed().await.ok()?;

        Some(
            self.0
                .borrow()
                .clone()
                .expect("On change settings must be set"),
        )
    }
}

#[cfg(all(test, feature = "self-signed"))]
mod tests {
    use super::*;
    use crate::driver::streams::uniremote::StreamUniRemoteQuic;
    use crate::test_utils::quic_connection_pair;
    use std::time::Duration;
    use wtransport_proto::bytes::BytesWriter;
    use wtransport_proto::stream_header::StreamHeader;

    const HEADERS: VarInt = VarInt::from_u32(0x01);
    const RESERVED: VarInt = VarInt::from_u32(0x21);
    const UNKNOWN: VarInt = VarInt::from_u32(0x0042_4242);

    /// The type and length of a frame, and 100 bytes of its payload.
    fn frame_start(kind: VarInt, length: VarInt) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.put_varint(kind).unwrap();
        buffer.put_varint(length).unwrap();
        buffer.resize(buffer.len() + 100, 0xab);
        buffer
    }

    fn whole_frame(kind: VarInt) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.put_varint(kind).unwrap();
        buffer.put_varint(VarInt::from_u32(4)).unwrap();
        buffer.extend([1, 2, 3, 4]);
        buffer
    }

    fn settings() -> Vec<u8> {
        let mut buffer = Vec::new();
        Settings::builder()
            .enable_webtransport()
            .enable_h3_datagrams()
            .build()
            .generate_frame()
            .write(&mut buffer)
            .unwrap();
        buffer
    }

    /// How the server's reading of the client's control stream ends, once the client has sent
    /// `frames` on it and keeps it open without sending more.
    async fn remote_settings_end(frames: &[u8]) -> DriverError {
        let (server_connection, client_connection) =
            quic_connection_pair(quinn::TransportConfig::default()).await;

        let mut data = Vec::new();
        StreamHeader::new_control().write(&mut data).unwrap();
        data.extend_from_slice(frames);
        let mut control = client_connection.open_uni().await.unwrap();
        control.write_all(&data).await.unwrap();

        let stream = StreamUniRemoteQuic::accept_uni(&server_connection)
            .await
            .unwrap()
            .upgrade()
            .await
            .unwrap()
            .expect("a control stream");
        let mut remote_settings = RemoteSettingsStream::empty();
        remote_settings.set_stream(stream);

        let end = tokio::time::timeout(Duration::from_secs(2), remote_settings.run())
            .await
            .expect("the control stream is refused before more is sent");
        drop(control);
        end
    }

    /// A first frame other than SETTINGS is refused as soon as its type is read, rather than
    /// once a payload the peer never finishes sending has arrived (RFC 9114 §6.2.1).
    #[tokio::test]
    async fn first_frame_other_than_settings_is_refused_at_once() {
        for frames in [
            frame_start(RESERVED, VarInt::MAX),
            frame_start(RESERVED, VarInt::from_u32(1 << 20)),
            frame_start(UNKNOWN, VarInt::MAX),
            [whole_frame(RESERVED), settings()].concat(),
            [whole_frame(UNKNOWN), settings()].concat(),
        ] {
            assert!(matches!(
                remote_settings_end(&frames).await,
                DriverError::Proto(ErrorCode::MissingSettings)
            ));
        }
    }

    /// HEADERS on the control stream is refused on its type, before up to 16,384 bytes of
    /// payload are read.
    #[tokio::test]
    async fn headers_frame_is_refused_at_once() {
        let frames = [settings(), frame_start(HEADERS, VarInt::from_u32(16_384))].concat();

        assert!(matches!(
            remote_settings_end(&frames).await,
            DriverError::Proto(ErrorCode::FrameUnexpected)
        ));
    }

    /// After SETTINGS, a reserved frame is skipped and the stream read on.
    #[tokio::test]
    async fn reserved_frame_after_settings_is_skipped() {
        let frames = [
            settings(),
            whole_frame(RESERVED),
            frame_start(HEADERS, VarInt::from_u32(16_384)),
        ]
        .concat();

        assert!(matches!(
            remote_settings_end(&frames).await,
            DriverError::Proto(ErrorCode::FrameUnexpected)
        ));
    }
}
