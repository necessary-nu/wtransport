use anyhow::Result;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;
use tracing::error;
use tracing::info;
use tracing::info_span;
use tracing::warn;
use tracing::Instrument;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::EnvFilter;
use wtransport::endpoint::IncomingSession;
use wtransport::Connection;
use wtransport::Endpoint;
use wtransport::Identity;
use wtransport::RecvStream;
use wtransport::SendStream;
use wtransport::ServerConfig;

/// The longest message read from a stream.
const MAX_MESSAGE_SIZE: u64 = 4096;

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();

    let config = ServerConfig::builder()
        .with_bind_default(4433)
        .with_identity(Identity::self_signed(["localhost"]).unwrap())?
        .keep_alive_interval(Some(Duration::from_secs(3)))
        .build();

    let server = Endpoint::server(config)?;

    info!("Server ready!");

    for id in 0..i32::MAX {
        let Some(incoming_session) = server.accept().await else {
            break;
        };
        tokio::spawn(handle_connection(incoming_session).instrument(info_span!("Connection", id)));
    }

    Ok(())
}

async fn handle_connection(incoming_session: IncomingSession) {
    let result = handle_connection_impl(incoming_session).await;
    error!("{:?}", result);
}

async fn handle_connection_impl(incoming_session: IncomingSession) -> Result<()> {
    info!("Waiting for session request...");

    let session_request = incoming_session.await?;

    info!(
        "New session: Authority: '{}', Path: '{}'",
        session_request.authority(),
        session_request.path()
    );

    let connection = session_request.accept().await?;

    info!("Waiting for data from client...");

    // Each stream is answered in a task of its own: a slow stream holds up no other, and the
    // error of one, such as a client that stops reading the reply, ends only that stream. The
    // tasks end with the session, when the set is dropped.
    let mut streams = JoinSet::new();

    loop {
        tokio::select! {
            stream = connection.accept_bi() => {
                let stream = stream?;
                info!("Accepted BI stream");
                streams.spawn(reply_bi(stream).in_current_span());
            }
            stream = connection.accept_uni() => {
                let stream = stream?;
                info!("Accepted UNI stream");
                streams.spawn(reply_uni(connection.clone(), stream).in_current_span());
            }
            dgram = connection.receive_datagram() => {
                let dgram = dgram?;
                let str_data = String::from_utf8_lossy(&dgram);

                info!("Received (dgram) '{str_data}' from client");

                if let Err(error) = connection.send_datagram(b"ACK") {
                    warn!("Cannot send datagram: {error}");
                }
            }
            Some(result) = streams.join_next() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => warn!("Stream failed: {error}"),
                    Err(error) => warn!("Stream task failed: {error}"),
                }
            }
        }
    }
}

async fn reply_bi((mut send_stream, recv_stream): (SendStream, RecvStream)) -> Result<()> {
    let message = read_message(recv_stream).await?;

    info!("Received (bi) '{message}' from client");

    send_stream.write_all(b"ACK").await?;
    // Without this, dropping the stream resets it, and the client reads an error instead of
    // the reply.
    send_stream.finish().await?;

    Ok(())
}

async fn reply_uni(connection: Connection, recv_stream: RecvStream) -> Result<()> {
    let message = read_message(recv_stream).await?;

    info!("Received (uni) '{message}' from client");

    let mut send_stream = connection.open_uni().await?.await?;
    send_stream.write_all(b"ACK").await?;
    send_stream.finish().await?;

    Ok(())
}

/// Reads the stream to its end, or to [`MAX_MESSAGE_SIZE`] bytes.
async fn read_message(recv_stream: RecvStream) -> Result<String> {
    let mut message = Vec::new();
    recv_stream
        .take(MAX_MESSAGE_SIZE)
        .read_to_end(&mut message)
        .await?;

    Ok(String::from_utf8_lossy(&message).into_owned())
}

fn init_logging() {
    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();

    tracing_subscriber::fmt()
        .with_target(true)
        .with_level(true)
        .with_env_filter(env_filter)
        .init();
}
