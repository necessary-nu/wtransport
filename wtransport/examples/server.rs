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
use wtransport::VarInt;

/// The longest message read from a stream. A longer one is refused, never cut short.
const MAX_MESSAGE_SIZE: usize = 4096;

/// The most connections open at once. Beyond it, attempts are refused (see "Bounding load" in
/// the `Endpoint` documentation).
const MAX_CONNECTIONS: usize = 1_000;

/// How long a stream may take to bring its whole message, and then to take the reply.
const STREAM_DEADLINE: Duration = Duration::from_secs(10);

/// The WebTransport application error codes a stream is stopped or reset with, as HTTP/3
/// carries them: code `n` is `0x52e4a40fa8db + n + n / 0x1e`. A browser reports `n`.
mod code {
    use wtransport::VarInt;

    const fn application(code: u32) -> VarInt {
        let code = code as u64;
        match VarInt::try_from_u64(0x52e4_a40f_a8db + code + code / 0x1e) {
            Ok(code) => code,
            Err(_) => panic!("WebTransport application error codes are varints"),
        }
    }

    /// The message is longer than [`MAX_MESSAGE_SIZE`](super::MAX_MESSAGE_SIZE).
    pub const MESSAGE_TOO_LARGE: VarInt = application(1);

    /// The message or the reply took longer than [`STREAM_DEADLINE`](super::STREAM_DEADLINE).
    pub const TIMED_OUT: VarInt = application(2);

    /// The message did not arrive whole: the client reset its stream, or the read failed.
    pub const MESSAGE_INCOMPLETE: VarInt = application(3);
}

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

        // Attempts handed to tasks that have not run yet are not counted, so this lets a few
        // more in than the bound in a burst.
        let open = server.open_connections();
        if open >= MAX_CONNECTIONS {
            warn!("Refusing a connection: {open} are open");
            incoming_session.refuse();
        } else if open >= MAX_CONNECTIONS / 2 && !incoming_session.remote_address_validated() {
            incoming_session.retry();
        } else {
            tokio::spawn(
                handle_connection(incoming_session).instrument(info_span!("Connection", id)),
            );
        }
    }

    Ok(())
}

async fn handle_connection(incoming_session: IncomingSession) {
    if let Err(error) = handle_connection_impl(incoming_session).await {
        error!("{error:?}");
    }
}

async fn handle_connection_impl(incoming_session: IncomingSession) -> Result<()> {
    info!("Waiting for session request...");

    let session_request = incoming_session.await?;

    // The query is left out: clients that cannot set headers, such as browsers, put tokens
    // there.
    let path = session_request.path();
    let path = path.split_once('?').map_or(path, |(path, _query)| path);
    info!(
        "New session: Authority: '{}', Path: '{path}'",
        session_request.authority(),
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

                info!("Received a datagram of {} bytes from client", dgram.len());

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
    let message = match read_message(recv_stream).await {
        Ok(message) => message,
        Err(refused) => {
            // The client reads this code where the reply would be, so it never takes a message
            // that was not read whole for one that was.
            let _ = send_stream.reset(refused.code);
            return Err(refused.into());
        }
    };

    info!("Received {} bytes (bi) from client", message.len());

    send_reply(&mut send_stream, b"ACK").await
}

async fn reply_uni(connection: Connection, recv_stream: RecvStream) -> Result<()> {
    let message = read_message(recv_stream).await?;

    info!("Received {} bytes (uni) from client", message.len());

    // Opening the stream waits for the client's credit for one, so it is bounded too.
    let opening = async { anyhow::Ok(connection.open_uni().await?.await?) };
    let mut send_stream = tokio::time::timeout(STREAM_DEADLINE, opening)
        .await
        .map_err(|_elapsed| anyhow::anyhow!("the client gave no stream for the reply"))??;

    send_reply(&mut send_stream, b"ACK").await
}

/// A message refused, and the code its stream was stopped with, which a reply to it is reset
/// with.
#[derive(Debug, thiserror::Error)]
#[error("message refused: {reason}")]
struct Refused {
    code: VarInt,
    reason: String,
}

/// Reads the stream to its end, within [`STREAM_DEADLINE`].
///
/// A message longer than [`MAX_MESSAGE_SIZE`] is refused, and the stream stopped, with
/// [`code::MESSAGE_TOO_LARGE`]: it is never cut short and taken for the whole.
async fn read_message(mut recv_stream: RecvStream) -> Result<Vec<u8>, Refused> {
    let mut message = Vec::new();
    // One byte more than the limit tells a message of the limit from a longer one.
    let mut limited = (&mut recv_stream).take(MAX_MESSAGE_SIZE as u64 + 1);
    let reading = limited.read_to_end(&mut message);

    let (code, reason) = match tokio::time::timeout(STREAM_DEADLINE, reading).await {
        Ok(Ok(_)) if message.len() <= MAX_MESSAGE_SIZE => return Ok(message),
        Ok(Ok(_)) => (
            code::MESSAGE_TOO_LARGE,
            format!("longer than {MAX_MESSAGE_SIZE} bytes"),
        ),
        Ok(Err(error)) => (code::MESSAGE_INCOMPLETE, error.to_string()),
        Err(_elapsed) => (
            code::TIMED_OUT,
            format!("not whole after {STREAM_DEADLINE:?}"),
        ),
    };

    recv_stream.stop(code);
    Err(Refused { code, reason })
}

/// Writes `reply` and finishes the stream, within [`STREAM_DEADLINE`]: a client that withholds
/// credit or acknowledgement would otherwise hold the task for as long as it keeps the
/// connection alive.
async fn send_reply(send_stream: &mut SendStream, reply: &[u8]) -> Result<()> {
    let sent = tokio::time::timeout(STREAM_DEADLINE, async {
        send_stream.write_all(reply).await?;
        send_stream.finish().await
    })
    .await;

    match sent {
        Ok(result) => Ok(result?),
        Err(_elapsed) => {
            // `finish` may have been reached, so dropping the stream would not stop the reply.
            let _ = send_stream.reset(code::TIMED_OUT);
            anyhow::bail!("the client took more than {STREAM_DEADLINE:?} to take the reply")
        }
    }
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
