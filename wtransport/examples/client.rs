use anyhow::Context;
use anyhow::Result;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use wtransport::ClientConfig;
use wtransport::Endpoint;
use wtransport::RecvStream;
use wtransport::VarInt;

/// The longest reply read. A longer one is refused, never cut short.
const MAX_REPLY_SIZE: usize = 4096;

/// How long the exchange on the stream may take: opening it, sending the message and reading
/// the whole reply.
const EXCHANGE_DEADLINE: Duration = Duration::from_secs(10);

/// WebTransport application error code 1, as HTTP/3 carries it: the reply is longer than
/// [`MAX_REPLY_SIZE`].
const REPLY_TOO_LARGE: VarInt = match VarInt::try_from_u64(0x52e4_a40f_a8dc) {
    Ok(code) => code,
    Err(_) => panic!("WebTransport application error codes are varints"),
};

#[tokio::main]
async fn main() -> Result<()> {
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_no_cert_validation()
        .build();

    let endpoint = Endpoint::client(config)?;
    let connection = endpoint.connect("https://[::1]:4433").await?;

    // Every step waits on the server, for as long as it keeps the connection alive, so the
    // whole exchange has a deadline. Returning early drops the connection, which closes it and
    // ends its streams.
    let reply = tokio::time::timeout(EXCHANGE_DEADLINE, async {
        let (mut send_stream, recv_stream) = connection.open_bi().await?.await?;
        send_stream.write_all(b"HELLO").await?;
        // Without this, dropping the stream resets it, and the server reads an error instead
        // of the message.
        send_stream.finish().await?;

        read_reply(recv_stream).await
    })
    .await
    .context("the server took too long to reply")??;

    println!(
        "Received '{}' from server",
        String::from_utf8_lossy(&reply).escape_default()
    );

    connection.close(VarInt::from_u32(0), b"done");
    endpoint.wait_idle().await;

    Ok(())
}

/// Reads the stream to its end. A reply longer than [`MAX_REPLY_SIZE`] is refused, and the
/// stream stopped with [`REPLY_TOO_LARGE`]: it is never cut short and taken for the whole.
async fn read_reply(mut recv_stream: RecvStream) -> Result<Vec<u8>> {
    let mut reply = Vec::new();
    // One byte more than the limit tells a reply of the limit from a longer one.
    let mut limited = (&mut recv_stream).take(MAX_REPLY_SIZE as u64 + 1);
    limited.read_to_end(&mut reply).await?;

    if reply.len() > MAX_REPLY_SIZE {
        recv_stream.stop(REPLY_TOO_LARGE);
        anyhow::bail!("reply longer than {MAX_REPLY_SIZE} bytes");
    }

    Ok(reply)
}
