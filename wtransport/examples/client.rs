use anyhow::Result;
use tokio::io::AsyncReadExt;
use wtransport::ClientConfig;
use wtransport::Endpoint;
use wtransport::VarInt;

/// The longest reply read.
const MAX_REPLY_SIZE: u64 = 4096;

#[tokio::main]
async fn main() -> Result<()> {
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_no_cert_validation()
        .build();

    let endpoint = Endpoint::client(config)?;
    let connection = endpoint.connect("https://[::1]:4433").await?;

    let (mut send_stream, recv_stream) = connection.open_bi().await?.await?;
    send_stream.write_all(b"HELLO").await?;
    // Without this, dropping the stream resets it, and the server reads an error instead of
    // the message.
    send_stream.finish().await?;

    let mut reply = Vec::new();
    recv_stream
        .take(MAX_REPLY_SIZE)
        .read_to_end(&mut reply)
        .await?;
    println!("Received '{}' from server", String::from_utf8_lossy(&reply));

    connection.close(VarInt::from_u32(0), b"done");
    endpoint.wait_idle().await;

    Ok(())
}
