//! Header values carry credentials such as Authorization and Cookie, and the query of the URL
//! often carries a token, as browsers cannot set headers on a WebTransport session, so none
//! may reach the log: not as text, and not inside a frame or a byte buffer printed with `{:?}`.
//! What the log does say about a refused request is the rule it broke.
//!
//! A test binary of its own, because the subscriber has to be the global default: one set for
//! a single thread misses events on callsites that other tests' threads registered first. The
//! tests share it, so each sees the other's events too.

#![cfg(feature = "self-signed")]

use std::fmt;
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Duration;
use tracing::field::Field;
use tracing::field::Visit;
use tracing::span;
use tracing::Event;
use tracing::Metadata;
use tracing::Subscriber;
use wtransport::endpoint::ConnectOptions;
use wtransport::proto::qpack::Encoder;
use wtransport::ClientConfig;
use wtransport::Endpoint;
use wtransport::Identity;
use wtransport::ServerConfig;

/// Name, value and the part of the value that must not be logged in any form.
const HEADERS: [(&str, &str, &str); 2] = [
    ("authorization", "Bearer zzsecrettoken", "zzsecrettoken"),
    ("cookie", "session=zzsessioncookie", "zzsessioncookie"),
];

/// The path and query of the URL, and the part of it that must not be logged in any form.
const PATH: (&str, &str, &str) = (":path", "/ledger?access_token=zzquerytoken", "zzquerytoken");

/// Writes the fields of every span and event, at every level, to `log`.
struct Capture {
    log: Arc<Mutex<String>>,
    next_span_id: AtomicU64,
}

impl Capture {
    fn write(&self, record: impl FnOnce(&mut dyn Visit)) {
        let mut log = self.log.lock().unwrap();
        record(&mut Fields(&mut log));
        log.push('\n');
    }
}

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &span::Attributes<'_>) -> span::Id {
        self.write(|fields| span.record(fields));
        span::Id::from_u64(self.next_span_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _: &span::Id, values: &span::Record<'_>) {
        self.write(|fields| values.record(fields));
    }

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        self.write(|fields| event.record(fields));
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/// The log of the global subscriber, which the first call sets.
fn capture() -> Arc<Mutex<String>> {
    static LOG: OnceLock<Arc<Mutex<String>>> = OnceLock::new();

    LOG.get_or_init(|| {
        let log = Arc::new(Mutex::new(String::new()));
        tracing::subscriber::set_global_default(Capture {
            log: log.clone(),
            next_span_id: AtomicU64::new(1),
        })
        .unwrap();
        log
    })
    .clone()
}

#[tokio::test]
async fn header_values_never_reach_the_log() {
    let log = capture();

    let identity = Identity::self_signed(["localhost"]).unwrap();
    let hash = identity.certificate_chain().as_slice()[0].hash();
    let server = Endpoint::server(
        ServerConfig::builder()
            .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_identity(identity)
            .unwrap()
            .build(),
    )
    .unwrap();
    let client = Endpoint::client(
        ClientConfig::builder()
            .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_server_certificate_hashes([hash])
            .build(),
    )
    .unwrap();

    let url = format!("https://{}{}", server.local_addr().unwrap(), PATH.1);
    let mut options = ConnectOptions::builder(url);
    for (name, value, _) in HEADERS {
        options = options.add_header(name, value).unwrap();
    }
    let options = options.build();
    // As an application might, for its own log.
    tracing::debug!(?options, "connecting");

    let server_side = async {
        let request = server.accept().await.unwrap().await.unwrap();
        assert_eq!(request.headers().get("Authorization"), Some(HEADERS[0].1));
        assert_eq!(request.path(), PATH.1);
        request.accept().await.unwrap()
    };
    let (_server_connection, client_connection) =
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server_side, client.connect(options))
        })
        .await
        .unwrap();
    client_connection.unwrap();

    let log = log.lock().unwrap().clone();
    // The names are logged, and so is the URL without its query, so the log did capture the
    // request and the options.
    assert!(log.contains("authorization"), "{log}");
    assert!(log.contains("/ledger?<redacted>"), "{log}");

    for (name, value, secret) in HEADERS.into_iter().chain([PATH]) {
        assert!(!log.contains(secret), "{secret} logged:\n{log}");

        // The end of the value as QPACK encodes it in the request, which a logged HEADERS
        // frame would show.
        let encoded = Encoder::encode([(name, value)]);
        let encoded = &encoded[encoded.len() - 8..];

        for bytes in [value.as_bytes(), encoded] {
            for printed in [format!("{bytes:?}"), format!("{bytes:x?}")] {
                let printed = printed.trim_matches(['[', ']']);
                assert!(!log.contains(printed), "{secret} logged as bytes:\n{log}");
            }
        }
    }
}

/// A request with a name in upper case, as releases of this crate from before it checked
/// headers sent, is refused by default, and the log names the rule it broke but not the value.
#[cfg(feature = "quinn")]
#[tokio::test]
async fn refused_request_log_names_the_rule_not_the_value() {
    use std::borrow::Cow;
    use wtransport::proto::frame::Frame;
    use wtransport::proto::settings::Settings;
    use wtransport::proto::stream_header::StreamHeader;
    use wtransport::quinn;

    const SECRET: &str = "zzrefusedsecret";

    let log = capture();

    let identity = Identity::self_signed(["localhost"]).unwrap();
    let hash = identity.certificate_chain().as_slice()[0].hash();
    let server = Endpoint::server(
        ServerConfig::builder()
            .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
            .with_identity(identity)
            .unwrap()
            .handshake_timeout(None)
            .build(),
    )
    .unwrap();
    let quic_config = ClientConfig::builder()
        .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
        .with_server_certificate_hashes([hash])
        .build()
        .quic_config()
        .clone();
    let client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();

    let connecting = client
        .connect_with(quic_config, server.local_addr().unwrap(), "localhost")
        .unwrap();
    let incoming = server.accept().await.unwrap();
    let server_side = tokio::spawn(async move { incoming.await.map(|_| ()) });
    let connection = connecting.await.unwrap();

    let mut control = Vec::new();
    StreamHeader::new_control().write(&mut control).unwrap();
    Settings::builder()
        .enable_webtransport()
        .enable_h3_datagrams()
        .build()
        .generate_frame()
        .write(&mut control)
        .unwrap();
    let mut control_stream = connection.open_uni().await.unwrap();
    control_stream.write_all(&control).await.unwrap();

    let payload = Encoder::encode([
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":protocol", "webtransport"),
        (":authority", "localhost"),
        (":path", "/"),
        ("Authorization", SECRET),
    ]);
    let mut request = Vec::new();
    Frame::new_headers(Cow::Owned(payload.into_vec()))
        .write(&mut request)
        .unwrap();
    let (mut request_stream, _response_stream) = connection.open_bi().await.unwrap();
    request_stream.write_all(&request).await.unwrap();

    let stopped = tokio::time::timeout(Duration::from_secs(2), request_stream.stopped())
        .await
        .expect("the request is refused");
    assert_eq!(stopped, Ok(Some(quinn::VarInt::from_u32(0x010e))));
    server_side.abort();

    let log = log.lock().unwrap().clone();
    assert!(
        log.contains("Request refused as malformed: field name has upper-case letters"),
        "{log}"
    );
    assert!(!log.contains(SECRET), "{SECRET} logged:\n{log}");
}
