//! Header values carry credentials such as Authorization and Cookie, so none may reach the
//! log: not as text, and not inside a frame or a byte buffer printed with `{:?}`.
//!
//! A test binary of its own, because the subscriber has to be the global default: one set for
//! a single thread misses events on callsites that other tests' threads registered first.

#![cfg(feature = "self-signed")]

use std::fmt;
use std::fmt::Write;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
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

#[tokio::test]
async fn header_values_never_reach_the_log() {
    let log = Arc::new(Mutex::new(String::new()));
    tracing::subscriber::set_global_default(Capture {
        log: log.clone(),
        next_span_id: AtomicU64::new(1),
    })
    .unwrap();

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

    let mut options = ConnectOptions::builder(format!("https://{}/", server.local_addr().unwrap()));
    for (name, value, _) in HEADERS {
        options = options.add_header(name, value).unwrap();
    }
    let server_side = async {
        let request = server.accept().await.unwrap().await.unwrap();
        assert_eq!(request.headers().get("Authorization"), Some(HEADERS[0].1));
        request.accept().await.unwrap()
    };
    let (_server_connection, client_connection) =
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server_side, client.connect(options.build()))
        })
        .await
        .unwrap();
    client_connection.unwrap();

    let log = log.lock().unwrap().clone();
    // The names are logged, so the log did capture the request.
    assert!(log.contains("authorization"), "{log}");

    for (name, value, secret) in HEADERS {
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
