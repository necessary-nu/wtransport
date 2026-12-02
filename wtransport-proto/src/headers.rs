use crate::error::ErrorCode;
use crate::frame::Frame;
use crate::frame::FrameKind;
use crate::qpack::field_line_size;
use crate::qpack::Decoder;
use crate::qpack::DecodingError;
use crate::qpack::Encoder;
use crate::qpack::FieldLine;
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

/// The largest field section, in bytes, that [`Headers::with_frame`] accepts.
///
/// The size is counted as RFC 9114 §4.2.2 defines it, on the decoded field lines: for each,
/// the length of its name and of its value, plus 32. It is the value to advertise as
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` (see
/// [`SettingsBuilder::max_field_section_size`](crate::settings::SettingsBuilder::max_field_section_size)).
pub const MAX_FIELD_SECTION_SIZE: usize = 16_384;

/// The pseudo-header fields of HTTP/3 (RFC 9114 §4.3) and of extended CONNECT (RFC 9220).
const PSEUDO_HEADERS: &[&str] = &[
    ":method",
    ":scheme",
    ":authority",
    ":path",
    ":protocol",
    ":status",
];

/// HTTP3 headers from the request or response.
///
/// Field names are held in lower case, as HTTP/3 requires on the wire (RFC 9114 §4.2):
/// names are lower-cased when they are inserted, and looked up regardless of case.
#[derive(Debug)]
pub struct Headers(HashMap<String, String>);

impl Headers {
    /// Constructs the headers from a HTTP3 [`Frame`].
    ///
    /// A repeated field is held once: its values are joined, in the order they were
    /// received, with `", "`, or with `"; "` for `cookie` (RFC 9114 §4.2.1).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Decompression`] if the field section cannot be decoded.
    ///
    /// [`ErrorCode::Message`] if the field section is malformed (RFC 9114 §4.1.2), that
    /// is if it has:
    /// - a field name that is empty, or that is not a token (RFC 9110 §5.6.2) without
    ///   upper-case letters;
    /// - a pseudo-header field that is unknown, repeated, or after a regular field;
    /// - a field value that contains NUL, CR or LF;
    /// - a field name or value that is not UTF-8;
    ///
    /// or if it is larger than [`MAX_FIELD_SECTION_SIZE`]. Decoding stops there, so a
    /// section that expands past the limit is never held in full.
    ///
    /// # Panics
    ///
    /// Panics if `frame` is not type [`FrameKind::Headers`].
    pub fn with_frame(frame: &Frame) -> Result<Self, ErrorCode> {
        assert!(matches!(frame.kind(), FrameKind::Headers));

        let field_lines = Decoder::decode(frame.payload(), MAX_FIELD_SECTION_SIZE).map_err(
            |error| match error {
                DecodingError::SectionTooLarge => ErrorCode::Message,
                _ => ErrorCode::Decompression,
            },
        )?;

        Self::with_field_lines(field_lines).ok_or(ErrorCode::Message)
    }

    /// The size of these headers as a field section, as RFC 9114 §4.2.2 counts it: for each
    /// field, the length of its name and of its value, plus 32.
    ///
    /// Each field is one field line of the frame that [`generate_frame`](Self::generate_frame)
    /// makes, so this is what a peer compares with the `SETTINGS_MAX_FIELD_SECTION_SIZE` it
    /// advertised.
    pub fn field_section_size(&self) -> usize {
        self.0
            .iter()
            .map(|(name, value)| field_line_size(name.len(), value.len()))
            .fold(0, usize::saturating_add)
    }

    /// Generates a [`Frame`] with these headers.
    pub fn generate_frame(&self) -> Frame<'static> {
        let headers = self.sorted_headers();
        let payload = Encoder::encode(headers);
        Frame::new_headers(Cow::Owned(payload.to_vec()))
    }

    /// Returns a reference to the value associated with the key.
    ///
    /// The key is matched regardless of case.
    pub fn get<K>(&self, key: K) -> Option<&str>
    where
        K: AsRef<str>,
    {
        let key = key.as_ref();

        let value = if key.bytes().any(|byte| byte.is_ascii_uppercase()) {
            self.0.get(&key.to_ascii_lowercase())
        } else {
            self.0.get(key)
        };

        value.map(String::as_str)
    }

    /// Inserts a field (key, value) in the headers.
    ///
    /// The key is lower-cased. If the headers did have this key present, the value is
    /// updated.
    pub fn insert<K, V>(&mut self, key: K, value: V)
    where
        K: ToString,
        V: ToString,
    {
        self.0
            .insert(lower_case(key.to_string()), value.to_string());
    }

    /// `None` if the field lines are a malformed field section.
    fn with_field_lines(field_lines: Vec<FieldLine>) -> Option<Self> {
        let mut headers = HashMap::<String, String>::new();
        let mut regular_seen = false;

        for (name, value) in field_lines {
            let name = String::from_utf8(name).ok()?;
            let value = String::from_utf8(value).ok()?;

            if !is_valid_value(&value) {
                return None;
            }

            if name.starts_with(':') {
                if regular_seen || !PSEUDO_HEADERS.contains(&name.as_str()) {
                    return None;
                }

                match headers.entry(name) {
                    Entry::Occupied(_) => return None,
                    Entry::Vacant(entry) => {
                        entry.insert(value);
                    }
                }
            } else {
                if !is_lower_case_token(&name) {
                    return None;
                }

                regular_seen = true;

                match headers.entry(name) {
                    // Joining adds at most two bytes of separator and drops a name and 32
                    // bytes of overhead, so the joined fields are no larger than the field
                    // lines the decoder has already bounded.
                    Entry::Occupied(mut entry) => {
                        let separator = if entry.key() == "cookie" { "; " } else { ", " };
                        let combined = entry.get_mut();
                        combined.push_str(separator);
                        combined.push_str(&value);
                    }
                    Entry::Vacant(entry) => {
                        entry.insert(value);
                    }
                }
            }
        }

        Some(Self(headers))
    }

    fn sorted_headers(&self) -> Vec<(&str, &str)> {
        let mut headers = self
            .0
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>();

        headers.sort_by_key(|(name, _)| (!name.starts_with(':'), *name));

        headers
    }
}

impl<K, V> FromIterator<(K, V)> for Headers
where
    K: ToString,
    V: ToString,
{
    /// Field names are lower-cased. Of fields with the same name, the last one is kept.
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self(
            iter.into_iter()
                .map(|(k, v)| (lower_case(k.to_string()), v.to_string()))
                .collect(),
        )
    }
}

impl AsRef<HashMap<String, String>> for Headers {
    /// The fields, keyed by lower-case name.
    fn as_ref(&self) -> &HashMap<String, String> {
        &self.0
    }
}

fn lower_case(mut name: String) -> String {
    name.make_ascii_lowercase();
    name
}

/// Whether `name` is a token (RFC 9110 §5.6.2) without upper-case letters.
fn is_lower_case_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&byte)
        })
}

/// A recipient must reject or replace NUL, CR and LF in a field value (RFC 9110 §5.5):
/// passed on, they let the value forge lines or fields wherever it is written out.
fn is_valid_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|byte| matches!(byte, b'\0' | b'\r' | b'\n'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes `field_lines` as they are, and parses them back.
    fn parse(field_lines: &[(&str, &str)]) -> Result<Headers, ErrorCode> {
        let payload = Encoder::encode(field_lines.iter().copied());
        Headers::with_frame(&Frame::new_headers(Cow::Owned(payload.into_vec())))
    }

    const CONNECT: [(&str, &str); 5] = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":protocol", "webtransport"),
        (":authority", "example.com"),
        (":path", "/"),
    ];

    /// The CONNECT request followed by `field_lines`.
    fn connect_with<'a>(field_lines: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        CONNECT.iter().chain(field_lines).copied().collect()
    }

    #[test]
    fn generate_frame_kind() {
        let headers = [("key1", "value1"), ("key2", "value2")]
            .into_iter()
            .collect::<Headers>();

        let frame = headers.generate_frame();
        assert!(matches!(frame.kind(), FrameKind::Headers));
    }

    #[test]
    fn get() {
        let headers = [("key1", "value1"), ("key2", "value2")]
            .into_iter()
            .collect::<Headers>();

        assert_eq!(headers.get("key1"), Some("value1"));
        assert_eq!(headers.get("key2"), Some("value2"));
        assert_eq!(headers.get("key3"), None);
    }

    #[test]
    fn insert() {
        let mut headers = [("key1", "value1"), ("key2", "value2")]
            .into_iter()
            .collect::<Headers>();

        assert_eq!(headers.get("key1"), Some("value1"));
        headers.insert("key1", "value1bis");
        assert_eq!(headers.get("key1"), Some("value1bis"));

        assert_eq!(headers.get("key3"), None);
        headers.insert("key3", "value3");
        assert_eq!(headers.get("key3"), Some("value3"));
    }

    #[test]
    fn idempotence() {
        let headers = [("key1", "value1"), ("key2", "value2")]
            .into_iter()
            .collect::<Headers>();

        let frame = headers.generate_frame();

        assert_eq!(
            headers.as_ref(),
            Headers::with_frame(&frame).unwrap().as_ref()
        );
    }

    #[test]
    fn names_are_lower_cased() {
        let mut headers = [("Authorization", "token"), ("X-Custom", "value")]
            .into_iter()
            .collect::<Headers>();
        headers.insert("Content-Type", "text/plain");
        headers.insert("CONTENT-TYPE", "text/html");

        assert_eq!(
            headers.as_ref(),
            &HashMap::from([
                ("authorization".to_string(), "token".to_string()),
                ("x-custom".to_string(), "value".to_string()),
                ("content-type".to_string(), "text/html".to_string()),
            ])
        );

        let frame = headers.generate_frame();
        for (name, _) in Decoder::decode(frame.payload(), MAX_FIELD_SECTION_SIZE).unwrap() {
            assert!(
                !name.iter().any(|byte| byte.is_ascii_uppercase()),
                "{name:?}"
            );
        }

        let headers = Headers::with_frame(&frame).unwrap();
        for name in ["Authorization", "authorization", "AUTHORIZATION"] {
            assert_eq!(headers.get(name), Some("token"), "{name}");
        }
        assert_eq!(headers.get("x-custom"), Some("value"));
        assert_eq!(headers.get("X-Custom"), Some("value"));
        assert_eq!(headers.get("Content-Type"), Some("text/html"));
    }

    #[test]
    fn accepted() {
        let headers = parse(&connect_with(&[
            ("origin", "https://example.com"),
            ("x-!#$%&'*+-.^_`|~09az", "value"),
            ("empty", ""),
            ("tab", "a\tb"),
            ("unicode", "caf\u{e9}"),
        ]))
        .unwrap();

        for (name, value) in CONNECT {
            assert_eq!(headers.get(name), Some(value), "{name}");
        }
        assert_eq!(headers.get("origin"), Some("https://example.com"));
        assert_eq!(headers.get("x-!#$%&'*+-.^_`|~09az"), Some("value"));
        assert_eq!(headers.get("empty"), Some(""));
        assert_eq!(headers.get("tab"), Some("a\tb"));
        assert_eq!(headers.get("unicode"), Some("caf\u{e9}"));
        assert_eq!(headers.as_ref().len(), CONNECT.len() + 5);

        let response = parse(&[(":status", "200"), ("x-session-id", "example")]).unwrap();
        assert_eq!(response.get(":status"), Some("200"));
        assert_eq!(response.get("x-session-id"), Some("example"));

        assert!(parse(&[]).unwrap().as_ref().is_empty());
    }

    #[test]
    fn repeated_fields_are_combined() {
        let headers = parse(&connect_with(&[
            ("accept", "text/plain"),
            ("cookie", "a=1"),
            ("x-other", "value"),
            ("accept", "text/html"),
            ("cookie", "b=2"),
            ("accept", "*/*"),
            ("cookie", "c=3"),
            ("origin", "https://example.com"),
        ]))
        .unwrap();

        assert_eq!(headers.get("accept"), Some("text/plain, text/html, */*"));
        assert_eq!(headers.get("cookie"), Some("a=1; b=2; c=3"));
        assert_eq!(headers.get("x-other"), Some("value"));
        assert_eq!(headers.get("origin"), Some("https://example.com"));
    }

    #[test]
    fn malformed() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            ("empty name", &[("", "value")]),
            ("upper-case name", &[("X-Upper-Case", "value")]),
            ("upper-case letter", &[("x-uppeR", "value")]),
            ("space in name", &[("x name", "value")]),
            ("colon in name", &[("x:name", "value")]),
            ("separator in name", &[("x(name)", "value")]),
            ("non-ASCII name", &[("caf\u{e9}", "value")]),
            ("control in name", &[("x\tname", "value")]),
            ("NUL in value", &[("nul", "a\0b")]),
            ("CR LF in value", &[("x", "a\r\nInjected: 1")]),
            ("CR in value", &[("x", "a\rb")]),
            ("LF in value", &[("x", "a\nb")]),
            ("LF in cookie", &[("cookie", "a=1\n")]),
            ("unknown pseudo-header", &[(":bogus-pseudo", "x")]),
            ("bare colon", &[(":", "x")]),
            ("upper-case pseudo-header", &[(":Path", "/")]),
            (
                "pseudo-header after field",
                &[("origin", "x"), (":status", "200")],
            ),
            ("repeated :path", &[(":path", "/admin")]),
            ("repeated :authority", &[(":authority", "evil.example")]),
        ];

        for (case, field_lines) in cases {
            assert!(
                matches!(parse(&connect_with(field_lines)), Err(ErrorCode::Message)),
                "{case}"
            );
        }

        let responses: &[(&str, &[(&str, &str)])] = &[
            ("CR LF in pseudo-header", &[(":status", "200\r\nx: 1")]),
            (
                "repeated :status",
                &[(":status", "200"), (":status", "404")],
            ),
            (
                "pseudo-header after field",
                &[("x", "1"), (":status", "200")],
            ),
        ];

        for (case, field_lines) in responses {
            assert!(
                matches!(parse(field_lines), Err(ErrorCode::Message)),
                "{case}"
            );
        }
    }

    /// Duplicates that would override the authority, path and origin, together with
    /// fields whose names or values are malformed.
    #[test]
    fn malformed_request() {
        let result = parse(&connect_with(&[
            ("origin", "https://trusted.example"),
            (":path", "/admin"),
            (":authority", "evil.example"),
            ("origin", "https://evil.example"),
            ("X-Upper-Case", "a\r\nInjected: 1"),
            ("nul", "a\0b"),
            (":bogus-pseudo", "x"),
            ("", "empty-name"),
        ]));

        assert!(matches!(result, Err(ErrorCode::Message)));
    }

    /// A HEADERS frame of 4096 bytes, the most a stream accepts, that repeats a one-byte
    /// reference to a 69-byte static field: joined, its value would be over 180 KB.
    #[test]
    fn amplified_section_is_refused() {
        let mut payload = Encoder::encode(CONNECT).into_vec();
        payload.resize(4096, 0xC0 | 58);

        assert!(matches!(
            Headers::with_frame(&Frame::new_headers(Cow::Owned(payload))),
            Err(ErrorCode::Message)
        ));
    }

    #[test]
    fn section_up_to_max_size() {
        let connect = parse(&CONNECT).unwrap();
        let padding = MAX_FIELD_SECTION_SIZE - connect.field_section_size() - "x-pad".len() - 32;

        let value = "a".repeat(padding);
        let headers = parse(&connect_with(&[("x-pad", &value)])).unwrap();
        assert_eq!(headers.field_section_size(), MAX_FIELD_SECTION_SIZE);

        // As many small field lines as fit, all joined into one field.
        let lines = (MAX_FIELD_SECTION_SIZE - connect.field_section_size())
            / field_line_size("x-pad".len(), 1);
        let field_lines = connect_with(&vec![("x-pad", "a"); lines]);
        let joined = parse(&field_lines).unwrap();
        assert!(joined.field_section_size() < MAX_FIELD_SECTION_SIZE);

        for field_lines in [
            connect_with(&[("x-pad", &format!("{value}a"))]),
            [field_lines, vec![("x-pad", "a")]].concat(),
        ] {
            assert!(matches!(parse(&field_lines), Err(ErrorCode::Message)));
        }
    }

    /// A field section that decodes, but whose names or values are not UTF-8, is malformed
    /// rather than undecodable: the request stream is refused, not the connection.
    #[test]
    fn not_utf8_is_malformed() {
        for field_line in [
            // Literal name `x-a`, value the Latin-1 byte for `é`.
            &[0x23, b'x', b'-', b'a', 0x01, 0xE9][..],
            // Literal name with a byte that never occurs in UTF-8, value `v`.
            &[0x23, b'x', 0xFF, b'a', 0x01, b'v'],
            // Static name `user-agent`, a value cut inside a two-byte sequence.
            &[0x5F, 95 - 0x0F, 0x02, b'a', 0xC3],
        ] {
            let mut payload = Encoder::encode(CONNECT).into_vec();
            payload.extend_from_slice(field_line);

            assert!(
                matches!(
                    Headers::with_frame(&Frame::new_headers(Cow::Owned(payload))),
                    Err(ErrorCode::Message)
                ),
                "{field_line:02x?}"
            );
        }
    }

    #[test]
    fn undecodable() {
        for payload in [
            &[0x00][..],
            // A field line that refers to the dynamic table.
            &[0x00, 0x00, 0x80],
            // An index past the end of the static table.
            &[0x00, 0x00, 0xFF, 0x7F],
        ] {
            assert!(
                matches!(
                    Headers::with_frame(&Frame::new_headers(Cow::Borrowed(payload))),
                    Err(ErrorCode::Decompression)
                ),
                "{payload:02x?}"
            );
        }
    }
}
