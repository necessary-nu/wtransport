use crate::error::ErrorCode;
use crate::frame::Frame;
use crate::frame::FrameKind;
use crate::qpack::field_line_size;
use crate::qpack::Decoder;
use crate::qpack::DecodingError;
use crate::qpack::Encoder;
use crate::qpack::FieldLine;
use std::borrow::Cow;
use std::collections::hash_map;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::fmt;
use std::iter::FusedIterator;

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

/// Why a field cannot be added to [`Headers`], to a
/// [`SessionRequest`](crate::session::SessionRequest) or to a
/// [`SessionResponse`](crate::session::SessionResponse).
///
/// The rules are those that [`Headers::with_frame`] applies on receipt, so that whatever these
/// types hold, `with_frame` accepts, as long as the frame that carries it is not larger than
/// the peer reads. This crate reads a HEADERS frame as large as any that
/// [`Headers::generate_frame`] makes of fields within [`MAX_FIELD_SECTION_SIZE`] (see
/// [`FrameKind::max_parse_payload`]); releases of it that advertise no
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` read one of at most 4,096 bytes.
///
/// A request is held to one rule more on receipt: a `host` field must equal `:authority`,
/// but for ASCII case (RFC 9114 §4.3.1).
/// [`SessionRequest::insert`](crate::session::SessionRequest::insert) applies it
/// ([`HostMismatch`](Self::HostMismatch)). [`Headers`] knows no authority, so
/// [`Headers::insert`] takes a `host` field of any value, and a request built from such
/// headers is refused by a peer that checks it, this crate among them.
///
/// A response is held to one rule more as well: it carries no `te` field, whatever its value,
/// as only a request may (RFC 9114 §4.2).
/// [`SessionResponse::add`](crate::session::SessionResponse::add) applies it
/// ([`ConnectionSpecific`](Self::ConnectionSpecific)), and `SessionResponse::try_from` on
/// receipt. [`Headers`] serves requests and responses alike, so [`Headers::insert`] takes
/// `te: trailers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidHeader {
    /// The name, once lower-cased, is empty or is not a token (RFC 9110 §5.6.2).
    #[error("header name is not a token")]
    Name,

    /// The name starts with `:`.
    ///
    /// Pseudo-header fields are set only by the constructors of
    /// [`SessionRequest`](crate::session::SessionRequest) and
    /// [`SessionResponse`](crate::session::SessionResponse).
    #[error("header name is a pseudo-header field")]
    PseudoHeader,

    /// The value contains a control character other than horizontal tab: a character of
    /// Unicode category Cc, that is U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F.
    ///
    /// RFC 9110 §5.5 allows none of these but the C1 controls, U+0080 to U+009F, which are
    /// refused as well because a terminal can act on them. Format characters (category Cf),
    /// such as bidirectional controls and zero-width characters, are allowed.
    #[error("header value contains a control character")]
    Value,

    /// The field is connection-specific, which HTTP/3 forbids (RFC 9114 §4.2): `connection`,
    /// `keep-alive`, `proxy-connection`, `transfer-encoding` or `upgrade`, or `te` with a
    /// value other than `trailers`; or, added to a response with
    /// [`SessionResponse::add`](crate::session::SessionResponse::add), `te` with any value, as
    /// only a request may carry that field.
    #[error("header field is connection-specific")]
    ConnectionSpecific,

    /// The field is `host`, and its value differs from the request's `:authority` other than
    /// in ASCII case (RFC 9114 §4.3.1).
    ///
    /// Of this crate's methods, only
    /// [`SessionRequest::insert`](crate::session::SessionRequest::insert) returns it. The
    /// `wtransport` crate's `ConnectRequestBuilder::add_header` refuses a `host` field of any
    /// value, equal to the authority or not, with [`Host`](Self::Host).
    #[error("'host' field differs from ':authority'")]
    HostMismatch,

    /// The field is `host`, which is not accepted whatever its value, as the request's
    /// authority comes from the URL it is made for.
    ///
    /// None of this crate's methods returns it: the `wtransport` crate's
    /// `ConnectRequestBuilder::add_header` does, for a `host` field in any case, as the request
    /// it builds takes `:authority` from its URL.
    #[error("'host' field not accepted: the request's authority comes from its URL")]
    Host,

    /// The field would make the headers larger than [`MAX_FIELD_SECTION_SIZE`], as
    /// [`Headers::field_section_size`] counts it.
    #[error("headers larger than {MAX_FIELD_SECTION_SIZE} bytes")]
    SectionTooLarge,
}

/// Why [`Headers::with_frame_and_options`] refuses a received field section: the rule it
/// breaks.
///
/// It names the rule and never the name or value of a field, so it can be logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReceiveError {
    /// QPACK cannot decode the field section.
    #[error("field section cannot be decoded")]
    Undecodable,

    /// The field section is larger than [`MAX_FIELD_SECTION_SIZE`].
    #[error("field section larger than {MAX_FIELD_SECTION_SIZE} bytes")]
    SectionTooLarge,

    /// A field name or value is not UTF-8.
    #[error("field name or value is not UTF-8")]
    NotUtf8,

    /// A regular field name is a token but has upper-case letters (RFC 9114 §4.2), which
    /// [`ReceiveOptions::lower_case_names`] can accept.
    #[error("field name has upper-case letters")]
    UpperCaseName,

    /// A field name is empty or is not a token (RFC 9110 §5.6.2).
    #[error("field name is not a token")]
    InvalidName,

    /// A field value contains a control character other than horizontal tab: a character of
    /// Unicode category Cc, that is U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F.
    ///
    /// RFC 9110 §5.5 allows none of these but the C1 controls, U+0080 to U+009F, which are
    /// refused as well because a terminal can act on them. Format characters (category Cf),
    /// such as bidirectional controls and zero-width characters, are allowed.
    #[error("field value contains a control character")]
    InvalidValue,

    /// A field is connection-specific, which makes the message malformed (RFC 9114 §4.2):
    /// `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding` or `upgrade`, or
    /// `te` with a value other than `trailers`.
    ///
    /// A `te: trailers` field is let through, as a request may carry it; in a response, which
    /// may not, `SessionResponse::try_from` refuses it
    /// ([`HeadersParseError::TeInResponse`](crate::session::HeadersParseError::TeInResponse)).
    #[error("field is connection-specific")]
    ConnectionSpecificField,

    /// A pseudo-header field is not one of HTTP/3 or of extended CONNECT.
    #[error("pseudo-header field is unknown")]
    UnknownPseudoHeader,

    /// A pseudo-header field appears more than once.
    #[error("pseudo-header field is repeated")]
    RepeatedPseudoHeader,

    /// A pseudo-header field follows a regular field (RFC 9114 §4.3).
    #[error("pseudo-header field after a regular field")]
    PseudoHeaderAfterField,
}

impl ReceiveError {
    /// The HTTP/3 error code to refuse the section with: [`ErrorCode::Decompression`], a
    /// connection error, for [`Undecodable`](Self::Undecodable), and [`ErrorCode::Message`],
    /// a malformed message, for every other rule.
    pub fn error_code(self) -> ErrorCode {
        match self {
            ReceiveError::Undecodable => ErrorCode::Decompression,
            _ => ErrorCode::Message,
        }
    }
}

/// Leniencies for [`Headers::with_frame_and_options`] on receipt.
///
/// The default is strict, as [`Headers::with_frame`] is: RFC 9114 makes a field section that
/// any of these would let through malformed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveOptions {
    lower_case_names: bool,
}

impl ReceiveOptions {
    /// Whether to lower-case upper-case ASCII letters in regular field names, rather than
    /// refuse the section (RFC 9114 §4.2). Off by default.
    ///
    /// The names are lower-cased before fields with the same name are joined, so `X-Id: 1`
    /// and `x-id: 2` become `x-id: 1, 2`. Pseudo-header field names are not lower-cased, and
    /// every other rule of [`Headers::with_frame`] still applies.
    ///
    /// It exists so that a peer built on an older release of this crate, which sent names as
    /// the application wrote them, can still be served.
    pub const fn lower_case_names(mut self, enabled: bool) -> Self {
        self.lower_case_names = enabled;
        self
    }
}

/// HTTP3 headers from the request or response: a map from field name to value.
///
/// Field names are stored in lower case, as HTTP/3 requires on the wire (RFC 9114 §4.2):
/// names are lower-cased when they are inserted, [`get`](Self::get) and
/// [`contains`](Self::contains) match a name regardless of ASCII case, and
/// [`iter`](Self::iter) and [`as_ref`](AsRef::as_ref) give names in lower case. A field
/// received more than once is held once, its values joined (see [`with_frame`](Self::with_frame)).
///
/// Every field is checked as it is inserted, with the rules [`Headers::with_frame`] applies
/// on receipt (see [`InvalidHeader`]), and pseudo-header fields cannot be inserted at all: a
/// [`Frame`] generated from any `Headers` decodes back to the same fields. A `Headers` read
/// with `with_frame`, as those of a received request or response are, does hold the
/// pseudo-header fields the frame carried, so [`insert`](Self::insert) refuses some of the
/// fields it holds.
///
/// A value holds no control character other than horizontal tab (U+0000 to U+001F but U+0009,
/// U+007F, or U+0080 to U+009F), but it may hold any other Unicode text, format characters
/// such as the bidirectional control U+202E and zero-width characters included: escape a
/// received value before it is logged or displayed.
///
/// [`Debug`](fmt::Debug) shows the names only, never the values, which carry credentials such
/// as `authorization` and `cookie`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Headers(HashMap<String, String>);

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names = self.0.keys().map(String::as_str).collect::<Vec<_>>();
        names.sort_unstable();
        f.debug_struct("Headers").field("names", &names).finish()
    }
}

/// An iterator over the fields of [`Headers`], as `(name, value)` pairs.
///
/// Made by [`Headers::iter`]. Like that of [`Headers`], its [`Debug`](fmt::Debug) shows the
/// names only.
#[derive(Clone)]
pub struct Iter<'a>(hash_map::Iter<'a, String, String>);

impl fmt::Debug for Iter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.clone().map(|(name, _)| name))
            .finish()
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .next()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl FusedIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a Headers {
    type Item = (&'a str, &'a str);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Headers {
    /// Constructs empty headers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs headers from `(name, value)` pairs, inserted in order with
    /// [`insert`](Self::insert): of names that are the same once lower-cased, the last one
    /// is kept.
    ///
    /// # Errors
    ///
    /// The first error [`insert`](Self::insert) returns.
    pub fn try_from_iter<I, K, V>(fields: I) -> Result<Self, InvalidHeader>
    where
        I: IntoIterator<Item = (K, V)>,
        K: ToString,
        V: ToString,
    {
        let mut headers = Self::new();

        for (name, value) in fields {
            headers.insert(name, value)?;
        }

        Ok(headers)
    }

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
    /// - a field value that contains a control character other than horizontal tab (U+0000
    ///   to U+001F but U+0009, U+007F, or U+0080 to U+009F);
    /// - a connection-specific field (RFC 9114 §4.2): `connection`, `keep-alive`,
    ///   `proxy-connection`, `transfer-encoding` or `upgrade`, or `te` with a value other
    ///   than `trailers` (a `te` field of any value in a response is refused by
    ///   `SessionResponse::try_from`, as only a request may carry one);
    /// - a field name or value that is not UTF-8;
    ///
    /// or if it is larger than [`MAX_FIELD_SECTION_SIZE`]. Decoding stops there, so a
    /// section that expands past the limit is never held in full.
    ///
    /// [`with_frame_and_options`](Self::with_frame_and_options) can lower-case upper-case
    /// names rather than refuse them.
    ///
    /// # Panics
    ///
    /// Panics if `frame` is not type [`FrameKind::Headers`].
    pub fn with_frame(frame: &Frame) -> Result<Self, ErrorCode> {
        Self::with_frame_and_options(frame, ReceiveOptions::default())
            .map_err(ReceiveError::error_code)
    }

    /// Constructs the headers from a HTTP3 [`Frame`], as [`with_frame`](Self::with_frame)
    /// does but with the leniency that `options` allow.
    ///
    /// # Errors
    ///
    /// The rule that the field section breaks, among those [`with_frame`](Self::with_frame)
    /// applies; [`ReceiveError::error_code`] gives the error code `with_frame` returns for it.
    ///
    /// # Panics
    ///
    /// Panics if `frame` is not type [`FrameKind::Headers`].
    pub fn with_frame_and_options(
        frame: &Frame,
        options: ReceiveOptions,
    ) -> Result<Self, ReceiveError> {
        assert!(matches!(frame.kind(), FrameKind::Headers));

        let field_lines = Decoder::decode(frame.payload(), MAX_FIELD_SECTION_SIZE).map_err(
            |error| match error {
                DecodingError::SectionTooLarge => ReceiveError::SectionTooLarge,
                _ => ReceiveError::Undecodable,
            },
        )?;

        Self::with_field_lines(field_lines, options)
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

    /// Generates a [`Frame`] with these headers: one field line per field, pseudo-header
    /// fields first, as RFC 9114 §4.3 requires.
    ///
    /// The frame is not checked against the `SETTINGS_MAX_FIELD_SECTION_SIZE` of the peer;
    /// compare [`field_section_size`](Self::field_section_size) with it before sending. The
    /// payload is never larger than [`MAX_FIELD_SECTION_SIZE`] bytes, which headers can be at
    /// most, so a peer built on this crate reads it whole (see
    /// [`FrameKind::max_parse_payload`]). A peer that advertises no
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE` may read less: releases of this crate that advertise
    /// none close the connection on a HEADERS frame whose payload is larger than 4,096 bytes,
    /// which headers well within the limit can make.
    pub fn generate_frame(&self) -> Frame<'static> {
        let headers = self.sorted_headers();
        let payload = Encoder::encode(headers);
        Frame::new_headers(Cow::Owned(payload.to_vec()))
    }

    /// Returns a reference to the value associated with the key.
    ///
    /// The key is matched regardless of ASCII case: `get("Authorization")` finds the
    /// `authorization` field.
    ///
    /// The value may hold any Unicode text but a control character other than horizontal tab
    /// (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format characters such as
    /// bidirectional controls and zero-width characters included: escape it before it is
    /// logged or displayed.
    pub fn get<K>(&self, key: K) -> Option<&str>
    where
        K: AsRef<str>,
    {
        self.lookup(key.as_ref()).map(String::as_str)
    }

    /// Whether the headers hold a field with this name, matched regardless of ASCII case.
    pub fn contains<K>(&self, key: K) -> bool
    where
        K: AsRef<str>,
    {
        self.lookup(key.as_ref()).is_some()
    }

    /// An iterator over the fields as `(name, value)` pairs, names in lower case, in no
    /// particular order.
    ///
    /// A value may hold any Unicode text but a control character other than horizontal tab
    /// (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format characters such as
    /// bidirectional controls and zero-width characters included: escape it before it is
    /// logged or displayed.
    pub fn iter(&self) -> Iter<'_> {
        Iter(self.0.iter())
    }

    /// The number of fields, pseudo-header fields included.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no fields.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn lookup(&self, key: &str) -> Option<&String> {
        if key.bytes().any(|byte| byte.is_ascii_uppercase()) {
            self.0.get(&key.to_ascii_lowercase())
        } else {
            self.0.get(key)
        }
    }

    /// Inserts a field (key, value) in the headers.
    ///
    /// The key is lower-cased. If the headers did have this key present, the value is
    /// replaced.
    ///
    /// # Errors
    ///
    /// The headers are left as they were, and:
    /// - [`InvalidHeader::PseudoHeader`] if the key starts with `:`;
    /// - [`InvalidHeader::Name`] if the key, lower-cased, is empty or is not a token;
    /// - [`InvalidHeader::Value`] if the value contains a control character other than
    ///   horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F);
    /// - [`InvalidHeader::ConnectionSpecific`] if the field is connection-specific: the key
    ///   is `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding` or `upgrade`,
    ///   or it is `te` and the value is not `trailers`. A `te: trailers` field is taken, as
    ///   the headers may be a request's; it is judged when they go into a response, which may
    ///   not carry `te`:
    ///   [`SessionResponse::add`](crate::session::SessionResponse::add) refuses it, and so
    ///   does `SessionResponse::try_from`;
    /// - [`InvalidHeader::SectionTooLarge`] if the headers would then be larger than
    ///   [`MAX_FIELD_SECTION_SIZE`].
    pub fn insert<K, V>(&mut self, key: K, value: V) -> Result<(), InvalidHeader>
    where
        K: ToString,
        V: ToString,
    {
        let key = lower_case(key.to_string());
        let value = value.to_string();

        if key.starts_with(':') {
            return Err(InvalidHeader::PseudoHeader);
        }

        if !is_lower_case_token(&key) {
            return Err(InvalidHeader::Name);
        }

        if !is_valid_value(&value) {
            return Err(InvalidHeader::Value);
        }

        if is_connection_specific(&key, &value) {
            return Err(InvalidHeader::ConnectionSpecific);
        }

        let replaced = self
            .0
            .get(&key)
            .map_or(0, |old| field_line_size(key.len(), old.len()));
        let size = (self.field_section_size() - replaced)
            .saturating_add(field_line_size(key.len(), value.len()));
        if size > MAX_FIELD_SECTION_SIZE {
            return Err(InvalidHeader::SectionTooLarge);
        }

        self.0.insert(key, value);
        Ok(())
    }

    /// Inserts a pseudo-header field, which only the constructors of
    /// [`SessionRequest`](crate::session::SessionRequest) and
    /// [`SessionResponse`](crate::session::SessionResponse) set, with values they have
    /// checked.
    pub(crate) fn insert_pseudo_header(&mut self, name: &'static str, value: String) {
        debug_assert!(PSEUDO_HEADERS.contains(&name));
        debug_assert!(is_valid_value(&value));
        self.0.insert(name.to_string(), value);
    }

    fn with_field_lines(
        field_lines: Vec<FieldLine>,
        options: ReceiveOptions,
    ) -> Result<Self, ReceiveError> {
        let mut headers = HashMap::<String, String>::new();
        let mut regular_seen = false;

        for (name, value) in field_lines {
            let name = String::from_utf8(name).map_err(|_| ReceiveError::NotUtf8)?;
            let value = String::from_utf8(value).map_err(|_| ReceiveError::NotUtf8)?;

            if !is_valid_value(&value) {
                return Err(ReceiveError::InvalidValue);
            }

            if name.starts_with(':') {
                if !PSEUDO_HEADERS.contains(&name.as_str()) {
                    return Err(ReceiveError::UnknownPseudoHeader);
                }

                if regular_seen {
                    return Err(ReceiveError::PseudoHeaderAfterField);
                }

                match headers.entry(name) {
                    Entry::Occupied(_) => return Err(ReceiveError::RepeatedPseudoHeader),
                    Entry::Vacant(entry) => {
                        entry.insert(value);
                    }
                }
            } else {
                let name = if options.lower_case_names {
                    lower_case(name)
                } else {
                    name
                };

                if !is_lower_case_token(&name) {
                    return Err(if is_lower_case_token(&name.to_ascii_lowercase()) {
                        ReceiveError::UpperCaseName
                    } else {
                        ReceiveError::InvalidName
                    });
                }

                if is_connection_specific(&name, &value) {
                    return Err(ReceiveError::ConnectionSpecificField);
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

        Ok(Self(headers))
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

impl AsRef<HashMap<String, String>> for Headers {
    /// The fields, keyed by lower-case name.
    ///
    /// A lookup in the map is case-sensitive: `get("Authorization")` on it finds nothing,
    /// where [`Headers::get`] finds the `authorization` field.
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

/// Whether the field, its name in lower case, is connection-specific (RFC 9114 §4.2).
///
/// Such a field means something to the HTTP/1.1 connection it came from, and would to one it
/// is forwarded on: `transfer-encoding` there changes where a message ends.
fn is_connection_specific(name: &str, value: &str) -> bool {
    match name {
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => true,
        "te" => value != "trailers",
        _ => false,
    }
}

/// Whether `value` holds no control character other than horizontal tab: no character of
/// Unicode category Cc (U+0000 to U+001F, U+007F, U+0080 to U+009F) but U+0009.
///
/// Field content (RFC 9110 §5.5) has no room for the C0 controls but horizontal tab, nor for
/// DEL, and a message that holds one is malformed (RFC 9114 §10.3). Passed on, NUL, CR and LF
/// let the value forge lines or fields wherever it is written out, and the other controls
/// drive the terminal that displays it. Field content does let the C1 controls through as
/// obs-text, but a terminal can act on those as well: U+009B is CSI and U+0085 a line break.
/// Every other character is allowed, format characters such as bidirectional controls
/// included.
fn is_valid_value(value: &str) -> bool {
    !value
        .chars()
        .any(|character| character.is_control() && character != '\t')
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::SmallRng;
    use rand::Rng;
    use rand::SeedableRng;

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
        let headers = Headers::try_from_iter([("key1", "value1"), ("key2", "value2")]).unwrap();

        let frame = headers.generate_frame();
        assert!(matches!(frame.kind(), FrameKind::Headers));
    }

    #[test]
    fn get() {
        let headers = Headers::try_from_iter([("key1", "value1"), ("key2", "value2")]).unwrap();

        assert_eq!(headers.get("key1"), Some("value1"));
        assert_eq!(headers.get("key2"), Some("value2"));
        assert_eq!(headers.get("key3"), None);
    }

    /// What an application reading a received request relies on, whatever case it writes
    /// names in.
    #[test]
    fn read_api() {
        let headers = parse(&connect_with(&[
            ("authorization", "Bearer abc"),
            ("x-request-id", "1"),
            ("x-request-id", "2"),
        ]))
        .unwrap();

        for name in ["authorization", "Authorization", "AUTHORIZATION"] {
            assert_eq!(headers.get(name), Some("Bearer abc"), "{name}");
            assert!(headers.contains(name), "{name}");
        }
        assert_eq!(headers.get("X-Request-Id"), Some("1, 2"));
        assert!(headers.contains(":Authority"));
        assert!(!headers.contains("x-other"));
        assert_eq!(headers.get("x-other"), None);

        assert_eq!(headers.len(), CONNECT.len() + 2);
        assert!(!headers.is_empty());
        assert!(Headers::new().is_empty());
        assert_eq!(Headers::new().len(), 0);
        assert_eq!(Headers::new().iter().next(), None);

        let mut fields = headers.iter().collect::<Vec<_>>();
        fields.sort_unstable();
        let mut expected =
            connect_with(&[("authorization", "Bearer abc"), ("x-request-id", "1, 2")]);
        expected.sort_unstable();
        assert_eq!(fields, expected);
        assert_eq!(headers.iter().len(), headers.len());
        assert_eq!((&headers).into_iter().count(), headers.len());

        let copy = headers.clone();
        assert_eq!(copy, headers);
    }

    /// Values carry credentials, so neither the headers nor an iterator over them print any.
    #[test]
    fn debug_shows_names_only() {
        let headers = parse(&connect_with(&[
            ("authorization", "Bearer zzsecret"),
            ("cookie", "session=zzcookie"),
        ]))
        .unwrap();

        for printed in [
            format!("{headers:?}"),
            format!("{headers:#?}"),
            format!("{:?}", headers.iter()),
        ] {
            for name in ["authorization", "cookie", ":path", ":authority"] {
                assert!(printed.contains(name), "{name} missing: {printed}");
            }
            for value in ["zzsecret", "zzcookie", "example.com", "CONNECT"] {
                assert!(!printed.contains(value), "{value} printed: {printed}");
            }
        }
    }

    #[test]
    fn insert() {
        let mut headers = Headers::try_from_iter([("key1", "value1"), ("key2", "value2")]).unwrap();

        assert_eq!(headers.get("key1"), Some("value1"));
        headers.insert("key1", "value1bis").unwrap();
        assert_eq!(headers.get("key1"), Some("value1bis"));

        assert_eq!(headers.get("key3"), None);
        headers.insert("key3", "value3").unwrap();
        assert_eq!(headers.get("key3"), Some("value3"));
    }

    #[test]
    fn insert_invalid() {
        let mut headers = Headers::try_from_iter([("x-a", "1")]).unwrap();

        for (name, value, error) in [
            (":status", "200", InvalidHeader::PseudoHeader),
            (":STATUS", "abc", InvalidHeader::PseudoHeader),
            (":authority", "evil.example", InvalidHeader::PseudoHeader),
            (":", "x", InvalidHeader::PseudoHeader),
            ("", "x", InvalidHeader::Name),
            ("x name", "x", InvalidHeader::Name),
            ("x:name", "x", InvalidHeader::Name),
            ("x(name)", "x", InvalidHeader::Name),
            ("caf\u{e9}", "x", InvalidHeader::Name),
            ("x\tname", "x", InvalidHeader::Name),
            ("x-a", "a\0b", InvalidHeader::Value),
            ("x-a", "a\r\nInjected: 1", InvalidHeader::Value),
            ("x-a", "a\rb", InvalidHeader::Value),
            ("x-a", "a\nb", InvalidHeader::Value),
        ] {
            assert_eq!(
                headers.insert(name, value),
                Err(error),
                "{name:?}: {value:?}"
            );
            assert_eq!(
                Headers::try_from_iter([("x-b", "1"), (name, value)]).err(),
                Some(error),
                "{name:?}: {value:?}"
            );
        }

        assert_eq!(
            headers.as_ref(),
            &HashMap::from([("x-a".to_string(), "1".to_string())])
        );
    }

    /// A value may hold horizontal tab but no other control character, C0 (RFC 9110 §5.5) or
    /// C1, on insert and on receipt alike, in a request and in a response, and any other
    /// character, non-ASCII ones and format characters included.
    #[test]
    fn control_characters_in_values() {
        let characters = ('\0'..='\u{FF}').chain([
            '\u{200B}',
            '\u{200F}',
            '\u{202E}',
            '\u{2028}',
            '\u{FEFF}',
            '\u{1F600}',
        ]);

        for character in characters {
            let value = format!("a{character}b");
            let allowed = !character.is_control() || character == '\t';

            let inserted = Headers::new().insert("x-a", &value);
            for field_lines in [
                connect_with(&[("x-a", value.as_str())]),
                vec![(":status", "200"), ("x-a", value.as_str())],
            ] {
                let received = refusal(&field_lines);
                if allowed {
                    assert_eq!(received, None, "{character:?}");
                } else {
                    assert_eq!(received, Some(ReceiveError::InvalidValue), "{character:?}");
                }
            }
            if allowed {
                assert_eq!(inserted, Ok(()), "{character:?}");
            } else {
                assert_eq!(inserted, Err(InvalidHeader::Value), "{character:?}");
            }
        }

        for character in ['\u{80}', '\u{85}', '\u{9B}', '\u{9F}'] {
            let value = format!("a{character}b");
            assert_eq!(
                Headers::new().insert("x-a", &value),
                Err(InvalidHeader::Value),
                "{character:?}"
            );

            let path = format!("/{character}");
            let mut request: [(&str, &str); 5] = CONNECT;
            request[4] = (":path", path.as_str());
            let status = format!("200{character}");
            for field_lines in [
                connect_with(&[("x-a", value.as_str())]),
                request.to_vec(),
                vec![(":status", status.as_str())],
            ] {
                assert_eq!(
                    refusal(&field_lines),
                    Some(ReceiveError::InvalidValue),
                    "{character:?}: {field_lines:?}"
                );
            }
        }

        for value in [
            "a\u{A0}b",
            "a\u{200F}b",
            "caf\u{E9} cr\u{E8}me",
            "\u{65E5}\u{672C}\u{8A9E}",
        ] {
            assert_eq!(Headers::new().insert("x-a", value), Ok(()), "{value:?}");
            let received = parse(&connect_with(&[("x-a", value)])).unwrap();
            assert_eq!(received.get("x-a"), Some(value));
        }

        for user_agent in [
            "ok\u{1b}[2J\u{1b}]0;pwned\u{7}\u{202e}gpj.exe\u{8}\u{8}",
            "ok\u{9b}2J",
            "ok\u{85}nel",
        ] {
            assert_eq!(
                Headers::new().insert("user-agent", user_agent),
                Err(InvalidHeader::Value),
                "{user_agent:?}"
            );
            assert!(
                matches!(
                    parse(&connect_with(&[("user-agent", user_agent)])),
                    Err(ErrorCode::Message)
                ),
                "{user_agent:?}"
            );
        }
        assert_eq!(
            refusal(&connect_with(&[(":status", "200\u{7f}")])),
            Some(ReceiveError::InvalidValue)
        );
    }

    /// Connection-specific fields are refused on insert and on receipt, in a request and in a
    /// response, upper-case names lower-cased leniently included; `te: trailers`, which a
    /// request may carry, is not.
    #[test]
    fn connection_specific_fields() {
        let lenient = ReceiveOptions::default().lower_case_names(true);
        let receive = |field_lines: &[(&str, &str)], options| {
            let payload = Encoder::encode(field_lines.iter().copied());
            Headers::with_frame_and_options(
                &Frame::new_headers(Cow::Owned(payload.into_vec())),
                options,
            )
            .err()
        };

        for (name, value) in [
            ("connection", "close"),
            ("Connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("Transfer-Encoding", "chunked"),
            ("upgrade", "websocket"),
            ("te", "gzip"),
            ("te", "trailers, gzip"),
            ("te", ""),
        ] {
            let mut headers = Headers::new();
            assert_eq!(
                headers.insert(name, value),
                Err(InvalidHeader::ConnectionSpecific),
                "{name}: {value}"
            );
            assert!(headers.is_empty());

            let lower = name.to_ascii_lowercase();
            for field_lines in [
                connect_with(&[(&lower, value)]),
                vec![(":status", "200"), (&lower, value)],
            ] {
                for options in [ReceiveOptions::default(), lenient] {
                    assert_eq!(
                        receive(&field_lines, options),
                        Some(ReceiveError::ConnectionSpecificField),
                        "{name}: {value}"
                    );
                }
            }
            assert_eq!(
                receive(&connect_with(&[(name, value)]), lenient),
                Some(ReceiveError::ConnectionSpecificField),
                "{name}: {value}"
            );
            assert_eq!(
                ReceiveError::ConnectionSpecificField.error_code(),
                ErrorCode::Message
            );
        }

        for (name, value) in [
            ("te", "trailers"),
            ("upgrade-insecure-requests", "1"),
            ("x-connection", "close"),
            ("connection-id", "1"),
        ] {
            let headers = Headers::try_from_iter([(name, value)]).unwrap();
            assert_eq!(headers.get(name), Some(value));
            let received = parse(&connect_with(&[(name, value)])).unwrap();
            assert_eq!(received.get(name), Some(value));
        }
    }

    #[test]
    fn insert_up_to_max_size() {
        let mut headers = Headers::new();
        let value = "a".repeat(MAX_FIELD_SECTION_SIZE - "x-a".len() - 32);

        headers.insert("x-a", &value).unwrap();
        assert_eq!(headers.field_section_size(), MAX_FIELD_SECTION_SIZE);
        assert_eq!(
            headers.insert("x-b", ""),
            Err(InvalidHeader::SectionTooLarge)
        );
        assert_eq!(
            headers.insert("x-a", format!("{value}a")),
            Err(InvalidHeader::SectionTooLarge)
        );
        assert_eq!(headers.get("x-a"), Some(value.as_str()));

        // Replacing a value counts the new one in place of the old.
        headers.insert("X-A", "short").unwrap();
        headers.insert("x-b", &value[1000..]).unwrap();

        let received = Headers::with_frame(&headers.generate_frame()).unwrap();
        assert_eq!(received.as_ref(), headers.as_ref());
    }

    /// Whatever [`Headers::insert`] accepts, [`Headers::with_frame`] accepts back unchanged.
    #[test]
    fn inserted_fields_round_trip() {
        const NAMES: &[&str] = &[
            "x-a",
            "X-A",
            "Authorization",
            "cookie",
            "user-agent",
            "",
            " ",
            "x a",
            ":x",
            ":path",
            "x:a",
            "a\u{e9}",
            "\u{0}",
            "!#$%&'*+-.^_`|~09",
            "(",
            "\"",
            "/",
        ];
        const VALUES: &[&str] = &[
            "",
            "v",
            " v ",
            "a\tb",
            "caf\u{e9}",
            "\u{1F600}",
            "\u{1}",
            "a\rb",
            "a\nb",
            "\0",
            "a, b",
            "a; b",
            "\u{7F}",
            "\u{85}",
            "a\u{9B}2J",
            "\u{200F}",
        ];

        let mut rng = SmallRng::seed_from_u64(0x9114);

        for _ in 0..2_000 {
            let mut headers = Headers::new();

            for _ in 0..rng.random_range(0..8) {
                let name = NAMES[rng.random_range(0..NAMES.len())];
                let value = VALUES[rng.random_range(0..VALUES.len())];
                let before = headers.as_ref().clone();

                if headers.insert(name, value).is_err() {
                    assert_eq!(headers.as_ref(), &before, "{name:?}: {value:?}");
                }
            }

            let received = Headers::with_frame(&headers.generate_frame());
            assert_eq!(
                received.as_ref().map(Headers::as_ref),
                Ok(headers.as_ref()),
                "{headers:?}"
            );
        }
    }

    #[test]
    fn idempotence() {
        let headers = Headers::try_from_iter([("key1", "value1"), ("key2", "value2")]).unwrap();

        let frame = headers.generate_frame();

        assert_eq!(
            headers.as_ref(),
            Headers::with_frame(&frame).unwrap().as_ref()
        );
    }

    #[test]
    fn names_are_lower_cased() {
        let mut headers =
            Headers::try_from_iter([("Authorization", "token"), ("X-Custom", "value")]).unwrap();
        headers.insert("Content-Type", "text/plain").unwrap();
        headers.insert("CONTENT-TYPE", "text/html").unwrap();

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

    /// Encodes `field_lines` as they are, and returns the rule that refuses them.
    fn refusal(field_lines: &[(&str, &str)]) -> Option<ReceiveError> {
        let payload = Encoder::encode(field_lines.iter().copied());
        Headers::with_frame_and_options(
            &Frame::new_headers(Cow::Owned(payload.into_vec())),
            ReceiveOptions::default(),
        )
        .err()
    }

    /// A case of a malformed field section: its name, its field lines and the rule they break.
    type Malformed<'a> = (&'a str, &'a [(&'a str, &'a str)], ReceiveError);

    #[test]
    fn malformed() {
        use ReceiveError::*;

        let cases: &[Malformed] = &[
            ("empty name", &[("", "value")], InvalidName),
            (
                "upper-case name",
                &[("X-Upper-Case", "value")],
                UpperCaseName,
            ),
            ("upper-case letter", &[("x-uppeR", "value")], UpperCaseName),
            ("space in name", &[("x name", "value")], InvalidName),
            ("upper-case, space", &[("X Name", "value")], InvalidName),
            ("colon in name", &[("x:name", "value")], InvalidName),
            ("separator in name", &[("x(name)", "value")], InvalidName),
            ("non-ASCII name", &[("caf\u{e9}", "value")], InvalidName),
            ("control in name", &[("x\tname", "value")], InvalidName),
            ("NUL in value", &[("nul", "a\0b")], InvalidValue),
            ("CR LF in value", &[("x", "a\r\nInjected: 1")], InvalidValue),
            ("CR in value", &[("x", "a\rb")], InvalidValue),
            ("LF in value", &[("x", "a\nb")], InvalidValue),
            ("LF in cookie", &[("cookie", "a=1\n")], InvalidValue),
            (
                "unknown pseudo-header",
                &[(":bogus-pseudo", "x")],
                UnknownPseudoHeader,
            ),
            ("bare colon", &[(":", "x")], UnknownPseudoHeader),
            (
                "upper-case pseudo-header",
                &[(":Path", "/")],
                UnknownPseudoHeader,
            ),
            (
                "pseudo-header after field",
                &[("origin", "x"), (":status", "200")],
                PseudoHeaderAfterField,
            ),
            (
                "repeated :path",
                &[(":path", "/admin")],
                RepeatedPseudoHeader,
            ),
            (
                "repeated :authority",
                &[(":authority", "evil.example")],
                RepeatedPseudoHeader,
            ),
        ];

        for (case, field_lines, rule) in cases {
            let field_lines = connect_with(field_lines);
            assert!(
                matches!(parse(&field_lines), Err(ErrorCode::Message)),
                "{case}"
            );
            assert_eq!(refusal(&field_lines), Some(*rule), "{case}");
            assert_eq!(rule.error_code(), ErrorCode::Message, "{case}");
        }

        let responses: &[Malformed] = &[
            (
                "CR LF in pseudo-header",
                &[(":status", "200\r\nx: 1")],
                InvalidValue,
            ),
            (
                "repeated :status",
                &[(":status", "200"), (":status", "404")],
                RepeatedPseudoHeader,
            ),
            (
                "pseudo-header after field",
                &[("x", "1"), (":status", "200")],
                PseudoHeaderAfterField,
            ),
        ];

        for (case, field_lines, rule) in responses {
            assert!(
                matches!(parse(field_lines), Err(ErrorCode::Message)),
                "{case}"
            );
            assert_eq!(refusal(field_lines), Some(*rule), "{case}");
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

    #[test]
    fn upper_case_names_lower_cased_on_request() {
        let lenient = ReceiveOptions::default().lower_case_names(true);
        let parse_lenient = |field_lines: &[(&str, &str)]| {
            let payload = Encoder::encode(field_lines.iter().copied());
            Headers::with_frame_and_options(
                &Frame::new_headers(Cow::Owned(payload.into_vec())),
                lenient,
            )
        };

        let field_lines = connect_with(&[
            ("Authorization", "token"),
            ("X-Request-Id", "1"),
            ("x-request-id", "2"),
            ("Cookie", "a=1"),
            ("COOKIE", "b=2"),
        ]);
        assert!(matches!(parse(&field_lines), Err(ErrorCode::Message)));

        let headers = parse_lenient(&field_lines).unwrap();
        assert_eq!(headers.get("authorization"), Some("token"));
        assert_eq!(headers.get("x-request-id"), Some("1, 2"));
        assert_eq!(headers.get("cookie"), Some("a=1; b=2"));
        assert_eq!(headers.get(":authority"), Some("example.com"));
        assert!(headers
            .as_ref()
            .keys()
            .all(|name| !name.bytes().any(|byte| byte.is_ascii_uppercase())));

        for (field_lines, rule) in [
            (
                vec![(":Method", "CONNECT")],
                ReceiveError::UnknownPseudoHeader,
            ),
            (
                connect_with(&[(":Path", "/")]),
                ReceiveError::UnknownPseudoHeader,
            ),
            (
                connect_with(&[("X Name", "value")]),
                ReceiveError::InvalidName,
            ),
            (
                connect_with(&[("X-Name", "a\r\nInjected: 1")]),
                ReceiveError::InvalidValue,
            ),
            (
                connect_with(&[("X-Name", "value"), (":status", "200")]),
                ReceiveError::PseudoHeaderAfterField,
            ),
        ] {
            assert_eq!(
                parse_lenient(&field_lines).err(),
                Some(rule),
                "{field_lines:?}"
            );
        }

        assert_eq!(
            ReceiveOptions::default(),
            ReceiveOptions::default().lower_case_names(false)
        );
    }

    /// A HEADERS frame as large as a stream reads, that repeats a one-byte reference to a
    /// 69-byte static field: joined, its value would be over 700 KB.
    #[test]
    fn amplified_section_is_refused() {
        let mut payload = Encoder::encode(CONNECT).into_vec();
        payload.resize(FrameKind::Headers.max_parse_payload(), 0xC0 | 58);
        let frame = Frame::new_headers(Cow::Owned(payload));

        assert!(matches!(
            Headers::with_frame(&frame),
            Err(ErrorCode::Message)
        ));
        assert_eq!(
            Headers::with_frame_and_options(&frame, ReceiveOptions::default()).err(),
            Some(ReceiveError::SectionTooLarge)
        );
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
            assert_eq!(refusal(&field_lines), Some(ReceiveError::SectionTooLarge));
        }
    }

    /// Headers as large as they can be make a frame that a stream reads whole, however little
    /// QPACK compresses them.
    #[test]
    fn frame_of_the_largest_headers_is_read_whole() {
        let one_line = |value: &str| {
            let count = (MAX_FIELD_SECTION_SIZE - "x-a".len() - 32) / value.len();
            Headers::try_from_iter([("x-a", value.repeat(count))]).unwrap()
        };
        // Names of four characters and empty values: as many field lines as fit.
        let many_lines = Headers::try_from_iter(
            (0..MAX_FIELD_SECTION_SIZE / 36).map(|index| (format!("x{index:03x}"), "")),
        )
        .unwrap();

        // `~` and non-ASCII characters are longer Huffman-coded, so they are sent as they are.
        for headers in [one_line("~"), one_line("\u{e9}"), one_line("a"), many_lines] {
            let size = headers.field_section_size();
            assert!(size > MAX_FIELD_SECTION_SIZE - 35, "{size}");

            let frame = headers.generate_frame();
            assert!(
                frame.payload().len() <= FrameKind::Headers.max_parse_payload(),
                "{} bytes for a section of {size}",
                frame.payload().len()
            );

            let mut buffer = Vec::new();
            frame.write(&mut buffer).unwrap();
            let read = Frame::read(&mut buffer.as_slice()).unwrap().unwrap();
            assert_eq!(Headers::with_frame(&read).unwrap(), headers);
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
            let frame = Frame::new_headers(Cow::Owned(payload));

            assert!(
                matches!(Headers::with_frame(&frame), Err(ErrorCode::Message)),
                "{field_line:02x?}"
            );
            assert_eq!(
                Headers::with_frame_and_options(&frame, ReceiveOptions::default()).err(),
                Some(ReceiveError::NotUtf8),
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
            let frame = Frame::new_headers(Cow::Borrowed(payload));

            assert!(
                matches!(Headers::with_frame(&frame), Err(ErrorCode::Decompression)),
                "{payload:02x?}"
            );
            assert_eq!(
                Headers::with_frame_and_options(&frame, ReceiveOptions::default()).err(),
                Some(ReceiveError::Undecodable),
                "{payload:02x?}"
            );
        }
    }
}
