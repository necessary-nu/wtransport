use crate::headers::Headers;
use crate::headers::InvalidHeader;
use crate::headers::MAX_FIELD_SECTION_SIZE;
use crate::ids::InvalidStatusCode;
use crate::ids::StatusCode;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use url::Url;

/// Error when parsing URL.
///
/// It names what is wrong with the URL and never quotes it, so a token in its query or
/// userinfo stays out of the message.
#[derive(Debug, thiserror::Error)]
pub enum UrlParseError {
    /// Missing host part in the URL.
    #[error("host is missing in the URL")]
    EmptyHost,

    /// Invalid international domain name.
    #[error("invalid international domain name")]
    IdnaError,

    /// Invalid port number.
    #[error("invalid port number")]
    InvalidPort,

    /// Invalid IPv4 address
    #[error("invalid IPv4 address")]
    InvalidIpv4Address,

    /// Invalid IPv6 address
    #[error("invalid IPv6 address")]
    InvalidIpv6Address,

    /// Invalid domain character.
    #[error("invalid domain character")]
    InvalidDomainCharacter,

    /// Relative URL without a base.
    #[error("relative URL without a base")]
    RelativeUrlWithoutBase,

    /// Relative URL with a cannot-be-a-base base
    #[error("relative URL with a cannot-be-a-base base")]
    RelativeUrlWithCannotBeABaseBase,

    /// A cannot-be-a-base URL doesn’t have a host to set
    #[error("a cannot-be-a-base URL doesn’t have a host to set")]
    SetHostOnCannotBeABaseUrl,

    /// URLs more than 4 GB are not supported.
    #[error("URLs more than 4 GB are not supported")]
    Overflow,

    /// Unknown error during URL parsing.
    #[error("unknown error during URL parsing")]
    Unknown,

    /// WebTransport only support HTTPS method.
    #[error("URL scheme is not 'https'")]
    SchemeNotHttps,

    /// The request for the URL would be a field section larger than
    /// [`MAX_FIELD_SECTION_SIZE`].
    #[error("URL too long for a session request")]
    RequestTooLarge,
}

/// Error when parsing [`Headers`].
#[derive(Debug, thiserror::Error)]
pub enum HeadersParseError {
    /// Method field is missing.
    #[error("':method' field is missing")]
    MissingMethod,

    /// Method is not 'CONNECT'.
    #[error("':method' is not CONNECT")]
    MethodNotConnect,

    /// Scheme field is missing.
    #[error("':scheme' field is missing")]
    MissingScheme,

    /// Scheme is not 'https'.
    #[error("':scheme' is not 'https'")]
    SchemeNotHttps,

    /// Protocol field is missing.
    #[error("':protocol' field is missing")]
    MissingProtocol,

    /// Protocol is not 'webtransport'.
    #[error("':protocol' is not 'webtransport'")]
    ProtocolNotWebTransport,

    /// Authority field is missing.
    #[error("':authority' field is missing")]
    MissingAuthority,

    /// Authority field is empty.
    #[error("':authority' field is empty")]
    EmptyAuthority,

    /// Authority field is not a host and an optional port (see
    /// [`SessionRequest::authority`]).
    #[error("':authority' field is not a host and an optional port")]
    InvalidAuthority,

    /// A `host` field differs from `:authority` (RFC 9114 §4.3.1).
    #[error("'host' field differs from ':authority'")]
    HostMismatch,

    /// Path field is missing.
    #[error("':path' field is missing")]
    MissingPath,

    /// Path field is not a path in origin form (see [`SessionRequest::path`]).
    #[error("':path' field is not an origin-form path")]
    InvalidPath,

    /// A request carries the response's `:status` field.
    #[error("':status' field in a request")]
    StatusInRequest,

    /// Status field is missing.
    #[error("':status' field is missing")]
    MissingStatusCode,

    /// The status code value is not valid.
    #[error("invalid HTTP status code")]
    InvalidStatusCode,

    /// A response carries a pseudo-header field other than `:status`.
    #[error("pseudo-header field other than ':status' in a response")]
    PseudoHeaderInResponse,

    /// A response carries a `te` field: HTTP/3 allows one in a request only, so in a response
    /// it is a connection-specific field, whatever its value (RFC 9114 §4.2).
    #[error("'te' field in a response")]
    TeInResponse,
}

/// A CONNECT WebTransport request.
///
/// [`Debug`](std::fmt::Debug) shows the field names only, as that of [`Headers`] does, so
/// neither credentials in the fields nor a token in the query of `:path` are printed.
#[derive(Debug)]
pub struct SessionRequest(Headers);

impl SessionRequest {
    /// Parses an URL to build a Session request.
    ///
    /// The request built is always one that `SessionRequest::try_from` accepts on receipt.
    /// `:authority` is the URL's host and port, without userinfo, and `:path` its path and
    /// query, without fragment. Where the URL holds a character that `:path` cannot carry as
    /// it is (a backslash in the query, or a `%` that does not start a percent-encoded
    /// octet), the character is percent-encoded.
    ///
    /// # Errors
    ///
    /// [`UrlParseError::InvalidDomainCharacter`] if the host is a name with a character
    /// that RFC 3986 does not allow in a host, such as `{`;
    /// [`UrlParseError::RequestTooLarge`] if the request would be larger than
    /// [`MAX_FIELD_SECTION_SIZE`]; or another [`UrlParseError`] if `url` is not a valid
    /// `https` URL.
    pub fn new<S>(url: S) -> Result<Self, UrlParseError>
    where
        S: AsRef<str>,
    {
        let url = Url::parse(url.as_ref()).map_err(UrlParseError::from_url_parse_error)?;

        if url.scheme() != "https" {
            return Err(UrlParseError::SchemeNotHttps);
        }

        // Unlike `Url::authority`, this leaves out any userinfo, which RFC 9114 §4.3.1
        // forbids in `:authority`. `Url::host_str` keeps the brackets of an IPv6 literal,
        // and `Url::port` is `None` for the scheme's default port.
        let host = url.host_str().ok_or(UrlParseError::EmptyHost)?;
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };

        // The URL Standard keeps some characters, such as `{` in a host, that RFC 3986 does not.
        if !is_valid_authority(&authority) {
            return Err(UrlParseError::InvalidDomainCharacter);
        }

        let path = percent_encode_refused(
            &format!(
                "{}{}",
                url.path(),
                url.query().map(|s| format!("?{s}")).unwrap_or_default()
            ),
            is_path_byte,
        );
        debug_assert!(is_valid_path(&path), "{path:?}");

        let mut headers = Headers::new();
        headers.insert_pseudo_header(":method", "CONNECT".to_string());
        headers.insert_pseudo_header(":scheme", "https".to_string());
        headers.insert_pseudo_header(":protocol", "webtransport".to_string());
        headers.insert_pseudo_header(":authority", authority);
        headers.insert_pseudo_header(":path", path);

        if headers.field_section_size() > MAX_FIELD_SECTION_SIZE {
            return Err(UrlParseError::RequestTooLarge);
        }

        Ok(Self(headers))
    }

    /// Returns the `:authority` field of the request.
    ///
    /// It is a host and an optional port (RFC 3986 §3.2.2 and §3.2.3), and nothing else: the
    /// host is a registered name made of ASCII letters, digits, `-._~` and `!$&'()*+,;=`, an
    /// IPv4 address as four decimal octets without leading zeros, or an IPv6 address in
    /// brackets; the port is decimal and at most 65535. A received request whose
    /// `:authority` has userinfo (`@`), a path, a query, a fragment, a `%`, a backslash, a
    /// space, a control character or a non-ASCII character is refused, and so is one with a
    /// `host` field that differs from `:authority` other than in ASCII case. So is a
    /// registered name whose last label is a number, decimal or `0x` and hexadecimal, such as
    /// `0x7f.1` or `2130706433`: URL parsers read it as an IPv4 address.
    ///
    /// The value is as sent: a registered name may be in any case, so compare it
    /// case-insensitively. It never holds `%`, so there is nothing to decode: a URL parser
    /// that accepts it finds the same host, but for ASCII case.
    pub fn authority(&self) -> &str {
        self.0
            .get(":authority")
            .expect("Session request must contain ':authority' field")
    }

    /// Returns the `:path` field of the request.
    ///
    /// It is in origin form: `/`, then path characters and `/`, then optionally `?` and a
    /// query. The characters are ASCII letters and digits, `-._~!$&'()*+,;=:@/?`,
    /// percent-encoded octets, and `[]^{|}` and `` ` ``, which browsers send unencoded. A
    /// received request whose `:path` has a backslash, a space, `#`, `"`, `<`, `>`, a control
    /// character, a non-ASCII character or a `%` that does not start a percent-encoded octet
    /// is refused.
    ///
    /// The value is as sent, neither percent-decoded nor normalised: `.` and `..` segments
    /// stay. It is a path and not a relative reference, so do not resolve it against a base
    /// URL, for example with `Url::join`. A path may start with `//`, which browsers keep,
    /// and resolving `//evil.example/x` makes `evil.example` the host.
    pub fn path(&self) -> &str {
        self.0
            .get(":path")
            .expect("Session request must contain ':path' field")
    }

    /// Returns the `origin` field of the request if present.
    ///
    /// It is as sent, and may hold any Unicode text but a control character other than
    /// horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format
    /// characters such as bidirectional controls and zero-width characters included: escape
    /// it before it is logged or displayed.
    pub fn origin(&self) -> Option<&str> {
        self.0.get("origin")
    }

    /// Returns the `user-agent` field of the request if present.
    ///
    /// It is as sent, and may hold any Unicode text but a control character other than
    /// horizontal tab (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format
    /// characters such as bidirectional controls and zero-width characters included: escape
    /// it before it is logged or displayed.
    pub fn user_agent(&self) -> Option<&str> {
        self.0.get("user-agent")
    }

    /// Gets a field from the request (if present), matching the name regardless of ASCII
    /// case, as [`Headers::get`] does.
    ///
    /// The value may hold any Unicode text but a control character other than horizontal tab
    /// (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), format characters such as
    /// bidirectional controls and zero-width characters included: escape it before it is
    /// logged or displayed.
    pub fn get<K>(&self, key: K) -> Option<&str>
    where
        K: AsRef<str>,
    {
        self.0.get(key)
    }

    /// Inserts a header field into the request, as [`Headers::insert`] does.
    ///
    /// The key is lower-cased, as HTTP/3 requires. If the key already exists in the
    /// request, the corresponding value is replaced.
    ///
    /// # Errors
    ///
    /// The request is left as it was, and [`InvalidHeader::PseudoHeader`] if the key starts
    /// with `:` (the pseudo-header fields are set from the URL);
    /// [`InvalidHeader::HostMismatch`] if the key is `host` and the value differs from
    /// [`authority`](Self::authority) other than in ASCII case, as RFC 9114 §4.3.1 forbids and
    /// `SessionRequest::try_from` refuses on receipt; or another [`InvalidHeader`] if the key
    /// is not a token, the value contains a control character other than horizontal tab
    /// (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), the field is
    /// connection-specific (RFC 9114 §4.2), or the request would be larger than
    /// [`MAX_FIELD_SECTION_SIZE`].
    pub fn insert<K, V>(&mut self, key: K, value: V) -> Result<(), InvalidHeader>
    where
        K: ToString,
        V: ToString,
    {
        let key = key.to_string();
        let value = value.to_string();

        if key.eq_ignore_ascii_case("host") && !value.eq_ignore_ascii_case(self.authority()) {
            return Err(InvalidHeader::HostMismatch);
        }

        self.0.insert(key, value)
    }

    /// Returns the whole headers associated with the request, its pseudo-header fields
    /// included.
    pub fn headers(&self) -> &Headers {
        &self.0
    }
}

impl TryFrom<Headers> for SessionRequest {
    type Error = HeadersParseError;

    fn try_from(headers: Headers) -> Result<Self, Self::Error> {
        if headers
            .get(":method")
            .ok_or(HeadersParseError::MissingMethod)?
            != "CONNECT"
        {
            return Err(HeadersParseError::MethodNotConnect);
        }

        if headers
            .get(":scheme")
            .ok_or(HeadersParseError::MissingScheme)?
            != "https"
        {
            return Err(HeadersParseError::SchemeNotHttps);
        }

        if headers
            .get(":protocol")
            .ok_or(HeadersParseError::MissingProtocol)?
            != "webtransport"
        {
            return Err(HeadersParseError::ProtocolNotWebTransport);
        }

        let authority = headers
            .get(":authority")
            .ok_or(HeadersParseError::MissingAuthority)?;

        if authority.is_empty() {
            return Err(HeadersParseError::EmptyAuthority);
        }

        if !is_valid_authority(authority) {
            return Err(HeadersParseError::InvalidAuthority);
        }

        if let Some(host) = headers.get("host") {
            if !host.eq_ignore_ascii_case(authority) {
                return Err(HeadersParseError::HostMismatch);
            }
        }

        if !is_valid_path(headers.get(":path").ok_or(HeadersParseError::MissingPath)?) {
            return Err(HeadersParseError::InvalidPath);
        }

        if headers.get(":status").is_some() {
            return Err(HeadersParseError::StatusInRequest);
        }

        Ok(Self(headers))
    }
}

/// Whether `authority` is `host [":" port]` (RFC 3986 §3.2.2 and §3.2.3): a host that
/// [`is_valid_name_or_ipv4`] accepts, or an IPv6 address in brackets, then optionally a
/// decimal port that fits in 16 bits. With no userinfo, and no `/`, `\`, `?` or `#` to end
/// the host early, a URL parser cannot find in it a host other than the one it starts with.
fn is_valid_authority(authority: &str) -> bool {
    let (is_valid_host, port) = match authority.strip_prefix('[') {
        Some(literal) => match literal.split_once(']') {
            Some((address, port)) => (address.parse::<Ipv6Addr>().is_ok(), port),
            None => return false,
        },
        None => {
            let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
            (is_valid_name_or_ipv4(host), port)
        }
    };

    is_valid_host
        && (port.is_empty()
            || port.strip_prefix(':').is_some_and(|port| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && port.parse::<u16>().is_ok()
            }))
}

/// Whether `host` is an IPv4 address in dotted-quad form, or a reg-name (RFC 3986 §3.2.2) of
/// unreserved characters and sub-delims only, that a URL parser reads as that same name.
///
/// A percent-encoded octet would let the name decode to another host: `a%2F.b` to `a/.b`,
/// whose host is `a`. A name that ends in a number is one the URL Standard parses as an
/// IPv4 address, so that `0x7f.1`, `127.1` and `2130706433` name 127.0.0.1: only the form
/// [`Ipv4Addr`] parses, four decimal octets without leading zeros, is taken.
fn is_valid_name_or_ipv4(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| is_unreserved(byte) || is_sub_delim(byte))
        && (!ends_in_number(host) || host.parse::<Ipv4Addr>().is_ok())
}

/// Whether the URL Standard parses `host` as an IPv4 address (its "ends in a number
/// checker"): whether the last label, after dropping one empty label that a final `.` leaves,
/// is decimal digits, or `0x` or `0X` and hexadecimal digits.
fn ends_in_number(host: &str) -> bool {
    let host = host
        .strip_suffix('.')
        .filter(|rest| !rest.is_empty())
        .unwrap_or(host);
    let last = host.rsplit('.').next().unwrap_or(host);

    let is_decimal = !last.is_empty() && last.bytes().all(|byte| byte.is_ascii_digit());
    let is_hexadecimal = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));

    is_decimal || is_hexadecimal
}

/// Whether `path` is in origin form (RFC 9112 §3.2.1): `/`, then bytes that
/// [`is_path_byte`] allows and percent-encoded octets.
fn is_valid_path(path: &str) -> bool {
    path.starts_with('/') && is_percent_encoded_over(path, is_path_byte)
}

/// Whether `byte` may stand as it is in an origin-form path and query: a pchar, `/` or `?`
/// (RFC 3986 §3.3 and §3.4), or one of the characters outside RFC 3986 that browsers send
/// unencoded.
///
/// A backslash is not: the URL Standard reads it as `/`, so that `/\evil.example` resolves
/// to the host `evil.example`.
fn is_path_byte(byte: u8) -> bool {
    is_unreserved(byte) || is_sub_delim(byte) || b":@/?[]^`{|}".contains(&byte)
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

fn is_sub_delim(byte: u8) -> bool {
    b"!$&'()*+,;=".contains(&byte)
}

/// Whether every byte of `value` is allowed by `is_allowed` or is part of a percent-encoded
/// octet: `%` and two hexadecimal digits.
fn is_percent_encoded_over(value: &str, is_allowed: impl Fn(u8) -> bool) -> bool {
    let mut bytes = value.bytes();

    while let Some(byte) = bytes.next() {
        let is_valid = if byte == b'%' {
            bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                && bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
        } else {
            is_allowed(byte)
        };

        if !is_valid {
            return false;
        }
    }

    true
}

/// `value` with each byte that `is_allowed` refuses percent-encoded, keeping a `%` that
/// starts a percent-encoded octet, so that [`is_percent_encoded_over`] accepts the result.
fn percent_encode_refused(value: &str, is_allowed: impl Fn(u8) -> bool) -> String {
    let bytes = value.as_bytes();
    let mut encoded = String::with_capacity(value.len());

    for (index, &byte) in bytes.iter().enumerate() {
        let starts_octet = byte == b'%'
            && bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
            && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit);

        if starts_octet || (byte != b'%' && is_allowed(byte)) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }

    encoded
}

impl UrlParseError {
    fn from_url_parse_error(error: url::ParseError) -> Self {
        match error {
            url::ParseError::EmptyHost => UrlParseError::EmptyHost,
            url::ParseError::IdnaError => UrlParseError::IdnaError,
            url::ParseError::InvalidPort => UrlParseError::InvalidPort,
            url::ParseError::InvalidIpv4Address => UrlParseError::InvalidIpv4Address,
            url::ParseError::InvalidIpv6Address => UrlParseError::InvalidIpv6Address,
            url::ParseError::InvalidDomainCharacter => UrlParseError::InvalidDomainCharacter,
            url::ParseError::RelativeUrlWithoutBase => UrlParseError::RelativeUrlWithoutBase,
            url::ParseError::RelativeUrlWithCannotBeABaseBase => {
                UrlParseError::RelativeUrlWithCannotBeABaseBase
            }
            url::ParseError::SetHostOnCannotBeABaseUrl => UrlParseError::SetHostOnCannotBeABaseUrl,
            url::ParseError::Overflow => UrlParseError::Overflow,
            _ => UrlParseError::Unknown,
        }
    }
}

/// A WebTransport CONNECT response.
pub struct SessionResponse {
    status_code: StatusCode,
    headers: Headers,
}

impl SessionResponse {
    /// Constructs from [`StatusCode`].
    pub fn with_status_code(status_code: StatusCode) -> Self {
        let mut headers = Headers::new();
        headers.insert_pseudo_header(":status", status_code.to_string());

        Self {
            status_code,
            headers,
        }
    }

    /// Constructs with [`StatusCode::OK`].
    pub fn ok() -> Self {
        Self::with_status_code(StatusCode::OK)
    }

    /// Constructs with [`StatusCode::FORBIDDEN`].
    pub fn forbidden() -> Self {
        Self::with_status_code(StatusCode::FORBIDDEN)
    }

    /// Constructs with [`StatusCode::NOT_FOUND`].
    pub fn not_found() -> Self {
        Self::with_status_code(StatusCode::NOT_FOUND)
    }

    /// Constructs with [`StatusCode::TOO_MANY_REQUESTS`].
    pub fn too_many_requests() -> Self {
        Self::with_status_code(StatusCode::TOO_MANY_REQUESTS)
    }

    /// Returns the status code.
    pub fn code(&self) -> StatusCode {
        self.status_code
    }

    /// Adds a header field to the response, as [`Headers::insert`] does.
    ///
    /// The key is lower-cased, as HTTP/3 requires. If the key is already present, the value
    /// is replaced.
    ///
    /// # Errors
    ///
    /// The response is left as it was, and [`InvalidHeader::PseudoHeader`] if the key starts
    /// with `:`, so that `:status` keeps the status code the response was constructed with;
    /// [`InvalidHeader::ConnectionSpecific`] if the key is `te`, whatever the value, as only a
    /// request may carry that field (RFC 9114 §4.2); or another [`InvalidHeader`] if the key
    /// is not a token, the value contains a control character other than horizontal tab
    /// (U+0000 to U+001F but U+0009, U+007F, or U+0080 to U+009F), the field is otherwise
    /// connection-specific, or the response would be larger than [`MAX_FIELD_SECTION_SIZE`].
    pub fn add<K, V>(&mut self, key: K, value: V) -> Result<(), InvalidHeader>
    where
        K: ToString,
        V: ToString,
    {
        let key = key.to_string();

        if key.eq_ignore_ascii_case("te") {
            return Err(InvalidHeader::ConnectionSpecific);
        }

        self.headers.insert(key, value)
    }

    /// Returns the whole headers associated with the response, `:status` included.
    pub fn headers(&self) -> &Headers {
        &self.headers
    }
}

impl TryFrom<Headers> for SessionResponse {
    type Error = HeadersParseError;

    fn try_from(headers: Headers) -> Result<Self, Self::Error> {
        let status_code = headers
            .get(":status")
            .ok_or(HeadersParseError::MissingStatusCode)?
            .parse::<StatusCode>()
            .map_err(|InvalidStatusCode| HeadersParseError::InvalidStatusCode)?;

        if headers
            .as_ref()
            .keys()
            .any(|name| name.starts_with(':') && name != ":status")
        {
            return Err(HeadersParseError::PseudoHeaderInResponse);
        }

        if headers.contains("te") {
            return Err(HeadersParseError::TeInResponse);
        }

        Ok(Self {
            status_code,
            headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use crate::frame::Frame;
    use crate::qpack::Encoder;
    use rand::rngs::SmallRng;
    use rand::Rng;
    use rand::SeedableRng;
    use std::borrow::Cow;

    /// `fields` as a peer would send them, pseudo-header fields first, parsed on receipt.
    fn received(fields: &[(&str, &str)]) -> Headers {
        let mut fields = fields.to_vec();
        fields.sort_by_key(|(name, _)| !name.starts_with(':'));
        let payload = Encoder::encode(fields);
        Headers::with_frame(&Frame::new_headers(Cow::Owned(payload.into_vec()))).unwrap()
    }

    /// The fields of a request that [`SessionRequest::new`] builds for `url`.
    fn fields_of(url: &str) -> Vec<(String, String)> {
        SessionRequest::new(url)
            .unwrap()
            .headers()
            .as_ref()
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    #[test]
    fn parse_session_response_retains_headers() {
        let headers = received(&[(":status", "200"), ("x-session-id", "example")]);
        let response = SessionResponse::try_from(headers).unwrap();

        assert_eq!(response.code(), StatusCode::OK);
        assert_eq!(response.headers().get("x-session-id"), Some("example"));
    }

    #[test]
    fn parse_session_response_invalid_status() {
        for status in ["600", "0", "+200"] {
            assert!(
                matches!(
                    SessionResponse::try_from(received(&[(":status", status)])),
                    Err(HeadersParseError::InvalidStatusCode)
                ),
                "{status}"
            );
        }
    }

    #[test]
    fn parse_url() {
        let request = SessionRequest::new("https://localhost:4433/foo/bar?p1=1&p2=2").unwrap();
        assert_eq!(request.authority(), "localhost:4433");
        assert_eq!(request.path(), "/foo/bar?p1=1&p2=2");
        assert_eq!(request.get(":method").unwrap(), "CONNECT");
        assert_eq!(request.get(":protocol").unwrap(), "webtransport");
    }

    #[test]
    fn authority_from_url() {
        for (url, authority) in [
            ("https://alice:s3cret@example.com:4433/", "example.com:4433"),
            ("https://alice@example.com/", "example.com"),
            ("https://[::1]:4433/", "[::1]:4433"),
            ("https://example.com/", "example.com"),
            ("https://example.com:443/", "example.com"),
        ] {
            let request = SessionRequest::new(url).unwrap();
            assert_eq!(request.authority(), authority, "{url}");
        }
    }

    #[test]
    fn not_https() {
        let error = SessionRequest::new("http://localhost:4433");
        assert!(matches!(error, Err(UrlParseError::SchemeNotHttps)));
    }

    /// A query may carry a token, so neither a request nor a refusal of its URL prints it.
    #[test]
    fn query_is_not_printed() {
        let request = SessionRequest::new("https://localhost/s?access_token=zzsecret").unwrap();
        assert_eq!(request.path(), "/s?access_token=zzsecret");
        for printed in [format!("{request:?}"), format!("{request:#?}")] {
            assert!(printed.contains(":path"), "{printed}");
            assert!(!printed.contains("zzsecret"), "{printed}");
        }

        let long_path = "a".repeat(MAX_FIELD_SECTION_SIZE);
        for url in [
            "http://localhost/?access_token=zzsecret".to_string(),
            "https://localhost:99999/?access_token=zzsecret".to_string(),
            "https://a{b}/?access_token=zzsecret".to_string(),
            format!("https://localhost/{long_path}?access_token=zzsecret"),
        ] {
            let error = SessionRequest::new(&url).unwrap_err();
            for printed in [error.to_string(), format!("{error:?}")] {
                assert!(!printed.contains("zzsecret"), "{url}: {printed}");
            }
        }
    }

    #[test]
    fn url_too_long() {
        let fixed = fields_of("https://localhost/")
            .iter()
            .map(|(name, value)| crate::qpack::field_line_size(name.len(), value.len()))
            .sum::<usize>();
        let longest = format!(
            "https://localhost/{}",
            "a".repeat(MAX_FIELD_SECTION_SIZE - fixed)
        );

        let request = SessionRequest::new(&longest).unwrap();
        assert_eq!(
            request.headers().field_section_size(),
            MAX_FIELD_SECTION_SIZE
        );
        assert!(SessionRequest::try_from(received(
            &fields_of(&longest)
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect::<Vec<_>>()
        ))
        .is_ok());

        assert!(matches!(
            SessionRequest::new(format!("{longest}a")),
            Err(UrlParseError::RequestTooLarge)
        ));
    }

    #[test]
    fn parse_headers() {
        assert!(SessionRequest::try_from(received(&[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":protocol", "webtransport"),
            (":authority", "localhost:4433"),
            (":path", "/")
        ]))
        .is_ok());
    }

    #[test]
    fn parse_headers_error_method() {
        assert!(matches!(
            SessionRequest::try_from(received(&[
                (":scheme", "https"),
                (":protocol", "webtransport"),
                (":authority", "localhost:4433"),
                (":path", "/")
            ])),
            Err(HeadersParseError::MissingMethod),
        ));

        assert!(matches!(
            SessionRequest::try_from(received(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":protocol", "webtransport"),
                (":authority", "localhost:4433"),
                (":path", "/")
            ])),
            Err(HeadersParseError::MethodNotConnect),
        ));
    }

    #[test]
    fn parse_headers_error_scheme() {
        assert!(matches!(
            SessionRequest::try_from(received(&[
                (":method", "CONNECT"),
                (":protocol", "webtransport"),
                (":authority", "localhost:4433"),
                (":path", "/")
            ])),
            Err(HeadersParseError::MissingScheme),
        ));

        assert!(matches!(
            SessionRequest::try_from(received(&[
                (":method", "CONNECT"),
                (":scheme", "http"),
                (":protocol", "webtransport"),
                (":authority", "localhost:4433"),
                (":path", "/")
            ])),
            Err(HeadersParseError::SchemeNotHttps),
        ));
    }

    #[test]
    fn parse_headers_without_pseudo_headers() {
        let headers = Headers::try_from_iter([("x-a", "1")]).unwrap();
        assert!(matches!(
            SessionRequest::try_from(headers),
            Err(HeadersParseError::MissingMethod)
        ));

        let headers = Headers::try_from_iter([("x-a", "1")]).unwrap();
        assert!(matches!(
            SessionResponse::try_from(headers),
            Err(HeadersParseError::MissingStatusCode)
        ));
    }

    #[test]
    fn insert() {
        let mut request = SessionRequest::new("https://example.com").unwrap();
        request.insert("version", "test").unwrap();
        assert_eq!(request.get("version").unwrap(), "test");
    }

    #[test]
    fn insert_reserved() {
        let mut request = SessionRequest::new("https://example.com").unwrap();

        for (key, value) in [
            (":method", "GET"),
            (":scheme", "ftp"),
            (":protocol", "web"),
            (":authority", "me"),
            (":path", "example"),
            (":METHOD", "value"),
            (":Path", "value"),
            (":status", "value"),
            (":bogus", "value"),
            (":", "value"),
        ] {
            assert_eq!(
                request.insert(key, value),
                Err(InvalidHeader::PseudoHeader),
                "{key}"
            );
        }

        assert_eq!(request.get(":method"), Some("CONNECT"));
        assert_eq!(request.path(), "/");
        assert_eq!(request.get(":status"), None);
    }

    #[test]
    fn insert_invalid() {
        let mut request = SessionRequest::new("https://example.com/").unwrap();
        let before = request.headers().as_ref().clone();

        for (key, value, error) in [
            ("x name", "value", InvalidHeader::Name),
            ("", "value", InvalidHeader::Name),
            ("x-note", "paid\r\nx-approved: yes", InvalidHeader::Value),
            ("x-note", "a\0b", InvalidHeader::Value),
            ("user-agent", "ok\u{9b}2J", InvalidHeader::Value),
            ("x-note", "a\u{85}b", InvalidHeader::Value),
        ] {
            assert_eq!(request.insert(key, value), Err(error), "{key:?}: {value:?}");
        }

        let large = "a".repeat(MAX_FIELD_SECTION_SIZE);
        assert_eq!(
            request.insert("x-large", &large),
            Err(InvalidHeader::SectionTooLarge)
        );

        assert_eq!(request.headers().as_ref(), &before);
    }

    /// A `host` field is inserted only if the request is then one that a peer accepts: with
    /// the value of `:authority`, but for ASCII case.
    #[test]
    fn insert_host() {
        for (url, host) in [
            ("https://example.com/", "other.example"),
            ("https://example.com/", "example.com:443"),
            ("https://example.com/", ""),
            ("https://example.com/", "example.com, other.example"),
            ("https://example.com:4433/", "example.com"),
            ("https://[::1]:4433/", "::1"),
        ] {
            let mut request = SessionRequest::new(url).unwrap();
            let before = request.headers().as_ref().clone();

            for key in ["host", "Host"] {
                assert_eq!(
                    request.insert(key, host),
                    Err(InvalidHeader::HostMismatch),
                    "{url}: {key}: {host:?}"
                );
            }
            assert_eq!(request.headers().as_ref(), &before, "{url}");
        }

        for (url, host) in [
            ("https://example.com/", "example.com"),
            ("https://example.com/", "EXAMPLE.Com"),
            ("https://example.com:4433/", "example.com:4433"),
            ("https://[::1]:4433/", "[::1]:4433"),
        ] {
            let mut request = SessionRequest::new(url).unwrap();
            request.insert("Host", host).unwrap();
            assert_eq!(request.get("host"), Some(host), "{url}");

            let received = SessionRequest::try_from(
                Headers::with_frame(&request.headers().generate_frame()).unwrap(),
            )
            .unwrap_or_else(|error| panic!("{url}: {host:?}: {error}"));
            assert_eq!(received.get("host"), Some(host), "{url}");
        }
    }

    #[test]
    fn insert_lower_cases() {
        let mut request = SessionRequest::new("https://example.com").unwrap();
        request.insert("Authorization", "token").unwrap();

        assert_eq!(request.get("Authorization"), Some("token"));
        assert_eq!(request.get("authorization"), Some("token"));
        assert!(request.headers().as_ref().contains_key("authorization"));
        assert!(!request.headers().as_ref().contains_key("Authorization"));

        let frame = request.headers().generate_frame();
        let request = SessionRequest::try_from(Headers::with_frame(&frame).unwrap()).unwrap();
        assert_eq!(request.get("Authorization"), Some("token"));
    }

    #[test]
    fn response_add() {
        let mut response = SessionResponse::ok();
        response.add("X-Session-Id", "example").unwrap();

        for (key, value, error) in [
            (":status", "204", InvalidHeader::PseudoHeader),
            (":STATUS", "abc", InvalidHeader::PseudoHeader),
            (":path", "/", InvalidHeader::PseudoHeader),
            ("x name", "value", InvalidHeader::Name),
            ("x-note", "a\nb", InvalidHeader::Value),
            ("x-note", "a\u{80}b", InvalidHeader::Value),
            ("x-note", "a\u{9f}b", InvalidHeader::Value),
            ("te", "trailers", InvalidHeader::ConnectionSpecific),
            ("TE", "trailers", InvalidHeader::ConnectionSpecific),
            ("te", "gzip", InvalidHeader::ConnectionSpecific),
            ("connection", "close", InvalidHeader::ConnectionSpecific),
        ] {
            assert_eq!(response.add(key, value), Err(error), "{key:?}: {value:?}");
        }

        assert_eq!(response.code(), StatusCode::OK);
        assert_eq!(response.headers().get(":status"), Some("200"));

        let received = SessionResponse::try_from(
            Headers::with_frame(&response.headers().generate_frame()).unwrap(),
        )
        .unwrap();
        assert_eq!(received.code(), StatusCode::OK);
        assert_eq!(received.headers().get("x-session-id"), Some("example"));
        assert_eq!(received.headers().as_ref(), response.headers().as_ref());
    }

    /// RFC 9114 §4.2 allows `te`, with the value `trailers`, in a request only: a response that
    /// carries it, an interim one included, is malformed.
    #[test]
    fn te_only_in_a_request() {
        for status in ["200", "103", "404"] {
            let headers = received(&[(":status", status), ("x-a", "1"), ("te", "trailers")]);

            assert!(
                matches!(
                    SessionResponse::try_from(headers),
                    Err(HeadersParseError::TeInResponse)
                ),
                "{status}"
            );
        }

        let request = SessionRequest::try_from(request_with("te", Some("trailers"))).unwrap();
        assert_eq!(request.get("te"), Some("trailers"));

        let mut request = SessionRequest::new("https://example.com/").unwrap();
        request.insert("TE", "trailers").unwrap();
        let frame = request.headers().generate_frame();
        let received = SessionRequest::try_from(Headers::with_frame(&frame).unwrap()).unwrap();
        assert_eq!(received.get("te"), Some("trailers"));
    }

    /// A well-formed CONNECT request with `name` set to `value`, or left out if `None`.
    fn request_with(name: &str, value: Option<&str>) -> Headers {
        received_with(name, value).unwrap_or_else(|error| panic!("{value:?}: {error:?}"))
    }

    /// The field section of [`request_with`] as [`Headers::with_frame`] parses it.
    fn received_with(name: &str, value: Option<&str>) -> Result<Headers, ErrorCode> {
        let mut fields = fields_of("https://localhost:4433/");
        fields.retain(|(field, _)| field != name);

        if let Some(value) = value {
            fields.push((name.to_string(), value.to_string()));
        }
        fields.sort_by_key(|(name, _)| !name.starts_with(':'));

        let payload = Encoder::encode(
            fields
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
        Headers::with_frame(&Frame::new_headers(Cow::Owned(payload.into_vec())))
    }

    #[test]
    fn parse_headers_error_authority() {
        assert!(matches!(
            SessionRequest::try_from(request_with(":authority", None)),
            Err(HeadersParseError::MissingAuthority),
        ));

        assert!(matches!(
            SessionRequest::try_from(request_with(":authority", Some(""))),
            Err(HeadersParseError::EmptyAuthority),
        ));
    }

    #[test]
    fn parse_headers_error_path() {
        assert!(matches!(
            SessionRequest::try_from(request_with(":path", None)),
            Err(HeadersParseError::MissingPath),
        ));

        for path in ["", "admin", "*", "https://localhost:4433/", "?query"] {
            assert!(
                matches!(
                    SessionRequest::try_from(request_with(":path", Some(path))),
                    Err(HeadersParseError::InvalidPath),
                ),
                "{path:?}"
            );
        }

        for path in ["/", "/admin", "/a?b=c", "//"] {
            let request = SessionRequest::try_from(request_with(":path", Some(path))).unwrap();
            assert_eq!(request.path(), path);
        }
    }

    #[test]
    fn authority_syntax() {
        for authority in [
            "example.com",
            "EXAMPLE.com",
            "example.com:4433",
            "example.com:00080",
            "localhost:0",
            "localhost:65535",
            "127.0.0.1",
            "127.0.0.1:4433",
            "[::1]",
            "[::1]:4433",
            "[2001:DB8::ffff:1.2.3.4]:443",
            "xn--bcher-kva.example",
            "a_b~c-d.e!$&'()*+,;=f",
            "0.0.0.0",
            "255.255.255.255:443",
            "example.com.",
            "123.example",
            "1.2.3.4a",
            "0x1g",
            "a.0xg",
            "a.x0",
            ".",
        ] {
            let request = SessionRequest::try_from(request_with(":authority", Some(authority)))
                .unwrap_or_else(|error| panic!("{authority:?}: {error}"));
            assert_eq!(request.authority(), authority);
        }

        for authority in [
            "evil.example\\@trusted.example",
            "trusted.example@evil.example",
            "user:password@example.com",
            "example.com evil",
            "example.com/admin",
            "example.com?x",
            "example.com#x",
            "example.com\\",
            "example.com\t",
            "caf\u{e9}.example",
            "a{b}",
            "a\"b",
            "a%zz",
            "a%4",
            "a%41b",
            "evil.example%2F.trusted.example",
            "trusted.example%40evil.example",
            "evil.example%3A443%23.trusted.example",
            "evil.example%5C.trusted.example",
            "a%00b.trusted.example",
            "0x7f.1",
            "0X7F.1",
            "127.1",
            "2130706433",
            "0x7f000001:8443",
            "0177.0.0.1",
            "127.0.0.01",
            "127.0.0.1.",
            "256.0.0.1",
            "1.2.3.4.5",
            "example.123",
            "example.0x",
            "example.0x1F.",
            "example.com:",
            "example.com:65536",
            "example.com:99999999",
            "example.com:+80",
            "example.com:-1",
            "example.com:8a",
            "example.com:1:2",
            ":443",
            "::1",
            "[::1",
            "[::1]x",
            "[::1]:",
            "[::1]:99999",
            "[127.0.0.1]",
            "[v1.x]",
            "[fe80::1%25eth0]",
        ] {
            assert!(
                matches!(
                    SessionRequest::try_from(request_with(":authority", Some(authority))),
                    Err(HeadersParseError::InvalidAuthority)
                ),
                "{authority:?}"
            );
        }

        // Refused with the field section, before `:authority` is looked at.
        for authority in ["\u{1b}[2J", "example.com\u{7f}"] {
            assert!(!is_valid_authority(authority), "{authority:?}");
            assert_eq!(
                received_with(":authority", Some(authority)).err(),
                Some(ErrorCode::Message),
                "{authority:?}"
            );
        }
    }

    /// An accepted `:authority` names, to a URL parser, the host that the string names: it
    /// neither decodes to another host nor parses as an IPv4 address it does not spell out.
    /// And a host that [`SessionRequest::new`] takes from a URL is one it sends.
    #[test]
    fn authority_names_the_host_a_url_parser_finds() {
        const PIECES: &[&str] = &[
            "a", "x", "f", "g", "0", "1", "7", "00", "255", "256", "0x", "0X", "7f", ".", "..",
            "-", "_", "~", "!", "%", "%41", "%2F", "%2e", "%40",
        ];

        let mut rng = SmallRng::seed_from_u64(0x1034);
        let mut accepted = 0;

        for _ in 0..20_000 {
            let host = (0..rng.random_range(1..8))
                .map(|_| PIECES[rng.random_range(0..PIECES.len())])
                .collect::<String>();
            let url = Url::parse(&format!("https://{host}:4433/"));

            if let Ok(request) =
                SessionRequest::try_from(request_with(":authority", Some(&format!("{host}:4433"))))
            {
                accepted += 1;
                assert!(!request.authority().contains('%'), "{host:?}");
                if let Ok(url) = &url {
                    assert_eq!(
                        url.host_str().map(str::to_ascii_lowercase),
                        Some(host.to_ascii_lowercase()),
                        "{host:?}"
                    );
                }
            }

            if let Ok(url) = &url {
                let request = SessionRequest::new(url.as_str())
                    .unwrap_or_else(|error| panic!("{host:?} as {url}: {error}"));
                assert_eq!(
                    request.authority(),
                    format!("{}:4433", url.host_str().unwrap()),
                    "{host:?}"
                );
            }
        }

        assert!(accepted > 1_000, "{accepted}");
    }

    #[test]
    fn path_syntax() {
        for path in [
            "/",
            "/a/b/",
            "//",
            "//evil.example/x",
            "/./a/../b",
            "/a;b=c/~d!$&'()*+,:@e",
            "/%2F%2e%41",
            "/?",
            "/a?b=c&d=e?f/g",
            "/items?filter[status]=paid",
            "/a[b]|c",
            "/?a^b`c{d}|e",
        ] {
            let request = SessionRequest::try_from(request_with(":path", Some(path)))
                .unwrap_or_else(|error| panic!("{path:?}: {error}"));
            assert_eq!(request.path(), path);
        }

        for path in [
            "/\\evil.example",
            "/a\\b",
            "/?a\\b",
            "/a b",
            "/x#frag",
            "/?a#b",
            "/\u{202e}txt.exe",
            "/caf\u{e9}",
            "/\t",
            "/a\"b",
            "/a<b>",
            "/100%",
            "/a%zz",
            "/a%4",
        ] {
            assert!(
                matches!(
                    SessionRequest::try_from(request_with(":path", Some(path))),
                    Err(HeadersParseError::InvalidPath)
                ),
                "{path:?}"
            );
        }

        // Refused with the field section, before `:path` is looked at.
        for path in ["/\u{1b}[2Jx", "/\u{7f}"] {
            assert!(!is_valid_path(path), "{path:?}");
            assert_eq!(
                received_with(":path", Some(path)).err(),
                Some(ErrorCode::Message),
                "{path:?}"
            );
        }
    }

    #[test]
    fn host_must_match_authority() {
        let mut fields = fields_of("https://Localhost:4433/");
        fields.push(("host".to_string(), "LOCALHOST:4433".to_string()));
        let fields = fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect::<Vec<_>>();
        let request = SessionRequest::try_from(received(&fields)).unwrap();
        assert_eq!(request.get("host"), Some("LOCALHOST:4433"));

        for host in [
            "other.example",
            "localhost",
            "localhost:443",
            "localhost:4433, other.example",
        ] {
            assert!(
                matches!(
                    SessionRequest::try_from(request_with("host", Some(host))),
                    Err(HeadersParseError::HostMismatch)
                ),
                "{host:?}"
            );
        }
    }

    /// Whatever URL [`SessionRequest::new`] takes, the request it builds is one it accepts
    /// on receipt, with the same authority and path.
    #[test]
    fn request_from_url_is_accepted() {
        for (url, authority, path) in [
            (
                "https://[2001:db8::1]:4433/a/b?c=d",
                "[2001:db8::1]:4433",
                "/a/b?c=d",
            ),
            ("https://127.1/", "127.0.0.1", "/"),
            (
                "https://user:pass@example.com:8443",
                "example.com:8443",
                "/",
            ),
            (
                "https://b\u{fc}cher.example/stra\u{df}e?q=\u{fc} x#frag",
                "xn--bcher-kva.example",
                "/stra%C3%9Fe?q=%C3%BC%20x",
            ),
            ("https://h/caf%C3%A9?q=%20", "h", "/caf%C3%A9?q=%20"),
            ("https://h/100%?a%zz", "h", "/100%25?a%25zz"),
            ("https://h/?a\\b", "h", "/?a%5Cb"),
            ("https://h/a\\b", "h", "/a/b"),
            (
                "https://h/a[b]|c^d{e}`f\"g<h>i'j",
                "h",
                "/a[b]|c%5Ed%7Be%7D%60f%22g%3Ch%3Ei'j",
            ),
            (
                "https://h/?a[b]|c^d{e}`f\"g<h>i'j",
                "h",
                "/?a[b]|c^d{e}`f%22g%3Ch%3Ei%27j",
            ),
            ("https://h//evil.example/x", "h", "//evil.example/x"),
            ("https://h?", "h", "/?"),
        ] {
            let request = SessionRequest::new(url).unwrap();
            assert_eq!(request.authority(), authority, "{url}");
            assert_eq!(request.path(), path, "{url}");

            let received = SessionRequest::try_from(
                Headers::with_frame(&request.headers().generate_frame()).unwrap(),
            )
            .unwrap_or_else(|error| panic!("{url}: {error}"));
            assert_eq!(received.authority(), authority, "{url}");
            assert_eq!(received.path(), path, "{url}");
        }

        for url in ["https://a{b}/", "https://a\"b/", "https://a`b/"] {
            assert!(
                matches!(
                    SessionRequest::new(url),
                    Err(UrlParseError::InvalidDomainCharacter)
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn request_from_random_url_is_accepted() {
        const PIECES: &[&str] = &[
            "a",
            "Z",
            "0",
            "/",
            "//",
            "?",
            "#",
            "%",
            "%4",
            "%41",
            "%zz",
            "\\",
            " ",
            "\t",
            "\"",
            "<",
            ">",
            "[",
            "]",
            "^",
            "`",
            "{",
            "|",
            "}",
            "'",
            "@",
            ":",
            ";",
            "=",
            "&",
            ".",
            "..",
            "\u{e9}",
            "\u{202e}",
            "\u{1F600}",
            "\u{7f}",
            "\u{1}",
        ];
        const BASES: &[&str] = &[
            "https://localhost/",
            "https://example.com:4433/",
            "https://[::1]:4433/",
            "https://127.0.0.1?",
            "https://user:pass@b\u{fc}cher.example/",
        ];

        let mut rng = SmallRng::seed_from_u64(0x3986);
        let mut built = 0;

        for _ in 0..2_000 {
            let mut url = BASES[rng.random_range(0..BASES.len())].to_string();
            for _ in 0..rng.random_range(0..12) {
                url.push_str(PIECES[rng.random_range(0..PIECES.len())]);
            }

            let Ok(request) = SessionRequest::new(&url) else {
                continue;
            };
            built += 1;

            let received = Headers::with_frame(&request.headers().generate_frame())
                .map_err(|error| format!("{error:?}"))
                .and_then(|headers| {
                    SessionRequest::try_from(headers).map_err(|error| error.to_string())
                })
                .unwrap_or_else(|error| panic!("{url:?}: {error}"));
            assert_eq!(received.authority(), request.authority(), "{url:?}");
            assert_eq!(received.path(), request.path(), "{url:?}");
        }

        assert!(built > 1_500, "{built}");
    }

    #[test]
    fn parse_headers_error_status() {
        assert!(matches!(
            SessionRequest::try_from(request_with(":status", Some("200"))),
            Err(HeadersParseError::StatusInRequest),
        ));
    }

    #[test]
    fn parse_session_response_error_request_field() {
        for name in [":method", ":scheme", ":authority", ":path", ":protocol"] {
            assert!(
                matches!(
                    SessionResponse::try_from(received(&[(":status", "200"), (name, "value")])),
                    Err(HeadersParseError::PseudoHeaderInResponse)
                ),
                "{name}"
            );
        }
    }
}
