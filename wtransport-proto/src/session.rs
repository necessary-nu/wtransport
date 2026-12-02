use crate::headers::Headers;
use crate::headers::InvalidHeader;
use crate::headers::MAX_FIELD_SECTION_SIZE;
use crate::ids::InvalidStatusCode;
use crate::ids::StatusCode;
use url::Url;

/// Error when parsing URL.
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

    /// Path field is missing.
    #[error("':path' field is missing")]
    MissingPath,

    /// Path field is empty or does not start with '/'.
    #[error("':path' field does not start with '/'")]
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
}

/// A CONNECT WebTransport request.
#[derive(Debug)]
pub struct SessionRequest(Headers);

impl SessionRequest {
    /// Parses an URL to build a Session request.
    ///
    /// # Errors
    ///
    /// [`UrlParseError::RequestTooLarge`] if the request would be larger than
    /// [`MAX_FIELD_SECTION_SIZE`], or another [`UrlParseError`] if `url` is not a valid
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

        let path = format!(
            "{}{}",
            url.path(),
            url.query().map(|s| format!("?{s}")).unwrap_or_default()
        );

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
    pub fn authority(&self) -> &str {
        self.0
            .get(":authority")
            .expect("Session request must contain ':authority' field")
    }

    /// Returns the `:path` field of the request.
    pub fn path(&self) -> &str {
        self.0
            .get(":path")
            .expect("Session request must contain ':path' field")
    }

    /// Returns the `origin` field of the request if present.
    pub fn origin(&self) -> Option<&str> {
        self.0.get("origin")
    }

    /// Returns the `user-agent` field of the request if present.
    pub fn user_agent(&self) -> Option<&str> {
        self.0.get("user-agent")
    }

    /// Gets a field from the request (if present).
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
    /// with `:` (the pseudo-header fields are set from the URL), or another [`InvalidHeader`]
    /// if the key is not a token, the value contains NUL, CR or LF, or the request would be
    /// larger than [`MAX_FIELD_SECTION_SIZE`].
    pub fn insert<K, V>(&mut self, key: K, value: V) -> Result<(), InvalidHeader>
    where
        K: ToString,
        V: ToString,
    {
        self.0.insert(key, value)
    }

    /// Returns the whole headers associated with the request.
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

        if headers
            .get(":authority")
            .ok_or(HeadersParseError::MissingAuthority)?
            .is_empty()
        {
            return Err(HeadersParseError::EmptyAuthority);
        }

        if !headers
            .get(":path")
            .ok_or(HeadersParseError::MissingPath)?
            .starts_with('/')
        {
            return Err(HeadersParseError::InvalidPath);
        }

        if headers.get(":status").is_some() {
            return Err(HeadersParseError::StatusInRequest);
        }

        Ok(Self(headers))
    }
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
    /// or another [`InvalidHeader`] if the key is not a token, the value contains NUL, CR or
    /// LF, or the response would be larger than [`MAX_FIELD_SECTION_SIZE`].
    pub fn add<K, V>(&mut self, key: K, value: V) -> Result<(), InvalidHeader>
    where
        K: ToString,
        V: ToString,
    {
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

        Ok(Self {
            status_code,
            headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Frame;
    use crate::qpack::Encoder;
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

    /// A well-formed CONNECT request with `name` set to `value`, or left out if `None`.
    fn request_with(name: &str, value: Option<&str>) -> Headers {
        let mut fields = fields_of("https://localhost:4433/");
        fields.retain(|(field, _)| field != name);

        if let Some(value) = value {
            fields.push((name.to_string(), value.to_string()));
        }

        received(
            &fields
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
        )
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
