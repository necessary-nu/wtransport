use crate::bytes::BufferReader;
use crate::bytes::BytesReader;
use crate::bytes::BytesWriter;
use crate::bytes::EndOfBuffer;

/// Usage: `const_assert!(Var1: Ty, Var2: Ty, ... => expression)`
macro_rules! const_assert {
    ($($list:ident : $ty:ty),* => $expr:expr) => {{
        struct Assert<$(const $list: usize,)*>;
        impl<$(const $list: $ty,)*> Assert<$($list,)*> {
            const OK: u8 = 0 - !($expr) as u8;
        }
        Assert::<$($list,)*>::OK
    }};
    ($expr:expr) => {
        const OK: u8 = 0 - !($expr) as u8;
    };
}

/// Error during decoding operation.
///
/// Generated from [`Decoder::decode`].
#[derive(Debug, thiserror::Error)]
pub enum DecodingError {
    /// During decoding input data reached unexpected EOF.
    #[error("end of stream reached prematurely")]
    UnexpectedFin,

    /// Integer decoding produced an overflow.
    #[error("integer overflow")]
    IntegerOverflow,

    /// A Huffman-encoded string literal does not decode.
    #[error("invalid string decoding")]
    InvalidString,

    /// Encoded data requires dynamic table. It is not supported.
    ///
    /// A field section prefix with a non-zero Required Insert Count or Base is refused this
    /// way too, as is a field line that refers to the dynamic table.
    #[error("dynamic table is not supported")]
    DynamicNotSupported,

    /// Index is out-of-bound in the static table.
    #[error("index not found in the static table")]
    IndexNotfound,

    /// The field lines decoded so far are larger than the size the caller allows.
    ///
    /// Unlike the other errors, this one says nothing about the encoding.
    #[error("field section too large")]
    SectionTooLarge,
}

/// A decoded field line: the octets of its name and of its value.
pub type FieldLine = (Vec<u8>, Vec<u8>);

/// The size of a field line as RFC 9114 §4.2.2 counts it: the length of its name and of its
/// value, plus 32.
pub(crate) fn field_line_size(name_len: usize, value_len: usize) -> usize {
    name_len.saturating_add(value_len).saturating_add(32)
}

enum FieldLineType {
    Indexed,
    IndexedPost,
    LiteralRefName,
    LiteralPostRefName,
    LiteralLitName,
}

/// QPACK decoder.
///
/// It only supports stateless decoding, so any data requiring
/// dynamic table will end up in a [`DecodingError::DynamicNotSupported`]
/// error.
pub struct Decoder;

impl Decoder {
    /// Decodes an encoded field section.
    ///
    /// Result is the field lines, as `(name, value)` pairs of the octets sent, in the order
    /// they were encoded. Repeated names are kept, and names and values are not validated:
    /// QPACK carries octets, which need not be UTF-8.
    ///
    /// Decoding stops with [`DecodingError::SectionTooLarge`] as soon as the field lines
    /// decoded so far are larger than `max_size`, counted as RFC 9114 §4.2.2 does: for each
    /// field line, the length of its name and of its value, plus 32. The size of `data` does
    /// not bound the result by itself, as a one-byte reference to the static table decodes to
    /// a name and value of up to 76 bytes.
    pub fn decode<D>(data: D, max_size: usize) -> Result<Vec<FieldLine>, DecodingError>
    where
        D: AsRef<[u8]>,
    {
        let mut buffer_reader = BufferReader::new(data.as_ref());

        // With no dynamic table, its capacity is zero: a non-zero Required Insert Count is an
        // error (RFC 9204 §4.5.1.1), and a Base other than zero refers to entries that cannot
        // exist (a negative one is an error by §4.5.1.2).
        let (_, required_insert_count) = Self::decode_integer::<8, _>(&mut buffer_reader)?;
        let (sign, delta_base) = Self::decode_integer::<7, _>(&mut buffer_reader)?;
        if required_insert_count != 0 || sign != 0 || delta_base != 0 {
            return Err(DecodingError::DynamicNotSupported);
        }

        let mut headers = Vec::new();
        let mut size = 0_usize;
        let mut account = |name: &[u8], value: &[u8]| {
            size = size.saturating_add(field_line_size(name.len(), value.len()));
            if size > max_size {
                Err(DecodingError::SectionTooLarge)
            } else {
                Ok(())
            }
        };

        while buffer_reader.capacity() > 0 {
            let field = buffer_reader.buffer_remaining()[0];

            match Self::decode_field_line_type(field) {
                FieldLineType::Indexed => {
                    let is_dynamic = field & 0b0100_0000 == 0;
                    if is_dynamic {
                        return Err(DecodingError::DynamicNotSupported);
                    }

                    let index = Self::decode_integer::<6, _>(&mut buffer_reader)?.1;
                    let (key, value) =
                        StaticTable::lookup_field(index).ok_or(DecodingError::IndexNotfound)?;
                    account(key.as_bytes(), value.as_bytes())?;
                    headers.push((key.as_bytes().to_vec(), value.as_bytes().to_vec()));
                }
                FieldLineType::IndexedPost => {
                    return Err(DecodingError::DynamicNotSupported);
                }
                FieldLineType::LiteralRefName => {
                    let is_dynamic = field & 0b0001_0000 == 0;
                    if is_dynamic {
                        return Err(DecodingError::DynamicNotSupported);
                    }

                    let index = Self::decode_integer::<4, _>(&mut buffer_reader)?.1;
                    let key = StaticTable::lookup_field(index)
                        .ok_or(DecodingError::IndexNotfound)?
                        .0;
                    let value = Self::decode_string::<7, _>(&mut buffer_reader)?;

                    account(key.as_bytes(), &value)?;
                    headers.push((key.as_bytes().to_vec(), value));
                }
                FieldLineType::LiteralPostRefName => {
                    return Err(DecodingError::DynamicNotSupported);
                }
                FieldLineType::LiteralLitName => {
                    let key = Self::decode_string::<3, _>(&mut buffer_reader)?;
                    let value = Self::decode_string::<7, _>(&mut buffer_reader)?;

                    account(&key, &value)?;
                    headers.push((key, value));
                }
            }
        }

        Ok(headers)
    }

    fn decode_field_line_type(byte: u8) -> FieldLineType {
        const MASK_INDEXED: u8 = 0b0000_0001;
        const MASK_INDEXED_POST: u8 = 0b0000_0001;
        const MASK_LITERAL_REF_NAME: u8 = 0b0000_0001;
        const MASK_LITERAL_POST_REF_NAME: u8 = 0b0000_0000;
        const MASK_LITERAL_LIT_NAME: u8 = 0b0000_0001;

        if byte >> 7 == MASK_INDEXED {
            FieldLineType::Indexed
        } else if byte >> 4 == MASK_INDEXED_POST {
            FieldLineType::IndexedPost
        } else if byte >> 6 == MASK_LITERAL_REF_NAME {
            FieldLineType::LiteralRefName
        } else if byte >> 4 == MASK_LITERAL_POST_REF_NAME {
            FieldLineType::LiteralPostRefName
        } else if byte >> 5 == MASK_LITERAL_LIT_NAME {
            FieldLineType::LiteralLitName
        } else {
            unreachable!()
        }
    }

    fn decode_integer<'a, const N: usize, R>(
        bytes_reader: &mut R,
    ) -> Result<(u8, usize), DecodingError>
    where
        R: BytesReader<'a>,
    {
        const_assert!(N: usize => N <= 8 && N >= 1);

        let byte = bytes_reader
            .get_bytes(1)
            .ok_or(DecodingError::UnexpectedFin)?[0] as usize;

        let mask = (0x01 << N) - 1;
        let flags = (byte >> N) as u8;
        let mut value = byte & mask;

        if value != mask {
            return Ok((flags, value));
        }

        let mut shift = 0;
        loop {
            // Any further continuation byte lands at or beyond the width of `usize`, so
            // the encoding is too long to be valid (RFC 7541 §5.1).
            if shift >= usize::BITS {
                return Err(DecodingError::IntegerOverflow);
            }

            let byte = bytes_reader
                .get_bytes(1)
                .ok_or(DecodingError::UnexpectedFin)?[0] as usize;

            let chunk = byte & 0x7F;
            let shifted = chunk << shift;
            if shifted >> shift != chunk {
                return Err(DecodingError::IntegerOverflow);
            }

            value = value
                .checked_add(shifted)
                .ok_or(DecodingError::IntegerOverflow)?;

            if byte & 0x80 == 0 {
                break;
            }

            shift += 7;
        }

        Ok((flags, value))
    }

    fn decode_string<'a, const N: usize, R>(bytes_reader: &mut R) -> Result<Vec<u8>, DecodingError>
    where
        R: BytesReader<'a>,
    {
        let (flags, string_len) = Self::decode_integer::<N, R>(bytes_reader)?;

        let is_huffman = flags & 0x1 == 0x1;

        let string_data = bytes_reader
            .get_bytes(string_len)
            .ok_or(DecodingError::UnexpectedFin)?;

        if is_huffman {
            let mut string_dec = Vec::with_capacity(string_len);

            httlib_huffman::decode(
                string_data,
                &mut string_dec,
                httlib_huffman::DecoderSpeed::OneBit,
            )
            .map_err(|_| DecodingError::InvalidString)?;

            Ok(string_dec)
        } else {
            Ok(string_data.to_vec())
        }
    }
}

/// QPACK encoder.
///
/// It only supports stateless encoding, so all encoding
/// will be performed by means of the static table.
pub struct Encoder;

impl Encoder {
    /// Encodes headers into data to be transmitted, one field line per pair, in the order
    /// given and as given: nothing is validated or lower-cased. Use
    /// [`Headers::generate_frame`](crate::headers::Headers::generate_frame) to send a field
    /// section that a peer validating it accepts.
    pub fn encode<H, K, V>(headers: H) -> Box<[u8]>
    where
        H: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut buffer = Vec::new();

        Self::encode_integer::<8, _>(0, 0, &mut buffer).expect("vec does not eof");
        Self::encode_integer::<7, _>(0, 0, &mut buffer).expect("vec does not eof");

        for (key, value) in headers.into_iter() {
            match StaticTable::lookup_index(key.as_ref(), value.as_ref()) {
                Some(LookupIndexFound::KeyValue(index)) => {
                    Self::encode_integer::<6, _>(0b11, index, &mut buffer)
                        .expect("vec does not eof");
                }
                Some(LookupIndexFound::KeyOnly(index)) => {
                    Self::encode_integer::<4, _>(0b0101, index, &mut buffer)
                        .expect("vec does not eof");
                    Self::encode_string::<7, _, _>(0, value, &mut buffer)
                        .expect("vec does not eof");
                }
                None => {
                    Self::encode_string::<3, _, _>(0b10, key, &mut buffer)
                        .expect("vec does not eof");
                    Self::encode_string::<7, _, _>(0, value, &mut buffer)
                        .expect("vec does not eof");
                }
            }
        }

        buffer.into_boxed_slice()
    }

    fn encode_integer<const N: usize, W>(
        flags: u8,
        value: usize,
        bytes_writer: &mut W,
    ) -> Result<(), EndOfBuffer>
    where
        W: BytesWriter,
    {
        const_assert!(N: usize => N <= 8 && N >= 1);

        let mask = (0x01 << N) - 1;
        let flags = ((flags as usize) << N) as u8;

        if value < mask {
            bytes_writer.put_bytes(&[flags | value as u8])?;
            return Ok(());
        }

        bytes_writer.put_bytes(&[flags | mask as u8])?;

        let mut rem = value - mask;
        while rem >= 0x80 {
            let byte = rem as u8 | 0x80;
            bytes_writer.put_bytes(&[byte])?;
            rem >>= 7;
        }

        bytes_writer.put_bytes(&[rem as u8])?;

        Ok(())
    }

    fn encode_string<const N: usize, S, W>(
        flags: u8,
        value: S,
        bytes_writer: &mut W,
    ) -> Result<(), EndOfBuffer>
    where
        S: AsRef<str>,
        W: BytesWriter,
    {
        let value = value.as_ref().as_bytes();

        let mut huffman_buffer = Vec::new();

        let (is_huffman, string_data) = match httlib_huffman::encode(value, &mut huffman_buffer) {
            Ok(()) => {
                if huffman_buffer.len() < value.len() {
                    (true, huffman_buffer.as_slice())
                } else {
                    (false, value)
                }
            }
            Err(_) => (false, value),
        };

        let flags = (flags << 1) | (is_huffman as u8);

        Self::encode_integer::<N, _>(flags, string_data.len(), bytes_writer)?;
        bytes_writer.put_bytes(string_data)
    }
}

enum LookupIndexFound {
    KeyValue(usize),
    KeyOnly(usize),
}

struct StaticTable;

impl StaticTable {
    const STATIC_TABLE: &'static [(&'static str, &'static str); 99] = &[
        (":authority", ""),
        (":path", "/"),
        ("age", "0"),
        ("content-disposition", ""),
        ("content-length", "0"),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("referer", ""),
        ("set-cookie", ""),
        (":method", "CONNECT"),
        (":method", "DELETE"),
        (":method", "GET"),
        (":method", "HEAD"),
        (":method", "OPTIONS"),
        (":method", "POST"),
        (":method", "PUT"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "103"),
        (":status", "200"),
        (":status", "304"),
        (":status", "404"),
        (":status", "503"),
        ("accept", "*/*"),
        ("accept", "application/dns-message"),
        ("accept-encoding", "gzip, deflate, br"),
        ("accept-ranges", "bytes"),
        ("access-control-allow-headers", "cache-control"),
        ("access-control-allow-headers", "content-type"),
        ("access-control-allow-origin", "*"),
        ("cache-control", "max-age=0"),
        ("cache-control", "max-age=2592000"),
        ("cache-control", "max-age=604800"),
        ("cache-control", "no-cache"),
        ("cache-control", "no-store"),
        ("cache-control", "public, max-age=31536000"),
        ("content-encoding", "br"),
        ("content-encoding", "gzip"),
        ("content-type", "application/dns-message"),
        ("content-type", "application/javascript"),
        ("content-type", "application/json"),
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-type", "image/gif"),
        ("content-type", "image/jpeg"),
        ("content-type", "image/png"),
        ("content-type", "text/css"),
        ("content-type", "text/html; charset=utf-8"),
        ("content-type", "text/plain"),
        ("content-type", "text/plain;charset=utf-8"),
        ("range", "bytes=0-"),
        ("strict-transport-security", "max-age=31536000"),
        (
            "strict-transport-security",
            "max-age=31536000; includesubdomains",
        ),
        (
            "strict-transport-security",
            "max-age=31536000; includesubdomains; preload",
        ),
        ("vary", "accept-encoding"),
        ("vary", "origin"),
        ("x-content-type-options", "nosniff"),
        ("x-xss-protection", "1; mode=block"),
        (":status", "100"),
        (":status", "204"),
        (":status", "206"),
        (":status", "302"),
        (":status", "400"),
        (":status", "403"),
        (":status", "421"),
        (":status", "425"),
        (":status", "500"),
        ("accept-language", ""),
        ("access-control-allow-credentials", "FALSE"),
        ("access-control-allow-credentials", "TRUE"),
        ("access-control-allow-headers", "*"),
        ("access-control-allow-methods", "get"),
        ("access-control-allow-methods", "get, post, options"),
        ("access-control-allow-methods", "options"),
        ("access-control-expose-headers", "content-length"),
        ("access-control-request-headers", "content-type"),
        ("access-control-request-method", "get"),
        ("access-control-request-method", "post"),
        ("alt-svc", "clear"),
        ("authorization", ""),
        (
            "content-security-policy",
            "script-src 'none'; object-src 'none'; base-uri 'none'",
        ),
        ("early-data", "1"),
        ("expect-ct", ""),
        ("forwarded", ""),
        ("if-range", ""),
        ("origin", ""),
        ("purpose", "prefetch"),
        ("server", ""),
        ("timing-allow-origin", "*"),
        ("upgrade-insecure-requests", "1"),
        ("user-agent", ""),
        ("x-forwarded-for", ""),
        ("x-frame-options", "deny"),
        ("x-frame-options", "sameorigin"),
    ];

    fn lookup_field(index: usize) -> Option<(&'static str, &'static str)> {
        Self::STATIC_TABLE.get(index).cloned()
    }

    fn lookup_index<K, V>(key: K, value: V) -> Option<LookupIndexFound>
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        Self::STATIC_TABLE
            .iter()
            .enumerate()
            .find(|(_index, entry)| key.as_ref() == entry.0)
            .map(|(index, entry)| {
                if value.as_ref() == entry.1 {
                    LookupIndexFound::KeyValue(index)
                } else {
                    LookupIndexFound::KeyOnly(index)
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::random;
    use rand::rng;
    use rand::rngs::SmallRng;
    use rand::Rng;
    use rand::SeedableRng;

    #[test]
    fn decode_field_line_type() {
        for i in 0..=u8::MAX {
            Decoder::decode_field_line_type(i);
        }
    }

    #[test]
    fn encode_decode() {
        let headers = [
            ("key1", "value1"),
            (":status", "200"),
            ("key2", "value2"),
            (":status", "not_found"),
            ("key1", "value1bis"),
        ];

        let enc_data = Encoder::encode(headers);
        let headers_dec = Decoder::decode(enc_data, usize::MAX).unwrap();
        let headers_dec = headers_dec
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect::<Vec<_>>();
        let headers = headers.map(|(k, v)| (k.as_bytes(), v.as_bytes()));

        assert_eq!(headers.as_slice(), headers_dec);
    }

    /// Octets that are not UTF-8 are carried as they are, in names and values.
    #[test]
    fn decode_octets() {
        let mut data = vec![0x00, 0x00];
        // Literal name, no Huffman.
        data.extend([0x23, b'x', 0xFF, b'a', 0x02, 0xE9, 0x80]);
        // Static name `user-agent`, no Huffman.
        data.extend([0x50 | 0x0F, 95 - 0x0F, 0x01, 0xC0]);

        assert_eq!(
            Decoder::decode(data, usize::MAX).unwrap(),
            [
                (b"x\xFFa".to_vec(), b"\xE9\x80".to_vec()),
                (b"user-agent".to_vec(), b"\xC0".to_vec()),
            ]
        );
    }

    #[test]
    fn integer() {
        const PREFIX_LEN: usize = 5;

        let mut buffer = Vec::new();

        for _ in 0..1_000_000 {
            buffer.clear();

            let flags = random::<u8>() & ((0x1 << (8 - PREFIX_LEN)) - 1);
            let value = random::<u64>() as usize;

            Encoder::encode_integer::<PREFIX_LEN, _>(flags, value, &mut buffer).unwrap();

            let (flags_dec, value_dec) =
                Decoder::decode_integer::<PREFIX_LEN, _>(&mut buffer.as_slice()).unwrap();

            assert_eq!(flags, flags_dec);
            assert_eq!(value, value_dec);
        }
    }

    #[test]
    fn integer_max() {
        let mut buffer = Vec::new();
        Encoder::encode_integer::<1, _>(0, usize::MAX, &mut buffer).unwrap();
        let (_, value) = Decoder::decode_integer::<1, _>(&mut buffer.as_slice()).unwrap();
        assert_eq!(value, usize::MAX);
    }

    #[test]
    fn integer_overflow() {
        let mut buffer = Vec::new();

        for len in 0.. {
            buffer.clear();
            buffer.resize(len, 0xFF);

            if let Err(DecodingError::IntegerOverflow) =
                Decoder::decode_integer::<1, _>(&mut buffer.as_slice())
            {
                break;
            }
        }
    }

    /// A field section prefix of zero, then an indexed static field line whose saturated
    /// index prefix is followed by `continuations` bytes of `0x80` and then `last`.
    fn indexed_field_line(continuations: usize, last: u8) -> Vec<u8> {
        let mut data = vec![0x00, 0x00, 0xFF];
        data.extend(std::iter::repeat_n(0x80, continuations));
        data.push(last);
        data
    }

    #[test]
    fn integer_too_long() {
        for last in [0x00, 0x01] {
            let mut data = vec![0xFF];
            data.extend([0x80; 10]);
            data.push(last);

            assert!(matches!(
                Decoder::decode_integer::<8, _>(&mut data.as_slice()),
                Err(DecodingError::IntegerOverflow)
            ));
            assert!(matches!(
                Decoder::decode(indexed_field_line(10, last), usize::MAX),
                Err(DecodingError::IntegerOverflow)
            ));
        }
    }

    #[test]
    fn integer_shift_out_of_range() {
        // The last byte is shifted by 63, which keeps only the lowest bit of its 7.
        let mut data = vec![0xFF];
        data.extend([0x80; 9]);
        data.push(0x02);

        assert!(matches!(
            Decoder::decode_integer::<8, _>(&mut data.as_slice()),
            Err(DecodingError::IntegerOverflow)
        ));
        assert!(matches!(
            Decoder::decode(indexed_field_line(9, 0x02), usize::MAX),
            Err(DecodingError::IntegerOverflow)
        ));
    }

    #[test]
    fn section_prefix_without_dynamic_table() {
        // `:method: GET`, by static index 17.
        const FIELD_LINE: u8 = 0xC0 | 17;

        for prefix in [
            // Required Insert Count 5.
            [0x05, 0x00],
            [0x01, 0x00],
            // Base 1, and Base -1 (sign bit set, Delta Base 0).
            [0x00, 0x01],
            [0x00, 0x80],
            [0x00, 0x7E],
        ] {
            assert!(
                matches!(
                    Decoder::decode([prefix[0], prefix[1], FIELD_LINE], usize::MAX),
                    Err(DecodingError::DynamicNotSupported)
                ),
                "{prefix:02x?}"
            );
        }

        assert_eq!(
            Decoder::decode([0x00, 0x00, FIELD_LINE], usize::MAX).unwrap(),
            [(b":method".to_vec(), b"GET".to_vec())]
        );
    }

    #[test]
    fn decode_stops_past_max_size() {
        // `strict-transport-security: max-age=31536000; includesubdomains; preload`, by
        // static index 58: 69 bytes of name and value from one byte.
        const FIELD_LINE: u8 = 0xC0 | 58;
        const FIELD_LINE_SIZE: usize = 25 + 44 + 32;

        let mut data = vec![0x00, 0x00];
        data.extend([FIELD_LINE; 3]);

        assert_eq!(
            Decoder::decode(&data, 3 * FIELD_LINE_SIZE).unwrap().len(),
            3
        );
        for max_size in [0, FIELD_LINE_SIZE, 3 * FIELD_LINE_SIZE - 1] {
            assert!(
                matches!(
                    Decoder::decode(&data, max_size),
                    Err(DecodingError::SectionTooLarge)
                ),
                "{max_size}"
            );
        }

        // A literal name and value count as decoded, not as encoded.
        let data = Encoder::encode([("x-a", "a".repeat(100))]);
        assert!(data.len() < 100);
        assert_eq!(Decoder::decode(&data, 3 + 100 + 32).unwrap().len(), 1);
        assert!(matches!(
            Decoder::decode(&data, 3 + 100 + 31),
            Err(DecodingError::SectionTooLarge)
        ));
    }

    #[test]
    fn decode_does_not_panic() {
        // Saturated prefixes for each field line representation, and continuation bytes.
        const BIASED: [u8; 10] = [0xFF, 0xFE, 0x81, 0x80, 0x7F, 0x5F, 0x3F, 0x2F, 0x27, 0x00];

        // Much cheaper than the thread RNG in an unoptimised test build.
        let mut rng = SmallRng::from_os_rng();
        let mut data = Vec::new();

        for i in 0..300_000 {
            data.clear();

            if i % 4 == 3 {
                field_section(&mut rng, &mut data);
            } else {
                let len = rng.random_range(0..48);
                data.extend((0..len).map(|_| {
                    if rng.random() {
                        BIASED[rng.random_range(0..BIASED.len())]
                    } else {
                        rng.random()
                    }
                }));

                // A zero Required Insert Count and Base reach the field lines.
                if i % 2 == 0 && len >= 2 {
                    data[0] = 0x00;
                    data[1] = 0x00;
                }
            }

            let max_size = if rng.random() {
                rng.random_range(0..256)
            } else {
                usize::MAX
            };

            let result = std::panic::catch_unwind(|| Decoder::decode(&data, max_size));
            let Ok(result) = result else {
                panic!("decoding {data:02x?} panicked");
            };

            if let Ok(field_lines) = result {
                let size = field_lines
                    .iter()
                    .map(|(name, value)| field_line_size(name.len(), value.len()))
                    .sum::<usize>();
                assert!(size <= max_size, "{data:02x?} decoded to {size} bytes");
            }

            let result = std::panic::catch_unwind(|| received_section_holds(&data));
            assert!(result.is_ok(), "receiving {data:02x?} panicked");
        }
    }

    /// Appends to `data` a field section of field lines drawn from names and values that a
    /// request or response is checked for, in each static representation. Only an index past
    /// the static table keeps it from decoding.
    fn field_section(rng: &mut SmallRng, data: &mut Vec<u8>) {
        const NAMES: &[&[u8]] = &[
            b":method",
            b":scheme",
            b":protocol",
            b":authority",
            b":path",
            b":status",
            b":bogus",
            b":Path",
            b"host",
            b"Host",
            b"x-a",
            b"X-A",
            b"cookie",
            b"",
            b"x a",
            b"x\xFFa",
        ];
        const VALUES: &[&[u8]] = &[
            b"",
            b"CONNECT",
            b"GET",
            b"https",
            b"webtransport",
            b"/",
            b"//x",
            b"/\\x",
            b"/a b",
            b"/?q=[1]",
            b"/%zz",
            b"example.com",
            b"EXAMPLE.com:443",
            b"a@b",
            b"a\\@b",
            b"[::1]:443",
            b"h:99999",
            b"200",
            b"204",
            b"abc",
            b"a\r\nb",
            b"\0",
            b"\xE9",
            b"caf\xC3\xA9",
        ];

        const REQUEST: [(&[u8], &[u8]); 5] = [
            (b":method", b"CONNECT"),
            (b":scheme", b"https"),
            (b":protocol", b"webtransport"),
            (b":authority", b"example.com"),
            (b":path", b"/"),
        ];

        fn literal(name: &[u8], value: &[u8], data: &mut Vec<u8>) {
            Encoder::encode_integer::<3, _>(0b10 << 1, name.len(), data).unwrap();
            data.extend_from_slice(name);
            Encoder::encode_integer::<7, _>(0, value.len(), data).unwrap();
            data.extend_from_slice(value);
        }

        data.extend([0x00, 0x00]);

        // Half the time, a request whose pseudo-header fields are right but for at most one
        // value, so that the checks of `SessionRequest` are reached.
        if rng.random() {
            let replaced = rng.random_range(0..REQUEST.len() + 1);
            for (index, (name, value)) in REQUEST.into_iter().enumerate() {
                if index == replaced {
                    literal(name, VALUES[rng.random_range(0..VALUES.len())], data);
                } else {
                    literal(name, value, data);
                }
            }
        }

        for _ in 0..rng.random_range(0..10) {
            let value = VALUES[rng.random_range(0..VALUES.len())];

            match rng.random_range(0..3) {
                0 => {
                    let index = rng.random_range(0..StaticTable::STATIC_TABLE.len() + 2);
                    Encoder::encode_integer::<6, _>(0b11, index, data).unwrap();
                }
                1 => {
                    let index = rng.random_range(0..StaticTable::STATIC_TABLE.len());
                    Encoder::encode_integer::<4, _>(0b0101, index, data).unwrap();
                    Encoder::encode_integer::<7, _>(0, value.len(), data).unwrap();
                    data.extend_from_slice(value);
                }
                _ => literal(NAMES[rng.random_range(0..NAMES.len())], value, data),
            }
        }
    }

    /// Receives `data` as a field section and, if it is accepted, checks what this crate
    /// promises of it: its size is bounded, it generates a frame that is accepted back as
    /// the same headers, and a request or response built from it has no panic path.
    fn received_section_holds(data: &[u8]) {
        use crate::frame::Frame;
        use crate::headers::Headers;
        use crate::headers::ReceiveOptions;
        use crate::headers::MAX_FIELD_SECTION_SIZE;
        use crate::session::SessionRequest;
        use crate::session::SessionResponse;
        use std::borrow::Cow;

        let frame = Frame::new_headers(Cow::Borrowed(data));

        for lower_case_names in [false, true] {
            let options = ReceiveOptions::default().lower_case_names(lower_case_names);
            let Ok(headers) = Headers::with_frame_and_options(&frame, options) else {
                continue;
            };

            assert!(headers.field_section_size() <= MAX_FIELD_SECTION_SIZE);
            assert_eq!(
                Headers::with_frame(&headers.generate_frame()).as_ref(),
                Ok(&headers)
            );

            if let Ok(request) = SessionRequest::try_from(headers.clone()) {
                let _ = (request.authority(), request.path());
                assert!(SessionRequest::try_from(
                    Headers::with_frame(&request.headers().generate_frame()).unwrap()
                )
                .is_ok());
            }

            if let Ok(response) = SessionResponse::try_from(headers) {
                let _ = response.code();
            }
        }
    }

    #[test]
    fn integer_eof() {
        assert!(matches!(
            Decoder::decode_integer::<1, _>(&mut [0b0000_0001].as_slice()),
            Err(DecodingError::UnexpectedFin)
        ));

        assert!(matches!(
            Decoder::decode_integer::<1, _>(&mut [0b0000_0001, 0b1000_0000].as_slice()),
            Err(DecodingError::UnexpectedFin)
        ));
    }

    #[test]
    fn string() {
        const PREFIX_LEN: usize = 5;

        let mut buffer = Vec::new();

        for _ in 0..10_000 {
            buffer.clear();

            let flags = random::<u8>() & ((0x1 << (8 - PREFIX_LEN)) - 1);

            let string_len = rng().random_range(0..1024);
            let value = rng()
                .sample_iter(rand::distr::Alphanumeric)
                .take(string_len)
                .map(char::from)
                .collect::<String>();

            Encoder::encode_string::<PREFIX_LEN, _, _>(flags, &value, &mut buffer).unwrap();

            let value_dec =
                Decoder::decode_string::<PREFIX_LEN, _>(&mut buffer.as_slice()).unwrap();

            assert_eq!(value.as_bytes(), value_dec);
        }
    }
}
