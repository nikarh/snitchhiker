//! The name a connection's first data says it is for: the server name (SNI) of a TLS ClientHello, or the `Host` of an
//! HTTP request. For programs whose names no DNS answer shows: those resolving over HTTPS or TLS themselves (browsers'
//! DNS over HTTPS), or with resolvers of their own.
//!
//! The data may stop short of the name (a ClientHello in two TCP segments, or QUIC packets): [`Found::More`] says so,
//! and the caller waits for the rest. With Encrypted Client Hello the name read is the outer one, the provider's
//! (`cloudflare-ech.com`): the real one isn't readable by anyone on the way.
//!
//! Nothing here allocates: names are borrowed from the data.

/// What the start of a connection's data says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<'a> {
    /// The name, as the program wrote it (checked to be a host name).
    Name(&'a str),
    /// The data is too short to tell: wait for more.
    More,
    /// It names nothing (another protocol, no SNI, malformed).
    Nothing,
}

/// The most a stream is read before giving up waiting for a name.
pub const LIMIT: usize = 4096;

const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME: u16 = 0;

/// The start of a TCP stream: TLS records holding a ClientHello, or an HTTP request.
#[must_use]
pub fn stream(data: &[u8]) -> Found<'_> {
    match data.first() {
        None => Found::More,
        Some(&HANDSHAKE) => records(data),
        Some(byte) if byte.is_ascii_uppercase() => http_host(data),
        Some(_) => Found::Nothing,
    }
}

/// TLS records: the ClientHello's name when it is in the first record (as it always is but for a ClientHello larger
/// than a record, 16 KiB).
fn records(data: &[u8]) -> Found<'_> {
    if data.len() < 5 {
        return Found::More;
    }
    if data.get(1) != Some(&3) {
        return Found::Nothing;
    }
    let Some(length) = data
        .get(3..5)
        .and_then(|b| b.try_into().ok())
        .map(|b| usize::from(u16::from_be_bytes(b)))
    else {
        return Found::More;
    };
    let available = data.get(5..).unwrap_or_default();
    let record = available.get(..length).unwrap_or(available);
    match handshake(record) {
        // The record was cut short: the rest is in the next segment.
        Found::More if record.len() < length => Found::More,
        Found::More => Found::Nothing,
        found => found,
    }
}

/// A handshake message from its start (a QUIC CRYPTO stream, a TLS record's content): the ClientHello's server name.
#[must_use]
pub fn handshake(data: &[u8]) -> Found<'_> {
    let mut reader = Reader(data);
    let Some(kind) = reader.u8() else {
        return Found::More;
    };
    if kind != CLIENT_HELLO {
        return Found::Nothing;
    }
    match client_hello(&mut reader) {
        Some(found) => found,
        // Ran out of data before the name: more is needed, unless the message itself says it ended.
        None => Found::More,
    }
}

/// The ClientHello after its type: `None` when the data stops before the answer.
fn client_hello<'a>(reader: &mut Reader<'a>) -> Option<Found<'a>> {
    let _length = reader.u24()?;
    let _version = reader.take(2)?;
    let _random = reader.take(32)?;
    let session = usize::from(reader.u8()?);
    reader.take(session)?;
    let suites = usize::from(reader.u16()?);
    reader.take(suites)?;
    let compression = usize::from(reader.u8()?);
    reader.take(compression)?;
    let extensions = usize::from(reader.u16()?);
    let mut left = extensions;
    while left >= 4 {
        let kind = reader.u16()?;
        let length = usize::from(reader.u16()?);
        left = left.saturating_sub(4 + length);
        if kind != SERVER_NAME {
            reader.take(length)?;
            continue;
        }
        let mut names = Reader(reader.take(length)?);
        let Some(_list) = names.u16() else {
            return Some(Found::Nothing);
        };
        // The first entry of type host_name.
        while let Some(kind) = names.u8() {
            let Some(name) = names.u16().and_then(|n| names.take(usize::from(n))) else {
                return Some(Found::Nothing);
            };
            if kind == 0 {
                return Some(host(name).map_or(Found::Nothing, Found::Name));
            }
        }
        return Some(Found::Nothing);
    }
    Some(Found::Nothing)
}

/// An HTTP request's `Host`, without its port.
fn http_host(data: &[u8]) -> Found<'_> {
    // A request line: a method of capitals, a space.
    let method = data.iter().take_while(|b| b.is_ascii_uppercase()).count();
    match data.get(method) {
        None if method < 16 => return Found::More,
        Some(b' ') if method > 0 => {}
        _ => return Found::Nothing,
    }
    let end = find(data, b"\r\n\r\n");
    let head = end.map_or(data, |end| data.get(..end).unwrap_or(data));
    let mut lines = head.split(|&b| b == b'\n').skip(1);
    let found = lines.find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':')?;
        let (name, value) = line.split_at(colon);
        name.eq_ignore_ascii_case(b"host")
            .then(|| value.get(1..).unwrap_or_default())
    });
    match found {
        Some(value) => {
            let value = value.trim_ascii();
            // `example.com:8080`, `[2001:db8::1]:80`: no port.
            let value = match value.iter().rposition(|&b| b == b':') {
                Some(colon) if !value.ends_with(b"]") && value.first() != Some(&b'[') => {
                    value.get(..colon).unwrap_or(value)
                }
                _ => value,
            };
            host(value).map_or(Found::Nothing, Found::Name)
        }
        None if end.is_none() && data.len() < LIMIT => Found::More,
        None => Found::Nothing,
    }
}

/// A host name: letters, digits, hyphens, underscores and dots, at most 253 bytes; not an address written out.
fn host(name: &[u8]) -> Option<&str> {
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.is_empty()
        || name.len() > 253
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return None;
    }
    let name = std::str::from_utf8(name).ok()?;
    name.parse::<std::net::IpAddr>().is_err().then_some(name)
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|w| w == needle)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u24(&mut self) -> Option<u32> {
        let [a, b, c]: [u8; 3] = self.take(3)?.try_into().ok()?;
        Some(u32::from_be_bytes([0, a, b, c]))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A ClientHello handshake message with these extensions (type, data), in order.
    pub(crate) fn client_hello(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(32);
        body.extend([1; 32]);
        body.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
        body.extend([1, 0]);
        let mut list = Vec::new();
        for (kind, data) in extensions {
            list.extend(kind.to_be_bytes());
            list.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
            list.extend(data);
        }
        body.extend(u16::try_from(list.len()).unwrap().to_be_bytes());
        body.extend(list);
        let mut message = vec![CLIENT_HELLO];
        message.extend(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        message.extend(body);
        message
    }

    /// The `server_name` extension for `name`.
    pub(crate) fn server_name(name: &str) -> (u16, Vec<u8>) {
        let mut data = (u16::try_from(name.len()).unwrap() + 3)
            .to_be_bytes()
            .to_vec();
        data.push(0);
        data.extend(u16::try_from(name.len()).unwrap().to_be_bytes());
        data.extend(name.as_bytes());
        (SERVER_NAME, data)
    }

    fn record(message: &[u8]) -> Vec<u8> {
        let mut record = vec![HANDSHAKE, 3, 1];
        record.extend(u16::try_from(message.len()).unwrap().to_be_bytes());
        record.extend(message);
        record
    }

    #[test]
    fn the_server_name_of_a_client_hello() {
        let hello = client_hello(&[(10, vec![0, 2, 0, 29]), server_name("api.example.com")]);
        assert_eq!(stream(&record(&hello)), Found::Name("api.example.com"));
        assert_eq!(handshake(&hello), Found::Name("api.example.com"));
    }

    #[test]
    fn a_client_hello_cut_short_asks_for_more() {
        // A large key share before the name (post-quantum, about 1.2 KB): the name is in the second segment.
        let hello = client_hello(&[(51, vec![9; 1250]), server_name("late.example.com")]);
        let whole = record(&hello);
        for cut in [3, 40, 1000, whole.len() - 3] {
            assert_eq!(stream(&whole[..cut]), Found::More, "cut at {cut}");
        }
        assert_eq!(stream(&whole), Found::Name("late.example.com"));
    }

    #[test]
    fn what_names_nothing() {
        let hello = client_hello(&[(10, vec![0, 2, 0, 29])]);
        assert_eq!(stream(&record(&hello)), Found::Nothing);
        assert_eq!(
            stream(&record(&client_hello(&[server_name("192.0.2.1")]))),
            Found::Nothing
        );
        assert_eq!(stream(b"\x00\x01binary"), Found::Nothing);
        assert_eq!(stream(b"SSH-2.0-OpenSSH_9.9\r\n"), Found::Nothing);
    }

    #[test]
    fn the_host_of_an_http_request() {
        assert_eq!(
            stream(b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHOST: Example.com:8080\r\n\r\n"),
            Found::Name("Example.com")
        );
        assert_eq!(stream(b"GET / HTTP/1.1\r\nUser-Agent: x"), Found::More);
        assert_eq!(stream(b"GET / HTTP/1.1\r\n\r\n"), Found::Nothing);
        assert_eq!(
            stream(b"POST /x HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n"),
            Found::Nothing
        );
    }
}
