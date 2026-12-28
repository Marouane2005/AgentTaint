//! The HTTP/1.1 subset the local listeners speak. One request per connection,
//! and anything with two possible readings is an error: the gateway must see
//! the same message as the other side.

use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const MAX_HEAD: u64 = 64 << 10;
const MAX_HEADERS: usize = 128;
const MAX_CHUNK_LINE: u64 = 1 << 10;
const MAX_CONNECTIONS: usize = 256;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
const LINGER: Duration = Duration::from_millis(500);

/// Headers that mean something different when they appear twice.
const SINGLE: &[&str] = &[
    "authorization",
    "content-encoding",
    "content-length",
    "content-type",
    "expect",
    "host",
    "last-event-id",
    "location",
    "mcp-protocol-version",
    "mcp-session-id",
    "origin",
    "transfer-encoding",
    "x-csrf-token",
];

/// Headers that concern one connection and are never passed on.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("malformed HTTP message: {0}")]
    Malformed(&'static str),
    #[error("message is too large")]
    TooLarge,
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl WireError {
    fn status(&self) -> u16 {
        match self {
            Self::TooLarge => 413,
            Self::Malformed(_) | Self::Io(_) => 400,
        }
    }
}

/// Header names in lower case, in the order they came.
#[derive(Debug, Default, Clone)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    fn parse(raw: &[httparse::Header<'_>]) -> Result<Self, WireError> {
        let mut out = Self::default();
        for header in raw {
            let name = header.name.to_ascii_lowercase();
            let value = std::str::from_utf8(header.value)
                .map_err(|_| WireError::Malformed("header is not UTF-8"))?;
            if SINGLE.contains(&name.as_str()) && out.get(&name).is_some() {
                return Err(WireError::Malformed("repeated header"));
            }
            out.0.push((name, value.trim().to_owned()));
        }
        Ok(out)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, value)| value.as_str())
    }

    /// Removes what only concerns this connection, including the headers
    /// `Connection` names.
    pub fn end_to_end(&self) -> impl Iterator<Item = &(String, String)> {
        let named: Vec<String> = self
            .0
            .iter()
            .filter(|(name, _)| name == "connection")
            .flat_map(|(_, value)| value.split(',').map(|n| n.trim().to_ascii_lowercase()))
            .collect();
        self.0
            .iter()
            .filter(move |(name, _)| !HOP_BY_HOP.contains(&name.as_str()) && !named.contains(name))
    }

    fn framing(&self, version: u8) -> Result<Option<Left>, WireError> {
        match (self.get("transfer-encoding"), self.get("content-length")) {
            (Some(_), Some(_)) => Err(WireError::Malformed("two body lengths")),
            (Some(coding), None) if version == 1 && coding.eq_ignore_ascii_case("chunked") => {
                Ok(Some(Left::Chunked { left: 0, first: true }))
            }
            (Some(_), None) => Err(WireError::Malformed("unsupported transfer coding")),
            (None, Some(length)) => {
                let digits = !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit());
                let length = length.parse().ok().filter(|_| digits);
                length.map(|l| Some(Left::Length(l))).ok_or(WireError::Malformed("content length"))
            }
            (None, None) => Ok(None),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Left {
    Length(u64),
    /// Bytes left in the current chunk.
    Chunked {
        left: u64,
        first: bool,
    },
    UntilClose,
}

/// A message body. Reading it stops exactly where it ends, and an early end of
/// the connection is an error.
pub struct Body<R> {
    reader: R,
    left: Left,
}

impl<R: BufRead> Body<R> {
    pub fn read_all(&mut self, limit: u64) -> Result<Vec<u8>, WireError> {
        if matches!(self.left, Left::Length(length) if length > limit) {
            return Err(WireError::TooLarge);
        }
        let mut out = Vec::new();
        self.take(limit + 1).read_to_end(&mut out)?;
        if out.len() as u64 > limit { Err(WireError::TooLarge) } else { Ok(out) }
    }

    fn chunk_line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        self.reader.by_ref().take(MAX_CHUNK_LINE).read_until(b'\n', &mut line)?;
        let text = line.strip_suffix(b"\r\n").and_then(|l| std::str::from_utf8(l).ok());
        text.map(str::to_owned).ok_or_else(|| bad("chunk is malformed"))
    }

    /// Reads up to the data of the next chunk and returns its size.
    fn next_chunk(&mut self, first: bool) -> io::Result<u64> {
        if !first && !self.chunk_line()?.is_empty() {
            return Err(bad("chunk is longer than announced"));
        }
        let line = self.chunk_line()?;
        let size = line.split(';').next().unwrap_or_default().trim_end();
        if size.is_empty() || size.len() > 15 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("chunk size is malformed"));
        }
        let size = u64::from_str_radix(size, 16).map_err(|_| bad("chunk size is malformed"))?;
        if size == 0 {
            // Trailers are dropped. More of them than headers is an attack.
            for _ in 0..MAX_HEADERS {
                if self.chunk_line()?.is_empty() {
                    return Ok(0);
                }
            }
            return Err(bad("too many trailers"));
        }
        Ok(size)
    }
}

fn bad(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

impl<R: BufRead> Read for Body<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if let Left::Chunked { left: 0, first } = self.left {
            self.left = match self.next_chunk(first)? {
                0 => Left::Length(0),
                left => Left::Chunked { left, first: false },
            };
        }
        let left = match &mut self.left {
            Left::UntilClose => return self.reader.read(buffer),
            Left::Length(0) => return Ok(0),
            Left::Length(left) | Left::Chunked { left, .. } => left,
        };
        let read = self.reader.by_ref().take(*left).read(buffer)?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        *left -= read as u64;
        Ok(read)
    }
}

/// Reads up to and including the empty line after the headers. `None` if the
/// connection closed before a message began.
fn read_head(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, WireError> {
    let mut head = Vec::new();
    let mut limited = reader.take(MAX_HEAD);
    loop {
        let start = head.len();
        limited.read_until(b'\n', &mut head)?;
        match head.get(start..) {
            Some(b"\r\n") if start > 0 => return Ok(Some(head)),
            Some(line) if line.ends_with(b"\r\n") => {}
            Some([]) if start == 0 => return Ok(None),
            _ if limited.limit() == 0 => return Err(WireError::TooLarge),
            _ => return Err(WireError::Malformed("header section")),
        }
    }
}

pub struct Request<R> {
    pub method: String,
    pub target: String,
    pub headers: Headers,
    pub body: Body<R>,
}

pub fn read_request<R: BufRead>(mut reader: R) -> Result<Option<Request<R>>, WireError> {
    let Some(head) = read_head(&mut reader)? else { return Ok(None) };
    let mut raw = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut raw);
    let complete = parsed.parse(&head).map_err(|_| WireError::Malformed("request"))?;
    let (Some(method), Some(target), Some(version), true) =
        (parsed.method, parsed.path, parsed.version, complete.is_complete())
    else {
        return Err(WireError::Malformed("request"));
    };
    let headers = Headers::parse(parsed.headers)?;
    let left = headers.framing(version)?.unwrap_or(Left::Length(0));
    Ok(Some(Request {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        body: Body { reader, left },
    }))
}

pub struct Response<R> {
    pub status: u16,
    pub headers: Headers,
    pub body: Body<R>,
}

/// Reads the final response to a request with `method`.
pub fn read_response<R: BufRead>(mut reader: R, method: &str) -> Result<Response<R>, WireError> {
    // A server may send a few interim answers first.
    for _ in 0..8 {
        let head = read_head(&mut reader)?
            .ok_or_else(|| WireError::Io(io::ErrorKind::UnexpectedEof.into()))?;
        let mut raw = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Response::new(&mut raw);
        let complete = parsed.parse(&head).map_err(|_| WireError::Malformed("response"))?;
        let (Some(status), Some(version), true) =
            (parsed.code, parsed.version, complete.is_complete())
        else {
            return Err(WireError::Malformed("response"));
        };
        match status {
            // Nobody asked for another protocol.
            101 => return Err(WireError::Malformed("protocol switch")),
            100..=199 => continue,
            200..=599 => {}
            _ => return Err(WireError::Malformed("status")),
        }
        let headers = Headers::parse(parsed.headers)?;
        let framing = headers.framing(version)?;
        let left = match method == "HEAD" || matches!(status, 204 | 304) {
            true => Left::Length(0),
            false => framing.unwrap_or(Left::UntilClose),
        };
        return Ok(Response { status, headers, body: Body { reader, left } });
    }
    Err(WireError::Malformed("too many interim responses"))
}

/// Writes a start line and headers. A line break in any of them would start
/// another header or message.
pub fn write_head<'a>(
    out: &mut impl Write,
    first: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> io::Result<()> {
    let mut head = String::new();
    let mut add = |parts: [&str; 3]| {
        head.extend(parts);
        head.push_str("\r\n");
        !parts.iter().any(|part| part.contains(['\r', '\n', '\0']))
    };
    if !add([first, "", ""]) || !headers.into_iter().all(|(name, value)| add([name, ": ", value])) {
        return Err(bad("line break in a header"));
    }
    head.push_str("\r\n");
    out.write_all(head.as_bytes())
}

pub fn status_line(status: u16) -> String {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    };
    format!("HTTP/1.1 {status} {reason}")
}

/// A complete answer from the gateway itself.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        let headers = [("content-type", content_type), ("x-content-type-options", "nosniff")];
        let headers = headers.map(|(n, v)| (n.to_owned(), v.to_owned())).into();
        Self { status, headers, body: body.into() }
    }

    pub fn text(status: u16, text: impl std::fmt::Display) -> Self {
        Self::new(status, "text/plain; charset=utf-8", format!("{text}\n"))
    }

    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    pub fn send(&self, out: &mut impl Write) -> io::Result<()> {
        let length = self.body.len().to_string();
        let headers = self.headers.iter().map(|(n, v)| (n.as_str(), v.as_str()));
        // The answer to HEAD names a length without having a body.
        let named = self.headers.iter().any(|(n, _)| n == "content-length");
        let length = (!named).then_some(("content-length", length.as_str()));
        let own = length.into_iter().chain([("connection", "close")]);
        write_head(out, &status_line(self.status), headers.chain(own))?;
        out.write_all(&self.body)?;
        out.flush()
    }
}

impl From<WireError> for Reply {
    fn from(error: WireError) -> Self {
        Self::text(error.status(), error)
    }
}

/// Listeners are for this machine only; there is no option to change that.
pub fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    if !address.ip().is_loopback() {
        let text = format!("{address} is not a loopback address");
        return Err(io::Error::new(io::ErrorKind::InvalidInput, text));
    }
    TcpListener::bind(address)
}

/// Handles every connection on its own thread, forever.
pub fn serve(
    listener: &TcpListener,
    handle: impl Fn(TcpStream) + Send + Sync + 'static,
) -> io::Result<()> {
    // Every connection holds one more reference to the handler.
    let handle = Arc::new(handle);
    loop {
        let Ok((mut stream, _)) = listener.accept() else {
            // Usually out of file descriptors; wait for some to be freed.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
        stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
        let _ = stream.set_nodelay(true);
        if Arc::strong_count(&handle) > MAX_CONNECTIONS {
            let _ = Reply::text(503, "too many connections").send(&mut stream);
            continue;
        }
        let handle = Arc::clone(&handle);
        // Without a thread the connection is dropped, and so is the request.
        let _ = std::thread::Builder::new().spawn(move || handle(stream));
    }
}

/// Closes a connection so that the client still gets the whole answer even if
/// it was not done sending.
pub fn finish(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(LINGER));
    let _ = io::copy(&mut stream.take(1 << 20), &mut io::sink());
    let _ = stream.shutdown(Shutdown::Both);
}

/// Asks for the body if the client waits for permission to send it.
pub fn allow_body(headers: &Headers, mut stream: &TcpStream) -> io::Result<()> {
    match headers.get("expect") {
        Some(value) if value.eq_ignore_ascii_case("100-continue") => {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        }
        _ => Ok(()),
    }
}

/// Whether a request was meant for the listener on `port`. A web page can make
/// a browser send requests here, but not under one of these names (DNS
/// rebinding) and not without naming its own origin.
pub fn is_local(headers: &Headers, port: u16) -> bool {
    let names = ["127.0.0.1", "localhost", "[::1]"].map(|name| format!("{name}:{port}"));
    let host = headers.get("host").is_some_and(|h| names.iter().any(|n| n == h));
    let origin = headers
        .get("origin")
        .is_none_or(|o| o.strip_prefix("http://").is_some_and(|o| names.iter().any(|n| n == o)));
    host && origin
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn body(text: &str) -> Result<Vec<u8>, WireError> {
        read_request(text.as_bytes())?.unwrap().body.read_all(10)
    }

    #[test]
    fn bodies_end_where_they_say() {
        for (framing, expected) in [
            ("Content-Length: 3\r\n\r\nabcdef", "abc"),
            (
                "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1;x=y\r\nc\r\n0\r\nT: 1\r\n\r\nrest",
                "abc",
            ),
            ("\r\nabc", ""),
        ] {
            let text = format!("POST / HTTP/1.1\r\nHost: a\r\n{framing}");
            assert_eq!(body(&text).unwrap(), expected.as_bytes(), "{framing}");
        }
        let text = "HTTP/1.0 200 OK\r\n\r\nuntil the end".as_bytes();
        assert_eq!(read_response(text, "GET").unwrap().body.read_all(99).unwrap().len(), 13);
        let text = "HTTP/1.1 100 \r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n".as_bytes();
        assert!(read_response(text, "HEAD").unwrap().body.read_all(99).unwrap().is_empty());
    }

    #[test]
    fn ambiguous_messages_are_refused() {
        for headers in [
            "Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
            "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "Content-Length: +3\r\n\r\nabc",
            "Content-Length: 3, 3\r\n\r\nabc",
            "Content-Length: 4\r\n\r\nabc",
            "Content-Length: 11\r\n\r\nabcdefghijk",
            "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n+1\r\na\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n1\na\n0\n\n",
            "Transfer-Encoding: chunked\r\n\r\nffffffffffffffffff\r\na",
            "Content-Length : 3\r\n\r\nabc",
            "X: a\r\n folded\r\n\r\n",
            "Host: a\r\nHost: b\r\n\r\n",
            "X: 1\nY: 2\r\n\r\n",
            "X: 1",
        ] {
            let text = format!("POST / HTTP/1.1\r\n{headers}");
            assert!(body(&text).is_err(), "accepted {headers:?}");
        }
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(70_000));
        assert!(matches!(body(&long), Err(WireError::TooLarge)));
        assert!(read_request(&b""[..]).unwrap().is_none());
    }

    #[test]
    fn headers_cannot_smuggle_lines_and_hop_by_hop_ones_stay_here() {
        let mut out = Vec::new();
        for value in ["a\r\nX: y", "a\nb", "a\rb", "a\0"] {
            assert!(write_head(&mut out, "GET / HTTP/1.1", [("x", value)]).is_err());
        }
        assert!(out.is_empty());
        let text =
            "GET / HTTP/1.1\r\nConnection: close, X-Secret\r\nX-Secret: 1\r\nTE: x\r\nA: b\r\n\r\n";
        let headers = read_request(text.as_bytes()).unwrap().unwrap().headers;
        assert_eq!(headers.end_to_end().collect::<Vec<_>>(), [&("a".into(), "b".into())]);
    }

    #[test]
    fn only_requests_addressed_to_this_machine_are_local() {
        let check = |lines: &str| {
            let text = format!("GET / HTTP/1.1\r\n{lines}\r\n");
            is_local(&read_request(text.as_bytes()).unwrap().unwrap().headers, 80)
        };
        assert!(check("Host: localhost:80\r\n"));
        assert!(check("Host: 127.0.0.1:80\r\nOrigin: http://127.0.0.1:80\r\n"));
        for lines in [
            "",
            "Host: evil.example:80\r\n",
            "Host: localhost:81\r\n",
            "Host: localhost:80\r\nOrigin: http://evil.example\r\n",
            "Host: localhost:80\r\nOrigin: null\r\n",
            "Host: localhost:80\r\nOrigin: http://localhost:81\r\n",
        ] {
            assert!(!check(lines), "accepted {lines:?}");
        }
        assert!(bind(([0, 0, 0, 0], 0).into()).is_err());
    }
}
