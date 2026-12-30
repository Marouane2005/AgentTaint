//! MCP over Streamable HTTP. A local listener takes the client's messages,
//! puts each through the same [`McpFirewall`] as stdio, and passes the
//! permitted ones to one fixed upstream server.

use crate::wire::{
    self, Body, Headers, Reply, Response, allow_body, finish, read_request, read_response,
    write_head,
};
use crate::{McpFirewall, Route, mcp::error, mirror::is_self_contained};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use url::{Host, Url};

const PATH: &str = "/mcp";
pub(crate) const MAX_MESSAGE: u64 = 16 << 20;
const MAX_SESSIONS: usize = 1024;
const MAX_SESSION_ID: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const EVENT_STREAM: &str = "text/event-stream";

/// Client headers the upstream server gets to see.
const FORWARDED: &[&str] =
    &["authorization", "last-event-id", "mcp-protocol-version", "mcp-session-id"];

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("the upstream URL must be http(s)://host[:port]/path without credentials")]
    Url,
    #[error("no trusted certificate authorities were found: {0}")]
    Roots(String),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
}

/// One fixed address and how to reach it.
pub(crate) struct Upstream {
    url: Url,
    tls: Option<(Arc<ClientConfig>, ServerName<'static>)>,
}

pub(crate) trait Duplex: Read + Write {}
impl<T: Read + Write> Duplex for T {}

pub(crate) type Answer = Response<BufReader<Box<dyn Duplex>>>;

impl Upstream {
    pub(crate) fn new(url: Url) -> Result<Self, UpstreamError> {
        let plain = url.username().is_empty() && url.password().is_none();
        let host = url.host().filter(|_| plain).ok_or(UpstreamError::Url)?.to_owned();
        let tls = match url.scheme() {
            "http" => None,
            "https" => {
                let name = match host {
                    Host::Domain(name) => {
                        ServerName::try_from(name).map_err(|_| UpstreamError::Url)?
                    }
                    Host::Ipv4(ip) => ServerName::from(std::net::IpAddr::from(ip)),
                    Host::Ipv6(ip) => ServerName::from(std::net::IpAddr::from(ip)),
                };
                let found = rustls_native_certs::load_native_certs();
                let mut roots = RootCertStore::empty();
                roots.add_parsable_certificates(found.certs);
                if roots.is_empty() {
                    return Err(UpstreamError::Roots(format!("{:?}", found.errors)));
                }
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let config = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Some((Arc::new(config), name))
            }
            _ => return Err(UpstreamError::Url),
        };
        Ok(Self { url, tls })
    }

    pub(crate) fn connect(&self) -> io::Result<TcpStream> {
        let addresses = self.url.socket_addrs(|| None)?;
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for address in addresses.as_slice().to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
                    return Ok(stream);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Passes on a client's message, and calls `sent` before it waits for the
    /// answer. `mirrored` are the headers that repeat parts of the message.
    fn exchange(
        &self,
        socket: TcpStream,
        method: &str,
        client: &Headers,
        mirrored: &[(String, String)],
        body: Option<&str>,
        sent: impl FnOnce(),
    ) -> Result<Answer, wire::WireError> {
        let accept = match method {
            "GET" => EVENT_STREAM,
            _ => "application/json, text/event-stream",
        };
        let mut headers = vec![("accept", accept)];
        if body.is_some() {
            headers.push(("content-type", "application/json"));
        }
        for name in FORWARDED {
            headers.extend(client.get(name).map(|value| (*name, value)));
        }
        headers.extend(mirrored.iter().map(|(name, value)| (name.as_str(), value.as_str())));
        let stream = self.write(socket, method, &headers, body.map(str::as_bytes))?;
        sent();
        read_response(BufReader::new(stream), method)
    }

    /// Sends one request over `socket` and reads the head of the answer.
    /// Redirects are not followed: the operator chose this server.
    pub(crate) fn send(
        &self,
        socket: TcpStream,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Answer, wire::WireError> {
        let stream = self.write(socket, method, headers, body)?;
        read_response(BufReader::new(stream), method)
    }

    fn write(
        &self,
        socket: TcpStream,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<Box<dyn Duplex>, wire::WireError> {
        let mut stream: Box<dyn Duplex> = match &self.tls {
            None => Box::new(socket),
            Some((config, name)) => {
                let session = ClientConnection::new(Arc::clone(config), name.clone())
                    .map_err(io::Error::other)?;
                Box::new(StreamOwned::new(session, socket))
            }
        };
        let host = &self.url[url::Position::BeforeHost..url::Position::AfterPort];
        let length = body.unwrap_or_default().len().to_string();
        let mut headers = [&[("host", host), ("connection", "close")], headers].concat();
        if body.is_some() {
            headers.push(("content-length", &length));
        }
        let target = &self.url[url::Position::BeforePath..url::Position::AfterQuery];
        write_head(&mut stream, &format!("{method} {target} HTTP/1.1"), headers)?;
        stream.write_all(body.unwrap_or_default())?;
        stream.flush()?;
        Ok(stream)
    }
}

/// The listener. All its clients share one gateway session, so what one of
/// them read counts against the actions of the others.
pub struct McpHttp {
    firewall: Arc<Mutex<McpFirewall>>,
    upstream: Upstream,
    /// Session ids the upstream server issued through here, oldest first.
    sessions: Mutex<Vec<String>>,
    /// Numbers the requests that belong to no session.
    unnamed: AtomicU64,
    port: u16,
}

fn refusal(status: u16, message: &str) -> Reply {
    Reply::new(status, "application/json", error(&Value::Null, -32600, message))
}

fn json(text: String) -> Reply {
    Reply::new(200, "application/json", text)
}

/// The status for an answer of the server that is not passed on. Clients act on
/// some: by starting over or by signing in.
fn shown_status(status: u16) -> u16 {
    if matches!(status, 401 | 403 | 404) { status } else { 200 }
}

/// The status for the firewall's own answer. Older revisions take 404 for the
/// end of the session.
fn own_status(request: &str, answer: &str) -> u16 {
    let parse = |text| serde_json::from_str::<Value>(text).unwrap_or_default();
    let newer = parse(request).get("params").is_some_and(is_self_contained);
    let unknown = parse(answer).pointer("/error/code").and_then(Value::as_i64) == Some(-32601);
    if newer && unknown { 404 } else { 200 }
}

fn is(headers: &Headers, content_type: &str) -> bool {
    let value = headers.get("content-type").unwrap_or_default();
    value.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case(content_type)
}

/// Ends the upstream connection when the client goes away, so that nothing
/// waits for an answer nobody wants. It stops when `client` is shut down.
fn watch(client: &TcpStream, upstream: &TcpStream) -> io::Result<()> {
    let (mut client, upstream) = (client.try_clone()?, upstream.try_clone()?);
    std::thread::Builder::new().spawn(move || {
        let mut rest = [0; 1024];
        loop {
            match client.read(&mut rest) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e)
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
        let _ = upstream.shutdown(Shutdown::Both);
    })?;
    Ok(())
}

impl McpHttp {
    /// Serves `http://<listener>/mcp` until the process ends.
    pub fn serve(
        listener: &TcpListener,
        upstream: Url,
        firewall: Arc<Mutex<McpFirewall>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let server = Self {
            firewall,
            upstream: Upstream::new(upstream)?,
            sessions: Mutex::default(),
            unnamed: AtomicU64::new(0),
            port: listener.local_addr()?.port(),
        };
        Ok(wire::serve(listener, move |stream| {
            if let Err(reply) = server.handle(&stream) {
                let _ = reply.send(&mut &stream);
            }
            finish(&stream);
        })?)
    }

    /// A panic while deciding leaves the state suspect, so everything after it
    /// is refused.
    fn firewall(&self) -> Result<MutexGuard<'_, McpFirewall>, Reply> {
        self.firewall.lock().map_err(|_| refusal(500, "the firewall failed"))
    }

    fn sessions(&self) -> Result<MutexGuard<'_, Vec<String>>, Reply> {
        self.sessions.lock().map_err(|_| refusal(500, "the firewall failed"))
    }

    /// `Err` is an answer still to be sent.
    fn handle(&self, stream: &TcpStream) -> Result<(), Reply> {
        let Some(mut request) = read_request(BufReader::new(stream))? else { return Ok(()) };
        if !wire::is_local(&request.headers, self.port) {
            return Err(refusal(403, "requests must come from this machine"));
        }
        if request.target != PATH {
            return Err(refusal(404, "the endpoint is /mcp"));
        }
        let session = request.headers.get("mcp-session-id").map(str::to_owned);
        if let Some(id) = &session {
            // The client starts a new session when it sees this status.
            if !self.sessions()?.contains(id) {
                return Err(refusal(404, "unknown session"));
            }
        }
        match (request.method.as_str(), session) {
            ("POST", session) => {
                if !is(&request.headers, "application/json") {
                    return Err(refusal(415, "messages are sent as application/json"));
                }
                allow_body(&request.headers, stream).map_err(wire::WireError::from)?;
                let body = String::from_utf8(request.body.read_all(MAX_MESSAGE)?)
                    .map_err(|_| refusal(400, "the message is not UTF-8"))?;
                self.post(stream, &request.headers, session, &body)
            }
            ("GET", session) => self.listen(stream, &request.headers, session),
            ("DELETE", Some(session)) => {
                let answer = self.ask(stream, "DELETE", &request.headers, &[], None, || ());
                match answer.map(|a| a.status) {
                    Ok(200..=299 | 404) => {
                        self.forget(&session)?;
                        Err(Reply::text(200, "session ended"))
                    }
                    Ok(405) => Err(refusal(405, "the server does not end sessions on request")),
                    _ => Err(refusal(502, "the server did not end the session")),
                }
            }
            ("DELETE", None) => Err(refusal(400, "no session was named")),
            _ => Err(refusal(405, "method is not supported").with("allow", "GET, POST, DELETE")),
        }
    }

    fn forget(&self, session: &str) -> Result<(), Reply> {
        self.sessions()?.retain(|known| known != session);
        self.firewall()?.close_channel(session);
        Ok(())
    }

    fn ask(
        &self,
        client: &TcpStream,
        method: &str,
        headers: &Headers,
        mirrored: &[(String, String)],
        body: Option<&str>,
        sent: impl FnOnce(),
    ) -> Result<Answer, wire::WireError> {
        let socket = self.upstream.connect()?;
        watch(client, &socket)?;
        self.upstream.exchange(socket, method, headers, mirrored, body, sent)
    }

    fn post(
        &self,
        client: &TcpStream,
        headers: &Headers,
        session: Option<String>,
        body: &str,
    ) -> Result<(), Reply> {
        let named = session.is_some();
        let channel = session
            .unwrap_or_else(|| format!("unnamed {}", self.unnamed.fetch_add(1, Ordering::Relaxed)));
        let route = self.firewall()?.from_client_on(&channel, body);
        let message = match route {
            Route::Forward(text) => text,
            Route::Reply(text) => {
                return Err(Reply { status: own_status(body, &text), ..json(text) });
            }
            Route::Drop => return Err(refusal(400, "the message was not passed on")),
        };
        let parsed: Value = serde_json::from_str(&message).unwrap_or_default();
        let result = self.relay(client, headers, &channel, named, &parsed, &message);
        if !named {
            self.firewall()?.close_channel(&channel);
        }
        result
    }

    fn relay(
        &self,
        client: &TcpStream,
        headers: &Headers,
        channel: &str,
        named: bool,
        parsed: &Value,
        message: &str,
    ) -> Result<(), Reply> {
        let method = parsed.get("method").and_then(Value::as_str);
        // Only requests get an answer.
        let id = parsed.get("id").filter(|_| method.is_some());
        let mirrored = self.firewall()?.mirror.headers(parsed);
        let mut unrecorded = None;
        let answer = self.ask(client, "POST", headers, &mirrored, Some(message), || {
            if let (Some(id), Ok(mut firewall)) = (id, self.firewall()) {
                unrecorded = firewall.sent_on(channel, id);
            }
        });
        if let Some(text) = unrecorded {
            return Err(json(text));
        }
        let Some(id) = id else {
            return Err(match answer.map(|a| a.status) {
                Ok(200..=299) => Reply { status: 202, headers: Vec::new(), body: Vec::new() },
                Ok(404) if named => {
                    self.forget(channel)?;
                    refusal(404, "the server ended this session")
                }
                _ => refusal(502, "the server did not accept the message"),
            });
        };
        let mut answer = match answer {
            Ok(answer) => answer,
            Err(e) => return Err(self.failed(channel, id, &format!("the server failed: {e}"))?),
        };
        let mut issued = None;
        match (answer.status, answer.headers.get("mcp-session-id")) {
            (200, Some(new)) if method == Some("initialize") => {
                if new.is_empty()
                    || new.len() > MAX_SESSION_ID
                    || !new.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(self.failed(
                        channel,
                        id,
                        "the server sent a malformed session id",
                    )?);
                }
                self.remember(new)?;
                issued = Some(new.to_owned());
            }
            (200, _) => {}
            // Newer revisions say in the body why they refuse, and clients act
            // on it: they choose another version, or read the tools again.
            (400..=499, _)
                if !named
                    && parsed.get("params").is_some_and(is_self_contained)
                    && is(&answer.headers, "application/json") => {}
            (status, _) => {
                let reply = self.failed(channel, id, &format!("the server answered {status}"))?;
                if status == 404 && named {
                    self.forget(channel)?;
                }
                return Err(Reply { status: shown_status(status), ..reply });
            }
        }
        let with_session = |reply: Reply| match &issued {
            Some(id) => reply.with("mcp-session-id", id),
            None => reply,
        };
        if is(&answer.headers, EVENT_STREAM) {
            let headers = with_session(Reply::new(200, EVENT_STREAM, "")).headers;
            return self.stream(client, headers, channel, answer.body, Some((id, named)));
        }
        if !is(&answer.headers, "application/json") {
            return Err(self.failed(channel, id, "the server answered in an unknown format")?);
        }
        let text = answer.body.read_all(MAX_MESSAGE).ok().and_then(|b| String::from_utf8(b).ok());
        let route = self.firewall()?.from_server_on(channel, &text.unwrap_or_default());
        Err(with_session(match route {
            Route::Forward(text) if !self.firewall()?.is_in_flight(channel, id) => {
                Reply { status: answer.status, ..json(text) }
            }
            _ => {
                let reply = self.failed(channel, id, "the server's answer was unusable")?;
                Reply { status: shown_status(answer.status), ..reply }
            }
        }))
    }

    /// Answers a request in the server's place. Goes through the firewall like
    /// an answer would, which also closes the request.
    fn failed(&self, channel: &str, id: &Value, message: &str) -> Result<Reply, Reply> {
        match self.firewall()?.fail_on(channel, id, message) {
            Route::Forward(text) => Ok(json(text)),
            _ => Ok(refusal(502, "the server failed")),
        }
    }

    fn remember(&self, session: &str) -> Result<(), Reply> {
        let mut sessions = self.sessions()?;
        sessions.push(session.to_owned());
        let excess = sessions.len().saturating_sub(MAX_SESSIONS);
        let expired: Vec<String> = sessions.drain(..excess).collect();
        drop(sessions);
        let mut firewall = self.firewall()?;
        for old in expired {
            firewall.close_channel(&old);
        }
        Ok(())
    }

    /// The stream on which a server sends messages of its own accord, or the
    /// rest of an interrupted one.
    fn listen(
        &self,
        client: &TcpStream,
        headers: &Headers,
        session: Option<String>,
    ) -> Result<(), Reply> {
        if !headers.get("accept").unwrap_or_default().contains(EVENT_STREAM) {
            return Err(refusal(405, "this endpoint only streams events"));
        }
        let answer = self.ask(client, "GET", headers, &[], None, || ());
        let answer = answer.map_err(|_| refusal(502, "the server could not be reached"))?;
        match answer.status {
            200 if is(&answer.headers, EVENT_STREAM) => {
                let channel = session.unwrap_or_default();
                let headers = Reply::new(200, EVENT_STREAM, "").headers;
                self.stream(client, headers, &channel, answer.body, None)
            }
            404 => {
                if let Some(session) = session {
                    self.forget(&session)?;
                }
                Err(refusal(404, "the server ended this session"))
            }
            405 => Err(refusal(405, "the server offers no such stream")),
            _ => Err(refusal(502, "the server did not open a stream")),
        }
    }

    /// Relays events. Only messages the firewall let through reach the client,
    /// written anew. `awaited` is the request this stream should answer, and
    /// whether the client could fetch the answer later.
    fn stream(
        &self,
        mut client: &TcpStream,
        headers: Vec<(String, String)>,
        channel: &str,
        body: Body<BufReader<Box<dyn Duplex>>>,
        awaited: Option<(&Value, bool)>,
    ) -> Result<(), Reply> {
        let own = [("cache-control", "no-store"), ("connection", "close")];
        let headers = headers.iter().map(|(n, v)| (n.as_str(), v.as_str())).chain(own);
        let gone = |_: io::Error| ();
        // From here on the answer has begun; errors can only end it.
        if write_head(&mut client, &wire::status_line(200), headers).map_err(gone).is_err() {
            return Ok(());
        }
        let mut reader = BufReader::new(body);
        let mut resumable = false;
        while let Ok(Some(event)) = Event::read(&mut reader) {
            resumable |= event.id.is_some();
            let data = match event.data.is_empty() {
                true => String::new(),
                false => match self.firewall()?.from_server_on(channel, &event.data) {
                    Route::Forward(text) => text,
                    _ => continue,
                },
            };
            if client.write_all(event.with(&data).as_bytes()).is_err() {
                return Ok(());
            }
        }
        if let Some((id, named)) = awaited {
            let unanswered = self.firewall()?.is_in_flight(channel, id);
            if unanswered && !(named && resumable) {
                let reply = self.failed(channel, id, "the server ended the stream early")?;
                let text = String::from_utf8_lossy(&reply.body).into_owned();
                let _ = client.write_all(Event::default().with(&text).as_bytes());
            }
        }
        Ok(())
    }
}

/// The messages of an event stream, until it ends.
pub(crate) fn messages(body: impl Read) -> impl Iterator<Item = String> {
    let mut reader = BufReader::new(body);
    std::iter::from_fn(move || Event::read(&mut reader).ok().flatten())
        .map(|event| event.data)
        .filter(|data| !data.is_empty())
}

/// One server-sent event.
#[derive(Debug, Default, PartialEq, Eq)]
struct Event {
    id: Option<String>,
    retry: Option<u64>,
    data: String,
}

impl Event {
    /// `None` at the end of the stream; an unfinished event is discarded.
    /// Events that are not messages come back without data.
    fn read(reader: &mut impl BufRead) -> io::Result<Option<Self>> {
        let mut event = Self::default();
        let mut data: Option<String> = None;
        let mut is_message = true;
        let mut left = MAX_MESSAGE;
        loop {
            let mut line = Vec::new();
            // shortcut: a stream that ends its lines with lone carriage returns
            // is malformed here; split on them if a real server does that.
            let read = reader.by_ref().take(left).read_until(b'\n', &mut line)? as u64;
            left -= read;
            if !line.ends_with(b"\n") && left > 0 {
                return Ok(None);
            }
            let text = line.strip_suffix(b"\n").map(|l| l.strip_suffix(b"\r").unwrap_or(l));
            let text = text.and_then(|t| std::str::from_utf8(t).ok()).filter(|t| !t.contains('\r'));
            let text = text.ok_or(io::ErrorKind::InvalidData)?;
            if text.is_empty() {
                event.data = data.filter(|_| is_message).unwrap_or_default();
                return Ok(Some(event));
            }
            let (field, value) = text.split_once(':').unwrap_or((text, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field.trim_start_matches('\u{feff}') {
                "data" => match &mut data {
                    Some(data) => {
                        data.push('\n');
                        data.push_str(value);
                    }
                    None => data = Some(value.to_owned()),
                },
                "id" if value.len() <= 1024 && !value.contains('\0') => {
                    event.id = Some(value.to_owned());
                }
                "retry" => event.retry = value.parse().ok(),
                "event" => is_message = value == "message",
                _ => {}
            }
        }
    }

    /// The event as text, with `data` in place of its own. An event with
    /// nothing in it becomes a comment, which keeps the connection alive.
    fn with(&self, data: &str) -> String {
        let mut out = String::new();
        if let Some(id) = &self.id {
            out.push_str(&format!("id: {id}\n"));
        }
        if let Some(retry) = self.retry {
            out.push_str(&format!("retry: {retry}\n"));
        }
        match (data.is_empty(), out.is_empty()) {
            (true, true) => out.push_str(":\n"),
            (true, false) => out.push_str("data:\n"),
            // The firewall writes JSON on one line.
            (false, _) => out.push_str(&format!("event: message\ndata: {data}\n")),
        }
        out.push('\n');
        out
    }
}

/// Binds the listener. Only loopback addresses are accepted.
pub fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    wire::bind(address)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn events_are_read_and_written_anew() {
        let text = "\u{feff}: hi\n\nid: 1\nretry: 5\ndata:\n\nevent: message\r\ndata: a\r\ndata:b\r\n\r\n\
                    event: other\ndata: x\n\ndata: unfinished";
        let mut reader = text.as_bytes();
        let mut next = || Event::read(&mut reader).unwrap();
        assert_eq!(next().unwrap().with(""), ":\n\n");
        assert_eq!(next().unwrap().with(""), "id: 1\nretry: 5\ndata:\n\n");
        let event = next().unwrap();
        assert_eq!(
            (event.data.as_str(), event.with("{}")),
            ("a\nb", "event: message\ndata: {}\n\n".into())
        );
        assert_eq!(next().unwrap(), Event::default());
        assert_eq!(next(), None);
        assert!(Event::read(&mut "data: a\rdata: b\n\n".as_bytes()).is_err());
        assert!(Event::read(&mut &b"data: \xff\n\n"[..]).is_err());
    }

    #[test]
    fn only_plain_http_urls_can_be_upstream() {
        for url in ["ftp://a.example/", "http://user@a.example/", "file:///etc/passwd"] {
            assert!(Upstream::new(url.parse().unwrap()).is_err(), "{url}");
        }
        assert!(Upstream::new("http://a.example/mcp".parse().unwrap()).is_ok());
    }
}
