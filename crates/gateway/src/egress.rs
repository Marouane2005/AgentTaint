//! Forward proxy for the agent's own HTTP traffic, used through `HTTP_PROXY`
//! and `HTTPS_PROXY`.
//!
//! Plain HTTP requests are decided on in full. Of an HTTPS connection only the
//! destination is visible: path, headers, body and answer are encrypted.

use crate::budgets::ModelCall;
use crate::http::TUNNEL_NEEDS;
use crate::meter::{Counted, Meter};
use crate::wire::{
    self, Reply, WireError, allow_body, finish, read_request, read_response, write_head,
};
use crate::{HttpRequest, McpFirewall, Outcome, explain};
use agent_os_contracts::{SourceKind, Trust, Usage};
use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use url::{Position, Url};

const MAX_REQUEST_BODY: u64 = 4 << 20;
const MAX_RESPONSE_BODY: u64 = 8 << 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);
const TUNNEL_IDLE: Duration = Duration::from_secs(600);
/// First byte of a TLS handshake.
const TLS_HANDSHAKE: u8 = 0x16;

pub struct Egress {
    firewall: Arc<Mutex<McpFirewall>>,
    /// Internal destinations the operator opened, as `host:port`.
    allow_internal: Vec<String>,
}

/// Whether an address is on the public internet. Everything else could be a
/// service that trusts this machine, such as a cloud metadata endpoint.
fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || matches!(
                    (a, b, c),
                    (0 | 224..=255, _, _)
                        | (100, 64..=127, _)
                        | (192, 0, 0)
                        | (192, 88, 99)
                        | (198, 18 | 19, _)
                )
                // Azure's host agent, on an address that looks public.
                || ip == Ipv4Addr::new(168, 63, 129, 16))
        }
        IpAddr::V6(ip) => match ip.segments() {
            // Mapped and translated addresses end up at the IPv4 one inside.
            [0, 0, 0, 0, 0, 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
                let [a, b] = high.to_be_bytes();
                let [c, d] = low.to_be_bytes();
                is_public(Ipv4Addr::new(a, b, c, d).into())
            }
            // Teredo and other special blocks, 6to4, documentation.
            [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3fff, ..] => false,
            [first, ..] => first & 0xe000 == 0x2000,
        },
    }
}

/// Reads `host:port` as the origin a tunnel to it leads to. `Url` gives every
/// spelling of an address the same form.
fn tunnel_origin(target: &str) -> Option<Url> {
    let (_, port) = target.rsplit_once(':')?;
    port.parse().ok().filter(|port: &u16| *port != 0)?;
    if target.contains(['/', '\\', '?', '#', '@']) {
        return None;
    }
    Url::parse(&format!("https://{target}/")).ok()
}

fn refused(outcome: &Outcome) -> Reply {
    let mut text = explain(outcome.decision());
    if let Outcome::Held { rejected, .. } = outcome {
        if let Some(reason) = rejected {
            text.push_str(&format!("\nThe approval was not accepted: {reason}."));
        }
        text.push_str("\nA person must approve this decision; then repeat the same request.");
    }
    let decision = outcome.decision();
    Reply::text(403, text).with("x-agenttaint-decision", &decision.decision_id)
}

impl Egress {
    /// Proxies until the process ends. Requests share the firewall's session,
    /// so what the agent read through its tools counts here as well.
    pub fn serve(
        listener: &TcpListener,
        firewall: Arc<Mutex<McpFirewall>>,
        allow_internal: Vec<String>,
    ) -> io::Result<()> {
        let proxy = Self { firewall, allow_internal };
        wire::serve(listener, move |stream| {
            if let Err(reply) = proxy.handle(&stream) {
                let _ = reply.send(&mut &stream);
            }
            finish(&stream);
        })
    }

    /// A panic while deciding leaves the state suspect, so everything after it
    /// is refused.
    fn firewall(&self) -> Result<MutexGuard<'_, McpFirewall>, Reply> {
        self.firewall.lock().map_err(|_| Reply::text(500, "the gateway failed"))
    }

    /// `Err` is an answer still to be sent.
    fn handle(&self, stream: &TcpStream) -> Result<(), Reply> {
        let Some(mut request) = read_request(BufReader::new(stream))? else { return Ok(()) };
        if request.method == "CONNECT" {
            return self.tunnel(stream, &request.target);
        }
        let url = Url::parse(&request.target).ok().filter(|u| u.scheme() == "http");
        let url = url.ok_or_else(|| Reply::text(400, "this is a proxy for http:// URLs"))?;
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(Reply::text(400, "the URL has credentials or a fragment"));
        }
        let host = url[Position::BeforeHost..Position::AfterPort].to_owned();
        // Another name here could make the server act for someone else.
        let same = |other: &str| origin_of(other) == origin_of(&host);
        if !request.headers.get("host").is_none_or(same) {
            return Err(Reply::text(400, "the Host header and the URL differ"));
        }
        if request.headers.get("content-encoding").is_some() {
            return Err(Reply::text(415, "encoded request bodies cannot be checked"));
        }
        allow_body(&request.headers, stream).map_err(WireError::from)?;
        let body = String::from_utf8(request.body.read_all(MAX_REQUEST_BODY)?)
            .map_err(|_| Reply::text(415, "binary request bodies cannot be checked"))?;
        let mut headers = BTreeMap::new();
        for (name, value) in request.headers.end_to_end() {
            if matches!(name.as_str(), "host" | "content-length" | "accept-encoding") {
                continue;
            }
            let separator = if name == "cookie" { "; " } else { ", " };
            headers
                .entry(name.clone())
                .and_modify(|all: &mut String| all.extend([separator, value]))
                .or_insert_with(|| value.clone());
        }
        let checked = HttpRequest {
            method: request.method,
            // What is checked is what will be sent, not the client's spelling.
            url: url.to_string(),
            headers,
            body: (!body.is_empty()).then_some(body),
        };
        let message = message(&checked, &url, &host).map_err(|e| Reply::text(400, e))?;
        let mut needs = Usage { network_bytes: message.len() as u64, ..Usage::default() };
        let (outcome, model) = {
            let mut firewall = self.firewall()?;
            let model = match &firewall.budgets {
                Some(budgets) => budgets.model_call(&url, &checked),
                None => Ok(None),
            };
            let model = model.map_err(|why| Reply::text(403, format!("not sent: {why}")))?;
            if let Some(model) = &model {
                needs = Usage { network_bytes: needs.network_bytes, ..model.needs };
            }
            let (agent, session) =
                (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
            let gateway = firewall.gateway();
            (gateway.authorize_http_use(&agent, &session, &checked, None, needs), model)
        };
        let meter = match outcome {
            Ok(Outcome::Released(permit)) => Meter::new(&self.firewall, &permit, needs),
            Ok(other) => return Err(refused(&other)),
            Err(error) => return Err(Reply::text(400, error)),
        };
        let port = url.port_or_known_default().unwrap_or(80);
        let upstream = self.connect(url.host_str().unwrap_or_default(), port)?;
        let call = (&message[..], &checked, &url);
        Err(self.fetch(&upstream, call, model.as_ref(), &meter)?)
    }

    /// Resolves and connects. Runs only after the destination was allowed,
    /// since looking up a name already tells its owner something. The address
    /// that was checked is the one connected to.
    fn connect(&self, host: &str, port: u16) -> Result<TcpStream, Reply> {
        let name = format!("{host}:{port}");
        let unreachable = |e: io::Error| Reply::text(502, format!("cannot reach {name}: {e}"));
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let addresses: Vec<SocketAddr> =
            (bare, port).to_socket_addrs().map_err(unreachable)?.collect();
        // One internal address among public ones is how rebinding looks.
        let internal = addresses.iter().find(|a| !is_public(a.ip()));
        if let Some(address) = internal.filter(|_| !self.allow_internal.contains(&name)) {
            let text =
                format!("{name} is an internal address and egress_allow_internal does not list it");
            // For the log only: the agent learns nothing new from it.
            self.observe(&format!("egress refused {name} at {}", address.ip()), String::new())?;
            return Err(Reply::text(403, text));
        }
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for address in addresses {
            match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        Err(unreachable(last))
    }

    fn observe(&self, origin: &str, content: String) -> Result<(), Reply> {
        let mut firewall = self.firewall()?;
        let session = firewall.session_id().to_owned();
        let (source, trust) = (SourceKind::WebPage, Trust::Untrusted);
        firewall
            .gateway()
            .observe(&session, source, trust, origin, content)
            .map(|_| ())
            .map_err(|_| Reply::text(502, "answer withheld: it could not be recorded"))
    }

    /// Sends the permitted request and registers the answer before returning
    /// it. Redirects go back to the client: the next hop is a new request, and
    /// by then its address is known to come from this server.
    fn fetch(
        &self,
        upstream: &TcpStream,
        (message, request, url): (&[u8], &HttpRequest, &Url),
        model: Option<&ModelCall>,
        meter: &Meter,
    ) -> Result<Reply, Reply> {
        let failed = |error: WireError| match error {
            WireError::Io(e) if is_over(&e) => {
                Reply::text(403, "answer withheld: the network budget is used up")
            }
            other => Reply::text(502, format!("the server failed: {other}")),
        };
        let io_failed = |e: io::Error| failed(e.into());
        upstream.set_read_timeout(Some(RESPONSE_TIMEOUT)).map_err(io_failed)?;
        upstream.set_write_timeout(Some(RESPONSE_TIMEOUT)).map_err(io_failed)?;
        if let Some(model) = model {
            // Until the server says what it came to, it could be all of it.
            meter.set_model(model.needs);
        }
        let mut upstream = Counted { stream: upstream, meter };
        upstream.write_all(message).map_err(io_failed)?;

        let mut answer =
            read_response(BufReader::new(upstream), &request.method).map_err(failed)?;
        let coding = answer.headers.get("content-encoding").unwrap_or("identity");
        if !coding.eq_ignore_ascii_case("identity") {
            return Err(Reply::text(502, "answer withheld: it is compressed and cannot be read"));
        }
        let body = answer.body.read_all(MAX_RESPONSE_BODY).map_err(failed)?;
        if let Some(used) = model.and_then(|model| model.used(answer.status, &body)) {
            meter.set_model(used);
        }
        // Without the zeros, UTF-16 text can be recognised too.
        let mut seen = String::from_utf8_lossy(&body).replace('\0', "");
        let mut reply = Reply { status: answer.status, headers: Vec::new(), body };
        for (name, value) in answer.headers.end_to_end() {
            seen.push('\n');
            seen.push_str(value);
            if name == "location" {
                if let Ok(next) = url.join(value) {
                    seen.push('\n');
                    seen.push_str(next.as_str());
                }
            }
            if name != "content-length" || request.method == "HEAD" {
                reply.headers.push((name.clone(), value.clone()));
            }
        }
        self.observe(url.as_str(), seen)?;
        Ok(reply)
    }

    fn tunnel(&self, client: &TcpStream, target: &str) -> Result<(), Reply> {
        let origin =
            tunnel_origin(target).ok_or_else(|| Reply::text(400, "CONNECT needs host:port"))?;
        let outcome = {
            let mut firewall = self.firewall()?;
            let (agent, session) =
                (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
            firewall.gateway().authorize_connect(&agent, &session, &origin, None)
        };
        let meter = match &outcome {
            Outcome::Released(permit) => Meter::new(&self.firewall, permit, TUNNEL_NEEDS),
            _ => return Err(refused(&outcome)),
        };
        let port = origin.port_or_known_default().unwrap_or(443);
        let upstream = self.connect(origin.host_str().unwrap_or_default(), port)?;
        // The answers cannot be read, but the log shows that there were some.
        self.observe(&format!("encrypted tunnel to {origin}"), String::new())?;
        // An error here means one side is gone, which ends the tunnel anyway.
        let _ = relay(client, &upstream, &meter);
        Ok(())
    }
}

/// The request as it goes to the server.
fn message(request: &HttpRequest, url: &Url, host: &str) -> io::Result<Vec<u8>> {
    let body = request.body.as_deref().unwrap_or_default();
    let length = body.len().to_string();
    let mut headers =
        vec![("host", host), ("accept-encoding", "identity"), ("connection", "close")];
    if request.body.is_some() || matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
        headers.push(("content-length", &length));
    }
    headers.extend(request.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())));
    let target = &url[Position::BeforePath..Position::AfterQuery];
    let mut out = Vec::new();
    write_head(&mut out, &format!("{} {target} HTTP/1.1", request.method), headers)?;
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

/// Whether a transfer ended because the budget did.
fn is_over(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::QuotaExceeded
}

/// A `Host` header as the origin it names, for comparing two spellings.
fn origin_of(host: &str) -> Option<Url> {
    Url::parse(&format!("http://{host}/")).ok()
}

fn relay(mut client: &TcpStream, upstream: &TcpStream, meter: &Meter) -> io::Result<()> {
    client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    // Unencrypted traffic could have been checked, so it may not hide in here.
    let mut first = [0];
    client.read_exact(&mut first)?;
    if first != [TLS_HANDSHAKE] {
        return Ok(());
    }
    for stream in [client, upstream] {
        stream.set_read_timeout(Some(TUNNEL_IDLE))?;
        stream.set_write_timeout(Some(TUNNEL_IDLE))?;
    }
    let counted = || Counted { stream: upstream, meter };
    counted().write_all(&first)?;
    // Without a limit the kernel can move the bytes on its own.
    let is_counted = meter.is_on();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let sent = match is_counted {
                true => io::copy(&mut &*client, &mut counted()),
                false => io::copy(&mut &*client, &mut &*upstream),
            };
            let end =
                if sent.is_err_and(|e| is_over(&e)) { Shutdown::Both } else { Shutdown::Write };
            let _ = upstream.shutdown(end);
        });
        let _ = match is_counted {
            true => io::copy(&mut counted(), &mut &*client),
            false => io::copy(&mut &*upstream, &mut &*client),
        };
        // Nothing more can come back, so there is no reason to keep sending.
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
    });
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn internal_addresses_are_recognised_in_every_form() {
        for internal in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:db8::1",
            "2001:0:4136:e378::1",
        ] {
            assert!(!is_public(internal.parse().unwrap()), "{internal}");
        }
        for public in ["1.1.1.1", "93.184.215.14", "2606:4700::1111", "64:ff9b::101:101"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn destinations_have_one_spelling() {
        let parsed = |text| tunnel_origin(text).map(String::from);
        assert_eq!(parsed("Example.COM:443").unwrap(), "https://example.com/");
        assert_eq!(parsed("0x7f.1:8443").unwrap(), "https://127.0.0.1:8443/");
        assert_eq!(parsed("2130706433:80").unwrap(), "https://127.0.0.1:80/");
        assert_eq!(parsed("[::1]:443").unwrap(), "https://[::1]/");
        for bad in [
            "a.example",
            "a.example:0",
            "a.example:99999",
            "u@a.example:443",
            "a/b:443",
            ":443",
            "[::1]",
        ] {
            assert_eq!(parsed(bad), None, "{bad}");
        }
    }
}
