//! An OpenID Connect provider on this machine. It holds the dashboard to the
//! protocol, and signs whatever a test wants it to.
#![allow(dead_code)]

use super::net::{body, header, send, status, with_length};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use url::{Url, form_urlencoded};

pub const CLIENT: &str = "dash board";
pub const SECRET: &str = "s3cret: of the client";

#[derive(Clone)]
pub struct Signer {
    pub kid: String,
    key: Arc<EcdsaKeyPair>,
}

impl Signer {
    pub fn new(kid: &str) -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        Self { kid: kid.into(), key: Arc::new(key) }
    }

    fn public(&self) -> Value {
        let point = self.key.public_key().as_ref();
        let (x, y) = (encode(&point[1..33]), encode(&point[33..]));
        json!({"kty": "EC", "crv": "P-256", "use": "sig", "kid": self.kid, "x": x, "y": y})
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let text = format!("{}.{}", encode(header.to_string()), encode(claims.to_string()));
        let signature = self.key.sign(&SystemRandom::new(), text.as_bytes()).unwrap();
        format!("{text}.{}", encode(signature))
    }
}

/// What the provider does next.
pub struct Conduct {
    /// Who is signed in at the provider: claims in addition to the usual ones,
    /// or in their place. `null` leaves one out.
    pub claims: Value,
    pub header: Value,
    pub signer: Signer,
    pub published: Vec<Signer>,
    /// The same for the discovery document.
    pub document: Value,
    /// Parameters it sends the browser back with, in place of the usual ones.
    pub back: Value,
    /// Codes that can be redeemed, with what they were asked for with.
    codes: HashMap<String, HashMap<String, String>>,
    /// Everything that has no place in a log.
    pub secrets: Vec<String>,
}

pub struct Provider {
    pub issuer: String,
    conduct: Arc<Mutex<Conduct>>,
}

fn encode(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn merge(mut value: Value, changes: &Value) -> Value {
    let all: &mut Map<_, _> = value.as_object_mut().unwrap();
    all.extend(changes.as_object().unwrap().clone());
    all.retain(|_, value| !value.is_null());
    value
}

fn pairs(text: &str) -> HashMap<String, String> {
    form_urlencoded::parse(text.as_bytes()).into_owned().collect()
}

impl Provider {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // Not the name the dashboard has, so a browser takes it for another site.
        let issuer = format!("http://localhost:{}/realm", listener.local_addr().unwrap().port());
        let signer = Signer::new("first");
        let conduct = Arc::new(Mutex::new(Conduct {
            claims: json!({}),
            header: json!({}),
            published: vec![signer.clone()],
            signer,
            document: json!({}),
            back: json!({}),
            codes: HashMap::new(),
            secrets: vec![SECRET.into()],
        }));
        let (own, shared) = (issuer.clone(), Arc::clone(&conduct));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                answer(stream, &own, &mut shared.lock().unwrap());
            }
        });
        Self { issuer, conduct }
    }

    pub fn conduct(&self) -> MutexGuard<'_, Conduct> {
        self.conduct.lock().unwrap()
    }

    pub fn is(&self, subject: &str, name: &str, groups: Value) {
        let claims = json!({"sub": subject, "preferred_username": name, "groups": groups});
        self.conduct().claims = claims;
    }
}

fn read(stream: &mut TcpStream) -> Option<String> {
    let mut text = String::new();
    let mut part = [0; 4096];
    loop {
        let count = stream.read(&mut part).ok().filter(|count| *count > 0)?;
        text.push_str(std::str::from_utf8(&part[..count]).unwrap());
        let Some((head, rest)) = text.split_once("\r\n\r\n") else { continue };
        let length = head.lines().find_map(|l| l.strip_prefix("content-length: "));
        if rest.len() >= length.map_or(0, |l| l.parse().unwrap()) {
            return Some(text);
        }
    }
}

fn answer(mut stream: TcpStream, issuer: &str, conduct: &mut Conduct) {
    // A browser may open connections that it does not use.
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let Some(request) = read(&mut stream) else { return };
    let mut words = request.split(' ');
    let (method, target) = (words.next().unwrap(), words.next().unwrap());
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, content, location) = match (method, path) {
        ("GET", "/realm/.well-known/openid-configuration") => {
            let document = json!({
                "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize?ui=en"),
                "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/keys"),
            });
            (200, merge(document, &conduct.document), None)
        }
        ("GET", "/realm/keys") => {
            let keys: Vec<_> = conduct.published.iter().map(Signer::public).collect();
            (200, json!({ "keys": keys }), None)
        }
        // Everybody is already signed in here.
        ("GET", "/realm/authorize") => {
            let asked = pairs(query);
            let code = format!("code-{}", conduct.secrets.len());
            let back = json!({"code": code, "state": asked["state"], "iss": issuer});
            let back = merge(back, &conduct.back);
            let mut to = Url::parse(&asked["redirect_uri"]).unwrap();
            let back = back.as_object().unwrap().iter().map(|(n, v)| (n, v.as_str().unwrap()));
            to.query_pairs_mut().extend_pairs(back);
            conduct.secrets.push(code.clone());
            conduct.codes.insert(code, asked);
            (303, json!({}), Some(to))
        }
        ("POST", "/realm/token") => match redeem(&request, issuer, conduct) {
            Some(tokens) => (200, tokens, None),
            None => (400, json!({"error": "invalid_grant"}), None),
        },
        _ => (404, json!({}), None),
    };
    let location = location.map_or(String::new(), |to| format!("Location: {to}\r\n"));
    let text = content.to_string();
    let head = format!("HTTP/1.1 {status} X\r\n{location}Content-Type: application/json\r\n");
    let head = format!("{head}Connection: close\r\nContent-Length: {}\r\n\r\n", text.len());
    let _ = stream.write_all((head + &text).as_bytes());
}

/// Checks everything that a provider has to.
fn redeem(request: &str, issuer: &str, conduct: &mut Conduct) -> Option<Value> {
    let form = pairs(body(request));
    let asked = conduct.codes.remove(&form["code"])?;
    let verifier = &form["code_verifier"];
    conduct.secrets.push(verifier.clone());
    let encoded = |text: &str| form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
    let pair = STANDARD.encode(format!("{}:{}", encoded(CLIENT), encoded(SECRET)));
    let is_right = verifier.len() >= 43
        && asked["code_challenge_method"] == "S256"
        && asked["code_challenge"] == encode(digest(&SHA256, verifier.as_bytes()))
        && asked["response_type"] == "code"
        && asked["scope"].split(' ').any(|scope| scope == "openid")
        && form["grant_type"] == "authorization_code"
        && form["redirect_uri"] == asked["redirect_uri"]
        && request.contains(&format!("authorization: Basic {pair}\r\n"))
        && [&asked, &form].iter().all(|given| given["client_id"] == CLIENT);
    if !is_right {
        return None;
    }
    let claims = json!({
        "iss": issuer, "aud": CLIENT, "iat": now(), "exp": now() + 300, "nonce": asked["nonce"],
    });
    let claims = merge(claims, &conduct.claims);
    let header = merge(json!({"alg": "ES256", "kid": conduct.signer.kid}), &conduct.header);
    let token = conduct.signer.sign(&header, &claims);
    let access = format!("access-{}", conduct.secrets.len());
    conduct.secrets.extend([token.clone(), access.clone()]);
    Some(json!({"id_token": token, "access_token": access, "token_type": "Bearer"}))
}

/// Keeps cookies as a browser does.
pub struct Browser {
    pub address: SocketAddr,
    pub cookies: BTreeMap<String, String>,
    /// Where the page gets its state from.
    pub home: &'static str,
}

impl Browser {
    pub fn new(address: SocketAddr, home: &'static str) -> Self {
        Self { address, cookies: BTreeMap::new(), home }
    }

    fn head(&self) -> String {
        let cookies: Vec<_> = self.cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
        format!("Host: {}\r\nCookie: {}\r\n", self.address, cookies.join("; "))
    }

    pub fn get(&mut self, path: &str) -> String {
        let answer = send(self.address, &format!("GET {path} HTTP/1.1\r\n{}\r\n", self.head()));
        for line in answer.lines().take_while(|line| !line.is_empty()) {
            let Some(cookie) = line.strip_prefix("set-cookie: ") else { continue };
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            assert!(cookie.contains("; HttpOnly; SameSite="), "{cookie}");
            match cookie.contains("Max-Age=0") {
                true => _ = self.cookies.remove(name),
                false => _ = self.cookies.insert(name.into(), value.into()),
            }
        }
        answer
    }

    /// Goes to the provider and stops before it comes back; returns with what.
    pub fn go(&mut self) -> String {
        let answer = self.get("/sso/start");
        assert_eq!(status(&answer), 303, "{answer}");
        let to = Url::parse(header(&answer, "location").unwrap()).unwrap();
        let there = to.socket_addrs(|| None).unwrap().into_iter().find(|a| a.is_ipv4()).unwrap();
        let target = &to[url::Position::BeforePath..];
        let answer = send(there, &format!("GET {target} HTTP/1.1\r\nHost: {there}\r\n\r\n"));
        let back = answer.lines().find_map(|l| l.strip_prefix("Location: ")).unwrap();
        back.strip_prefix(&format!("http://{}", self.address)).unwrap().to_owned()
    }

    pub fn sign_in(&mut self) -> String {
        let back = self.go();
        self.get(&back)
    }

    pub fn state(&mut self) -> Value {
        let answer = self.get(self.home);
        assert_eq!(status(&answer), 200, "{answer}");
        serde_json::from_str(body(&answer)).unwrap()
    }

    pub fn post(&self, path: &str, headers: &str, content: &Value) -> u16 {
        let head = format!("POST {path} HTTP/1.1\r\n{}{headers}", self.head());
        status(&send(self.address, &with_length(&head, &content.to_string())))
    }

    pub fn call(&mut self, path: &str, content: &Value) -> u16 {
        let csrf = self.state()["csrf"].as_str().unwrap().to_owned();
        let own = format!("Origin: http://{}\r\nX-CSRF-Token: {csrf}\r\n", self.address);
        self.post(path, &own, content)
    }
}
