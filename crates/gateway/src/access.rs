//! Who gets into a page of the control plane, and that whatever they do there
//! is recorded first. The dashboard and the fleet page share it.

use crate::Approver;
use crate::roles::{People, Person, Right, Role, RoleChange};
use crate::wire::{Headers, Reply};
use agent_os_contracts::{EventKind, sha256_hex};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io;
use std::net::TcpListener;

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";

/// Access data for one run. Only `token` leaves the process, in the URL. It
/// lets the operator in; everybody else has a token of their own.
pub(crate) struct Access {
    token: String,
    cookie: String,
    csrf: String,
    operator: Approver,
    port: u16,
}

fn secret() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Compares digests, so the time it takes says nothing about the secret.
fn matches(given: Option<&str>, secret: &str) -> bool {
    given.is_some_and(|given| sha256_hex(given) == sha256_hex(secret))
}

/// A secret of its own for everybody, which ends with their token.
fn derived(secret: &str, token_sha256: &str) -> String {
    sha256_hex(format!("{secret}{token_sha256}"))
}

pub(crate) fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|_| failure(400, "malformed request"))
}

pub(crate) fn json_reply(status: u16, value: &Value) -> Reply {
    Reply::new(status, "application/json", value.to_string())
}

pub(crate) fn failure(status: u16, text: impl std::fmt::Display) -> Reply {
    json_reply(status, &json!({ "error": text.to_string() }))
}

/// What every answer tells the browser.
pub(crate) fn protected(reply: Reply) -> Reply {
    reply
        .with("content-security-policy", CONTENT_SECURITY_POLICY)
        .with("cache-control", "no-store")
        .with("referrer-policy", "no-referrer")
        .with("x-frame-options", "DENY")
        .with("cross-origin-opener-policy", "same-origin")
        .with("cross-origin-resource-policy", "same-origin")
}

/// Everybody who may sign in, with the digest of their token.
pub(crate) type Everybody = Vec<(Person, String)>;

impl Access {
    /// Returns it with the URL that lets the operator in.
    pub fn new(listener: &TcpListener, operator: Approver) -> io::Result<(Self, String)> {
        let address = listener.local_addr()?;
        let (token, cookie, csrf) = (secret()?, secret()?, secret()?);
        let url = format!("http://{address}/?token={token}");
        Ok((Self { token, cookie, csrf, operator, port: address.port() }, url))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The operator, who has the key and no token digest, and all with a role.
    pub fn everybody(&self, people: &People) -> Everybody {
        let operator = Person {
            approver: self.operator.clone(),
            role: Role::Admin,
            tenants: BTreeSet::new(),
            is_operator: true,
        };
        let others = people.iter().map(|(name, member)| {
            let person = Person {
                approver: self.operator.named(name),
                role: member.role,
                tenants: member.tenants.clone(),
                is_operator: false,
            };
            (person, member.token_sha256.clone())
        });
        std::iter::once((operator, String::new())).chain(others).collect()
    }

    /// Lets in whoever the token belongs to, and takes it out of the address
    /// bar.
    pub fn enter(&self, token: Option<&str>, everybody: Everybody) -> Result<Reply, Reply> {
        let is_operator = matches(token, &self.token);
        let known = token.and_then(|token| {
            everybody.into_iter().find(|(person, digest)| {
                if person.is_operator { is_operator } else { *digest == sha256_hex(token) }
            })
        });
        let (person, digest) = known.ok_or_else(signed_out)?;
        self.note(&person, "sign_in", &json!({}))?;
        let cookie = derived(&self.cookie, &digest);
        let cookie = format!("{}={cookie}; Path=/; HttpOnly; SameSite=Strict", self.cookie_name());
        Ok(Reply::text(303, "").with("location", "/").with("set-cookie", &cookie))
    }

    /// Whoever the cookie belongs to, as long as they have the role they
    /// signed in with, and their CSRF token.
    pub fn signed_in(
        &self,
        headers: &Headers,
        everybody: Everybody,
    ) -> Result<(Person, String), Reply> {
        let name = self.cookie_name();
        let cookies = headers.get("cookie").unwrap_or_default().split(';');
        let ours = cookies.filter_map(|c| c.trim().split_once('=')).find(|(n, _)| *n == name);
        let given = ours.map(|(_, value)| value);
        let mut everybody = everybody.into_iter();
        let (person, digest) = everybody
            .find(|(_, digest)| matches(given, &derived(&self.cookie, digest)))
            .ok_or_else(signed_out)?;
        Ok((person, derived(&self.csrf, &digest)))
    }

    /// Nothing is done that could not be recorded.
    pub fn note(&self, person: &Person, action: &str, detail: &Value) -> Result<(), Reply> {
        let payload = json!({
            "person": person.approver.name(), "role": person.role,
            "action": action, "detail": detail,
        });
        let noted = person.approver.note(EventKind::ControlAction, &payload);
        noted.map_err(|e| failure(500, e))
    }

    /// Refuses what the person's role does not allow, and records the attempt.
    pub fn demand(&self, person: &Person, right: Right) -> Result<(), Reply> {
        if person.may(right) {
            return Ok(());
        }
        self.note(person, "refused", &json!({ "right": right }))?;
        Err(failure(403, "your role does not allow this"))
    }

    /// Every change ends what the person signed in with before.
    pub fn change_role(
        &self,
        person: &Person,
        people: &People,
        name: &str,
        role: Option<Role>,
        tenants: BTreeSet<String>,
    ) -> Result<Reply, Reply> {
        if !people.can_be_called(name, self.operator.name()) {
            return Err(failure(
                422,
                "this name is taken, or has something else than letters, digits, - and _",
            ));
        }
        if role.is_none() && people.iter().all(|(known, _)| known != name) {
            return Err(failure(404, "nobody has this name"));
        }
        let token = secret().map_err(|e| failure(500, e))?;
        let change = RoleChange {
            person: person.approver.name().to_owned(),
            name: name.to_owned(),
            role,
            token_sha256: sha256_hex(&token),
            tenants,
        };
        let noted = person.approver.note(EventKind::RoleChanged, &json!(change));
        noted.map_err(|e| failure(500, e))?;
        Ok(json_reply(200, &json!({ "token": role.map(|_| token) })))
    }

    /// Cookies are shared between ports, so the name says which one.
    fn cookie_name(&self) -> String {
        format!("agenttaint_{}", self.port)
    }
}

/// Browsers name the origin of every request that changes something.
pub(crate) fn demand_origin(headers: &Headers, csrf: &str) -> Result<(), Reply> {
    if headers.get("origin").is_some() && matches(headers.get("x-csrf-token"), csrf) {
        return Ok(());
    }
    Err(failure(403, "the request did not come from this page"))
}

fn signed_out() -> Reply {
    Reply::text(401, "Open the address that the `agenttaint-gateway` command printed.")
}
