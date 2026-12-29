//! Who gets into a page of the control plane, with a link or at an identity
//! provider, and that whatever they do there is recorded first. The dashboard
//! and the fleet page share it.

use crate::oidc::{Flow, Provider, Reason};
use crate::roles::{PROVIDER, People, Person, Right, Role, RoleChange};
use crate::wire::{Headers, Reply};
use crate::{Approver, ResolveError, system_clock};
use agent_os_contracts::{EventKind, sha256_hex};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::TcpListener;
use std::sync::{Mutex, MutexGuard};
use url::form_urlencoded;

pub(crate) const STYLE: &str = include_str!("../assets/dashboard.css");
pub(crate) const ICON: &str = include_str!("../assets/icon.svg");
const SIGN_IN: &str = include_str!("../assets/sign-in.html");

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
     frame-ancestors 'none'";
/// Attempts to sign in at the provider that are under way.
const MAX_FLOWS: usize = 256;
/// Failures recorded per minute that did not begin here. Any web page can send
/// a browser here to cause them; all of them are refused.
const MAX_STRAYS: u32 = 10;

/// A browser that is signed in.
struct Session {
    /// Token digest of the person when they signed in. Another one, or none,
    /// means that their role was changed since, which ends the session.
    token_sha256: String,
    csrf: String,
    until: u64,
}

/// Who is signed in, and who is about to be.
#[derive(Default)]
struct Entrance {
    /// By the digest of the cookie, so that looking one up says nothing about
    /// the others.
    sessions: HashMap<String, Session>,
    /// By their `state`.
    flows: HashMap<String, Flow>,
    /// The minute of the last stray failure, and how many it had.
    strays: (u64, u32),
}

impl Entrance {
    fn session(&self, cookie: &str, now: u64) -> Option<&Session> {
        self.sessions.get(&sha256_hex(cookie)).filter(|session| now < session.until)
    }

    fn remember(&mut self, flow: Flow, now: u64) {
        self.flows.retain(|_, flow| now < flow.until);
        if self.flows.len() >= MAX_FLOWS {
            let oldest = self.flows.values().min_by_key(|f| f.until).map(|f| f.state.clone());
            oldest.map(|state| self.flows.remove(&state));
        }
        self.flows.insert(flow.state.clone(), flow);
    }

    /// Every attempt ends the first time the browser comes back from it.
    fn take(&mut self, state: &str, now: u64) -> Result<Flow, Reason> {
        self.flows.remove(state).filter(|flow| now < flow.until).ok_or("sign-in-expired")
    }

    fn is_worth_a_record(&mut self, now: u64) -> bool {
        let minute = now / 60_000;
        if self.strays.0 != minute {
            self.strays = (minute, 0);
        }
        self.strays.1 = self.strays.1.saturating_add(1);
        self.strays.1 <= MAX_STRAYS
    }
}

/// Access data for one run. Only `token` leaves the process, in the URL. It
/// lets the operator in; everybody else has a token of their own, or an account
/// at the provider.
pub(crate) struct Access {
    token: String,
    operator: Approver,
    port: u16,
    provider: Option<Provider>,
    entrance: Mutex<Entrance>,
    /// Held from looking at somebody's role until the new one is recorded.
    changing_roles: Mutex<()>,
}

/// Somebody at the page.
pub(crate) struct Visit {
    pub person: Person,
    /// Proves that a request came from the page.
    pub csrf: String,
    cookie: String,
}

pub(crate) fn secret() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Compares digests, so the time it takes says nothing about the secret.
fn matches(given: Option<&str>, secret: &str) -> bool {
    given.is_some_and(|given| sha256_hex(given) == sha256_hex(secret))
}

/// `message` is part of the program, so it cannot bring markup.
fn sign_in_page(status: u16, message: &'static str) -> Reply {
    Reply::new(status, "text/html; charset=utf-8", SIGN_IN.replace("{message}", message))
}

pub(crate) fn style() -> Reply {
    Reply::new(200, "text/css; charset=utf-8", STYLE)
}

pub(crate) fn icon() -> Reply {
    Reply::new(200, "image/svg+xml", ICON)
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

/// Reads who has a role now.
type Roles<'a> = &'a dyn Fn() -> Result<People, Reply>;

/// Records in the log of `operator` what somebody does.
pub(crate) fn note_deed(
    operator: &Approver,
    name: Option<&str>,
    role: Option<Role>,
    action: &str,
    detail: &Value,
) -> Result<(), ResolveError> {
    let payload = json!({ "person": name, "role": role, "action": action, "detail": detail });
    operator.note(EventKind::ControlAction, &payload)
}

impl Access {
    /// Returns it with the URL that lets the operator in, or that only opens
    /// the page if links are turned off.
    pub fn new(
        listener: &TcpListener,
        operator: Approver,
        provider: Option<Provider>,
    ) -> io::Result<(Self, String)> {
        let address = listener.local_addr()?;
        let access = Self {
            token: secret()?,
            operator,
            port: address.port(),
            provider,
            entrance: Mutex::default(),
            changing_roles: Mutex::new(()),
        };
        let url = match access.has_links() {
            true => format!("http://{address}/?token={}", access.token),
            false => format!("http://{address}/"),
        };
        Ok((access, url))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn has_links(&self) -> bool {
        self.provider.as_ref().is_none_or(|provider| provider.config.links)
    }

    fn entrance(&self) -> Result<MutexGuard<'_, Entrance>, Reply> {
        self.entrance.lock().map_err(|_| failure(500, "the page failed; restart it"))
    }

    /// The operator, who has the key and no token digest, and all with a role,
    /// each with the digest of their token.
    pub fn everybody(&self, people: &People) -> Vec<(Person, String)> {
        let operator = Person {
            approver: self.operator.clone(),
            role: Role::Admin,
            tenants: BTreeSet::new(),
            has_account: false,
            is_operator: true,
        };
        let others = people.iter().map(|(name, member)| {
            let person = Person {
                approver: self.operator.named(name),
                role: member.role,
                tenants: member.tenants.clone(),
                has_account: member.account_sha256.is_some(),
                is_operator: false,
            };
            (person, member.token_sha256.clone())
        });
        std::iter::once((operator, String::new())).chain(others).collect()
    }

    /// Answers what somebody may ask for who is not signed in yet.
    pub fn answer_anybody(
        &self,
        (method, path, query): (&str, &str, &str),
        headers: &Headers,
        roles: Roles<'_>,
    ) -> Result<Option<Reply>, Reply> {
        let reply = match (method, path, &self.provider) {
            ("GET", "/", _) if !query.is_empty() => {
                let token = query.split('&').find_map(|pair| pair.strip_prefix("token="));
                let token = token.filter(|_| self.has_links());
                self.follow_link(token.ok_or_else(|| self.signed_out())?, &roles()?)?
            }
            ("GET", "/sso/start", Some(provider)) => self.start_sign_in(provider, headers)?,
            ("GET", "/sso/callback", Some(provider)) => {
                self.finish_sign_in(provider, headers, query, roles)?
            }
            // The page to sign in on needs them.
            ("GET", "/dashboard.css", Some(_)) => style(),
            ("GET", "/icon.svg", Some(_)) => icon(),
            _ => return Ok(None),
        };
        Ok(Some(reply))
    }

    /// Lets in whoever the token belongs to.
    fn follow_link(&self, token: &str, people: &People) -> Result<Reply, Reply> {
        let is_operator = matches(Some(token), &self.token);
        let mut everybody = self.everybody(people).into_iter();
        let known = everybody.find(|(person, digest)| {
            if person.is_operator { is_operator } else { *digest == sha256_hex(token) }
        });
        let (person, digest) = known.ok_or_else(|| self.signed_out())?;
        self.note(&person, "sign_in", &json!({}))?;
        // As good as the link itself, which can be opened again at any time.
        let cookie = self.open_session(digest, u64::MAX)?;
        // Takes the token out of the address bar.
        Ok(Reply::text(303, "").with("location", "/").with("set-cookie", &cookie))
    }

    /// Whoever the cookie belongs to, as long as they have the role they
    /// signed in with.
    pub fn signed_in(&self, headers: &Headers, people: &People) -> Result<Visit, Reply> {
        let cookie = cookie(headers, &self.cookie_name()).ok_or_else(|| self.signed_out())?;
        let session = self
            .entrance()?
            .session(cookie, system_clock())
            .map(|session| (session.token_sha256.clone(), session.csrf.clone()));
        let (digest, csrf) = session.ok_or_else(|| self.signed_out())?;
        let mut everybody = self.everybody(people).into_iter();
        let person = everybody.find(|(_, current)| *current == digest);
        let (person, _) = person.ok_or_else(|| self.signed_out())?;
        Ok(Visit { person, csrf, cookie: cookie.to_owned() })
    }

    /// Lets a browser in and returns the cookie for it. It has no `Secure`,
    /// because the page is served without TLS and only on this machine.
    fn open_session(&self, token_sha256: String, until: u64) -> Result<String, Reply> {
        let random = || secret().map_err(|e| failure(500, e));
        let (value, csrf) = (random()?, random()?);
        let mut entrance = self.entrance()?;
        let now = system_clock();
        entrance.sessions.retain(|_, session| now < session.until);
        entrance.sessions.insert(sha256_hex(&value), Session { token_sha256, csrf, until });
        Ok(format!("{}={value}; Path=/; HttpOnly; SameSite=Strict", self.cookie_name()))
    }

    /// Ends this session. The one at the provider goes on, and so does a link.
    pub fn sign_out(&self, visit: &Visit) -> Result<Reply, Reply> {
        // First of all, so that it ends even if that cannot be recorded.
        self.entrance()?.sessions.remove(&sha256_hex(&visit.cookie));
        self.note(&visit.person, "sign_out", &json!({}))?;
        let cookie =
            format!("{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0", self.cookie_name());
        Ok(json_reply(200, &json!({})).with("set-cookie", &cookie))
    }

    fn start_sign_in(&self, provider: &Provider, headers: &Headers) -> Result<Reply, Reply> {
        // One of the names of this machine, as was checked before.
        let host = headers.get("host").unwrap_or_default();
        let now = system_clock();
        let begun = provider.begin(format!("http://{host}/sso/callback"), now);
        let (to, flow) = match begun {
            Ok(begun) => begun,
            Err(reason) => return Err(self.stray(reason)?),
        };
        // `Lax`, because the provider's page is what leads back here.
        let cookie = format!(
            "{}={}; Path=/sso; HttpOnly; SameSite=Lax; Max-Age=600",
            self.flow_cookie(),
            flow.state
        );
        self.entrance()?.remember(flow, now);
        Ok(Reply::text(303, "").with("location", to.as_str()).with("set-cookie", &cookie))
    }

    /// The browser is back from the provider.
    fn finish_sign_in(
        &self,
        provider: &Provider,
        headers: &Headers,
        query: &str,
        roles: Roles<'_>,
    ) -> Result<Reply, Reply> {
        let given: HashMap<String, String> =
            form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        let text = |name: &str| given.get(name).map(String::as_str);
        let now = system_clock();
        // Only the browser that began it has the cookie. Otherwise a page could
        // sign somebody in as somebody else.
        let state = text("state").filter(|s| matches(cookie(headers, &self.flow_cookie()), s));
        let flow = state.ok_or("state-mismatch");
        let flow = match flow {
            Ok(state) => self.entrance()?.take(state, now),
            Err(reason) => Err(reason),
        };
        let flow = match flow {
            Ok(flow) => flow,
            Err(reason) => return Err(self.stray(reason)?),
        };
        let account = match (text("code"), text("iss")) {
            (_, Some(issuer)) if issuer != provider.config.issuer => Err("issuer-wrong"),
            (Some(code), _) if text("error").is_none() => provider.finish(&flow, code, now),
            _ => Err("provider-refused"),
        };
        let account = match account {
            Ok(account) => account,
            Err(reason) => return Err(self.refuse(None, &json!({ "reason": reason }))?),
        };

        let _one = self.changing_roles.lock().map_err(|_| failure(500, "a change failed"))?;
        let people = roles()?;
        // Somebody who is known keeps their name, whatever they call themselves now.
        let mut all = people.iter();
        let known = all.find(|(_, m)| m.account_sha256.as_ref() == Some(&account.sha256));
        let name = known.map_or(account.name.as_str(), |(name, _)| name);
        let is_free = known.is_some() || people.get(name).is_none();
        let is_free = is_free && people.can_be_called(name, self.operator.name());
        let detail = |outcome: &str, value: Value| {
            json!({
                "issuer": provider.config.issuer, "subject": account.subject,
                "groups": account.groups, outcome: value,
            })
        };
        if !is_free {
            return Err(self.refuse(Some(name), &detail("reason", "name-taken".into()))?);
        }
        let role = account.role.ok();
        let digest = match known {
            Some((_, m)) if Some(m.role) == role && m.tenants == account.tenants => {
                m.token_sha256.clone()
            }
            None if role.is_none() => String::new(),
            _ => {
                let digest = sha256_hex(secret().map_err(|e| failure(500, e))?);
                self.record_role(&RoleChange {
                    person: PROVIDER.to_owned(),
                    name: name.to_owned(),
                    role,
                    token_sha256: digest.clone(),
                    account_sha256: Some(account.sha256.clone()),
                    tenants: account.tenants.clone(),
                })?;
                digest
            }
        };
        let role = match account.role {
            Ok(role) => role,
            Err(reason) => return Err(self.refuse(Some(name), &detail("reason", reason.into()))?),
        };
        let minutes = provider.config.session_minutes.get();
        self.note_as(Some(name), Some(role), "sign_in", &detail("minutes", minutes.into()))?;
        let cookie = self.open_session(digest, now.saturating_add(u64::from(minutes) * 60_000))?;
        // A redirect would still count as coming from the provider's site, and
        // the browser would leave out the strict cookie.
        Ok(Reply::text(200, "Signed in.")
            .with("refresh", "0; url=/")
            .with("set-cookie", &cookie)
            .with("set-cookie", &self.no_flow()))
    }

    /// An answer to somebody who did not get in, once that is on record.
    fn refuse(&self, name: Option<&str>, detail: &Value) -> Result<Reply, Reply> {
        self.note_as(name, None, "sign_in_failed", detail)?;
        let reply = match detail["reason"].as_str() {
            Some("no-role") => {
                sign_in_page(403, "Your account is in no group that has a role here.")
            }
            Some("no-tenant") => {
                sign_in_page(403, "Your account is in no group that may see a tenant here.")
            }
            Some("provider-unreachable") => {
                sign_in_page(502, "The identity provider cannot be reached.")
            }
            _ => sign_in_page(401, "You were not signed in. The log has the reason."),
        };
        Ok(reply.with("set-cookie", &self.no_flow()))
    }

    /// The same for a failure that anybody can cause.
    fn stray(&self, reason: Reason) -> Result<Reply, Reply> {
        if self.entrance()?.is_worth_a_record(system_clock()) {
            return self.refuse(None, &json!({ "reason": reason }));
        }
        Ok(sign_in_page(503, "Too many attempts failed. Try again in a minute."))
    }

    /// Nothing is done that could not be recorded.
    pub fn note(&self, person: &Person, action: &str, detail: &Value) -> Result<(), Reply> {
        self.note_as(Some(person.approver.name()), Some(person.role), action, detail)
    }

    fn note_as(
        &self,
        name: Option<&str>,
        role: Option<Role>,
        action: &str,
        detail: &Value,
    ) -> Result<(), Reply> {
        note_deed(&self.operator, name, role, action, detail).map_err(|e| failure(500, e))
    }

    fn record_role(&self, change: &RoleChange) -> Result<(), Reply> {
        let noted = self.operator.note(EventKind::RoleChanged, &json!(change));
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

    /// Every change ends what the person signed in with before. `roles` can
    /// refuse it, too.
    pub fn change_role(
        &self,
        person: &Person,
        roles: Roles<'_>,
        name: &str,
        role: Option<Role>,
        tenants: BTreeSet<String>,
    ) -> Result<Reply, Reply> {
        let _one = self.changing_roles.lock().map_err(|_| failure(500, "a change failed"))?;
        let people = roles()?;
        let known = people.get(name);
        if !people.can_be_called(name, self.operator.name()) {
            return Err(failure(
                422,
                "this name is taken, or has something else than letters, digits, - and _",
            ));
        }
        if role.is_none() && known.is_none() {
            return Err(failure(404, "nobody has this name"));
        }
        if role.is_some() && known.is_some_and(|member| member.account_sha256.is_some()) {
            return Err(failure(409, "this role comes from the groups at the identity provider"));
        }
        if role.is_some() && !self.has_links() {
            return Err(failure(409, "links are turned off in the configuration"));
        }
        let token = secret().map_err(|e| failure(500, e))?;
        self.record_role(&RoleChange {
            person: person.approver.name().to_owned(),
            name: name.to_owned(),
            role,
            token_sha256: sha256_hex(&token),
            account_sha256: None,
            tenants,
        })?;
        Ok(json_reply(200, &json!({ "token": role.map(|_| token) })))
    }

    /// Cookies are shared between ports, so the name says which one.
    fn cookie_name(&self) -> String {
        format!("agenttaint_{}", self.port)
    }

    /// The browser that signs in at the provider. Not the session's cookie, so
    /// that a session lasts until there is another.
    fn flow_cookie(&self) -> String {
        format!("agenttaint_{}_flow", self.port)
    }

    fn no_flow(&self) -> String {
        format!("{}=; Path=/sso; HttpOnly; SameSite=Lax; Max-Age=0", self.flow_cookie())
    }

    fn signed_out(&self) -> Reply {
        match (&self.provider, self.has_links()) {
            (None, _) => {
                let text = "Open the address that the `agenttaint-gateway` command printed.";
                Reply::text(401, text)
            }
            (Some(_), true) => {
                sign_in_page(401, "If you were given a link, you can open it instead.")
            }
            (Some(_), false) => sign_in_page(401, "Your groups there decide what you may do here."),
        }
    }
}

/// Browsers name the origin of every request that changes something.
pub(crate) fn demand_origin(headers: &Headers, csrf: &str) -> Result<(), Reply> {
    if headers.get("origin").is_some() && matches(headers.get("x-csrf-token"), csrf) {
        return Ok(());
    }
    Err(failure(403, "the request did not come from this page"))
}

fn cookie<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    let cookies = headers.get("cookie").unwrap_or_default().split(';');
    cookies.filter_map(|c| c.trim().split_once('=')).find(|(n, _)| *n == name).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invariant_15_a_session_ends_when_its_time_is_over() {
        let mut entrance = Entrance::default();
        let session = Session { token_sha256: "t".into(), csrf: "c".into(), until: 100 };
        entrance.sessions.insert(sha256_hex("cookie"), session);
        assert!(entrance.session("cookie", 99).is_some());
        assert!(entrance.session("cookie", 100).is_none());
        assert!(entrance.session(&sha256_hex("cookie"), 99).is_none());
        assert!(entrance.session("", 99).is_none());
    }

    #[test]
    fn failures_that_anybody_can_cause_do_not_fill_the_log() {
        let mut entrance = Entrance::default();
        let recorded = |entrance: &mut Entrance, now| {
            (0..100).filter(|_| entrance.is_worth_a_record(now)).count()
        };
        assert_eq!(recorded(&mut entrance, 60_000), 10);
        assert_eq!(recorded(&mut entrance, 119_999), 0);
        assert_eq!(recorded(&mut entrance, 120_000), 10);
    }
}
