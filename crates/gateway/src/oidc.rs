//! Signing in at an OpenID Connect provider: the authorization code flow with
//! PKCE, and the check of the ID token that comes out of it.
//!
//! What goes wrong is told by a fixed code. Nothing the provider or the
//! browser sent is part of it, so it can go to the log and to the page.

use crate::config::{SignInConfig, is_private};
use crate::mcp_http::Upstream;
use crate::{Role, access::secret};
use agent_os_contracts::sha256_hex;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
    RsaPublicKeyComponents, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::time::Duration;
use url::{Url, form_urlencoded};

/// How far the provider's clock may be off, in seconds.
const CLOCK_SKEW: f64 = 60.0;
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER: u64 = 1 << 20;
const MAX_TOKEN: usize = 64 << 10;
/// How long somebody can take at the provider.
const MAX_WAIT_MS: u64 = 10 * 60 * 1000;
/// Characters of a person's own name that are kept.
const MAX_LABEL: usize = 40;

/// Why somebody did not get in.
pub type Reason = &'static str;

/// One attempt to sign in, from the redirect to the provider until the browser
/// is back.
pub(crate) struct Flow {
    pub state: String,
    nonce: String,
    /// Proves to the provider that whoever redeems the code also asked for it.
    verifier: String,
    redirect: String,
    token_endpoint: Url,
    jwks_uri: Url,
    pub until: u64,
}

/// Somebody the provider vouches for.
pub(crate) struct Account {
    /// Readable, and unique because of its end. People can choose their own
    /// name at many providers, so it says nothing about who they are.
    pub name: String,
    pub sha256: String,
    pub subject: String,
    /// Those of the person's groups that count here.
    pub groups: Vec<String>,
    /// What these groups give, or why it is not enough to get in.
    pub role: Result<Role, Reason>,
    pub tenants: BTreeSet<String>,
}

pub(crate) struct Provider {
    pub config: SignInConfig,
    client_secret: Option<String>,
    /// What each group sees of a fleet. None on the page of a single gateway.
    tenants: Option<BTreeMap<String, BTreeSet<String>>>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
}

fn read_secret(path: &Path) -> io::Result<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    match text.trim() {
        "" => Err(io::Error::other(format!("{} is empty", path.display()))),
        text => Ok(text.to_owned()),
    }
}

impl Provider {
    pub fn new(config: SignInConfig) -> io::Result<Self> {
        let client_secret = config.client_secret_file.as_deref().map(read_secret).transpose()?;
        Ok(Self { config, client_secret, tenants: None })
    }

    /// Nobody gets in without a group that sees one of the tenants, either.
    pub fn for_fleet(
        config: SignInConfig,
        tenants: BTreeMap<String, BTreeSet<String>>,
    ) -> io::Result<Self> {
        Ok(Self { tenants: Some(tenants), ..Self::new(config)? })
    }

    /// Where to send the browser, and what to remember until it is back at
    /// `redirect`.
    pub fn begin(&self, redirect: String, now: u64) -> Result<(Url, Flow), Reason> {
        let issuer = &self.config.issuer;
        let place = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let place = Url::parse(&place).map_err(|_| "provider-malformed")?;
        let found = Discovery::deserialize(fetch(place, None)?);
        let found = found.map_err(|_| "provider-malformed")?;
        // Otherwise one provider could pass for another.
        if found.issuer != *issuer {
            return Err("issuer-wrong");
        }
        if ![&found.authorization_endpoint, &found.token_endpoint, &found.jwks_uri]
            .into_iter()
            .all(is_private)
        {
            return Err("provider-malformed");
        }
        let random = || secret().map_err(|_| "no-randomness");
        let flow = Flow {
            state: random()?,
            nonce: random()?,
            verifier: random()?,
            redirect,
            token_endpoint: found.token_endpoint,
            jwks_uri: found.jwks_uri,
            until: now.saturating_add(MAX_WAIT_MS),
        };
        let scope = format!("openid {}", self.config.scopes.join(" "));
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, flow.verifier.as_bytes()));
        let mut to = found.authorization_endpoint;
        to.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &flow.redirect),
            ("scope", scope.trim_end()),
            ("state", &flow.state),
            ("nonce", &flow.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        Ok((to, flow))
    }

    /// Redeems the code the browser came back with. The keys are fetched every
    /// time, so a new one works at once and one that was withdrawn never does.
    pub fn finish(&self, flow: &Flow, code: &str, now: u64) -> Result<Account, Reason> {
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let client_id = self.config.client_id.as_str();
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &flow.redirect),
            ("code_verifier", &flow.verifier),
            ("client_id", client_id),
        ]);
        let encoded =
            |text: &str| form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
        let authorization = self.client_secret.as_deref().map(|secret| {
            let pair = format!("{}:{}", encoded(client_id), encoded(secret));
            format!("Basic {}", STANDARD.encode(pair))
        });
        let body = form.finish();
        let answer = fetch(flow.token_endpoint.clone(), Some((&body, authorization.as_deref())))?;
        let Tokens { id_token } = Tokens::deserialize(answer).map_err(|_| "provider-malformed")?;
        let keys = fetch(flow.jwks_uri.clone(), None)?;
        let expected = Expected { issuer: &self.config.issuer, client_id, nonce: &flow.nonce, now };
        self.account(&verify(&id_token, &keys, &expected)?)
    }

    fn account(&self, claims: &Map<String, Value>) -> Result<Account, Reason> {
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let subject = text("sub").filter(|sub| (1..=255).contains(&sub.len()));
        let subject = subject.ok_or("token-malformed")?.to_owned();
        let sha256 = sha256_hex(json!([self.config.issuer, subject]).to_string());
        let own = ["preferred_username", "email", "name"].into_iter().find_map(text);
        let label: String = own.unwrap_or_default().chars().take(MAX_LABEL).collect();
        let label = label.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
        let label = Some(label.trim_matches('-')).filter(|l| !l.is_empty()).unwrap_or("person");
        let name = format!("{label}-{}", sha256.chars().take(12).collect::<String>());
        let groups = match claims.get(&self.config.groups_claim) {
            Some(Value::Array(groups)) => groups.iter().filter_map(Value::as_str).collect(),
            Some(Value::String(group)) => vec![group.as_str()],
            _ => Vec::new(),
        };
        // Nobody has two roles: the first in the order of `Role::ALL` counts.
        let role = groups.iter().filter_map(|g| self.config.roles.get(*g)).min();
        let mut role = role.copied().ok_or("no-role");
        let sees = |group: &str| self.tenants.as_ref()?.get(group);
        let tenants: BTreeSet<_> =
            groups.iter().filter_map(|g| sees(g)).flatten().cloned().collect();
        if self.tenants.is_some() && tenants.is_empty() {
            role = role.and(Err("no-tenant"));
        }
        let counts = |g: &&str| self.config.roles.contains_key(*g) || sees(g).is_some();
        let groups = groups.into_iter().filter(counts).map(str::to_owned).collect();
        Ok(Account { name, sha256, subject, groups, role, tenants })
    }
}

/// Reads JSON from the provider; with a form and an authorization, sends them.
fn fetch(url: Url, form: Option<(&str, Option<&str>)>) -> Result<Value, Reason> {
    let upstream = Upstream::new(url).map_err(|_| "provider-unreachable")?;
    let mut headers = vec![("accept", "application/json")];
    if let Some((_, authorization)) = form {
        headers.push(("content-type", "application/x-www-form-urlencoded"));
        headers.extend(authorization.map(|value| ("authorization", value)));
    }
    let method = if form.is_some() { "POST" } else { "GET" };
    let socket = upstream.connect().map_err(|_| "provider-unreachable")?;
    socket.set_read_timeout(Some(TIMEOUT)).map_err(|_| "provider-unreachable")?;
    let answer = upstream.send(socket, method, &headers, form.map(|(body, _)| body.as_bytes()));
    let mut answer = answer.map_err(|_| "provider-unreachable")?;
    match answer.status {
        200 => {}
        400..=499 if form.is_some() => return Err("provider-refused"),
        _ => return Err("provider-unreachable"),
    }
    let body = answer.body.read_all(MAX_ANSWER).map_err(|_| "provider-malformed")?;
    serde_json::from_slice(&body).map_err(|_| "provider-malformed")
}

/// What an ID token has to say to count.
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    /// In milliseconds.
    pub now: u64,
}

/// The algorithms that are accepted. `none` and those with a shared secret are
/// not among them, so a public key can never be taken for a secret.
#[derive(Clone, Copy, Deserialize)]
enum Algorithm {
    RS256,
    PS256,
    ES256,
}

/// A public key of the provider (RFC 7517).
#[derive(Deserialize)]
struct Key {
    kty: String,
    kid: Option<String>,
    r#use: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

fn decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

impl Key {
    /// Whether the key was made for this. The key decides, not the token.
    fn is_for(&self, algorithm: Algorithm, name: &str) -> bool {
        let is_kind = match algorithm {
            Algorithm::RS256 | Algorithm::PS256 => self.kty == "RSA",
            Algorithm::ES256 => self.kty == "EC" && self.crv.as_deref() == Some("P-256"),
        };
        is_kind
            && self.r#use.as_deref().is_none_or(|purpose| purpose == "sig")
            && self.alg.as_deref().is_none_or(|own| own == name)
    }

    fn has_signed(&self, algorithm: Algorithm, text: &[u8], signature: &[u8]) -> Option<()> {
        let field = |value: &Option<String>| decode(value.as_deref()?);
        let parameters = match algorithm {
            Algorithm::RS256 => &RSA_PKCS1_2048_8192_SHA256,
            Algorithm::PS256 => &RSA_PSS_2048_8192_SHA256,
            Algorithm::ES256 => {
                let (x, y) = (field(&self.x)?, field(&self.y)?);
                if (x.len(), y.len()) != (32, 32) {
                    return None;
                }
                let point = [&[4], x.as_slice(), &y].concat();
                let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
                return key.verify(text, signature).ok();
            }
        };
        let key = RsaPublicKeyComponents { n: field(&self.n)?, e: field(&self.e)? };
        key.verify(parameters, text, signature).ok()
    }
}

/// The claims of an ID token, if one of the provider's `keys` signed it and it
/// was made for this client, this attempt and this time.
pub fn verify(
    token: &str,
    keys: &Value,
    expected: &Expected<'_>,
) -> Result<Map<String, Value>, Reason> {
    #[derive(Deserialize)]
    struct Header {
        alg: String,
        kid: Option<String>,
        crit: Option<Value>,
    }
    const MALFORMED: Reason = "token-malformed";
    let (signed, signature) = token.rsplit_once('.').ok_or(MALFORMED)?;
    let (header, payload) = signed.split_once('.').ok_or(MALFORMED)?;
    if token.len() > MAX_TOKEN {
        return Err(MALFORMED);
    }
    let header: Header =
        decode(header).and_then(|h| serde_json::from_slice(&h).ok()).ok_or(MALFORMED)?;
    // It names extensions that have to be understood, and none is.
    if header.crit.is_some() {
        return Err(MALFORMED);
    }
    let algorithm =
        Algorithm::deserialize(json!(header.alg)).map_err(|_| "algorithm-not-allowed")?;
    let kid = header.kid.ok_or("key-unknown")?;
    let known = keys.get("keys").and_then(Value::as_array).ok_or("provider-malformed")?;
    // Keys of kinds that are not known here are none of our business.
    let known = known.iter().filter_map(|key| Key::deserialize(key).ok());
    let mut named = known.filter(|key| key.kid.as_ref() == Some(&kid)).peekable();
    named.peek().ok_or("key-unknown")?;
    let mut fitting = named.filter(|key| key.is_for(algorithm, &header.alg));
    let key = match (fitting.next(), fitting.next()) {
        (Some(key), None) => key,
        (None, _) => return Err("algorithm-not-allowed"),
        _ => return Err("key-ambiguous"),
    };
    let signature = decode(signature).ok_or(MALFORMED)?;
    key.has_signed(algorithm, signed.as_bytes(), &signature).ok_or("signature-invalid")?;

    // From here on it is what the provider said.
    let claims: Map<String, Value> =
        decode(payload).and_then(|p| serde_json::from_slice(&p).ok()).ok_or(MALFORMED)?;
    let is = |name: &str, value: &str| claims.get(name).is_some_and(|claim| claim == value);
    if !is("iss", expected.issuer) {
        return Err("issuer-wrong");
    }
    let is_ours = match claims.get("aud") {
        Some(Value::Array(all)) => {
            let is_among = all.iter().any(|one| one == expected.client_id);
            is_among && (all.len() == 1 || claims.contains_key("azp"))
        }
        _ => is("aud", expected.client_id),
    };
    if !is_ours || (claims.contains_key("azp") && !is("azp", expected.client_id)) {
        return Err("audience-wrong");
    }
    let now = Duration::from_millis(expected.now).as_secs_f64();
    let time = |name: &str| claims.get(name).map(|time| time.as_f64().ok_or(MALFORMED)).transpose();
    if time("exp")?.ok_or(MALFORMED)? + CLOCK_SKEW <= now {
        return Err("token-expired");
    }
    let issued = time("iat")?.ok_or(MALFORMED)?;
    if issued.max(time("nbf")?.unwrap_or(issued)) - CLOCK_SKEW > now {
        return Err("token-not-yet-valid");
    }
    if !is("nonce", expected.nonce) {
        return Err("nonce-mismatch");
    }
    Ok(claims)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256,
        RsaKeyPair,
    };
    use std::sync::LazyLock;

    const NOW: u64 = 1_800_000_000;
    static RSA: LazyLock<RsaKeyPair> =
        LazyLock::new(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
    static EC: LazyLock<EcdsaKeyPair> =
        LazyLock::new(|| EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap());

    fn encode(bytes: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn rsa_key() -> Value {
        // The end of the DER form: 256 bytes, two for type and length, 65537.
        let key = RSA.public_key().as_ref();
        let (n, e) = (&key[key.len() - 261..key.len() - 5], &key[key.len() - 3..]);
        json!({"kty": "RSA", "kid": "r", "use": "sig", "n": encode(n), "e": encode(e)})
    }

    fn ec_key() -> Value {
        let point = EC.public_key().as_ref();
        let (x, y) = (encode(&point[1..33]), encode(&point[33..]));
        json!({"kty": "EC", "crv": "P-256", "kid": "e", "x": x, "y": y})
    }

    fn keys() -> Value {
        let other = json!({"kty": "OKP", "crv": "Ed448", "kid": 7});
        json!({"keys": [other, rsa_key(), ec_key()]})
    }

    fn sign(header: &Value, claims: &Value) -> String {
        let text = format!("{}.{}", encode(header.to_string()), encode(claims.to_string()));
        let random = SystemRandom::new();
        let mut signature = vec![0; RSA.public_modulus_len()];
        match header["alg"].as_str().unwrap() {
            "RS256" => RSA.sign(&RSA_PKCS1_SHA256, &random, text.as_bytes(), &mut signature),
            "PS256" => RSA.sign(&RSA_PSS_SHA256, &random, text.as_bytes(), &mut signature),
            _ => EC.sign(&random, text.as_bytes()).map(|s| signature = s.as_ref().to_vec()),
        }
        .unwrap();
        format!("{text}.{}", encode(signature))
    }

    fn claims() -> Value {
        json!({
            "iss": "https://id.example", "aud": "me", "sub": "1", "nonce": "n",
            "iat": NOW, "exp": NOW + 300,
        })
    }

    fn check_with(token: &str, keys: &Value) -> Result<Map<String, Value>, Reason> {
        let (issuer, client_id) = ("https://id.example", "me");
        verify(token, keys, &Expected { issuer, client_id, nonce: "n", now: NOW * 1000 })
    }

    fn check(token: &str) -> Result<Map<String, Value>, Reason> {
        check_with(token, &keys())
    }

    #[test]
    fn invariant_15_only_the_listed_algorithms_count_and_only_with_their_own_keys() {
        for (alg, kid) in [("RS256", "r"), ("PS256", "r"), ("ES256", "e")] {
            assert!(check(&sign(&json!({"alg": alg, "kid": kid}), &claims())).is_ok(), "{alg}");
        }
        // The key belongs to another algorithm than the token says.
        for (alg, kid) in [("RS256", "e"), ("ES256", "r"), ("HS256", "r"), ("none", "r")] {
            let token = sign(&json!({"alg": alg, "kid": kid}), &claims());
            assert_eq!(check(&token).unwrap_err(), "algorithm-not-allowed", "{alg} {kid}");
        }
        for alg in ["none", "None", "HS256", "RS1", "EdDSA", "rs256", ""] {
            let header = encode(json!({"alg": alg, "kid": "r"}).to_string());
            let token = format!("{header}.{}.", encode(claims().to_string()));
            assert_eq!(check(&token).unwrap_err(), "algorithm-not-allowed", "{alg}");
        }
        // The public key, used as if it was a shared secret.
        let text =
            format!("{}.{}", encode(r#"{"alg":"HS256","kid":"r"}"#), encode(claims().to_string()));
        let shared = aws_lc_rs::hmac::Key::new(
            aws_lc_rs::hmac::HMAC_SHA256,
            rsa_key()["n"].as_str().unwrap().as_bytes(),
        );
        let forged = encode(aws_lc_rs::hmac::sign(&shared, text.as_bytes()));
        assert_eq!(check(&format!("{text}.{forged}")).unwrap_err(), "algorithm-not-allowed");

        let token = sign(&json!({"alg": "RS256", "kid": "r"}), &claims());
        let change = |name: &str, value: &str| {
            let mut key = rsa_key();
            key[name] = json!(value);
            check_with(&token, &json!({"keys": [key]})).unwrap_err()
        };
        assert_eq!(change("use", "enc"), "algorithm-not-allowed");
        assert_eq!(change("alg", "PS256"), "algorithm-not-allowed");
        assert_eq!(change("kty", "oct"), "algorithm-not-allowed");
        assert_eq!(change("kid", "s"), "key-unknown");
        assert_eq!(change("n", "AQAB"), "signature-invalid");
        let twice = json!({"keys": [rsa_key(), rsa_key()]});
        assert_eq!(check_with(&token, &twice).unwrap_err(), "key-ambiguous");
        assert_eq!(check_with(&token, &json!({"keys": []})).unwrap_err(), "key-unknown");
        assert_eq!(check_with(&token, &json!({})).unwrap_err(), "provider-malformed");
    }

    #[test]
    fn invariant_15_a_changed_or_unreadable_token_is_refused() {
        let token = sign(&json!({"alg": "ES256", "kid": "e"}), &claims());
        let parts: Vec<&str> = token.split('.').collect();
        let mut other = claims();
        other["sub"] = json!("2");
        let other = encode(other.to_string());
        for (changed, reason) in [
            (format!("{}.{other}.{}", parts[0], parts[2]), "signature-invalid"),
            (format!("{}.{}.", parts[0], parts[1]), "signature-invalid"),
            (format!("{}.{}.{}", parts[0], parts[1], encode([0; 64])), "signature-invalid"),
            (format!("{}.{}", parts[0], parts[1]), "token-malformed"),
            (format!("{token}.x"), "token-malformed"),
            (format!("{token}="), "token-malformed"),
            (format!("{token}{}", "A".repeat(MAX_TOKEN)), "token-malformed"),
            (String::new(), "token-malformed"),
        ] {
            assert_eq!(check(&changed).unwrap_err(), reason, "{changed:.300}");
        }
        for (header, reason) in [
            (json!({"alg": "ES256"}), "key-unknown"),
            (json!({"alg": "ES256", "kid": "x"}), "key-unknown"),
            // It brings a key of its own.
            (json!({"alg": "ES256", "kid": "x", "jwk": ec_key()}), "key-unknown"),
            (json!({"alg": "ES256", "kid": "e", "crit": ["exp"]}), "token-malformed"),
        ] {
            assert_eq!(check(&sign(&header, &claims())).unwrap_err(), reason, "{header}");
        }
    }

    #[test]
    fn invariant_15_a_token_counts_for_one_client_one_attempt_and_a_short_time() {
        let with = |changes: Value| {
            let mut claims = claims();
            for (name, value) in changes.as_object().unwrap() {
                claims[name] = value.clone();
            }
            // `null` stands for a claim that is missing.
            claims.as_object_mut().unwrap().retain(|_, value| !value.is_null());
            check(&sign(&json!({"alg": "ES256", "kid": "e"}), &claims)).map(|_| ())
        };
        for fine in [
            json!({"aud": ["me"]}),
            json!({"aud": ["me", "other"], "azp": "me"}),
            json!({"exp": NOW - 59}),
            json!({"iat": NOW + 60, "nbf": NOW + 60}),
            json!({"exp": NOW as f64 + 0.5}),
        ] {
            assert_eq!(with(fine.clone()), Ok(()), "{fine}");
        }
        for (changes, reason) in [
            (json!({"iss": "https://id.example/"}), "issuer-wrong"),
            (json!({"iss": null}), "issuer-wrong"),
            (json!({"aud": "other"}), "audience-wrong"),
            (json!({"aud": null}), "audience-wrong"),
            (json!({"aud": []}), "audience-wrong"),
            (json!({"aud": ["me", "other"]}), "audience-wrong"),
            (json!({"aud": ["me", "other"], "azp": "other"}), "audience-wrong"),
            (json!({"azp": "other"}), "audience-wrong"),
            (json!({"exp": NOW - 60}), "token-expired"),
            (json!({"exp": null}), "token-malformed"),
            (json!({"exp": "9999999999"}), "token-malformed"),
            (json!({"iat": null}), "token-malformed"),
            (json!({"iat": NOW + 61}), "token-not-yet-valid"),
            (json!({"nbf": NOW + 61}), "token-not-yet-valid"),
            (json!({"nonce": "other"}), "nonce-mismatch"),
            (json!({"nonce": null}), "nonce-mismatch"),
        ] {
            assert_eq!(with(changes.clone()), Err(reason), "{changes}");
        }
    }
}
