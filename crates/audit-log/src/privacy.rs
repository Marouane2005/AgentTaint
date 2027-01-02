//! Keeps sensitive text from whoever can read a log but does not have its keys.
//!
//! A protected payload looks like the one it stands for, with keyed hashes in
//! place of everything that is not known to be harmless. Equal values have equal
//! hashes. With [`Mode::Encrypt`], the whole payload is next to that as well,
//! encrypted. The chain covers what is stored, so a log verifies without a key.

use crate::keys::{KeyError, new_key, read_lines, write_new};
use crate::verify::Record;
use agent_os_contracts::{AuditEvent, EventKind, canonical_json};
use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json, value::RawValue};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

/// Says how a payload is protected. No payload has a field of its own with this
/// name.
const MARK: &str = "privacy";
/// What a hash in place of text begins with.
pub const HASHED: &str = "hmac-sha256:";
/// Longer names are treated like any other text.
const MAX_NAME: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Nobody gets the text back from the log.
    Hash,
    /// Whoever has the key gets it back.
    Encrypt,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PrivacyError {
    #[error("{what} is protected with the key {key}, which is not here")]
    Locked { what: String, key: String },
    #[error("{0} does not open: it is not what was protected")]
    Damaged(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    mode: Mode,
    /// Id of the key.
    key: String,
    /// Nonce, ciphertext and tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<String>,
}

struct Key {
    id: String,
    hash: hmac::Key,
    nonce: hmac::Key,
    seal: LessSafeKey,
}

fn mac(key: &hmac::Key, data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    // It is always this long.
    out.copy_from_slice(hmac::sign(key, data).as_ref());
    out
}

impl Key {
    fn new(secret: &[u8; 32]) -> Option<Self> {
        let secret = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let derive = |purpose: &str| mac(&secret, format!("agent-os/{purpose}/v1").as_bytes());
        let hmac = |purpose: &str| hmac::Key::new(hmac::HMAC_SHA256, &derive(purpose));
        // Comes from the key itself, so another key cannot be taken for it.
        let id = hex::encode(derive("audit-key-id")).get(..16)?.to_owned();
        let seal = UnboundKey::new(&AES_256_GCM_SIV, &derive("audit-seal")).ok()?;
        let seal = LessSafeKey::new(seal);
        Some(Self { id, hash: hmac("audit-hash"), nonce: hmac("audit-nonce"), seal })
    }

    fn hash(&self, text: &str) -> String {
        format!("{HASHED}{}", hex::encode(mac(&self.hash, text.as_bytes())))
    }

    /// The same place and text always give the same bytes, so that a replay can
    /// be compared with the log. The place is part of it, so equal texts in
    /// different places do not look alike.
    fn seal(&self, place: &str, text: &str) -> Option<String> {
        let length = (place.len() as u64).to_be_bytes();
        let input = [&length, place.as_bytes(), text.as_bytes()].concat();
        let nonce: [u8; NONCE_LEN] = mac(&self.nonce, &input).get(..NONCE_LEN)?.try_into().ok()?;
        let mut sealed = text.as_bytes().to_vec();
        let unique = Nonce::assume_unique_for_key(nonce);
        self.seal.seal_in_place_append_tag(unique, Aad::from(place), &mut sealed).ok()?;
        Some(STANDARD.encode([&nonce[..], &sealed].concat()))
    }

    fn open(&self, place: &str, sealed: &str) -> Option<String> {
        let sealed = STANDARD.decode(sealed).ok()?;
        let (nonce, text) = sealed.split_at_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut text = text.to_vec();
        let text = self.seal.open_in_place(nonce, Aad::from(place), &mut text).ok()?;
        String::from_utf8(text.to_vec()).ok()
    }
}

/// Whether a text can be the name of a tool, an argument or a field.
fn is_name(text: &str) -> bool {
    text.len() <= MAX_NAME
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-./:#".contains(&b))
}

/// `value` with a hash in place of everything that `clear` does not list. Every
/// entry is a path; `*` stands for any part of it. One that ends in `?` is only
/// kept if it looks like a name.
fn hide(key: &Key, value: &Value, clear: &[&str]) -> Value {
    if clear.contains(&"") {
        return value.clone();
    }
    let below = |name: &str| -> Vec<&str> {
        let parts = clear.iter().filter(|path| **path != "?");
        let parts = parts.map(|path| path.split_once('/').unwrap_or((path, "")));
        parts.filter(|(first, _)| *first == name || *first == "*").map(|(_, rest)| rest).collect()
    };
    match value {
        Value::Null => Value::Null,
        Value::String(text) if text.is_empty() || (clear.contains(&"?") && is_name(text)) => {
            value.clone()
        }
        Value::String(text) => key.hash(text).into(),
        Value::Bool(_) | Value::Number(_) => key.hash(&value.to_string()).into(),
        Value::Array(items) => items.iter().map(|item| hide(key, item, &below("*"))).collect(),
        Value::Object(fields) => {
            let hidden = fields.iter().map(|(name, field)| {
                let field = hide(key, field, &below(name));
                (if is_name(name) { name.clone() } else { key.hash(name) }, field)
            });
            hidden.collect::<Map<_, _>>().into()
        }
    }
}

/// Where a payload belongs. An encrypted one opens nowhere else.
#[derive(Clone, Copy, Serialize)]
pub struct Place<'a> {
    pub sequence: u64,
    pub session_id: &'a str,
    pub kind: EventKind,
    pub decision_id: Option<&'a str>,
    pub timestamp_ms: u64,
}

impl<'a> From<&'a AuditEvent> for Place<'a> {
    fn from(event: &'a AuditEvent) -> Self {
        Self {
            sequence: event.sequence,
            session_id: &event.session_id,
            kind: event.kind,
            decision_id: event.decision_id.as_deref(),
            timestamp_ms: event.timestamp_ms,
        }
    }
}

fn in_place(place: Place<'_>, readable: &Value) -> Value {
    json!({ "event": place, "readable": readable })
}

/// The keys of a log. New text is protected with the last one; the others open
/// what is older.
#[derive(Clone)]
pub struct Keyring {
    /// Never empty.
    keys: Vec<Arc<Key>>,
}

impl Keyring {
    /// Reads a file with one key per line, the newest last.
    pub fn read(path: &Path) -> Result<Self, KeyError> {
        let malformed = || KeyError::Malformed(path.to_owned());
        let secrets = read_lines(path)?;
        let distinct: BTreeSet<_> = secrets.iter().collect();
        if secrets.is_empty() || distinct.len() < secrets.len() {
            return Err(malformed());
        }
        let keys = secrets.iter().map(|secret| Key::new(secret).map(Arc::new));
        Ok(Self { keys: keys.collect::<Option<_>>().ok_or_else(malformed)? })
    }

    /// Writes a new file with one key, which only its owner can read.
    pub fn create(path: &Path) -> Result<Self, KeyError> {
        write_new(path, &new_key()?, 0o600)?;
        Self::read(path)
    }

    /// Adds a key to the file. Everything from the next start on is protected
    /// with it.
    pub fn rotate(path: &Path) -> Result<Self, KeyError> {
        Self::read(path)?;
        let failed = |source| KeyError::Io { path: path.to_owned(), source };
        let key = hex::encode(new_key()?);
        // The empty line does no harm if the last one was finished.
        let mut file = OpenOptions::new().append(true).open(path).map_err(failed)?;
        file.write_all(format!("\n{key}\n").as_bytes()).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        Self::read(path)
    }

    /// The ids of all keys, the oldest first.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|key| key.id.as_str())
    }

    /// The keys as they were while the one with this id was the newest.
    pub fn as_of(&self, id: &str) -> Option<Self> {
        let at = self.keys.iter().position(|key| key.id == id)?;
        Some(Self { keys: self.keys.get(..=at)?.to_vec() })
    }

    /// What stands for `text` in a protected log, under each key, the newest
    /// first.
    pub fn hashes(&self, text: &str) -> Vec<String> {
        self.keys.iter().rev().map(|key| key.hash(text)).collect()
    }

    /// The same for a digest, which keeps its form. A plain digest gives away
    /// what it is of to whoever can guess it.
    pub fn digests(&self, digest: &str) -> Vec<String> {
        let hashes = self.keys.iter().rev().map(|key| mac(&key.hash, digest.as_bytes()));
        hashes.map(hex::encode).collect()
    }

    fn find(&self, id: &str) -> Option<&Key> {
        self.keys.iter().map(Arc::as_ref).find(|key| key.id == id)
    }

    /// The payload to store for an event. `clear` lists what stays readable; see
    /// the documentation of the module.
    pub fn protect(
        &self,
        mode: Mode,
        place: Place<'_>,
        payload: &Value,
        clear: &[&str],
    ) -> Result<Value, PrivacyError> {
        let failed = || PrivacyError::Damaged(format!("event {}", place.sequence));
        let key = self.keys.last().ok_or_else(failed)?;
        let mut stored = hide(key, payload, clear);
        // Nothing was hidden.
        if stored == *payload {
            return Ok(stored);
        }
        let sealed = match mode {
            Mode::Hash => None,
            Mode::Encrypt => {
                let place = canonical_json(&in_place(place, &stored));
                Some(key.seal(&place, &canonical_json(payload)).ok_or_else(failed)?)
            }
        };
        let fields = stored.as_object_mut().ok_or_else(failed)?;
        fields.insert(MARK.to_owned(), json!(Mark { mode, key: key.id.clone(), sealed }));
        Ok(stored)
    }

    /// Encrypts something that is kept outside the log. `place` has to be given
    /// again to [`Self::open`] it.
    pub fn seal(&self, place: &Value, value: &Value) -> Result<Value, PrivacyError> {
        let failed = || PrivacyError::Damaged(place.to_string());
        let key = self.keys.last().ok_or_else(failed)?;
        let sealed = key.seal(&canonical_json(place), &canonical_json(value));
        let mark = Mark { mode: Mode::Encrypt, key: key.id.clone(), sealed };
        if mark.sealed.is_none() {
            return Err(failed());
        }
        Ok(json!({ MARK: mark }))
    }

    fn unseal(&self, what: &str, place: &Value, mark: &Mark) -> Result<String, PrivacyError> {
        let key = self
            .find(&mark.key)
            .ok_or_else(|| PrivacyError::Locked { what: what.to_owned(), key: mark.key.clone() })?;
        let text = mark.sealed.as_deref().and_then(|s| key.open(&canonical_json(place), s));
        text.ok_or_else(|| PrivacyError::Damaged(what.to_owned()))
    }
}

/// Opens what [`Keyring::seal`] returned, and gives the id of its key. Anything
/// else is not protected and comes back as it is.
pub fn unseal(
    keys: Option<&Keyring>,
    place: &Value,
    value: Value,
) -> Result<(Value, Option<String>), PrivacyError> {
    let Some(mark) = value.get(MARK) else { return Ok((value, None)) };
    let what = place.to_string();
    let damaged = || PrivacyError::Damaged(what.clone());
    let mark = Mark::deserialize(mark).map_err(|_| damaged())?;
    let locked = || PrivacyError::Locked { what: what.clone(), key: mark.key.clone() };
    let text = keys.ok_or_else(locked)?.unseal(&what, place, &mark)?;
    Ok((serde_json::from_str(&text).map_err(|_| damaged())?, Some(mark.key)))
}

/// The payload of a protected record without the mark, and the mark.
fn split(record: &Record) -> Option<(Value, Result<Mark, PrivacyError>)> {
    // Most records of a log in clear text are not worth parsing for this.
    let text = record.payload.get();
    if !text.contains(&format!("\"{MARK}\":")) {
        return None;
    }
    let mut payload: Value = serde_json::from_str(text).ok()?;
    let mark = payload.as_object_mut()?.remove(MARK)?;
    let what = || PrivacyError::Damaged(format!("event {}", record.event.sequence));
    Some((payload, serde_json::from_value(mark).map_err(|_| what())))
}

/// How a record is protected, and the id of the key. None if it is in clear text.
pub fn protection(record: &Record) -> Option<(Mode, String)> {
    let (_, mark) = split(record)?;
    // One that cannot be read hides whatever it does.
    Some(mark.map_or((Mode::Hash, String::new()), |mark| (mark.mode, mark.key)))
}

/// The record as it would be without protection, except for text of which only
/// the hash was kept. One in clear text comes back as it is, also without keys.
///
/// Fails without the key even if only hashes were kept: they mean nothing to
/// somebody who cannot compute them.
pub fn reveal<'a>(
    keys: Option<&Keyring>,
    record: &'a Record,
) -> Result<Cow<'a, Record>, PrivacyError> {
    let Some((readable, mark)) = split(record) else { return Ok(Cow::Borrowed(record)) };
    let (what, mark) = (format!("event {}", record.event.sequence), mark?);
    let locked = || PrivacyError::Locked { what: what.clone(), key: mark.key.clone() };
    let keys = keys.filter(|keys| keys.find(&mark.key).is_some()).ok_or_else(locked)?;
    let payload = match mark.mode {
        Mode::Hash => canonical_json(&readable),
        Mode::Encrypt => {
            let place = in_place(Place::from(&record.event), &readable);
            keys.unseal(&what, &place, &mark)?
        }
    };
    let payload = RawValue::from_string(payload).map_err(|_| PrivacyError::Damaged(what))?;
    Ok(Cow::Owned(Record { event: record.event.clone(), payload }))
}

/// The payload of a record for somebody to look at. What cannot be shown has a
/// field `privacy` with the mode and the key, and the reason comes with it.
pub fn show(keys: Option<&Keyring>, record: &Record) -> (Value, Option<PrivacyError>) {
    let (shown, error) = match reveal(keys, record) {
        Ok(shown) => (shown, None),
        Err(error) => (Cow::Borrowed(record), Some(error)),
    };
    let mut payload: Value = serde_json::from_str(shown.payload.get()).unwrap_or_default();
    if let (Some((mode, key)), Value::Object(fields)) = (protection(record), &mut payload) {
        if mode == Mode::Hash || error.is_some() {
            fields.insert(MARK.to_owned(), json!({ "mode": mode, "key": key }));
        }
    }
    (payload, error)
}
