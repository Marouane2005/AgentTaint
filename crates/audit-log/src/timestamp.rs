//! Timestamps of an RFC 3161 authority: the request, and the check of the token
//! that comes back. A token is a CMS signature (RFC 5652) over the digest of a
//! checkpoint and the time.
//!
//! How the bytes travel is up to the caller.

use crate::anchor::Anchor;
use aws_lc_rs::digest::{Algorithm, SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512, digest};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use std::io;
use std::time::Duration;
use webpki::aws_lc_rs::{
    ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P256_SHA512, ECDSA_P384_SHA256, ECDSA_P384_SHA384,
    ECDSA_P384_SHA512, ECDSA_P521_SHA256, ECDSA_P521_SHA384, ECDSA_P521_SHA512,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
};
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

/// How far apart the clocks may be, in milliseconds.
pub(crate) const CLOCK_SKEW_MS: u64 = 60_000;

const INTEGER: u8 = 0x02;
const BOOLEAN: u8 = 0x01;
const OCTETS: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
/// `[0]`, `[1]` and `[3]`, with elements inside.
const FIRST: u8 = 0xa0;
const SECOND: u8 = 0xa1;
const FOURTH: u8 = 0xa3;

const SIGNED_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
const TIMESTAMP_INFO: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
const CONTENT_TYPE: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x03";
const MESSAGE_DIGEST: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";
const SIGNING_CERTIFICATE: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0c";
const SIGNING_CERTIFICATE_V2: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x2f";
const EXTENDED_KEY_USAGE: &[u8] = b"\x55\x1d\x25";
/// The purpose that the certificate has to be for.
const TIME_STAMPING: &[u8] = b"\x2b\x06\x01\x05\x05\x07\x03\x08";
/// Followed by 1, 2 or 3 for SHA-256, SHA-384 and SHA-512.
const SHA2: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x02";
/// Followed by 1 for the plain key, or 11, 12 and 13 with the same digests.
const RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01";
/// Followed by 2, 3 or 4 for the same digests.
const ECDSA: &[u8] = b"\x2a\x86\x48\xce\x3d\x04\x03";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StampError {
    #[error("the timestamp is malformed")]
    Malformed,
    #[error("the authority refused, with status {0}")]
    Refused(u8),
    #[error("the timestamp is for something else")]
    WrongDigest,
    #[error("the timestamp answers another request")]
    WrongNonce,
    #[error("the timestamp needs an algorithm or extension that is not supported")]
    Unsupported,
    #[error("the timestamp does not name the certificate it was signed with")]
    WrongCertificate,
    #[error("the timestamp was signed with a certificate that is not for timestamps alone")]
    WrongPurpose,
    #[error("the signature of the timestamp is not valid")]
    BadSignature,
    #[error("the certificate of the authority is not trusted: {0}")]
    Untrusted(webpki::Error),
}

use StampError::Malformed;

/// Elements in DER. Everything with more than one encoding is refused.
#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// The next element with its tag and length, and what is in it.
    fn element(&mut self) -> Result<(&'a [u8], &'a [u8]), StampError> {
        let all = self.0;
        let (&tag, &first) = all.first().zip(all.get(1)).ok_or(Malformed)?;
        let (start, length) = match first {
            0..=0x7f => (2, usize::from(first)),
            0x81..=0x84 => {
                let start = 2 + usize::from(first & 0x7f);
                let bytes = all.get(2..start).ok_or(Malformed)?;
                let length = bytes.iter().fold(0, |sum, byte| (sum << 8) | usize::from(*byte));
                if length < 0x80 || bytes.first() == Some(&0) {
                    return Err(Malformed);
                }
                (start, length)
            }
            _ => return Err(Malformed),
        };
        let end = start.checked_add(length).ok_or(Malformed)?;
        // A tag that goes on in the next byte does not occur here.
        if tag & 0x1f == 0x1f {
            return Err(Malformed);
        }
        let (element, inside) = all.get(..end).zip(all.get(start..end)).ok_or(Malformed)?;
        self.0 = all.get(end..).unwrap_or_default();
        Ok((element, inside))
    }

    /// What is in the next element, which has to have this tag.
    fn take(&mut self, tag: u8) -> Result<&'a [u8], StampError> {
        if self.peek() != Some(tag) {
            return Err(Malformed);
        }
        Ok(self.element()?.1)
    }

    fn enter(&mut self, tag: u8) -> Result<Self, StampError> {
        self.take(tag).map(Self)
    }

    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, StampError> {
        if self.peek() == Some(tag) { self.take(tag).map(Some) } else { Ok(None) }
    }

    fn end(&self) -> Result<(), StampError> {
        if self.0.is_empty() { Ok(()) } else { Err(Malformed) }
    }

    /// The object identifier of an algorithm. None that is used here has
    /// parameters.
    fn algorithm(&mut self) -> Result<&'a [u8], StampError> {
        let mut algorithm = self.enter(SEQUENCE)?;
        let id = algorithm.take(OID)?;
        match algorithm.optional(NULL)? {
            None | Some([]) if algorithm.0.is_empty() => Ok(id),
            _ => Err(StampError::Unsupported),
        }
    }
}

fn hash(id: &[u8]) -> Result<&'static Algorithm, StampError> {
    match id.strip_prefix(SHA2) {
        Some([1]) => Ok(&SHA256),
        Some([2]) => Ok(&SHA384),
        Some([3]) => Ok(&SHA512),
        _ => Err(StampError::Unsupported),
    }
}

/// The ways to check a signature. The key decides which one fits it.
fn schemes(
    id: &[u8],
    digest: &[u8],
) -> Result<Vec<&'static dyn SignatureVerificationAlgorithm>, StampError> {
    let rsa = id.strip_prefix(RSA);
    // With the plain key, the digest is the one of the content.
    let rsa = if rsa == Some(&[1]) { digest.strip_prefix(SHA2) } else { rsa };
    Ok(match (rsa, id.strip_prefix(ECDSA)) {
        (Some([1 | 11]), _) => vec![RSA_PKCS1_2048_8192_SHA256],
        (Some([2 | 12]), _) => vec![RSA_PKCS1_2048_8192_SHA384],
        (Some([3 | 13]), _) => vec![RSA_PKCS1_2048_8192_SHA512],
        (_, Some([2])) => vec![ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256],
        (_, Some([3])) => vec![ECDSA_P256_SHA384, ECDSA_P384_SHA384, ECDSA_P521_SHA384],
        (_, Some([4])) => vec![ECDSA_P256_SHA512, ECDSA_P384_SHA512, ECDSA_P521_SHA512],
        _ => return Err(StampError::Unsupported),
    })
}

/// The one value of a signed attribute, if it is there.
fn attribute<'a>(attributes: Der<'a>, id: &[u8]) -> Result<Option<Der<'a>>, StampError> {
    let mut rest = attributes;
    let mut found = None;
    while !rest.0.is_empty() {
        let mut attribute = rest.enter(SEQUENCE)?;
        let is_it = attribute.take(OID)? == id;
        let mut values = attribute.enter(SET)?;
        attribute.end()?;
        if is_it {
            let (value, _) = values.element()?;
            values.end()?;
            if found.replace(Der(value)).is_some() {
                return Err(Malformed);
            }
        }
    }
    Ok(found)
}

/// Whether the attributes say that `certificate` made the signature. Without
/// that, it could be exchanged for another one with the same key.
fn names(attributes: Der<'_>, certificate: &[u8]) -> Result<bool, StampError> {
    let old = attribute(attributes, SIGNING_CERTIFICATE)?;
    let new = attribute(attributes, SIGNING_CERTIFICATE_V2)?;
    let mut is_named = false;
    for (value, is_new) in [(old, false), (new, true)] {
        let Some(mut value) = value else { continue };
        // The first one is that of the signer.
        let mut entry = value.enter(SEQUENCE)?.enter(SEQUENCE)?.enter(SEQUENCE)?;
        let algorithm = match entry.peek() {
            _ if !is_new => &SHA1_FOR_LEGACY_USE_ONLY,
            Some(SEQUENCE) => hash(entry.algorithm()?)?,
            _ => &SHA256,
        };
        if entry.take(OCTETS)? != digest(algorithm, certificate).as_ref() {
            return Ok(false);
        }
        is_named = true;
    }
    Ok(is_named)
}

/// Whether a certificate is for timestamps and nothing else, and says so in an
/// extension that has to be understood (RFC 3161, section 2.3).
fn is_for_stamping(certificate: &[u8]) -> Result<bool, StampError> {
    let mut fields = Der(certificate).enter(SEQUENCE)?.enter(SEQUENCE)?;
    while fields.peek().is_some_and(|tag| tag != FOURTH) {
        fields.element()?;
    }
    let mut extensions = Der(fields.optional(FOURTH)?.unwrap_or_default());
    let mut extensions = Der(extensions.optional(SEQUENCE)?.unwrap_or_default());
    while !extensions.0.is_empty() {
        let mut extension = extensions.enter(SEQUENCE)?;
        if extension.take(OID)? == EXTENDED_KEY_USAGE {
            let is_critical = extension.optional(BOOLEAN)? == Some(&[0xff]);
            let mut purposes = extension.enter(OCTETS)?.enter(SEQUENCE)?;
            return Ok(is_critical
                && purposes.take(OID)? == TIME_STAMPING
                && purposes.0.is_empty());
        }
    }
    Ok(false)
}

/// When a checkpoint was stamped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub time_ms: u64,
    /// The same as the authority wrote it, such as `20261229110000Z`.
    pub time: String,
}

/// What a token says (`TSTInfo`).
struct Info<'a> {
    digest: &'a [u8],
    stamp: Stamp,
    nonce: Option<&'a [u8]>,
}

impl<'a> Info<'a> {
    fn read(bytes: &'a [u8]) -> Result<Self, StampError> {
        let mut outer = Der(bytes);
        let mut info = outer.enter(SEQUENCE)?;
        outer.end()?;
        if info.take(INTEGER)? != [1] {
            return Err(StampError::Unsupported);
        }
        let _policy = info.take(OID)?;
        let mut imprint = info.enter(SEQUENCE)?;
        if imprint.algorithm()?.strip_prefix(SHA2) != Some(&[1]) {
            return Err(StampError::WrongDigest);
        }
        let digest = imprint.take(OCTETS)?;
        imprint.end()?;
        let _serial = info.take(INTEGER)?;
        let time = std::str::from_utf8(info.take(TIME)?).map_err(|_| Malformed)?;
        let stamp = Stamp { time_ms: parse_time(time).ok_or(Malformed)?, time: time.to_owned() };
        let _accuracy = info.optional(SEQUENCE)?;
        let _ordering = info.optional(BOOLEAN)?;
        let nonce = info.optional(INTEGER)?;
        let _authority = info.optional(FIRST)?;
        let mut extensions = Der(info.optional(SECOND)?.unwrap_or_default());
        info.end()?;
        while !extensions.0.is_empty() {
            let mut extension = extensions.enter(SEQUENCE)?;
            extension.take(OID)?;
            // One that has to be understood, and none is.
            if extension.optional(BOOLEAN)?.is_some_and(|critical| critical != [0]) {
                return Err(StampError::Unsupported);
            }
        }
        Ok(Self { digest, stamp, nonce })
    }
}

/// `YYYYMMDDhhmmss[.f]Z` as milliseconds since the Unix epoch.
fn parse_time(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z')?;
    let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if whole.len() != 14 || !is_number(whole) || !is_number(fraction) {
        return None;
    }
    let part = |from: usize, to: usize| whole.get(from..to)?.parse::<u64>().ok();
    let (year, month, day) = (part(0, 4)?, part(4, 6)?, part(6, 8)?);
    let (hour, minute, second) = (part(8, 10)?, part(10, 12)?, part(12, 14)?);
    let is_leap = |year: u64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let february = if is_leap(year) { 29 } else { 28 };
    let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let before = usize::try_from(month.checked_sub(1)?).ok()?;
    if year < 1970 || !(1..=*months.get(before)?).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let years: u64 = (1970..year).map(|year| if is_leap(year) { 366 } else { 365 }).sum();
    let days = years + months.iter().take(before).sum::<u64>() + day - 1;
    let millis: u64 = format!("{fraction:0<3}").get(..3)?.parse().ok()?;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis)
}

/// The authorities whose timestamps count, by their root certificates.
pub struct Authority(Vec<CertificateDer<'static>>);

impl Authority {
    /// Reads one or more certificates in PEM. They have to come from the
    /// authority itself, and not from whoever hands over a log.
    pub fn from_pem(pem: &[u8]) -> io::Result<Self> {
        let bad = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
        let found = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>();
        let found = found.map_err(|e| bad(format!("not a certificate in PEM: {e:?}")))?;
        if found.is_empty() {
            return Err(bad("there is no certificate in PEM".to_owned()));
        }
        for certificate in &found {
            anchor_from_trusted_cert(certificate)
                .map_err(|e| bad(format!("a certificate cannot be used: {e}")))?;
        }
        Ok(Self(found))
    }

    /// Checks that `token` is a timestamp of this authority for the SHA-256
    /// digest `expected`. Its certificate has to be good for the time of the
    /// timestamp, not for today.
    pub fn verify(&self, token: &[u8], expected: &[u8]) -> Result<Stamp, StampError> {
        self.open(token, expected).map(|info| info.stamp)
    }

    fn open<'a>(&self, token: &'a [u8], expected: &[u8]) -> Result<Info<'a>, StampError> {
        let mut outer = Der(token);
        let mut content = outer.enter(SEQUENCE)?;
        outer.end()?;
        if content.take(OID)? != SIGNED_DATA {
            return Err(Malformed);
        }
        let mut wrapped = content.enter(FIRST)?;
        content.end()?;
        let mut signed = wrapped.enter(SEQUENCE)?;
        wrapped.end()?;
        let _version = signed.take(INTEGER)?;
        let _digests = signed.take(SET)?;
        let mut encapsulated = signed.enter(SEQUENCE)?;
        if encapsulated.take(OID)? != TIMESTAMP_INFO {
            return Err(Malformed);
        }
        let mut wrapped = encapsulated.enter(FIRST)?;
        encapsulated.end()?;
        let text = wrapped.take(OCTETS)?;
        wrapped.end()?;
        let mut certificates = Der(signed.optional(FIRST)?.unwrap_or_default());
        let _revoked = signed.optional(SECOND)?;
        let mut signers = signed.enter(SET)?;
        signed.end()?;
        let mut signer = signers.enter(SEQUENCE)?;
        // There is exactly one.
        signers.end()?;

        let _version = signer.take(INTEGER)?;
        // The attributes name the certificate in a way that is signed.
        let _name = signer.element()?;
        let digest_id = signer.algorithm()?;
        if signer.peek() != Some(FIRST) {
            return Err(Malformed);
        }
        let (whole, inside) = signer.element()?;
        let attributes = Der(inside);
        let schemes = schemes(signer.algorithm()?, digest_id)?;
        let signature = signer.take(OCTETS)?;
        let _unsigned = signer.optional(SECOND)?;
        signer.end()?;

        let mut kind = attribute(attributes, CONTENT_TYPE)?.ok_or(Malformed)?;
        let mut stated = attribute(attributes, MESSAGE_DIGEST)?.ok_or(Malformed)?;
        if kind.take(OID)? != TIMESTAMP_INFO
            || stated.take(OCTETS)? != digest(hash(digest_id)?, text).as_ref()
        {
            return Err(StampError::BadSignature);
        }
        let mut sent = Vec::new();
        while !certificates.0.is_empty() {
            let is_certificate = certificates.peek() == Some(SEQUENCE);
            let (certificate, _) = certificates.element()?;
            if is_certificate {
                sent.push(CertificateDer::from(certificate));
            }
        }
        let mut own = None;
        for certificate in &sent {
            if names(attributes, certificate)? {
                own = Some(certificate);
            }
        }
        let own = own.ok_or(StampError::WrongCertificate)?;
        if !is_for_stamping(own)? {
            return Err(StampError::WrongPurpose);
        }
        let own = EndEntityCert::try_from(own).map_err(StampError::Untrusted)?;
        // They are signed as a set, and stored with another tag.
        let attributes = [&[SET], whole.get(1..).unwrap_or_default()].concat();
        if !schemes.iter().any(|s| own.verify_signature(*s, &attributes, signature).is_ok()) {
            return Err(StampError::BadSignature);
        }

        let info = Info::read(text)?;
        let roots = self.0.iter().map(anchor_from_trusted_cert).collect::<Result<Vec<_>, _>>();
        let roots = roots.map_err(StampError::Untrusted)?;
        let time = UnixTime::since_unix_epoch(Duration::from_millis(info.stamp.time_ms));
        // Many authorities say nothing about it in the certificates in between.
        let usage = KeyUsage::required_if_present(TIME_STAMPING);
        own.verify_for_usage(ALL_VERIFICATION_ALGS, &roots, &sent, time, usage, None, None)
            .map_err(StampError::Untrusted)?;
        if info.digest != expected {
            return Err(StampError::WrongDigest);
        }
        Ok(info)
    }

    /// Checks an answer to [`request`] and returns its token.
    pub fn read_reply<'a>(
        &self,
        reply: &'a [u8],
        expected: &[u8],
        nonce: &[u8; 8],
    ) -> Result<(&'a [u8], Stamp), StampError> {
        let mut outer = Der(reply);
        let mut response = outer.enter(SEQUENCE)?;
        outer.end()?;
        let status = response.enter(SEQUENCE)?.take(INTEGER)?;
        match status {
            // Granted, perhaps with changes. What matters is checked below.
            [0 | 1] => {}
            [status] => return Err(StampError::Refused(*status)),
            _ => return Err(Malformed),
        }
        let (token, _) = response.element()?;
        response.end()?;
        let info = self.open(token, expected)?;
        if info.nonce != Some(nonce.as_slice()) {
            return Err(StampError::WrongNonce);
        }
        Ok((token, info.stamp))
    }
}

/// Asks for a timestamp of a SHA-256 digest (`TimeStampReq`), with the
/// certificates in the answer. The nonce has to be one that [`nonce`] made.
pub fn request(digest: &[u8; 32], nonce: &[u8; 8]) -> Vec<u8> {
    [
        b"\x30\x43\x02\x01\x01\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
        digest.as_slice(),
        b"\x02\x08",
        nonce,
        b"\x01\x01\xff",
    ]
    .concat()
}

/// A random number that DER always writes in eight bytes.
fn nonce() -> io::Result<[u8; 8]> {
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let [first, ..] = &mut bytes;
    *first = *first & 0x7f | 0x40;
    Ok(bytes)
}

/// Gives checkpoints to an [`Authority`]. `send` takes a request there and
/// brings back the answer.
pub struct Timestamps<S> {
    authority: Authority,
    send: S,
}

impl Timestamps<()> {
    pub const NAME: &str = "rfc3161";
}

impl<S: FnMut(&[u8]) -> io::Result<Vec<u8>> + Send> Timestamps<S> {
    pub fn new(authority: Authority, send: S) -> Self {
        Self { authority, send }
    }
}

impl<S: FnMut(&[u8]) -> io::Result<Vec<u8>> + Send> Anchor for Timestamps<S> {
    fn name(&self) -> &'static str {
        Timestamps::NAME
    }

    fn submit(&mut self, checkpoint: &str, now_ms: u64) -> io::Result<Option<String>> {
        let mut wanted = [0; 32];
        wanted.copy_from_slice(digest(&SHA256, checkpoint.as_bytes()).as_ref());
        let nonce = nonce()?;
        let reply = (self.send)(&request(&wanted, &nonce))?;
        let (token, stamp) =
            self.authority.read_reply(&reply, &wanted, &nonce).map_err(io::Error::other)?;
        // The verifier compares the two, and could not tell this from a log that
        // was written later.
        if stamp.time_ms.abs_diff(now_ms) > CLOCK_SKEW_MS {
            let why = format!("its clock says {}, and the one here {now_ms} ms", stamp.time);
            return Err(io::Error::other(why));
        }
        Ok(Some(STANDARD.encode(token)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_read_exactly_or_not_at_all() {
        for (text, expected) in [
            ("19700101000000Z", 0),
            ("20000229235959Z", 951_868_799_000),
            ("20261229110000.5Z", 1_798_542_000_500),
            ("20261229110000.1234Z", 1_798_542_000_123),
        ] {
            assert_eq!(parse_time(text), Some(expected), "{text}");
        }
        for text in [
            "",
            "Z",
            "20261229110000",
            "202612291100Z",
            "20261329110000Z",
            "20260229110000Z",
            "20260001000000Z",
            "20260100000000Z",
            "20261229240000Z",
            "20261229116000Z",
            "20261229110060Z",
            "20261229110000.Z",
            "2026122911000+Z",
            "19691231235959Z",
            "20261229110000+0100",
        ] {
            assert_eq!(parse_time(text), None, "{text}");
        }
    }

    #[test]
    fn lengths_have_one_encoding() {
        let read = |bytes: &[u8]| Der(bytes).element().map(|(_, inside)| inside.len());
        assert_eq!(read(b"\x04\x02ab"), Ok(2));
        assert_eq!(read(&[&b"\x04\x81\x80"[..], &[0; 128]].concat()), Ok(128));
        for bytes in [
            &b""[..],
            b"\x04",
            b"\x04\x02a",
            b"\x04\x80ab\0\0",
            b"\x04\x81\x02ab",
            b"\x04\x82\0\x80",
            b"\x04\x85\0\0\0\0\x01a",
            b"\x04\x84\xff\xff\xff\xff",
            b"\x1f\x01a",
        ] {
            assert_eq!(read(bytes), Err(Malformed), "{bytes:?}");
        }
    }
}
