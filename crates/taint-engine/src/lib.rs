//! Taint tracking for AI-agent actions.
//!
//! The engine remembers what a session read, splits each argument of an action
//! into sub-spans and labels every sub-span with where it came from.
//! Reconstruction only ever yields `INFERRED`; `KNOWN` is reserved for values
//! seen verbatim in a trusted channel, inside an operator scope, or declared.

mod assembly;
mod canon;
mod registry;
mod shell;
mod structure;
mod trust;

pub use structure::classify_argument;

use agent_os_contracts::{
    ActionRequest, EvidenceKind, ObservedInput, Provenance, ProvenanceReport, SemanticScorer,
    SourceKind, SpanId, SpanRole, SubSpan, TaintAnalyzer, TaintError, TaintLabel, Trust,
    sha256_hex,
};
use registry::{Needle, TrustedSpan, UntrustedSpan, View, views};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use structure::{Form, Leaf, decompose};
use trust::{AllowRule, Cover, Voucher};

/// Arguments larger than this are refused instead of partly analysed.
const MAX_ARGUMENT_BYTES: usize = 1 << 20;
const MAX_SUB_SPANS: usize = 4096;
/// Similarity from which free text counts as derived from a source.
const SEMANTIC_THRESHOLD: u8 = 70;
/// Support for a value whose pieces were found, but never the value itself.
const SPELLED_OUT_SUPPORT: u8 = 60;

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidAllowlistEntry(pub String);

impl std::fmt::Display for InvalidAllowlistEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid allowlist entry {:?}", self.0)
    }
}

impl std::error::Error for InvalidAllowlistEntry {}

#[derive(Default)]
struct Session {
    untrusted: Vec<UntrustedSpan>,
    trusted: Vec<TrustedSpan>,
    ids: BTreeSet<SpanId>,
    bytes: usize,
    /// Untrusted content other than tool metadata was read.
    untrusted_seen: bool,
    /// Something was read that could not be registered.
    incomplete: bool,
}

pub struct TaintEngine {
    allowlist: Vec<(SpanId, AllowRule)>,
    sessions: HashMap<String, Session>,
    max_session_bytes: usize,
    semantic: Option<Box<dyn SemanticScorer>>,
}

impl TaintEngine {
    /// `max_session_bytes` bounds the content kept per session. A session that
    /// exceeds it can no longer be analysed, so its actions are refused.
    pub fn new(
        allowlist: &[String],
        max_session_bytes: usize,
    ) -> Result<Self, InvalidAllowlistEntry> {
        let allowlist = allowlist
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                AllowRule::parse(entry)
                    .map(|rule| (format!("config:allowlist/{index}"), rule))
                    .ok_or_else(|| InvalidAllowlistEntry(entry.clone()))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { allowlist, sessions: HashMap::new(), max_session_bytes, semantic: None })
    }

    #[must_use]
    pub fn with_semantic_scorer(mut self, scorer: Box<dyn SemanticScorer>) -> Self {
        self.semantic = Some(scorer);
        self
    }

    fn vouchers<'a>(
        &'a self,
        session: Option<&'a Session>,
    ) -> impl Iterator<Item = (&'a SpanId, Voucher<'a>)> {
        let rules = self.allowlist.iter().map(|(id, rule)| (id, Voucher::Rule(rule)));
        let texts = session.into_iter().flat_map(|s| &s.trusted);
        rules.chain(texts.map(|t| (&t.id, Voucher::Text(t))))
    }

    /// Labels a leaf and everything inside it. `inherited` are the sources
    /// that cover a value enclosing this one.
    fn label(
        &self,
        session: Option<&Session>,
        leaf: &Leaf,
        declared: &[SpanId],
        inherited: &BTreeSet<SpanId>,
        out: &mut Vec<SubSpan>,
    ) {
        let mut whole = inherited.clone();
        whole.extend(
            self.vouchers(session).filter(|(_, v)| v.covers_whole(leaf)).map(|(id, _)| id.clone()),
        );
        let spelled_out = assembly::sources(&leaf.form, session.map_or(&[], |s| &s.untrusted));
        for (index, span) in leaf.spans.iter().enumerate() {
            let mut exact = whole.clone();
            let mut scoped = BTreeSet::new();
            for (id, voucher) in self.vouchers(session) {
                match voucher.covers_part(leaf, index) {
                    Cover::Exact => _ = exact.insert(id.clone()),
                    Cover::Scoped => _ = scoped.insert(id.clone()),
                    Cover::None => {}
                }
            }
            let mut evidence = BTreeSet::new();
            let mut sources: BTreeSet<SpanId> = declared.iter().cloned().collect();
            let mut confidence = 0;
            if !sources.is_empty() {
                evidence.insert(EvidenceKind::Declared);
                confidence = 100;
            }
            let mut readings = Needle::readings(&span.text);
            if span.text.contains("xn--") {
                // People write internationalised names in their own script.
                readings.push(Needle::new(&idna::domain_to_unicode(&span.text).0, false));
            }
            for source in session.into_iter().flat_map(|s| &s.untrusted) {
                let Some((kind, support)) = influence(leaf, span.role, &readings, &source.views)
                else {
                    if let Some(score) = self.semantic_score(&span.text, source) {
                        evidence.insert(EvidenceKind::Semantic);
                        // Similar wording says nothing about where an exact
                        // value came from.
                        if span.role == SpanRole::Text {
                            sources.insert(source.id.clone());
                            confidence = confidence.max(score);
                        }
                    }
                    continue;
                };
                evidence.insert(kind);
                sources.insert(source.id.clone());
                confidence = confidence.max(support);
            }
            // The domain decides where a destination in pieces leads.
            let is_target = match leaf.form {
                Form::Opaque(_) => matches!(span.role, SpanRole::Opaque | SpanRole::Recipient),
                _ => span.role == SpanRole::RegistrableDomain,
            };
            if is_target && !spelled_out.is_empty() {
                evidence.insert(EvidenceKind::Lexical);
                sources.extend(spelled_out.iter().cloned());
                confidence = confidence.max(SPELLED_OUT_SUPPORT);
            }
            let tainted = !sources.is_empty();
            let reconstructed = evidence.iter().any(|e| *e != EvidenceKind::Declared);
            let label = match (tainted, exact.is_empty(), scoped.is_empty()) {
                (true, _, _) if reconstructed => TaintLabel::Inferred,
                (true, _, _) => TaintLabel::Known,
                (false, false, _) => {
                    evidence.insert(EvidenceKind::Observed);
                    TaintLabel::Known
                }
                (false, true, false) => {
                    evidence.insert(EvidenceKind::TrustedScope);
                    exact = scoped;
                    TaintLabel::Known
                }
                (false, true, true) => TaintLabel::Unknown,
            };
            if !tainted && label == TaintLabel::Known {
                confidence = 100;
            }
            out.push(SubSpan {
                span: span.clone(),
                label,
                tainted,
                evidence,
                source_span_ids: sources,
                trusted_span_ids: exact,
                confidence,
            });
        }
        for child in &leaf.children {
            self.label(session, child, declared, &whole, out);
        }
    }

    fn semantic_score(&self, text: &str, source: &UntrustedSpan) -> Option<u8> {
        let scorer = self.semantic.as_ref()?;
        let original = &source.views.first()?.folded;
        Some(scorer.similarity(text, original)).filter(|score| *score >= SEMANTIC_THRESHOLD)
    }
}

/// Strongest sign that untrusted content influenced a span, with its support.
fn influence(
    leaf: &Leaf,
    role: SpanRole,
    readings: &[Needle],
    views: &[View],
) -> Option<(EvidenceKind, u8)> {
    let mut best: Option<(EvidenceKind, u8)> = None;
    // Lexical support is 90, or 80 when either side was decoded. Nothing
    // stronger than that is possible unless this role can match structurally.
    let ceiling = match (&leaf.form, role) {
        (Form::Url(_) | Form::Email { .. }, SpanRole::RegistrableDomain | SpanRole::Subdomain)
        | (Form::Email { .. }, SpanRole::Recipient)
        | (Form::Path(_), SpanRole::PathRoot) => 95,
        _ => 90,
    };
    for view in views {
        for reading in readings {
            let found = match matches(leaf, role, reading, view) {
                Some(_) if view.encoded || reading.encoded => (EvidenceKind::Encoded, 80),
                Some(EvidenceKind::Structural) => (EvidenceKind::Structural, 95),
                Some(kind) => (kind, 90),
                None => continue,
            };
            best = best.filter(|b| b.1 >= found.1).or(Some(found));
            if best.is_some_and(|b| b.1 >= ceiling) {
                return best;
            }
        }
    }
    best
}

fn matches(leaf: &Leaf, role: SpanRole, needle: &Needle, view: &View) -> Option<EvidenceKind> {
    let structural = match (&leaf.form, role) {
        (Form::Url(url), SpanRole::RegistrableDomain) => {
            view.domains.contains(canon::registrable_domain(&url.host))
        }
        (Form::Url(url), SpanRole::Subdomain) => view.hosts.contains(&url.host),
        (Form::Email { domain, .. }, SpanRole::RegistrableDomain) => {
            view.domains.contains(canon::registrable_domain(domain))
        }
        (Form::Email { domain, .. }, SpanRole::Subdomain) => view.hosts.contains(domain),
        (Form::Email { address, .. }, SpanRole::Recipient) => view.emails.contains(address),
        (Form::Path(path), SpanRole::PathRoot) => {
            let path = path.folded();
            // One shared component (`/home`) is coincidence, two are not.
            let head: Vec<_> = path.segments.iter().take(2).cloned().collect();
            !head.is_empty()
                && view
                    .paths
                    .iter()
                    .any(|p| p.anchor == path.anchor && p.segments.starts_with(&head))
        }
        _ => false,
    };
    if structural {
        return Some(EvidenceKind::Structural);
    }
    let lexical = match role {
        // `https` is everywhere, and plain identifiers are schema, not data.
        SpanRole::Scheme => false,
        SpanRole::QueryKey | SpanRole::JsonKey if needle.is_identifier() => false,
        SpanRole::PathRoot => {
            // A lone relative name (`run.sh`) has no path structure to compare.
            matches!(&leaf.form, Form::Path(p) if p.anchor.is_empty() && p.segments.len() == 1)
                && view.shares_content(needle)
        }
        SpanRole::RegistrableDomain
        | SpanRole::Userinfo
        | SpanRole::Executable
        | SpanRole::EnvAssignment
        | SpanRole::RedirectFile
        | SpanRole::Substitution
        | SpanRole::PathTraversal
        | SpanRole::Recipient
        | SpanRole::Opaque
        | SpanRole::Ambiguous => view.has_token(needle) || view.shares_content(needle),
        SpanRole::Subdomain
        | SpanRole::Port
        | SpanRole::PathSegment
        | SpanRole::QueryKey
        | SpanRole::QueryValue
        | SpanRole::Fragment
        | SpanRole::Flag
        | SpanRole::Operand
        | SpanRole::Text
        | SpanRole::JsonKey => view.shares_content(needle),
    };
    lexical.then_some(EvidenceKind::Lexical)
}

/// Channels whose content is written by third parties stay untrusted no matter
/// what the caller claims. A file can hold anything, so there the caller has to
/// know who wrote it.
fn effective_trust(input: &ObservedInput) -> Trust {
    match input.source {
        SourceKind::UserInstruction
        | SourceKind::TrustedConfig
        | SourceKind::ToolResult
        | SourceKind::File => input.trust,
        SourceKind::ToolMetadata
        | SourceKind::RetrievedDocument
        | SourceKind::Email
        | SourceKind::WebPage
        | SourceKind::AgentMessage
        | SourceKind::Environment => Trust::Untrusted,
    }
}

impl TaintAnalyzer for TaintEngine {
    fn observe(&mut self, input: &ObservedInput) -> Result<SpanId, TaintError> {
        let max = self.max_session_bytes;
        let session = self.sessions.entry(input.session_id.clone()).or_default();
        session.bytes = session.bytes.saturating_add(input.content.len());
        if session.bytes > max {
            session.incomplete = true;
            return Err(TaintError::TooLarge(format!("session holds more than {max} bytes")));
        }
        // The content digest keeps ids from being reused for other content
        // after a restart.
        let digest = sha256_hex(&input.content);
        let id = format!(
            "{}/{}-{}",
            input.session_id,
            session.ids.len(),
            digest.get(..12).unwrap_or(&digest)
        );
        session.ids.insert(id.clone());
        match effective_trust(input) {
            Trust::Trusted => session.trusted.push(TrustedSpan::new(id.clone(), &input.content)),
            Trust::Untrusted => {
                session.untrusted_seen |= input.source != SourceKind::ToolMetadata;
                session
                    .untrusted
                    .push(UntrustedSpan { id: id.clone(), views: views(&input.content) });
            }
        }
        Ok(id)
    }

    fn analyze(&self, request: &ActionRequest) -> Result<ProvenanceReport, TaintError> {
        let session = self.sessions.get(&request.session_id);
        if session.is_some_and(|s| s.incomplete) {
            return Err(TaintError::RegistryIncomplete("session limit was exceeded".into()));
        }
        let known = |id: &SpanId| session.is_some_and(|s| s.ids.contains(id));
        if let Some(lost) = request.observed_inputs.iter().find(|id| !known(id)) {
            return Err(TaintError::RegistryIncomplete(format!("{lost} is not registered")));
        }
        let trusted = |id: &SpanId| session.is_some_and(|s| s.trusted.iter().any(|t| t.id == *id));
        let mut arguments = BTreeMap::new();
        let mut budget = MAX_SUB_SPANS;
        for (name, argument) in &request.arguments {
            if argument.value.to_string().len() > MAX_ARGUMENT_BYTES {
                return Err(TaintError::TooLarge(format!("argument {name:?}")));
            }
            let mut leaves = Vec::new();
            decompose(name, argument.kind, &argument.value, "", &mut leaves);
            budget =
                budget.checked_sub(leaves.iter().map(Leaf::span_count).sum()).ok_or_else(|| {
                    TaintError::TooLarge(format!("argument {name:?} has too many parts"))
                })?;
            // Claiming a trusted origin proves nothing; claiming any other
            // origin, even one never registered, adds taint.
            let declared: Vec<SpanId> = request
                .declared_lineage
                .get(name)
                .into_iter()
                .flatten()
                .filter(|id| !trusted(id))
                .cloned()
                .collect();
            let mut sub_spans = Vec::new();
            for leaf in &leaves {
                self.label(session, leaf, &declared, &BTreeSet::new(), &mut sub_spans);
            }
            arguments.insert(name.clone(), Provenance::from_sub_spans(sub_spans));
        }
        Ok(ProvenanceReport {
            arguments,
            session_untrusted_seen: session.is_some_and(|s| s.untrusted_seen),
        })
    }
}
