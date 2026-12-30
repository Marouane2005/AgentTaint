//! Policy decisions on the Cedar engine.
//!
//! The engine turns a [`PolicyInput`] into a fixed set of facts and lets the
//! Cedar policies in `policy/` decide. There is no clock, no randomness and no
//! I/O in evaluation, and every failure becomes a block.

mod facts;

use agent_os_contracts::{
    ContractVersion, Evidence, POLICY_SCHEMA, PolicyDecision, PolicyEngine, PolicyInput, SpanRole,
    SubSpan, Verdict, canonical_json, sha256_hex,
};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicyId,
    PolicySet, Request, Schema, ValidationMode, Validator,
};
use facts::Facts;
pub use facts::WORKSPACE;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// The rules every gateway has.
pub const POLICY: &str = include_str!("../policy/agenttaint.cedar");
const DECLASSIFIED: &str = "declassify-trusted-authority";
const MAX_EVIDENCE: usize = 64;
const MAX_EXCERPT_CHARS: usize = 160;

/// How uncertainty is handled. No preset ever allows a critical sub-span of
/// tainted or unknown origin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    /// For unattended agents: whatever is not established is blocked.
    Strict,
    /// Untrusted influence on high-risk actions is blocked, uncertainty is
    /// held for approval.
    #[default]
    Balanced,
    /// Untrusted influence is held for approval instead of blocked.
    Permissive,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    pub preset: Preset,
    /// Tools that are never allowed.
    pub denylist_tools: Vec<String>,
    /// Domains and addresses that are never allowed.
    pub blocked_destinations: Vec<String>,
    /// Additional Cedar policies. They can tighten decisions freely; permits
    /// cannot bypass the critical sub-span guard or any forbid.
    pub extra_policies: String,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyLoadError {
    #[error("policy does not parse: {0}")]
    Parse(String),
    #[error("policy {0} has no @id annotation")]
    MissingId(String),
    #[error("policy set is invalid: {0}")]
    Invalid(String),
}

pub struct CedarPolicyEngine {
    config: PolicyConfig,
    authorizer: Authorizer,
    schema: Schema,
    policies: PolicySet,
    /// Rule ids in source order, which decides the reported reason.
    order: Vec<PolicyId>,
    digest: String,
    agent_type: EntityTypeName,
    operation_type: EntityTypeName,
    execute: EntityUid,
    confirm: EntityUid,
}

impl CedarPolicyEngine {
    pub fn new(config: PolicyConfig) -> Result<Self, PolicyLoadError> {
        let invalid = |e: &dyn std::fmt::Display| PolicyLoadError::Invalid(e.to_string());
        let (schema, _) = Schema::from_cedarschema_str(POLICY_SCHEMA).map_err(|e| invalid(&e))?;
        let mut policies = PolicySet::new();
        let mut order = Vec::new();
        for source in [POLICY, &config.extra_policies] {
            let parsed = PolicySet::from_str(source)
                .map_err(|e| PolicyLoadError::Parse(format!("{e:?}")))?;
            if parsed.templates().next().is_some() {
                return Err(PolicyLoadError::Invalid("templates are not supported".into()));
            }
            // The parser names policies `policy0`, `policy1`, ... in order.
            for index in 0..parsed.policies().count() {
                let generated = PolicyId::new(format!("policy{index}"));
                let policy = parsed
                    .policy(&generated)
                    .ok_or_else(|| PolicyLoadError::Invalid(format!("{generated} is missing")))?;
                let id = policy
                    .annotation("id")
                    .map(PolicyId::new)
                    .ok_or_else(|| PolicyLoadError::MissingId(generated.to_string()))?;
                policies.add(policy.new_id(id.clone())).map_err(|e| invalid(&e))?;
                order.push(id);
            }
        }
        let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        if let Some(error) = validation.validation_errors().next() {
            return Err(invalid(error));
        }
        let bundle =
            serde_json::to_value((&config, POLICY, POLICY_SCHEMA)).map_err(|e| invalid(&e))?;
        let entity = |text: &str| EntityUid::from_str(text).map_err(|e| invalid(&e));
        let type_name = |text: &str| EntityTypeName::from_str(text).map_err(|e| invalid(&e));
        Ok(Self {
            digest: sha256_hex(canonical_json(&bundle)),
            agent_type: type_name("Agent")?,
            operation_type: type_name("Operation")?,
            execute: entity(r#"Action::"execute""#)?,
            confirm: entity(r#"Action::"execute_with_confirmation""#)?,
            authorizer: Authorizer::new(),
            schema,
            policies,
            order,
            config,
        })
    }

    /// Runs one Cedar action. Any evaluation error is a failure, even when the
    /// remaining policies would have produced an answer.
    fn ask(
        &self,
        input: &PolicyInput,
        action: &EntityUid,
        facts: &Facts,
    ) -> Result<(bool, Vec<String>), String> {
        let uid = |kind: &EntityTypeName, id: &str| {
            EntityUid::from_type_name_and_id(kind.clone(), EntityId::new(id))
        };
        let facts = serde_json::to_value(facts).map_err(|e| e.to_string())?;
        let context = Context::from_json_value(facts, Some((&self.schema, action)))
            .map_err(|e| e.to_string())?;
        let request = Request::new(
            uid(&self.agent_type, &input.request.agent_id),
            action.clone(),
            uid(&self.operation_type, &input.request.target),
            context,
            Some(&self.schema),
        )
        .map_err(|e| e.to_string())?;
        let response = self.authorizer.is_authorized(&request, &self.policies, &Entities::empty());
        if let Some(error) = response.diagnostics().errors().next() {
            return Err(error.to_string());
        }
        let matched: Vec<&PolicyId> = response.diagnostics().reason().collect();
        let rules = self.order.iter().filter(|id| matched.contains(id));
        Ok((response.decision() == Decision::Allow, rules.map(ToString::to_string).collect()))
    }

    fn decide(&self, input: &PolicyInput) -> Result<PolicyDecision, String> {
        let input_digest = input.digest().map_err(|e| e.to_string())?;
        let facts = Facts::derive(input, &self.config);
        let (allowed, allow_rules) = self.ask(input, &self.execute, &facts)?;
        let (verdict, mut rules) = if allowed {
            (Verdict::Allow, allow_rules)
        } else {
            match self.ask(input, &self.confirm, &facts)? {
                (true, rules) => (Verdict::Confirm, rules),
                (false, rules) => (Verdict::Block, rules),
            }
        };
        if rules.is_empty() {
            rules.push("default-deny".to_owned());
        }
        let reason_code = rules.first().cloned().unwrap_or_default();

        let mut evidence = Vec::new();
        let mut labels = std::collections::BTreeMap::new();
        for (name, provenance) in input.provenance.iter().flat_map(|p| &p.arguments) {
            labels.insert(name.clone(), provenance.label);
            for part in &provenance.sub_spans {
                let trusted = facts::is_trusted(part, &self.config);
                // For an allow, the pieces worth recording are those a rule
                // had to declassify; otherwise, those that stood in the way.
                if if verdict == Verdict::Allow { trusted && part.tainted } else { !trusted } {
                    evidence.push(describe(name, part));
                }
            }
        }
        if verdict == Verdict::Allow && !evidence.is_empty() {
            rules.push(DECLASSIFIED.to_owned());
        }
        // Plain text of unknown origin decides nothing; it is only worth
        // recording when there is nothing else to show.
        let is_background = |e: &Evidence| {
            !e.tainted && !e.critical && matches!(e.role, SpanRole::Text | SpanRole::JsonKey)
        };
        if !evidence.iter().all(is_background) {
            evidence.retain(|e| !is_background(e));
        }
        evidence.sort_by_key(|e: &Evidence| (!e.critical, !e.tainted));
        evidence.truncate(MAX_EVIDENCE);
        Ok(PolicyDecision {
            contract_version: ContractVersion::CURRENT,
            decision_id: sha256_hex(format!("{input_digest}:{}", self.digest)),
            verdict,
            reason_code,
            matched_rules: rules,
            labels,
            evidence,
            action_digest: input.request.digest(),
            input_digest,
            policy_digest: self.digest.clone(),
        })
    }
}

fn describe(argument: &str, part: &SubSpan) -> Evidence {
    let text = &part.span.text;
    let excerpt = match part.span.role {
        SpanRole::Userinfo => "[redacted]".to_owned(),
        // Accounts and secrets: enough to recognise, not enough to use.
        SpanRole::Opaque => match text.char_indices().rev().nth(3) {
            Some((at, _)) if text.chars().count() > 8 => format!("…{}", &text[at..]),
            _ => "…".to_owned(),
        },
        _ => match text.char_indices().nth(MAX_EXCERPT_CHARS) {
            Some((end, _)) => format!("{}…", &text[..end]),
            None => text.clone(),
        },
    };
    Evidence {
        argument: argument.to_owned(),
        pointer: part.span.pointer.clone(),
        role: part.span.role,
        excerpt,
        critical: part.span.critical,
        label: part.label,
        tainted: part.tainted,
        kinds: part.evidence.clone(),
        source_span_ids: part.source_span_ids.clone(),
        trusted_span_ids: part.trusted_span_ids.clone(),
    }
}

impl PolicyEngine for CedarPolicyEngine {
    fn evaluate(&self, input: &PolicyInput) -> PolicyDecision {
        self.decide(input).unwrap_or_else(|_| {
            PolicyDecision::fail_closed(
                &input.request,
                input.nonce,
                &self.digest,
                "policy-evaluation-error",
            )
        })
    }

    fn policy_digest(&self) -> &str {
        &self.digest
    }
}
