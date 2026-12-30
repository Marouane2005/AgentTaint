//! The contract of a server: which tools are journaled, what their calls must
//! look like, and how a call is compensated.

use std::{collections::BTreeMap, fmt};

use agent_os_contracts::canonical_json;
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Refused, document,
    journal::Intent,
    logic,
    path::{self, Segment, member},
    sha256,
};

const MAX_NODES: usize = 2000;

/// How far a business key can be trusted to name one business operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Trust {
    UpstreamIssuedId,
    ContractDerivedKey,
    ClientSuppliedKey,
    CallIdFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Create,
    FollowUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Read,
    Mutating,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Verification {
    Verifiable,
    Unverifiable,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BusinessKey {
    trust: Trust,
    #[serde(default)]
    fields: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Argument {
    Path(String),
    Const(Value),
    Logic(Value),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Monetary {
    pub currency_code: String,
    pub minor_unit_exponent: u8,
    pub target_amount_path: String,
    pub reversed_amount_path: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Compensation {
    pub(crate) tool: String,
    pub(crate) arguments: BTreeMap<String, Argument>,
    pub(crate) success_rule: Value,
    pub(crate) partial_rule: Option<Value>,
    pub(crate) monetary: Option<Monetary>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolText {
    name: String,
    operation: Operation,
    effect: Effect,
    verification: Verification,
    mutating_unverifiable: bool,
    business_key: BusinessKey,
    input_schema: Value,
    #[serde(default)]
    rules: Vec<Value>,
    compensation: Option<Compensation>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractText {
    contract_version: u8,
    #[serde(default = "local")]
    tenant: String,
    server_name: String,
    tools: Vec<ToolText>,
}

fn local() -> String {
    "local".into()
}

struct Tool {
    text: ToolText,
    schema: Validator,
}

/// What a client may say about a call in `params._rewind`. It is never
/// forwarded.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub business_op_key: Option<String>,
    pub parent_call_id: Option<String>,
}

impl Metadata {
    pub fn parse(value: Option<&Value>) -> Result<Self, Refused> {
        let metadata = Option::<Self>::deserialize(value.unwrap_or(&Value::Null))
            .map_err(|error| Refused(format!("the _rewind metadata is invalid: {error}")))?
            .unwrap_or_default();
        let empty = |text: &Option<String>| text.as_deref() == Some("");
        if empty(&metadata.business_op_key) || empty(&metadata.parent_call_id) {
            return Err(Refused("the _rewind metadata has an empty value".into()));
        }
        Ok(metadata)
    }
}

/// A checked contract.
pub struct Contract {
    scope: String,
    tools: BTreeMap<String, Tool>,
}

impl fmt::Debug for Contract {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Contract({}, {:?})", self.scope, self.tools.keys())
    }
}

impl Contract {
    pub fn parse(bytes: &[u8]) -> Result<Self, Refused> {
        let document = document::parse(bytes)?;
        if yaml_nodes(&document) > MAX_NODES {
            return Err(Refused("the contract has more than 2000 nodes".into()));
        }
        let text = ContractText::deserialize(document)
            .map_err(|error| Refused(format!("the contract is invalid: {error}")))?;
        if text.contract_version != 1 {
            return Err(Refused("contract_version must be 1".into()));
        }
        if !is_name(&text.tenant) || !is_name(&text.server_name) {
            return Err(Refused("tenant and server_name must be simple names".into()));
        }
        let scope = format!("{}/{}", text.tenant, text.server_name);
        let mut tools = BTreeMap::new();
        for text in text.tools {
            let name = text.name.clone();
            let tool =
                Tool::new(text).map_err(|Refused(why)| Refused(format!("{name:?}: {why}")))?;
            if !is_name(&name) || tools.insert(name.clone(), tool).is_some() {
                return Err(Refused(format!("{name:?} is an invalid or repeated tool name")));
            }
        }
        let contract = Self { scope, tools };
        for (name, tool) in &contract.tools {
            if let Some(block) = &tool.text.compensation {
                contract
                    .check_compensation(name, tool, block)
                    .map_err(|Refused(why)| Refused(format!("{name:?}: compensation: {why}")))?;
            }
        }
        Ok(contract)
    }

    pub fn declares(&self, tool: &str) -> bool {
        self.tools.contains_key(tool)
    }

    /// Checks a call against its schema and rules and derives its business
    /// key. The answer is what the journal records before the call is sent.
    pub fn intent(
        &self,
        name: &str,
        arguments: &Value,
        jsonrpc_id: &Value,
        metadata: Metadata,
    ) -> Result<Intent, Refused> {
        let tool = self.tool(name)?;
        tool.check_arguments(arguments)?;
        let key = &tool.text.business_key;
        let derived = match (key.trust, metadata.business_op_key) {
            (Trust::ClientSuppliedKey, Some(supplied)) => supplied,
            (Trust::ClientSuppliedKey, None) => {
                return Err(Refused("the contract requires a business_op_key".into()));
            }
            (_, Some(_)) => {
                return Err(Refused("a business_op_key cannot replace the contract's key".into()));
            }
            (Trust::ContractDerivedKey | Trust::UpstreamIssuedId, None) => {
                join(arguments, &key.fields)?
            }
            (Trust::CallIdFallback, None) => canonical_json(jsonrpc_id),
        };
        Ok(Intent {
            tool: name.into(),
            jsonrpc_id: jsonrpc_id.clone(),
            business_key: format!("{}/{name}/{derived}", self.scope),
            business_key_trust: key.trust,
            arguments_sha256: sha256(arguments),
            parent_call_id: metadata.parent_call_id,
        })
    }

    fn tool(&self, name: &str) -> Result<&Tool, Refused> {
        self.tools.get(name).ok_or_else(|| Refused(format!("the contract has no tool {name:?}")))
    }

    pub(crate) fn check_arguments(&self, tool: &str, arguments: &Value) -> Result<(), Refused> {
        self.tool(tool)?.check_arguments(arguments)
    }

    pub(crate) fn compensation(&self, tool: &str) -> Result<&Compensation, Refused> {
        self.tool(tool)?
            .text
            .compensation
            .as_ref()
            .ok_or_else(|| Refused(format!("the contract has no compensation for {tool:?}")))
    }

    fn check_compensation(
        &self,
        name: &str,
        tool: &Tool,
        block: &Compensation,
    ) -> Result<(), Refused> {
        let refuse = |why: &str| Err(Refused(why.into()));
        let target = self.tool(&block.tool)?;
        if block.tool == name {
            return refuse("a tool cannot compensate itself");
        }
        if target.text.compensation.is_some() {
            return refuse("the compensating tool must not have a compensation of its own");
        }
        if tool.text.effect != Effect::Mutating || target.text.effect != Effect::Mutating {
            return refuse("both tools must be mutating");
        }
        if block.arguments.is_empty() && !target.schema.is_valid(&json!({})) {
            return refuse("the compensating tool requires arguments");
        }
        for (key, argument) in &block.arguments {
            match argument {
                _ if key.is_empty() => return refuse("an argument has no name"),
                Argument::Path(text) => check_path(text, &["input", "output"])?,
                Argument::Logic(rule) => check_source_rule(rule)?,
                Argument::Const(_) => {}
            }
        }
        for rule in std::iter::once(&block.success_rule).chain(&block.partial_rule) {
            check_rule(rule)?;
            check_source_rule(rule)?;
        }
        let Some(money) = &block.monetary else {
            return Ok(());
        };
        if block.partial_rule.is_some() {
            return refuse("a monetary compensation cannot have a partial_rule");
        }
        let currency = money.currency_code.as_bytes();
        if currency.len() != 3 || !currency.iter().all(u8::is_ascii_uppercase) {
            return refuse("currency_code must be three upper-case letters");
        }
        if money.minor_unit_exponent > 18 {
            return refuse("minor_unit_exponent must be 0 to 18");
        }
        check_path(&money.target_amount_path, &["input", "output"])?;
        check_path(&money.reversed_amount_path, &["output"])
    }
}

impl Tool {
    fn new(text: ToolText) -> Result<Self, Refused> {
        let refuse = |why: &str| Err(Refused(why.into()));
        if text.verification == Verification::Unverifiable && text.effect != Effect::Mutating {
            return refuse("only a mutating tool can be unverifiable");
        }
        if text.mutating_unverifiable != (text.verification == Verification::Unverifiable) {
            return refuse("mutating_unverifiable must be true exactly for an unverifiable tool");
        }
        let BusinessKey { trust, fields } = &text.business_key;
        if let Some(field) = fields.iter().find(|field| !is_field(field)) {
            return Err(Refused(format!("the business key field {field:?} is not a simple path")));
        }
        match trust {
            Trust::UpstreamIssuedId
                if text.operation != Operation::FollowUp || fields.len() != 1 =>
            {
                return refuse("UPSTREAM_ISSUED_ID requires a follow_up operation and one field");
            }
            Trust::ContractDerivedKey if fields.is_empty() => {
                return refuse("CONTRACT_DERIVED_KEY requires a field");
            }
            Trust::ClientSuppliedKey | Trust::CallIdFallback if !fields.is_empty() => {
                return refuse("this kind of business key takes no fields");
            }
            _ => {}
        }
        text.rules.iter().try_for_each(check_rule)?;
        if !text.input_schema.is_object() {
            return refuse("input_schema must be an object");
        }
        let schema = jsonschema::draft202012::options()
            .offline()
            .build(&text.input_schema)
            .map_err(|error| Refused(format!("input_schema is not usable: {error}")))?;
        Ok(Self { text, schema })
    }

    fn check_arguments(&self, arguments: &Value) -> Result<(), Refused> {
        if let Some(error) = self.schema.iter_errors(arguments).next() {
            // The path only: a value of the call does not belong in an error.
            let place = error.instance_path().to_string();
            return Err(Refused(format!("the input does not match the schema at {place:?}")));
        }
        let data = json!({ "input": arguments });
        for rule in &self.text.rules {
            if logic::evaluate(rule, &data)? != Value::Bool(true) {
                return Err(Refused("a contract rule rejected the input".into()));
            }
        }
        Ok(())
    }
}

/// Scalars, keys, lists and objects, as REWIND counts them in YAML.
fn yaml_nodes(value: &Value) -> usize {
    1 + match value {
        Value::Object(map) => map.values().map(|item| 1 + yaml_nodes(item)).sum(),
        Value::Array(items) => items.iter().map(yaml_nodes).sum::<usize>(),
        _ => 0,
    }
}

fn is_name(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
}

fn is_field(text: &str) -> bool {
    text.split('.').all(|part| {
        !part.starts_with(|first: char| first.is_ascii_digit())
            && !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn check_rule(rule: &Value) -> Result<(), Refused> {
    if !rule.is_object() {
        return Err(Refused("a rule must be an object".into()));
    }
    logic::validate(rule)
}

/// A rule of a compensation reads only the source.
fn check_source_rule(rule: &Value) -> Result<(), Refused> {
    fn reads_only_source(rule: &Value) -> bool {
        match rule {
            Value::Object(map) => map.iter().all(|(operator, operand)| {
                if operator != "var" {
                    return reads_only_source(operand);
                }
                operand.get(0).unwrap_or(operand).as_str().is_some_and(|variable| {
                    matches!(variable.split('.').next(), Some("input" | "output"))
                })
            }),
            Value::Array(items) => items.iter().all(reads_only_source),
            _ => true,
        }
    }
    logic::validate(rule)?;
    if reads_only_source(rule) {
        return Ok(());
    }
    Err(Refused("a rule may read only input and output".into()))
}

fn check_path(text: &str, roots: &[&str]) -> Result<(), Refused> {
    match path::parse(text)?.first() {
        Some(Segment::Key(root)) if roots.contains(&root.as_str()) => Ok(()),
        _ => Err(Refused(format!("{text:?} must start at one of {roots:?}"))),
    }
}

fn join(arguments: &Value, fields: &[String]) -> Result<String, Refused> {
    let parts = fields
        .iter()
        .map(|field| match field.split('.').try_fold(arguments, member) {
            None | Some(Value::Null) => {
                Err(Refused(format!("the business key field {field} is missing")))
            }
            Some(Value::Array(_) | Value::Object(_)) => {
                Err(Refused(format!("the business key field {field} is not a plain value")))
            }
            Some(scalar) => Ok(scalar.to_string()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(parts.join("\u{1f}"))
}
