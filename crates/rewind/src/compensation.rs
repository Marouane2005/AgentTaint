//! Deriving the request that compensates a call, and reading its answer.
//!
//! Both are pure. The journal keeps only hashes of a call, so the operator
//! supplies its input and result, and they are checked against those hashes.

use agent_os_contracts::sha256_hex;
use serde_json::{Map, Value, json};

use crate::{
    Refused,
    contract::{Argument, Contract},
    document,
    journal::{Amount, CompensationState, Ledger, Outcome, Plan},
    logic, path,
};

fn refuse<T>(reason: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(reason.into()))
}

/// The input and result of a recorded call, from the operator's file.
#[derive(Debug)]
pub struct Source(Map<String, Value>);

impl Source {
    pub fn parse(bytes: &[u8]) -> Result<Self, Refused> {
        let Value::Object(source) = document::parse(bytes)? else {
            return refuse("the source must be a JSON object");
        };
        if source.keys().any(|key| !matches!(key.as_str(), "input" | "result" | "error")) {
            return refuse("the source may contain only input, result and error");
        }
        if !source.contains_key("input") {
            return refuse("the source has no input");
        }
        if source.contains_key("result") && source.contains_key("error") {
            return refuse("the source has both a result and an error");
        }
        Ok(Self(source))
    }

    pub fn result_mut(&mut self) -> Option<&mut Value> {
        self.0.get_mut("result")
    }

    /// Checks the source against the hashes in the journal. The answer is
    /// whether the result is only the operator's word.
    fn check(
        &self,
        arguments_sha256: &str,
        observed_sha256: Option<&str>,
        attest: bool,
    ) -> Result<bool, Refused> {
        if self.0.get("input").map(sha256).as_deref() != Some(arguments_sha256) {
            return refuse("the source's input is not the input of the call");
        }
        if self.0.contains_key("error") {
            return refuse("a call that ended in an error reported nothing to compensate");
        }
        let Some(result) = self.0.get("result") else {
            return match observed_sha256 {
                Some(_) => refuse("the source needs the result of the call"),
                None => Ok(false),
            };
        };
        match observed_sha256 {
            Some(observed) if sha256(result) != observed => {
                return refuse("the source's result is not the observed one");
            }
            None if !attest => {
                return refuse("nobody observed the result of this call, so it must be attested");
            }
            _ => {}
        }
        // The hash cannot tell an error object from a result that looks like one.
        let error_shaped = result.as_object().is_some_and(|result| {
            result.contains_key("code")
                && result.contains_key("message")
                && result.keys().all(|key| matches!(key.as_str(), "code" | "message" | "data"))
        });
        if error_shaped || result.get("isError") == Some(&Value::Bool(true)) {
            return refuse("the call reported a failure, so there is nothing to compensate");
        }
        if !is_complete(result) {
            return refuse("the call was not completed, so there is nothing to compensate");
        }
        Ok(observed_sha256.is_none())
    }

    /// Only what was supplied, so that a missing result is not a stored null.
    fn document(&self) -> Value {
        let roots = [("input", "input"), ("output", "result")];
        let supplied = roots.into_iter().filter_map(|(root, key)| {
            let value = self.0.get(key).filter(|value| !value.is_null())?;
            Some((root.to_owned(), value.clone()))
        });
        Value::Object(supplied.collect())
    }
}

/// A compensating request, ready to be sent once.
#[derive(Debug)]
pub struct Prepared {
    pub plan: Plan,
    pub arguments: Value,
    tool: String,
    input: Value,
}

/// Derives the request that compensates a call. The same call, contract and
/// source always give the same plan, so a run compares it with the stored one.
pub fn prepare(
    ledger: &Ledger,
    contract: &Contract,
    call_id: &str,
    source: &Source,
    attest: bool,
) -> Result<Prepared, Refused> {
    let call = ledger.eligible(call_id)?;
    let tool = &call.intent.tool;
    let block = contract.compensation(tool)?;
    let output_attested =
        source.check(&call.intent.arguments_sha256, call.payload_sha256.as_deref(), attest)?;
    let document = source.document();
    let mut arguments = Map::new();
    for (key, argument) in &block.arguments {
        let value = match argument {
            Argument::Const(value) => Some(value.clone()),
            Argument::Path(path) => path::read(&document, path)?.cloned(),
            Argument::Logic(rule) => {
                Some(logic::evaluate(rule, &document)?).filter(|value| !value.is_null())
            }
        };
        let Some(value) = value else {
            return refuse(format!("the source has no value for the argument {key:?}"));
        };
        arguments.insert(key.clone(), value);
    }
    let arguments = Value::Object(arguments);
    contract.check_arguments(&block.tool, &arguments)?;
    let target = match &block.monetary {
        None => None,
        Some(money) => match path::read(&document, &money.target_amount_path)?.map(Value::as_u64) {
            Some(Some(minor)) => Some(Amount {
                minor,
                currency_code: money.currency_code.clone(),
                minor_unit_exponent: money.minor_unit_exponent,
            }),
            _ => return refuse("the target amount is not a whole number of minor units"),
        },
    };
    let request = json!({ "name": block.tool, "arguments": arguments });
    let block_text = serde_json::to_value(block).map_err(|error| Refused(error.to_string()))?;
    let plan = Plan {
        call_id: call_id.into(),
        tool: block.tool.clone(),
        request_sha256: sha256(&request),
        block_sha256: sha256(&block_text),
        output_attested,
        partial_rule: block.partial_rule.is_some(),
        target,
    };
    let input = document.get("input").cloned().unwrap_or(Value::Null);
    Ok(Prepared { plan, arguments, tool: tool.clone(), input })
}

/// Prepares the one run of a planned compensation. A contract or source that
/// changed since the plan is refused.
pub fn prepare_run(
    ledger: &Ledger,
    contract: &Contract,
    compensation_id: &str,
    source: &Source,
    attest: bool,
) -> Result<Prepared, Refused> {
    let planned = &ledger.runnable(compensation_id)?.plan;
    let prepared = prepare(ledger, contract, &planned.call_id, source, attest)?;
    if prepared.plan != *planned {
        return refuse("the contract or the source changed since the plan");
    }
    Ok(prepared)
}

/// Reads the answer to a compensating call by the contract's rules. What they
/// cannot tell stays in doubt.
pub fn classify(
    contract: &Contract,
    prepared: &Prepared,
    response: &Value,
) -> Result<Outcome, Refused> {
    let block = contract.compensation(&prepared.tool)?;
    let target = prepared.plan.target.as_ref().map(|target| target.minor);
    let outcome = |outcome, reversed_minor, reason: &str| {
        let reason = (!reason.is_empty()).then(|| reason.to_owned());
        Ok(Outcome { outcome, reversed_minor, reason })
    };
    let in_doubt = |reason| outcome(CompensationState::CompensationInDoubt, None, reason);
    let failed = |reason| outcome(CompensationState::CompensationFailed, target.map(|_| 0), reason);
    let result = match (response.get("result"), response.get("error")) {
        (None, Some(_)) => return failed("the server returned an error"),
        (Some(result), _) if result.is_object() => result,
        _ => return in_doubt("the answer has no result object"),
    };
    if result.get("isError") == Some(&Value::Bool(true)) {
        return failed("the server reported isError");
    }
    if !is_complete(result) {
        return in_doubt("the server did not complete the call");
    }
    let data = json!({ "input": prepared.input, "output": result });
    let holds = |rule: &Value| logic::evaluate(rule, &data).map(|value| value == Value::Bool(true));
    let partial = block.partial_rule.as_ref().map_or(Ok(false), holds);
    let (Ok(success), Ok(partial)) = (holds(&block.success_rule), partial) else {
        return in_doubt("a contract rule could not be evaluated");
    };
    if !success {
        return if partial {
            outcome(CompensationState::PartialNonMonetary, None, "the partial rule matched")
        } else {
            in_doubt("the success rule did not match")
        };
    }
    let (Some(money), Some(target)) = (&block.monetary, target) else {
        return outcome(CompensationState::CompensationComplete, None, "");
    };
    match path::read(&data, &money.reversed_amount_path)?.and_then(Value::as_u64) {
        Some(reversed) if reversed == target => {
            outcome(CompensationState::CompensationComplete, Some(reversed), "")
        }
        Some(0) => failed("the server reported nothing reversed"),
        Some(reversed) if reversed < target => {
            outcome(CompensationState::CompensationPartial, Some(reversed), "")
        }
        _ => in_doubt("the reported amount is missing or invalid"),
    }
}

/// Since MCP 2026-07-28 a server can answer with a question instead.
fn is_complete(result: &Value) -> bool {
    result.get("resultType").is_none_or(|kind| kind == "complete")
}

/// The hash the journal keeps of a value: SHA-256 of its canonical JSON.
pub fn sha256(value: &Value) -> String {
    sha256_hex(agent_os_contracts::canonical_json(value))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_call_that_the_server_did_not_complete_is_not_compensated() {
        for (kind, fits) in [("complete", true), ("input_required", false)] {
            let result = json!({ "resultType": kind });
            let source = json!({ "input": {}, "result": result }).to_string();
            let source = Source::parse(source.as_bytes()).unwrap();
            let (input, observed) = (sha256(&json!({})), sha256(&result));
            assert_eq!(source.check(&input, Some(&observed), false).is_ok(), fits);
            assert_eq!(source.check(&input, None, true).is_ok(), fits);
        }
    }

    #[test]
    fn a_compensation_that_the_server_did_not_complete_is_in_doubt() {
        let tool = |name: &str, compensation: Value| {
            json!({
                "name": name, "operation": "create", "effect": "mutating",
                "verification": "verifiable", "mutating_unverifiable": false,
                "business_key": { "trust": "CALL_ID_FALLBACK" }, "input_schema": {},
                "compensation": compensation,
            })
        };
        // A rule that a question does not break.
        let rule = json!({ "!": { "var": "output.isError" } });
        let block =
            json!({ "tool": "undo", "arguments": { "id": { "const": 1 } }, "success_rule": rule });
        let mut undo = tool("undo", Value::Null);
        undo.as_object_mut().unwrap().remove("compensation");
        let contract = json!({ "contract_version": 1, "server_name": "s", "tools": [tool("do", block), undo] });
        let contract = Contract::parse(contract.to_string().as_bytes()).unwrap();
        let plan = Plan {
            call_id: "c".into(),
            tool: "undo".into(),
            request_sha256: String::new(),
            block_sha256: String::new(),
            output_attested: false,
            partial_rule: false,
            target: None,
        };
        let (arguments, input) = (json!({}), json!({}));
        let prepared = Prepared { plan, arguments, tool: "do".into(), input };
        for (result, expected) in [
            (json!({}), CompensationState::CompensationComplete),
            (json!({ "resultType": "complete" }), CompensationState::CompensationComplete),
            (json!({ "resultType": "input_required" }), CompensationState::CompensationInDoubt),
        ] {
            let answer = json!({ "result": result });
            assert_eq!(classify(&contract, &prepared, &answer).unwrap().outcome, expected);
        }
    }
}
