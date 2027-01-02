//! Tokens, money and network bytes: what they cost, who pays, and what is on
//! record about it.
//!
//! Every charge goes to the log before it counts, so a restart and a replay
//! come to the same amounts.

use crate::http::HttpRequest;
use crate::world::Call;
use crate::{Chain, Config, ConfigError, Gateway, Memory, PrivacyConfig, Rights};
use agent_os_audit_log::{LogReader, VerifyingKey, reveal};
use agent_os_capabilities::{Step, is_metered};
use agent_os_contracts::{AuditError, BudgetKind, EventKind, Usage, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use url::Url;

/// Shorter ones could be guessed.
const MIN_SECRET: usize = 32;

/// How tokens and their cost are counted. The limits are in the capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetsConfig {
    /// By the name that requests call the model. Others cannot be counted, and
    /// are refused where tokens are.
    #[serde(default)]
    pub models: BTreeMap<String, ModelPrice>,
    /// Model servers whose requests and answers the egress proxy can read, like
    /// `http://127.0.0.1:8000`.
    #[serde(default)]
    pub model_endpoints: Vec<Url>,
    /// Whoever knows what is in this file may report usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reporter_secret_file: Option<PathBuf>,
}

/// In millionths of the currency for a million tokens, which are whole numbers
/// for every usual price: 3.00 for a million tokens is 3000000.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPrice {
    pub input_micros_per_million: u64,
    pub output_micros_per_million: u64,
    /// Reserved for a request that does not say how much it wants at most.
    pub max_output_tokens: u64,
}

impl ModelPrice {
    /// The cost is rounded up.
    pub(crate) fn usage(&self, input_tokens: u64, output_tokens: u64) -> Usage {
        let part = |tokens: u64, price: u64| u128::from(tokens) * u128::from(price);
        let cost = part(input_tokens, self.input_micros_per_million)
            .saturating_add(part(output_tokens, self.output_micros_per_million))
            .div_ceil(1_000_000);
        Usage {
            tokens: input_tokens.saturating_add(output_tokens),
            cost_micros: u64::try_from(cost).unwrap_or(u64::MAX),
            network_bytes: 0,
        }
    }
}

impl BudgetsConfig {
    pub(crate) fn settle(&mut self, base: &Path) -> Result<(), ConfigError> {
        for url in &self.model_endpoints {
            // Of an encrypted connection the proxy sees nothing to count.
            let is_origin = url.scheme() == "http" && url.path() == "/" && url.query().is_none();
            let is_plain = url.username().is_empty() && url.password().is_none();
            if !is_origin || !is_plain || url.fragment().is_some() {
                return Err(ConfigError::ModelEndpoint(url.to_string()));
            }
        }
        self.reporter_secret_file = self.reporter_secret_file.take().map(|file| base.join(file));
        Ok(())
    }

    pub(crate) fn price(&self, model: &str) -> Result<ModelPrice, String> {
        let price = self.models.get(model).copied();
        price.ok_or_else(|| format!("the model {model:?} is not in the price table"))
    }

    /// Refuses whoever does not know the reporter's secret. It is read each time,
    /// so it can be changed while the gateway runs.
    pub(crate) fn check_secret(&self, given: Option<&str>) -> Result<(), String> {
        let file = self.reporter_secret_file.as_ref().ok_or("no reporter_secret_file is set")?;
        let secret = std::fs::read_to_string(file)
            .map_err(|e| format!("cannot read the reporter's secret: {e}"))?;
        if secret.trim().len() < MIN_SECRET {
            return Err(format!("the reporter's secret is shorter than {MIN_SECRET} characters"));
        }
        // Digests, so that the time this takes says nothing about the secret.
        match given.is_some_and(|given| sha256_hex(given) == sha256_hex(secret.trim())) {
            true => Ok(()),
            false => Err("the reporter_secret is missing or wrong".to_owned()),
        }
    }

    /// What `request` asks of a model, if it goes to a server that is known to
    /// be one.
    pub(crate) fn model_call(
        &self,
        url: &Url,
        request: &HttpRequest,
    ) -> Result<Option<ModelCall>, String> {
        let is_known = self.model_endpoints.iter().any(|known| known.origin() == url.origin());
        let Some(body) = request.body.as_ref().filter(|_| is_known) else { return Ok(None) };
        let asked: Value = serde_json::from_str(body)
            .map_err(|_| "a request to a model has to be JSON to be counted".to_owned())?;
        let model = asked.get("model").and_then(Value::as_str);
        let price = self.price(model.ok_or("the request names no model")?)?;
        // The server could take -1 or 1e9 for more than is reserved.
        let number = |name: &str| match asked.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => {
                value.as_u64().map(Some).ok_or_else(|| format!("{name} is not a whole number"))
            }
        };
        let output = number("max_output_tokens")?
            .max(number("max_completion_tokens")?)
            .max(number("max_tokens")?)
            .unwrap_or(price.max_output_tokens);
        let answers = number("n")?.max(number("best_of")?).unwrap_or(1).max(1);
        // No tokenizer makes more tokens than there are bytes.
        let input = u64::try_from(body.len()).unwrap_or(u64::MAX);
        Ok(Some(ModelCall { price, needs: price.usage(input, output.saturating_mul(answers)) }))
    }
}

/// A request to a model that is counted.
pub(crate) struct ModelCall {
    price: ModelPrice,
    /// The most it is expected to use.
    pub needs: Usage,
}

impl ModelCall {
    /// What the server says that it came to. None if it does not say so in a way
    /// that is known, and then what was reserved stays counted.
    pub fn used(&self, status: u16, body: &[u8]) -> Option<Usage> {
        if (400..500).contains(&status) {
            return Some(Usage::default());
        }
        let (input, output) = reported(std::str::from_utf8(body).ok()?)?;
        Some(self.price.usage(input, output))
    }
}

/// Input and output tokens in the answer of a model server, in either of the two
/// common forms, whole or as server-sent events.
fn reported(text: &str) -> Option<(u64, u64)> {
    if let Ok(answer) = serde_json::from_str::<Value>(text) {
        let (input, output) = tokens(answer.get("usage")?);
        return input.zip(output);
    }
    let (mut input, mut output) = (None, None);
    let events = text.lines().filter_map(|line| line.strip_prefix("data:"));
    for event in events.filter_map(|data| serde_json::from_str::<Value>(data).ok()) {
        // The counts of a stream are running totals.
        for usage in [event.get("usage"), event.pointer("/response/usage")].into_iter().flatten() {
            let (more_input, more_output) = tokens(usage);
            (input, output) = (input.max(more_input), output.max(more_output));
        }
        // The start of a message knows its input, but not yet its output.
        if let Some(usage) = event.pointer("/message/usage") {
            input = input.max(tokens(usage).0);
        }
    }
    input.zip(output)
}

fn tokens(usage: &Value) -> (Option<u64>, Option<u64>) {
    let number = |name: &str| usage.get(name).and_then(Value::as_u64);
    if let Some(input) = number("prompt_tokens") {
        let rest = || number("total_tokens")?.checked_sub(input);
        return (Some(input), number("completion_tokens").or_else(rest));
    }
    let cached = ["cache_creation_input_tokens", "cache_read_input_tokens"];
    let cached = cached.into_iter().filter_map(number).fold(0, u64::saturating_add);
    (number("input_tokens").map(|n| n.saturating_add(cached)), number("output_tokens"))
}

/// Who a charge is for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Bill {
    /// The action of this decision, which has something reserved.
    Action { decision: String, step: Step },
    /// Whoever holds this capability, for bytes that no decision was about.
    Bytes { chain: Chain, bytes: u64 },
}

impl Gateway {
    /// Puts a charge on record and counts it. Returns how many bytes of it may
    /// go on.
    pub(crate) fn charge(&mut self, session: &str, bill: &Bill) -> Result<u64, AuditError> {
        self.begin(|| Call::Charge { session: session.to_owned(), bill: bill.clone() });
        let granted = self.count(session, bill);
        self.finish()?;
        granted
    }

    fn count(&mut self, session: &str, bill: &Bill) -> Result<u64, AuditError> {
        let failed = |why: &str| AuditError(why.to_owned());
        let ledger = &self.rights.as_ref().ok_or_else(|| failed("nothing is counted"))?.ledger;
        let (decision, (charge, granted)) = match bill {
            Bill::Action { decision, step } => {
                let plan = ledger.budgets.plan(decision, *step);
                let plan = plan.ok_or_else(|| failed("nothing is reserved for this action"))?;
                if matches!(step, Step::Extend(_)) && plan.1 == 0 {
                    return Ok(0);
                }
                (Some(decision.as_str()), plan)
            }
            // Counted even if it has expired: a limit does not end before the
            // traffic does.
            // Nobody knows the limits of one that is not genuine.
            Bill::Bytes { chain, .. } if ledger.holder(chain).is_err() => return Ok(0),
            Bill::Bytes { chain, bytes } => {
                let plan = ledger.budgets.plan_unasked(chain, *bytes);
                if plan.1 == 0 {
                    return Ok(0);
                }
                let now = self.now();
                self.introduce(chain, session, now)?;
                (None, plan)
            }
        };
        let now = self.now();
        self.append(session, EventKind::BudgetCharged, &json!(charge), decision, now)?;
        if let Some(rights) = &mut self.rights {
            rights.ledger.budgets.apply(decision, &charge);
        }
        Ok(granted)
    }

    /// The session's own capability.
    pub(crate) fn own(&self) -> Chain {
        self.rights.as_ref().map(|r| r.own.clone()).unwrap_or_default()
    }

    /// Whether the session has budget to send this many bytes more, which are
    /// then counted.
    pub(crate) fn may_send(&mut self, session: &str, bytes: usize) -> bool {
        let chain = self.own();
        let left = self
            .rights
            .as_ref()
            .and_then(|r| r.ledger.budgets.left(&chain, BudgetKind::NetworkBytes));
        let wanted = u64::try_from(bytes).unwrap_or(u64::MAX);
        // Nothing of it is sent, so nothing of it is counted.
        left.is_none_or(|left| wanted <= left) && self.may_receive(session, bytes)
    }

    /// The same for bytes that have arrived. Those up to the limit count, even
    /// if the agent does not get them.
    pub(crate) fn may_receive(&mut self, session: &str, bytes: usize) -> bool {
        let (chain, bytes) = (self.own(), u64::try_from(bytes).unwrap_or(u64::MAX));
        if self.rights.is_none() || !is_metered(&chain) || bytes == 0 {
            return true;
        }
        self.charge(session, &Bill::Bytes { chain, bytes }).is_ok_and(|granted| granted == bytes)
    }

    /// Replaces the tokens and money that `decision` reserved by what somebody
    /// trusted says it used.
    pub(crate) fn settle_model(
        &mut self,
        session: &str,
        decision: &str,
        used: Usage,
    ) -> Result<(), String> {
        let reserved = self.rights.as_ref().and_then(|r| r.ledger.budgets.reserved(decision));
        // What the gateway counts itself is not for others to correct.
        if !reserved.is_some_and(|r| r.tokens > 0 && r.network_bytes == 0) {
            return Err(format!("nothing is reserved under {decision:?}"));
        }
        let bill = Bill::Action { decision: decision.to_owned(), step: Step::Settle(used) };
        self.charge(session, &bill).map(|_| ()).map_err(|e| e.to_string())
    }

    /// What the holder of `chain` may use, has used and has left. Those above it
    /// can leave it less than its own limit says.
    pub(crate) fn budget(&self, chain: &Chain) -> Value {
        let Some((rights, own)) = self.rights.as_ref().zip(chain.last()) else { return json!({}) };
        let calls = |id: &str| rights.ledger.used(id).0;
        let calls = chain
            .iter()
            .map(|t| t.claims.budget.max_calls.saturating_sub(calls(&t.claims.revocation_id)));
        let left = |kind| rights.ledger.budgets.left(chain, kind);
        json!({
            "limits": own.claims.budget,
            "used": rights.usage(&own.claims.revocation_id),
            "left": {
                "calls": calls.min(),
                "tokens": left(BudgetKind::Tokens),
                "cost_micros": left(BudgetKind::CostMicros),
                "network_bytes": left(BudgetKind::NetworkBytes),
            },
        })
    }
}

impl Rights {
    /// Everything that was counted against a capability.
    fn usage(&self, id: &str) -> Value {
        let ((calls, children), used) = (self.ledger.used(id), self.ledger.budgets.used(id));
        json!({
            "calls": calls,
            "children": children,
            "tokens": used.tokens,
            "cost_micros": used.cost_micros,
            "network_bytes": used.network_bytes,
        })
    }
}

/// What the log says about every capability that was presented: whose it is, its
/// limits, and how much of them is used up.
pub fn usage(
    config: &Config,
    log_key: VerifyingKey,
) -> Result<Vec<Value>, Box<dyn Error + Send + Sync>> {
    let capabilities =
        config.capabilities.as_ref().ok_or("the configuration has no capabilities")?;
    // Starting agents takes the issuer's private key, which is not for here.
    let readable = Config { agents: None, ..config.clone() };
    let mut memory =
        Memory::new(&readable, config.approver_key()?, Some(capabilities.issuer_key()?))?;
    let keys = config.privacy.as_ref().map(PrivacyConfig::open).transpose()?.map(|p| p.keys);
    let mut readable = Ok(());
    LogReader::new(&config.audit_log, log_key).read_new(|record| {
        match reveal(keys.as_ref(), record) {
            Ok(record) => memory.restore(&record),
            Err(error) if readable.is_ok() => readable = Err(error),
            Err(_) => {}
        }
    })?;
    readable?;
    memory.check()?;
    let Some(rights) = memory.rights else { return Ok(Vec::new()) };
    let shown = rights.introduced.iter().map(|(id, claims)| {
        json!({
            "session": claims.session_id,
            "agent": claims.subject_agent,
            "capability": id,
            "limits": claims.budget,
            "used": rights.usage(id),
        })
    });
    Ok(shown.collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn usage_is_read_only_where_a_server_reports_it() {
        for (answer, expected) in [
            (
                r#"{"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}"#,
                Some((7, 3)),
            ),
            (r#"{"usage":{"prompt_tokens":7,"total_tokens":7}}"#, Some((7, 0))),
            (
                r#"{"usage":{"input_tokens":37,"output_tokens":11,"total_tokens":48}}"#,
                Some((37, 11)),
            ),
            (
                r#"{"usage":{"input_tokens":5,"cache_creation_input_tokens":20,"cache_read_input_tokens":100,"output_tokens":2}}"#,
                Some((125, 2)),
            ),
            (
                "data: {\"usage\":null}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":6}}\n\ndata: [DONE]\n",
                Some((4, 6)),
            ),
            (
                "event: response.created\ndata: {\"response\":{\"usage\":null}}\n\ndata: {\"response\":{\"usage\":{\"input_tokens\":3,\"output_tokens\":9}}}\n",
                Some((3, 9)),
            ),
            (
                "data: {\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\ndata: {\"usage\":{\"output_tokens\":10}}\n\ndata: {\"usage\":{\"output_tokens\":15}}\n",
                Some((25, 15)),
            ),
            // A stream that was cut off before it said what it came to.
            ("data: {\"message\":{\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n", None),
            (
                r#"{"choices":[{"text":"\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}"}]}"#,
                None,
            ),
            (r#"{"usage":{"prompt_tokens":-7,"completion_tokens":3}}"#, None),
            (r#"{"usage":{"prompt_tokens":"7","completion_tokens":3}}"#, None),
            ("", None),
        ] {
            assert_eq!(reported(answer), expected, "{answer}");
        }
    }

    #[test]
    fn money_is_rounded_up_and_never_overflows() {
        let price = |input, output| ModelPrice {
            input_micros_per_million: input,
            output_micros_per_million: output,
            max_output_tokens: 1,
        };
        let cost = |price: ModelPrice, input, output| price.usage(input, output).cost_micros;
        assert_eq!(cost(price(3_000_000, 15_000_000), 1_000, 200), 6_000);
        assert_eq!(cost(price(150_000, 0), 1, 0), 1);
        assert_eq!(cost(price(0, 0), 10, 10), 0);
        assert_eq!(cost(price(u64::MAX, u64::MAX), u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn a_request_reserves_the_most_that_it_can_use() {
        let price = ModelPrice {
            input_micros_per_million: 1_000_000,
            output_micros_per_million: 2_000_000,
            max_output_tokens: 1_000,
        };
        let config = BudgetsConfig {
            models: BTreeMap::from([("small".to_owned(), price)]),
            model_endpoints: vec![Url::parse("http://models.example:8000").unwrap()],
            reporter_secret_file: None,
        };
        let ask = |url: &str, body: Option<&str>| {
            let request = HttpRequest {
                method: "POST".into(),
                url: url.into(),
                headers: BTreeMap::new(),
                body: body.map(str::to_owned),
            };
            let call = config.model_call(&Url::parse(url).unwrap(), &request);
            call.map(|call| call.map(|c| c.needs.tokens))
        };
        let url = "http://models.example:8000/v1/chat/completions";
        for (body, output) in [
            (r#"{"model":"small"}"#, 1_000),
            (r#"{"model":"small","max_tokens":null}"#, 1_000),
            (r#"{"model":"small","max_tokens":10}"#, 10),
            (r#"{"model":"small","max_tokens":10,"max_completion_tokens":20}"#, 20),
            (r#"{"model":"small","max_tokens":10,"n":3}"#, 30),
        ] {
            assert_eq!(ask(url, Some(body)), Ok(Some(body.len() as u64 + output)), "{body}");
        }
        for body in [
            r#"{"model":"other"}"#,
            "{}",
            "model=small",
            r#"{"model":"small","max_tokens":-1}"#,
            r#"{"model":"small","max_tokens":1e9}"#,
            r#"{"model":"small","max_tokens":10,"n":"9"}"#,
        ] {
            assert!(ask(url, Some(body)).is_err(), "{body}");
        }
        assert_eq!(ask(url, None), Ok(None));
        assert_eq!(ask("http://other.example:8000/", Some("{}")), Ok(None));
    }
}
