use crate::interceptors::Action;
use crate::rewind::Refusal;
use crate::{Chain, Config, Gateway, Outcome, Permit, StartError, ToolConfig, explain};
use agent_os_contracts::{
    ActionRequest, ContractVersion, OperationKind, PolicyDecision, RiskTier, SourceKind, SpanId,
    ToolCall, Trust, TypedArgument,
};
use agent_os_taint_engine::classify_argument;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};

const META_APPROVAL: &str = "agenttaint/approval";
const META_LINEAGE: &str = "agenttaint/lineage";
pub(crate) const META_SPAN: &str = "agenttaint/span";
/// A capability chain, for agents that share a session.
const META_CAPABILITY: &str = "agenttaint/capability";
const META_DECISION: &str = "agenttaint/decision";
/// The id of a call in the journal.
pub(crate) const META_CALL: &str = "agenttaint/call";

/// Client methods that do not act on the outside world. `tools/call` and
/// `resources/read` go through the decision path; anything else is refused.
const PASS_THROUGH: &[&str] = &[
    "completion/complete",
    "initialize",
    "logging/setLevel",
    "ping",
    "prompts/get",
    "prompts/list",
    "resources/list",
    "resources/templates/list",
    "tools/list",
];

/// What to do with a message. Forwarded text is always re-serialised from
/// what was checked, so the other side cannot read the original differently.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// Pass this text on to the other side.
    Forward(String),
    /// Send this text back to whoever sent the message.
    Reply(String),
    Drop,
}

/// A request on its way to the server.
struct InFlight {
    method: String,
    /// Tool name for calls, method otherwise.
    origin: String,
    /// Its id in the journal, if a contract covers it and it is unsettled.
    call_id: Option<String>,
}

/// Mediates one MCP session. The transport hands it every message, one JSON
/// text at a time, and does what the returned [`Route`] says.
pub struct McpFirewall {
    gateway: Gateway,
    agent_id: String,
    session_id: String,
    tools: BTreeMap<String, ToolConfig>,
    default_risk: RiskTier,
    in_flight: HashMap<InFlightKey, InFlight>,
}

/// Channel and JSON-RPC id. Channels keep apart clients that count their
/// requests from the same number; they all belong to one gateway session.
type InFlightKey = (String, String);

/// A server that never answers must not make the gateway grow without limit.
const MAX_IN_FLIGHT: usize = 4096;

impl McpFirewall {
    pub fn open(config: &Config, session_id: &str) -> Result<Self, StartError> {
        Ok(Self::new(Gateway::open(config)?, config, session_id))
    }

    pub fn new(mut gateway: Gateway, config: &Config, session_id: &str) -> Self {
        gateway.answers = Some(config.approvals_dir.clone());
        Self {
            gateway,
            agent_id: config.agent_id.clone(),
            session_id: session_id.to_owned(),
            tools: config.tools.clone(),
            default_risk: config.default_risk,
            in_flight: HashMap::new(),
        }
    }

    pub fn gateway(&mut self) -> &mut Gateway {
        &mut self.gateway
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Forgets the unanswered requests of a channel that was closed. Journaled
    /// calls among them come into doubt, and get the answers returned here.
    pub fn close_channel(&mut self, channel: &str) -> Vec<String> {
        let mut answers = Vec::new();
        let (gateway, session) = (&mut self.gateway, &self.session_id);
        self.in_flight.retain(|(of, id), request| {
            if let Some(call) = request.call_id.take_if(|_| of == channel) {
                gateway.lost(session, &call);
                let id = serde_json::from_str(id).unwrap_or_default();
                answers.push(Refusal::lost(&call, "the server ended").text(&id));
            }
            of != channel
        });
        answers
    }

    /// Notes that the request `id` was written to the server. The answer is for
    /// the client if that could not be recorded; the server's will be dropped.
    pub fn sent_on(&mut self, channel: &str, id: &Value) -> Option<String> {
        let key = (channel.to_owned(), id.to_string());
        let call = self.in_flight.get(&key)?.call_id.clone()?;
        let refusal = self.gateway.forwarded(&self.session_id, &call).err()?;
        self.in_flight.remove(&key);
        Some(refusal.text(id))
    }

    /// Answers a request in the place of a server that did not. Goes the way of
    /// an answer, which also closes the request.
    pub fn fail_on(&mut self, channel: &str, id: &Value, message: &str) -> Route {
        let request = self.in_flight.get_mut(&(channel.to_owned(), id.to_string()));
        let text = match request.and_then(|request| request.call_id.take()) {
            Some(call) => {
                self.gateway.lost(&self.session_id, &call);
                Refusal::lost(&call, message).text(id)
            }
            None => error(id, -32003, message),
        };
        self.from_server_on(channel, &text)
    }

    pub fn is_in_flight(&self, channel: &str, id: &Value) -> bool {
        self.in_flight.contains_key(&(channel.to_owned(), id.to_string()))
    }

    /// Handles a message from the agent's side.
    pub fn from_client(&mut self, text: &str) -> Route {
        self.from_client_on("", text)
    }

    /// Handles a message from the server.
    pub fn from_server(&mut self, text: &str) -> Route {
        self.from_server_on("", text)
    }

    /// [`Self::from_client`] for a transport with several channels.
    pub fn from_client_on(&mut self, channel: &str, text: &str) -> Route {
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            return Route::Reply(error(&Value::Null, -32700, "message is not valid JSON"));
        };
        let id = message.get("id").cloned();
        let reply_to = id.clone().unwrap_or_default();
        // Batches are not part of current MCP and would hide calls in arrays.
        if !message.is_object() || message.get("jsonrpc") != Some(&json!("2.0")) {
            return Route::Reply(error(&reply_to, -32600, "not a JSON-RPC 2.0 message"));
        }
        let Some(method) = message.get("method") else {
            // The agent's answer to a request the server made.
            return Route::Forward(message.to_string());
        };
        let method = method.as_str().unwrap_or_default().to_owned();
        if id.is_none() {
            // A call without an id could not be answered or traced.
            return match method.starts_with("notifications/") {
                true if !self.note_cancel(channel, &method, &message) => Route::Drop,
                true => Route::Forward(message.to_string()),
                false => Route::Drop,
            };
        }
        if !(reply_to.is_string() || reply_to.is_number())
            || self.is_in_flight(channel, &reply_to)
            || self.in_flight.len() >= MAX_IN_FLIGHT
        {
            return Route::Reply(error(&reply_to, -32600, "request id is invalid or in use"));
        }
        let params = message.get("params").cloned().unwrap_or_default();
        let mut call_id = None;
        let (origin, forward) = match method.as_str() {
            "tools/call" => match serde_json::from_value::<ToolCall>(params.clone()) {
                Ok(call) => {
                    let origin = call.name.clone();
                    match self.decide(call, params.get("_meta")) {
                        Ok(permit) => {
                            match self.gateway.intend(&permit, &reply_to, &params) {
                                Ok(journaled) => call_id = journaled,
                                Err(refusal) => return Route::Reply(refusal.text(&reply_to)),
                            }
                            (origin, call_message(&reply_to, &permit, &params))
                        }
                        Err(refusal) => return Route::Reply(refused(&reply_to, &refusal)),
                    }
                }
                Err(_) => return Route::Reply(error(&reply_to, -32602, "malformed tool call")),
            },
            "resources/read" => {
                let uri = params.get("uri").cloned().unwrap_or_default();
                let arguments = Map::from_iter([("uri".to_owned(), uri.clone())]);
                match self.decide(ToolCall { name: method.clone(), arguments }, params.get("_meta"))
                {
                    Ok(_) => {
                        let message = json!({"jsonrpc": "2.0", "id": reply_to, "method": method, "params": {"uri": uri}});
                        (method.clone(), message)
                    }
                    Err(refusal) => {
                        // Reads have no result that could carry a refusal.
                        let message = explain(refusal.decision());
                        let data = json!({ META_DECISION: summary(refusal.decision()) });
                        let error = json!({"code": -32001, "message": message, "data": data});
                        let reply = json!({"jsonrpc": "2.0", "id": reply_to, "error": error});
                        return Route::Reply(reply.to_string());
                    }
                }
            }
            known if PASS_THROUGH.contains(&known) => (method.clone(), message),
            _ => return Route::Reply(error(&reply_to, -32601, "method is not mediated")),
        };
        self.in_flight.insert(
            (channel.to_owned(), reply_to.to_string()),
            InFlight { method, origin, call_id },
        );
        Route::Forward(forward.to_string())
    }

    /// [`Self::from_server`] for a transport with several channels. Whatever the
    /// server says is registered as untrusted before the agent can see it.
    pub fn from_server_on(&mut self, channel: &str, text: &str) -> Route {
        let Ok(Value::Object(mut message)) = serde_json::from_str::<Value>(text) else {
            return Route::Drop;
        };
        // A client could read parts of a mixed message that were not registered.
        let expected: &[&str] = match message.contains_key("method") {
            true => &["jsonrpc", "id", "method", "params"],
            false => &["jsonrpc", "id", "result", "error"],
        };
        if message.keys().any(|key| !expected.contains(&key.as_str())) {
            return Route::Drop;
        }
        if message.contains_key("method") {
            let content = json_text(message.get("params").unwrap_or(&Value::Null));
            let kept = content.is_empty()
                || self
                    .observe(SourceKind::ToolResult, Trust::Untrusted, "server", content)
                    .is_some();
            return if kept {
                Route::Forward(Value::Object(message).to_string())
            } else {
                Route::Drop
            };
        }
        let id = message.get("id").cloned().unwrap_or_default();
        let Some(request) = self.in_flight.remove(&(channel.to_owned(), id.to_string())) else {
            return Route::Drop;
        };
        if let Some(call) = &request.call_id {
            // On disk before the agent sees it, and without what is added below.
            if let Err(refusal) = self.gateway.answered(&self.session_id, call, &message) {
                return Route::Forward(refusal.text(&id));
            }
        }
        let (source, trust) = match request.method.as_str() {
            "tools/call" => (
                SourceKind::ToolResult,
                self.tools.get(&request.origin).map_or(Trust::Untrusted, |t| t.result_trust),
            ),
            "resources/read" | "prompts/get" => (SourceKind::RetrievedDocument, Trust::Untrusted),
            _ => (SourceKind::ToolMetadata, Trust::Untrusted),
        };
        let mut content = json_text(message.get("result").unwrap_or(&Value::Null));
        content.push_str(&json_text(message.get("error").unwrap_or(&Value::Null)));
        let Some(span) = self.observe(source, trust, &request.origin, content) else {
            return Route::Forward(error(&id, -32002, "result withheld: it could not be recorded"));
        };
        if let Some(Value::Object(result)) = message.get_mut("result") {
            if let Value::Object(meta) = result.entry("_meta").or_insert_with(|| json!({})) {
                meta.insert(META_SPAN.to_owned(), json!(span));
                if let Some(call) = request.call_id {
                    meta.insert(META_CALL.to_owned(), call.into());
                }
            }
        }
        Route::Forward(Value::Object(message).to_string())
    }

    /// Records a cancelled call before the server hears of it. False if that
    /// failed, and the call goes on as if nobody had cancelled it.
    fn note_cancel(&mut self, channel: &str, method: &str, message: &Value) -> bool {
        let id =
            message.pointer("/params/requestId").filter(|_| method == "notifications/cancelled");
        let request = id.and_then(|id| self.in_flight.get(&(channel.to_owned(), id.to_string())));
        let Some(call) = request.and_then(|request| request.call_id.clone()) else { return true };
        self.gateway.cancelled(&self.session_id, &call).is_ok()
    }

    fn observe(
        &mut self,
        source: SourceKind,
        trust: Trust,
        origin: &str,
        content: String,
    ) -> Option<SpanId> {
        self.gateway.observe(&self.session_id, source, trust, origin, content).ok()
    }

    /// Runs the decision path for one call.
    fn decide(&mut self, call: ToolCall, meta: Option<&Value>) -> Result<Permit, Outcome> {
        let (operation, kinds) = (OperationKind::McpTool, BTreeMap::new());
        let action = Action { operation, target: call.name, arguments: call.arguments, kinds };
        let (mut request, risk) = self.typed(action);
        request.declared_lineage = declared_lineage(meta);
        let presented = meta.and_then(|m| m.get(META_APPROVAL)?.as_str());
        let outcome = match meta.and_then(|m| m.get(META_CAPABILITY)) {
            // One that cannot be read must not fall back to the session's own.
            Some(chain) => {
                let chain = serde_json::from_value(chain.clone()).unwrap_or_default();
                self.gateway.authorize_under(chain, request, risk, presented)
            }
            None => self.gateway.authorize(request, risk, presented),
        };
        match outcome {
            Outcome::Released(permit) => Ok(permit),
            refusal => Err(refusal),
        }
    }
}

impl McpFirewall {
    /// Names what the arguments of an action are, and how risky it is.
    fn typed(&self, action: Action) -> (ActionRequest, RiskTier) {
        let tool = self.tools.get(&action.target);
        let kind_of = |name: &str, value: &Value| {
            let configured = tool.and_then(|t| t.arguments.get(name).copied());
            let claimed = action.kinds.get(name).copied().filter(|kind| kind.is_sensitive());
            configured.or(claimed).unwrap_or_else(|| classify_argument(name, value))
        };
        let arguments = action
            .arguments
            .into_iter()
            .map(|(name, value)| {
                (name.clone(), TypedArgument { kind: kind_of(&name, &value), value })
            })
            .collect();
        let request = ActionRequest {
            contract_version: ContractVersion::CURRENT,
            agent_id: self.agent_id.clone(),
            session_id: self.session_id.clone(),
            operation: action.operation,
            target: action.target,
            arguments,
            declared_lineage: BTreeMap::new(),
            observed_inputs: Vec::new(),
        };
        (request, tool.map_or(self.default_risk, |t| t.risk))
    }

    /// Decides on an action that does not come from the client.
    pub(crate) fn decide_action(&mut self, action: Action, chain: Option<Chain>) -> Outcome {
        let (request, risk) = self.typed(action);
        match chain {
            Some(chain) => self.gateway.authorize_under(chain, request, risk, None),
            None => self.gateway.authorize(request, risk, None),
        }
    }
}

fn declared_lineage(meta: Option<&Value>) -> BTreeMap<String, Vec<SpanId>> {
    let declared = meta.and_then(|m| m.get(META_LINEAGE)?.as_object());
    declared
        .into_iter()
        .flatten()
        .map(|(name, ids)| {
            let ids = ids.as_array().into_iter().flatten().filter_map(Value::as_str);
            (name.clone(), ids.map(str::to_owned).collect())
        })
        .collect()
}

/// Builds the forwarded call from the permit, not from the client's message.
fn call_message(id: &Value, permit: &Permit, params: &Value) -> Value {
    let request = permit.request();
    let arguments: Map<String, Value> =
        request.arguments.iter().map(|(name, a)| (name.clone(), a.value.clone())).collect();
    let mut out = Map::from_iter([
        ("name".to_owned(), json!(request.target)),
        ("arguments".to_owned(), arguments.into()),
    ]);
    if let Some(token) = params.pointer("/_meta/progressToken").filter(|t| !t.is_object()) {
        out.insert("_meta".to_owned(), json!({ "progressToken": token }));
    }
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": out})
}

pub(crate) fn error(id: &Value, code: i32, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

pub(crate) fn summary(decision: &PolicyDecision) -> Value {
    json!({
        "id": decision.decision_id,
        "verdict": decision.verdict,
        "reason": decision.reason_code,
    })
}

/// A refused call is reported as a tool error, which agents can read.
fn refused(id: &Value, outcome: &Outcome) -> String {
    let decision: &PolicyDecision = outcome.decision();
    let mut text = explain(decision);
    if let Outcome::Held { rejected, .. } = outcome {
        if let Some(reason) = rejected {
            text.push_str(&format!("\nThe approval was not accepted: {reason}."));
        }
        text.push_str(
            "\nA person must approve this decision; then repeat the call with the same arguments.",
        );
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{"type": "text", "text": text}],
            "isError": true,
            "_meta": { META_DECISION: summary(decision) },
        },
    })
    .to_string()
}

/// All text in a JSON value: keys, strings, numbers, and JSON held in strings.
fn json_text(value: &Value) -> String {
    fn collect(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Null | Value::Bool(_) => {}
            Value::Number(number) => out.push(number.to_string()),
            Value::String(text) => {
                out.push(text.clone());
                if text.trim_start().starts_with(['{', '[']) {
                    if let Ok(inner) = serde_json::from_str::<Value>(text) {
                        collect(&inner, out);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
            Value::Object(map) => {
                for (key, item) in map {
                    out.push(key.clone());
                    collect(item, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    collect(value, &mut out);
    out.join("\n")
}
