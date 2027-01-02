//! Decides for interceptors that others wrote.
//!
//! An interceptor sits in front of something that agents act on, such as a
//! database or a mail server. It asks over a Unix socket before it lets an
//! action pass, and hands in what the agent gets to read. It never decides: it
//! carries out what the answer says, or nothing.
//!
//! Whoever reaches the socket gains nothing by lying. Content only ever counts
//! as untrusted, risk comes from the configuration, and an argument can be
//! called more sensitive than the gateway thinks, but not less.
//!
//! What models use is another matter, since a wrong number would lift a limit.
//! Only whoever knows the reporter's secret can reserve and report it.

use crate::workspace::{WORKSPACE, refusal};
use crate::{Chain, McpFirewall, ModelPrice, Outcome};
use agent_os_contracts::{ArgumentKind, ContractVersion, OperationKind, SourceKind, Trust};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

const MAX_CONNECTIONS: usize = 128;

/// A request also has the `capability` of who acts, if agents have their own.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Ask {
    /// Which session this is and which contracts it speaks.
    Hello {},
    Decide(Action),
    Observe(Content),
    /// Sets aside what a request to a model may use. Needs the reporter's
    /// secret, like the next one.
    Reserve {
        model: String,
        input_tokens: u64,
        /// What the price table says if left out.
        max_output_tokens: Option<u64>,
    },
    /// What the request with this id came to.
    Usage {
        id: String,
        model: String,
        input_tokens: u64,
        output_tokens: u64,
    },
}

/// Something an agent is about to do.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Action {
    pub operation: OperationKind,
    /// What is used, like the name of a tool. `tools` in the configuration can
    /// give it a risk and kinds of arguments.
    pub target: String,
    pub arguments: Map<String, Value>,
    /// Arguments that are more sensitive than they look.
    #[serde(default)]
    pub kinds: BTreeMap<String, ArgumentKind>,
}

/// Something an agent gets to read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    origin: String,
    content: String,
}

/// The price of `model`, for whoever knows the secret.
fn reporter(
    firewall: &McpFirewall,
    secret: Option<&str>,
    model: &str,
) -> Result<ModelPrice, String> {
    let budgets = firewall.budgets.as_ref().ok_or("no budgets are configured")?;
    budgets.check_secret(secret)?;
    budgets.price(model)
}

/// Answers the interceptors of one session.
pub struct Interceptors {
    firewall: Arc<Mutex<McpFirewall>>,
}

impl Interceptors {
    pub fn new(firewall: Arc<Mutex<McpFirewall>>) -> Self {
        Self { firewall }
    }

    pub fn serve(self, listener: &UnixListener) -> io::Result<()> {
        agent_os_kernel_bus::serve(listener, MAX_CONNECTIONS, move |version, request| {
            // Interceptors had to say it from the start.
            version.ok_or("the contract_version is missing")?;
            self.handle(request)
        })
    }

    fn handle(&self, mut request: Value) -> Result<Value, String> {
        let malformed = |e: serde_json::Error| format!("malformed request: {e}");
        let fields = request.as_object_mut().ok_or("malformed request: no object")?;
        let chain: Option<Chain> = fields
            .remove("capability")
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| format!("malformed capability: {e}"))?;
        let secret = fields.remove("reporter_secret");
        let secret = secret.as_ref().and_then(Value::as_str);
        let ask = serde_json::from_value(request).map_err(malformed)?;
        let mut firewall = self.firewall.lock().map_err(|_| "the firewall failed")?;
        let session = firewall.session_id().to_owned();
        match ask {
            Ask::Hello {} => {
                let version = ContractVersion::CURRENT;
                Ok(json!({ "hello": { "contract_version": version, "session": session } }))
            }
            // Commands in the workspace run in a sandbox, which policies count on.
            Ask::Decide(action) if action.target == WORKSPACE => {
                Err(format!("the target {WORKSPACE:?} is the gateway's own"))
            }
            Ask::Decide(action) => match firewall.decide_action(action, chain) {
                // The interceptor carries out what was checked, not what it sent.
                Outcome::Released(permit) => {
                    let request = permit.request();
                    let arguments = request.arguments.iter().map(|(name, a)| (name, &a.value));
                    Ok(json!({ "allowed": {
                        "id": permit.decision().decision_id,
                        "operation": request.operation,
                        "target": request.target,
                        "arguments": arguments.collect::<BTreeMap<_, _>>(),
                    }}))
                }
                refused => Ok(refusal(refused.decision())),
            },
            Ask::Observe(Content { origin, content }) => {
                let (source, trust) = (SourceKind::ToolResult, Trust::Untrusted);
                let span = firewall.gateway().observe(&session, source, trust, &origin, content);
                Ok(json!({ "span": span.map_err(|e| format!("withhold the content: {e}"))? }))
            }
            Ask::Reserve { model, input_tokens, max_output_tokens } => {
                let price = reporter(&firewall, secret, &model)?;
                let output = max_output_tokens.unwrap_or(price.max_output_tokens);
                let needs = price.usage(input_tokens, output);
                if needs.tokens == 0 {
                    return Err("a request to a model takes at least one token".to_owned());
                }
                let arguments = [("input_tokens", input_tokens), ("max_output_tokens", output)];
                let arguments = arguments.map(|(name, n)| (name.to_owned(), n.into()));
                let arguments = arguments.into_iter().collect();
                match firewall.reserve_model(&model, arguments, needs, chain) {
                    Outcome::Released(permit) => Ok(json!({ "reserved": {
                        "id": permit.decision().decision_id,
                        "tokens": needs.tokens,
                        "cost_micros": needs.cost_micros,
                    }})),
                    refused => Ok(refusal(refused.decision())),
                }
            }
            Ask::Usage { id, model, input_tokens, output_tokens } => {
                let used = reporter(&firewall, secret, &model)?.usage(input_tokens, output_tokens);
                firewall.gateway().settle_model(&session, &id, used)?;
                let counted = json!({ "tokens": used.tokens, "cost_micros": used.cost_micros });
                Ok(json!({ "counted": counted }))
            }
        }
    }
}
