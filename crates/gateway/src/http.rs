use crate::{Gateway, ObserveError, Outcome};
use agent_os_contracts::{
    ActionRequest, ArgumentKind, ContractVersion, OperationKind, RiskTier, SourceKind, Trust,
    TypedArgument, Usage,
};
use agent_os_graphql_inspect::{Field, Unreadable, inspect_http};
use agent_os_taint_engine::classify_argument;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use url::Url;

/// Negotiation headers whose short values carry no data of their own.
const PROTOCOL_HEADERS: &[&str] =
    &["accept", "accept-encoding", "connection", "content-length", "content-type"];
const MAX_PROTOCOL_VALUE: usize = 100;
/// A tunnel has no known size. Everything after its first byte is reserved while
/// it is open.
pub(crate) const TUNNEL_NEEDS: Usage = Usage { tokens: 0, cost_micros: 0, network_bytes: 1 };

/// What a header is that can send a request, or the links in its answer,
/// somewhere else than its URL says.
fn header_kind(lower: &str) -> ArgumentKind {
    match lower {
        "host"
        | "x-forwarded-host"
        | "x-forwarded-server"
        | "x-host"
        | "x-http-host-override"
        | "x-original-host" => ArgumentKind::Host,
        "x-forwarded-path" | "x-forwarded-prefix" | "x-forwarded-uri" | "x-original-uri"
        | "x-original-url" | "x-rewrite-url" => ArgumentKind::Path,
        // A list of pairs, one of which is a host.
        "forwarded" => ArgumentKind::Opaque,
        _ => ArgumentKind::Content,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidHttpRequest {
    /// Includes `CONNECT`, for which there is [`Gateway::authorize_connect`].
    #[error("method {0:?} is not supported")]
    Method(String),
    #[error("header {0:?} is malformed")]
    Header(String),
    #[error("redirect target {0:?} is malformed")]
    Redirect(String),
    #[error(transparent)]
    GraphQl(#[from] Unreadable),
    #[error(transparent)]
    Observe(#[from] ObserveError),
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn action(
    agent_id: &str,
    session_id: &str,
    request: &HttpRequest,
) -> Result<(ActionRequest, RiskTier), InvalidHttpRequest> {
    let mut risk = match request.method.as_str() {
        "GET" | "HEAD" | "OPTIONS" => RiskTier::Medium,
        "POST" | "PUT" | "PATCH" | "DELETE" => RiskTier::High,
        other => return Err(InvalidHttpRequest::Method(other.to_owned())),
    };
    let mut arguments = BTreeMap::new();
    let mut add = |name: String, kind, value: &str| {
        arguments.insert(name, TypedArgument { kind, value: json!(value) }).is_none()
    };
    add("url".into(), ArgumentKind::Url, &request.url);
    if let Some(body) = &request.body {
        add("body".into(), ArgumentKind::Content, body);
    }
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        let protocol =
            PROTOCOL_HEADERS.contains(&lower.as_str()) && value.len() <= MAX_PROTOCOL_VALUE;
        // Some servers carry out this method and not the one of the request.
        if matches!(&*lower, "x-http-method-override" | "x-http-method" | "x-method-override") {
            risk = RiskTier::High;
        }
        let kind = header_kind(&lower);
        let well_formed = is_token(name) && !value.contains(['\r', '\n', '\0']);
        // Names that differ only in case would hide one value behind another.
        if !well_formed || (!protocol && !add(format!("header:{lower}"), kind, value)) {
            return Err(InvalidHttpRequest::Header(name.clone()));
        }
    }
    let mut target = request.method.clone();
    let mut named = BTreeMap::<String, usize>::new();
    for field in graphql_fields(request)?.into_iter().flatten() {
        if field.is_mutation() {
            risk = RiskTier::High;
        }
        let times = named.entry(field.path.clone()).or_default();
        *times += 1;
        // Policies and approvers see the fields next to the method.
        let label = match *times {
            1 => {
                target.push(' ');
                target.push_str(&field.path);
                field.path
            }
            again => format!("{}#{again}", field.path),
        };
        for (name, value) in field.arguments {
            let argument = TypedArgument { kind: classify_argument(&name, &value), value };
            arguments.insert(format!("graphql:{label}.{name}"), argument);
        }
    }
    Ok((http_action(agent_id, session_id, &target, arguments), risk))
}

fn graphql_fields(request: &HttpRequest) -> Result<Option<Vec<Field>>, Unreadable> {
    // An address that does not parse is reported by the analysis of the URL.
    let Ok(url) = Url::parse(&request.url) else { return Ok(None) };
    let mut segments = url.path_segments().into_iter().flatten();
    let is_endpoint =
        segments.any(|s| s.eq_ignore_ascii_case("graphql") || s.eq_ignore_ascii_case("gql"));
    let parameters: Vec<_> = url.query_pairs().collect();
    let content_type = request.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("content-type"));
    inspect_http(
        is_endpoint,
        parameters.iter().map(|(name, value)| (name.as_ref(), value.as_ref())),
        content_type.map_or("", |(_, value)| value),
        request.body.as_deref(),
    )
}

fn http_action(
    agent_id: &str,
    session_id: &str,
    target: &str,
    arguments: BTreeMap<String, TypedArgument>,
) -> ActionRequest {
    ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: agent_id.to_owned(),
        session_id: session_id.to_owned(),
        operation: OperationKind::HttpRequest,
        target: target.to_owned(),
        arguments,
        declared_lineage: BTreeMap::new(),
        observed_inputs: Vec::new(),
    }
}

impl Gateway {
    /// Decides one outgoing HTTP request. The caller sends it only with the
    /// returned permit, must not follow redirects on its own, and must connect
    /// to an address it has checked itself: names are not resolved here.
    pub fn authorize_http(
        &mut self,
        agent_id: &str,
        session_id: &str,
        request: &HttpRequest,
        approval: Option<&str>,
    ) -> Result<Outcome, InvalidHttpRequest> {
        self.authorize_http_use(agent_id, session_id, request, approval, Usage::default())
    }

    /// [`Self::authorize_http`] for a request that is known to use up `needs`.
    pub(crate) fn authorize_http_use(
        &mut self,
        agent_id: &str,
        session_id: &str,
        request: &HttpRequest,
        approval: Option<&str>,
        needs: Usage,
    ) -> Result<Outcome, InvalidHttpRequest> {
        let (action, risk) = action(agent_id, session_id, request)?;
        Ok(self.authorize_use(self.own(), action, risk, approval, needs))
    }

    /// Decides whether to open a tunnel to `origin`, such as
    /// `https://api.example/`. What will be sent through it is unknown, so it
    /// counts as high risk.
    pub fn authorize_connect(
        &mut self,
        agent_id: &str,
        session_id: &str,
        origin: &Url,
        approval: Option<&str>,
    ) -> Outcome {
        let argument = TypedArgument { kind: ArgumentKind::Url, value: json!(origin.as_str()) };
        let arguments = BTreeMap::from([("url".to_owned(), argument)]);
        let request = http_action(agent_id, session_id, "CONNECT", arguments);
        self.authorize_use(self.own(), request, RiskTier::High, approval, TUNNEL_NEEDS)
    }

    /// Decides whether to follow a redirect. The target was chosen by the
    /// server that answered, so it is untrusted content like any response.
    pub fn authorize_redirect(
        &mut self,
        agent_id: &str,
        session_id: &str,
        from: &HttpRequest,
        location: &str,
        approval: Option<&str>,
    ) -> Result<Outcome, InvalidHttpRequest> {
        let target = Url::parse(&from.url)
            .and_then(|base| base.join(location))
            .map_err(|_| InvalidHttpRequest::Redirect(location.to_owned()))?;
        let content = format!("{location}\n{target}");
        let origin = format!("redirect from {}", from.url);
        self.observe(session_id, SourceKind::WebPage, Trust::Untrusted, &origin, content)?;
        let next = HttpRequest {
            method: "GET".into(),
            url: target.into(),
            headers: BTreeMap::new(),
            body: None,
        };
        self.authorize_http(agent_id, session_id, &next, approval)
    }
}
