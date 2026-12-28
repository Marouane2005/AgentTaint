//! HTTP messages, and requests as the egress proxy decides on them.
#![no_main]

#[path = "../common.rs"]
mod common;

use agent_os_gateway::HttpRequest;
use agent_os_gateway::wire::{read_request, read_response};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(mut response) = read_response(input, "GET") {
        let _ = response.body.read_all(1 << 20);
    }
    let Ok(Some(mut request)) = read_request(input) else { return };
    let Ok(body) = request.body.read_all(1 << 20) else { return };
    let action = HttpRequest {
        method: request.method,
        url: request.target,
        headers: request.headers.0.into_iter().collect(),
        body: String::from_utf8(body).ok(),
    };
    let (mut gateway, events) = common::gateway();
    // Nothing is trusted, so nothing with a destination may go through.
    if let Ok(outcome) = gateway.authorize_http("agent", "s", &action, None) {
        assert!(!matches!(outcome, agent_os_gateway::Outcome::Released(_)), "{action:?}");
        assert_eq!(events.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
});
