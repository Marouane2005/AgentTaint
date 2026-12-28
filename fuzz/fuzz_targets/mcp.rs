//! JSON-RPC lines, in turn from the server and from the client.
#![no_main]

#[path = "../common.rs"]
mod common;

use agent_os_gateway::{Config, McpFirewall, Route};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::atomic::Ordering;

fuzz_target!(|input: &str| {
    let (gateway, events) = common::gateway();
    let mut firewall = McpFirewall::new(gateway, &Config::starter(), "s");
    for (index, line) in input.lines().enumerate() {
        let before = events.load(Ordering::SeqCst);
        let from_client = index % 2 == 1;
        let route = match from_client {
            true => firewall.from_client(line),
            false => firewall.from_server(line),
        };
        let Route::Forward(text) = route else { continue };
        let message: Value = serde_json::from_str(&text).expect("what is passed on is JSON");
        let acts = ["tools/call", "resources/read"].map(Value::from);
        if from_client && message.get("method").is_some_and(|m| acts.contains(m)) {
            assert!(events.load(Ordering::SeqCst) > before, "released without a record: {text}");
        }
    }
});
