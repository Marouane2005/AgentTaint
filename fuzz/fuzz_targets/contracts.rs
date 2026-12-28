//! Every contract: what decodes must encode to something that means the same.
#![no_main]

use agent_os_contracts::*;
use libfuzzer_sys::fuzz_target;
use serde::Serialize;
use serde::de::DeserializeOwned;

fn round<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(input: &[u8]) {
    if let Ok(value) = serde_json::from_slice::<T>(input) {
        let text = serde_json::to_string(&value).unwrap();
        assert_eq!(serde_json::from_str::<T>(&text).unwrap(), value, "{text}");
    }
}

fuzz_target!(|input: &[u8]| {
    round::<ActionRequest>(input);
    round::<AgentMessage>(input);
    round::<ApprovalClaims>(input);
    round::<AuditEvent>(input);
    round::<CapabilityToken>(input);
    round::<CollectionStatus>(input);
    round::<DecisionRecord>(input);
    round::<ObservedInput>(input);
    round::<PolicyDecision>(input);
    round::<PolicyInput>(input);
    round::<ProvenanceReport>(input);
    round::<SandboxSpec>(input);
    round::<ToolCall>(input);
});
