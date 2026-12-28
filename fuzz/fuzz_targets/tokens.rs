//! Approvals, denials, stops and capabilities that nobody signed.
#![no_main]

use agent_os_audit_log::{ApprovalLedger, SigningKey};
use agent_os_capabilities::{CapabilityLedger, Chain};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
    assert!(!ApprovalLedger::new(key).stop(text, "s"));
    let mut ledger = CapabilityLedger::new(key);
    assert!(!ledger.revoke("id", text));
    if let Ok(chain) = serde_json::from_str::<Chain>(text) {
        assert!(ledger.holder(&chain).is_err());
    }
});
