//! Approvals, denials, stops, capabilities and ID tokens that nobody signed.
#![no_main]

use agent_os_audit_log::{ApprovalLedger, SigningKey};
use agent_os_capabilities::{CapabilityLedger, Chain};
use agent_os_gateway::oidc::{Expected, verify};
use libfuzzer_sys::fuzz_target;
use serde_json::json;

fuzz_target!(|text: &str| {
    let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
    assert!(!ApprovalLedger::new(key).stop(text, "s"));
    let mut ledger = CapabilityLedger::new(key);
    assert!(!ledger.revoke("id", text));
    if let Ok(chain) = serde_json::from_str::<Chain>(text) {
        assert!(ledger.holder(&chain).is_err());
    }
    // The base point of the curve; its private key is 1, but no input is that lucky.
    let x = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";
    let y = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
    let keys = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "a", "x": x, "y": y}]});
    let expected = Expected { issuer: "i", client_id: "c", nonce: "n", now: 1 };
    assert!(verify(text, &keys, &expected).is_err());
});
