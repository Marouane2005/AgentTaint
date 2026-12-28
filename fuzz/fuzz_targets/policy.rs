//! Policies in both languages. What the checker accepts, Cedar
//! and WebAssembly must accept.
#![no_main]

use agent_os_policy_backend_wasm::compile;
use agent_os_policy_dsl::{check, migrate};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|source: &str| {
    if let (Some(policy), _) = check(source) {
        assert!(compile(&policy).is_ok());
        // The gateway's own rules have names too, and names are unique.
        let taken = CedarPolicyEngine::new(PolicyConfig {
            extra_policies: policy.to_cedar(),
            ..PolicyConfig::default()
        });
        if let Err(error) = taken {
            assert!(error.to_string().contains("duplicate"), "{error}\n{}", policy.to_cedar());
        }
    }
    if let Ok(migrated) = migrate(source) {
        assert!(check(&migrated).0.is_some(), "{migrated}");
    }
});
