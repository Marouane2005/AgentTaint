//! Policy bundles that nobody signed, and what a publisher could sign by
//! mistake.
#![no_main]

use agent_os_audit_log::SigningKey;
use agent_os_contracts::sha256_hex;
use agent_os_gateway::policy_bundle::BundleFile;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let [key, other] = [7, 8].map(|seed| SigningKey::from_bytes(&[seed; 32]));
    if let Ok(file) = BundleFile::parse(text) {
        assert!(file.verify(&[key.verifying_key()]).is_err());
    }
    // The hash is over the content alone, without the space around it.
    let content = text.trim_matches([' ', '\n', '\r', '\t']);
    let file = format!(r#"{{"bundle":{content},"sha256":"{}"}}"#, sha256_hex(content));
    if let Ok(signed) = BundleFile::parse(&file).and_then(|file| file.sign(&key)) {
        let stored = serde_json::to_string_pretty(&signed).unwrap();
        let read = BundleFile::parse(&stored).unwrap();
        let (_, found) = read.verify(&[other.verifying_key(), key.verifying_key()]).unwrap();
        assert_eq!(found.sha256, sha256_hex(content));
        assert!(read.verify(&[other.verifying_key()]).is_err());
    }
});
