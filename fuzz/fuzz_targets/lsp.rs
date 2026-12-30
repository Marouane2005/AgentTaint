//! Messages from an editor to the language server.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let _ = agent_os_policy_dsl::lsp::serve(
        input,
        std::io::sink(),
        Some(&|asked, _| Ok((asked.to_string(), asked.clone()))),
    );
});
