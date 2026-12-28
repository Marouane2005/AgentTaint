//! GraphQL in a body, whether or not it is expected there.
#![no_main]

use agent_os_graphql_inspect::inspect_http;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|body: &str| {
    for media in ["application/graphql", "application/json"] {
        let found = [false, true]
            .map(|expected| inspect_http(expected, std::iter::empty(), media, Some(body)));
        // Knowing that it is GraphQL never shows fewer fields.
        if let [Ok(Some(fields)), Ok(expected)] = found {
            assert_eq!(Some(fields), expected);
        }
    }
    let _ = inspect_http(true, [("query", body)].into_iter(), "", None);
});
