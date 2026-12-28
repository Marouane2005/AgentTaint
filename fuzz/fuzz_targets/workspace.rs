//! What an agent asks of the workspace. Nothing outside it is ever released.
#![no_main]

#[path = "../common.rs"]
mod common;

use agent_os_gateway::Outcome;
use agent_os_gateway::workspace::Request;
use libfuzzer_sys::fuzz_target;
use std::path::{Component, Path};

fuzz_target!(|input: &[u8]| {
    let Ok(request) = serde_json::from_slice::<Request>(input) else { return };
    let (mut gateway, _) = common::gateway();
    let root = Path::new("/srv/project");
    let Ok(outcome) = gateway.authorize_workspace("agent", "s", root, &request) else { return };
    let Outcome::Released(permit) = outcome else { return };
    for name in ["path", "working_dir"] {
        if let Some(path) = permit.request().arguments.get(name) {
            let path = Path::new(path.value.as_str().unwrap());
            assert!(
                path.starts_with(root) && !path.components().any(|c| c == Component::ParentDir)
            );
        }
    }
});
