//! Chrome, for the tests that open a page in it.
#![allow(dead_code)]

use std::process::{Child, Command};

pub struct Running(pub Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn found(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok_and(|done| done.status.success())
}

/// The browser to use. None, with a word about it, if the test cannot run here.
pub fn chrome() -> Option<String> {
    let mut node = Command::new("node");
    node.args(["-e", "process.exit(globalThis.WebSocket ? 0 : 1)"]);
    let has_node = node.status().is_ok_and(|status| status.success());
    let named = std::env::var("CHROME").ok();
    let names = ["google-chrome", "chromium", "chromium-browser"].map(str::to_owned);
    let chrome = named.into_iter().chain(names).find(|name| found(name));
    let (true, Some(chrome)) = (has_node, chrome) else {
        assert!(std::env::var_os("AGENTTAINT_BROWSER").is_none(), "no Node.js 22 or no Chrome");
        eprintln!("skipped: needs Node.js 22 and Chrome");
        return None;
    };
    Some(chrome)
}

/// Runs a script of this folder on the page at `url`.
pub fn look(chrome: &str, script: &str, url: &str) {
    let script = format!("{}/tests/{script}", env!("CARGO_MANIFEST_DIR"));
    let mut look = Command::new("node");
    look.args([&script, chrome, url]).args(std::env::var_os("AGENTTAINT_SCREENSHOTS"));
    let looked = look.output().unwrap();
    let said = String::from_utf8_lossy(&looked.stdout);
    assert!(looked.status.success(), "{said}{}", String::from_utf8_lossy(&looked.stderr));
}
