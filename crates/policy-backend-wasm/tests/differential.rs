//! A compiled module answers like the interpreter, in two runtimes that have
//! nothing to do with each other.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::ContractVersion;
use agent_os_policy_backend_wasm::{compile, encode};
use agent_os_policy_dsl::ir::{Policy, Question};
use agent_os_policy_dsl::{check, migrate};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use wasmi::{Config, Engine, Instance, Linker, Memory, Module, Store};

#[path = "../../policy-dsl/tests/generate/mod.rs"]
mod generate;
use generate::{Case, case, policy, question};

struct Host {
    store: Store<()>,
    instance: Instance,
    memory: Memory,
}

impl Host {
    fn new(policy: &Policy) -> Self {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, compile(policy).unwrap()).unwrap();
        assert_eq!(module.imports().len(), 0, "it could reach something");
        let mut store = Store::new(&engine, ());
        let instance =
            Linker::new(&engine).instantiate(&mut store, &module).unwrap().start(&mut store);
        let instance = instance.unwrap();
        let memory = instance.get_memory(&store, "memory").unwrap();
        Self { store, instance, memory }
    }

    fn address(&self, name: &str) -> usize {
        self.instance.get_global(&self.store, name).unwrap().get(&self.store).i32().unwrap()
            as usize
    }

    fn number(&self, at: usize) -> usize {
        let bytes = &self.memory.data(&self.store)[at..at + 4];
        u32::from_le_bytes(bytes.try_into().unwrap()) as usize
    }

    /// Whatever the policy, it ends: no loop runs longer than its input.
    fn ask(&mut self, question: &Question) -> (bool, Vec<String>) {
        let bytes = encode(question).unwrap();
        let start = self.address("question");
        let missing = (start + bytes.len()).saturating_sub(self.memory.data_size(&self.store));
        self.memory.grow(&mut self.store, missing.div_ceil(1 << 16) as u64).unwrap();
        self.memory.write(&mut self.store, start, &bytes).unwrap();
        self.store.set_fuel(50_000_000).unwrap();
        let decide = self.instance.get_typed_func::<(), i32>(&self.store, "decide").unwrap();
        let allowed = decide.call(&mut self.store, ()).unwrap();
        let answer = self.address("answer");
        let rules = (1..=self.number(answer)).map(|index| {
            let name = self.number(answer + 4 * index);
            let text = &self.memory.data(&self.store)[name + 4..name + 4 + self.number(name)];
            String::from_utf8(text.to_vec()).unwrap()
        });
        (allowed == 1, rules.collect())
    }
}

fn expected(policy: &Policy, question: &Question) -> (bool, Vec<String>) {
    let (allowed, rules) = policy.ask(question);
    (allowed, rules.into_iter().map(str::to_owned).collect())
}

proptest! {
    #[test]
    fn a_module_decides_like_the_interpreter(source in policy(), cases in prop::collection::vec(case(), 12)) {
        let policy = check(&source).0.unwrap();
        let mut host = Host::new(&policy);
        for case in &cases {
            let question = question(case);
            prop_assert_eq!(host.ask(&question), expected(&policy, &question), "{}\n{:?}", source, case);
        }
    }

    #[test]
    fn the_shipped_policy_decides_like_the_interpreter(cases in prop::collection::vec(case(), 20)) {
        static SHIPPED: LazyLock<Policy> = LazyLock::new(|| {
            let cedar = include_str!("../../policy-engine/policy/agenttaint.cedar");
            check(&migrate(cedar).unwrap()).0.unwrap()
        });
        let policy = &*SHIPPED;
        let mut host = Host::new(policy);
        for case in &cases {
            let question = question(case);
            prop_assert_eq!(host.ask(&question), expected(policy, &question));
        }
    }
}

#[test]
fn it_runs_outside_of_rust() {
    let mut runner = TestRunner::deterministic();
    let folder = std::env::temp_dir().join(format!("agenttaint-wasm-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    for round in 0..8 {
        let source = policy().new_tree(&mut runner).unwrap().current();
        let policy = check(&source).0.unwrap();
        let module = folder.join("policy.wasm");
        std::fs::write(&module, compile(&policy).unwrap()).unwrap();
        let cases: Vec<Case> =
            prop::collection::vec(case(), 200).new_tree(&mut runner).unwrap().current();
        let lines = cases.iter().map(|(agent, target, with_confirmation, facts)| {
            json!({"agent": agent, "target": target, "with_confirmation": with_confirmation,
                   "facts": facts})
            .to_string()
        });
        let input = lines.collect::<Vec<_>>().join("\n");
        let started = Command::new("node")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/host.mjs"))
            .arg(&module)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let mut node = match started {
            Ok(node) => node,
            Err(error) => {
                eprintln!("skipped, there is no Node.js: {error}");
                break;
            }
        };
        node.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = node.wait_with_output().unwrap();
        assert!(output.status.success());
        let answers = String::from_utf8(output.stdout).unwrap();
        assert_eq!(answers.lines().count(), cases.len());
        for (line, case) in answers.lines().zip(&cases) {
            let (allowed, rules) = expected(&policy, &question(case));
            let answer: Value = serde_json::from_str(line).unwrap();
            assert_eq!(answer, json!({"allowed": allowed, "rules": rules}), "{round}: {source}");
        }
    }
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn invariant_16_the_host_refuses_a_module_of_another_major_version() {
    let folder = std::env::temp_dir().join(format!("agenttaint-wasm-major-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let policy = check("block all when influenced;").0.unwrap();
    let mut module = compile(&policy).unwrap();
    let (name, version) = ("\"contract_version\":\"", ContractVersion::CURRENT);
    let current = format!("{name}{version}");
    let at = module.windows(current.len()).position(|w| w == current.as_bytes()).unwrap();
    for (major, works) in [(b'1', true), (b'2', false)] {
        module[at + name.len()] = major;
        let file = folder.join("policy.wasm");
        std::fs::write(&file, &module).unwrap();
        let host = concat!(env!("CARGO_MANIFEST_DIR"), "/host.mjs");
        let Ok(done) = Command::new("node").arg(host).arg(&file).stdin(Stdio::null()).output()
        else {
            eprintln!("skipped, there is no Node.js");
            break;
        };
        let error = String::from_utf8_lossy(&done.stderr);
        assert_eq!(done.status.success(), works, "{error}");
        assert!(works || error.contains("unsupported contract version 2"), "{error}");
    }
    std::fs::remove_dir_all(folder).unwrap();
}

fn facts() -> Value {
    let mut facts = json!({
        "tier": "HIGH", "operation": "mcp_tool", "parts": [], "parts_tainted": [],
        "parts_unverified": [], "destinations": [], "ports": [], "paths": [], "programs": [],
    });
    for name in agent_os_policy_dsl::ir::facts() {
        facts[name] = json!(false);
    }
    facts
}

#[test]
fn a_question_may_be_larger_than_the_memory_a_module_starts_with() {
    let source = "allow far when some destination in [\"last\"] and not influenced;\n\
                  block all when every destination in [\"x\"];";
    let policy = check(source).0.unwrap();
    let mut host = Host::new(&policy);
    let mut facts = facts();
    let mut destinations = vec!["x".repeat(100); 3000];
    destinations.push("last".into());
    facts["destinations"] = json!(destinations);
    let mut ask = |facts: &Value| {
        host.ask(&Question { agent: "a", target: "t", with_confirmation: false, facts })
    };
    assert_eq!(ask(&facts), (true, vec!["far".to_owned()]));
    // Nothing of a long question is left for the next one.
    facts["destinations"] = json!([]);
    assert_eq!(ask(&facts), (false, vec![]));
}

#[test]
fn invariant_02_an_incomplete_question_is_not_asked() {
    let good = facts();
    let ask = |facts: &Value| {
        encode(&Question { agent: "a", target: "t", with_confirmation: false, facts })
    };
    assert!(ask(&good).is_ok());
    for name in good.as_object().unwrap().keys() {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(name);
        assert!(ask(&missing).is_err(), "{name}");
        let mut wrong = good.clone();
        wrong[name] = json!(1);
        assert!(ask(&wrong).is_err(), "{name}");
    }
    let mut mixed = good.clone();
    mixed["destinations"] = json!(["a", null]);
    assert!(ask(&mixed).is_err());
}

#[test]
fn an_empty_policy_allows_nothing() {
    let mut host = Host::new(&Policy::default());
    for with_confirmation in [true, false] {
        let facts = facts();
        let question = Question { agent: "", target: "", with_confirmation, facts: &facts };
        assert_eq!(host.ask(&question), (false, vec![]));
    }
}
