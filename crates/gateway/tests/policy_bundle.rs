//! Signed policy bundles: which ones a gateway loads, what it does with the
//! others, and what the log says about it.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_audit_log::{SigningKey, read_verifying_key, sign_statement, verify_log};
use agent_os_contracts::{ContractVersion, sha256_hex};
use agent_os_gateway::policy_bundle::{BundleError, BundleFile, PolicyBundle, install};
use agent_os_gateway::{Config, Gateway, McpFirewall};
use agent_os_policy_engine::{PolicyConfig, Preset};
use serde_json::{Value, json, value::RawValue};
use std::fs;
use std::process::{Command, Output};
use support::*;

const DOMAIN: &str = "agent-os/policy-bundle/v1\n";

fn publisher() -> SigningKey {
    SigningKey::from_bytes(&[5; 32])
}

fn hex_key(key: &SigningKey) -> String {
    key.verifying_key().to_bytes().map(|byte| format!("{byte:02x}")).concat()
}

/// Denies the tool `tool`, and has rules in both languages.
fn bundle(version: u64, tool: &str) -> PolicyBundle {
    let team = "block no-partner when some destination in [\"partner.example\"];\n";
    let cedar =
        "@id(\"no-pager\")\nforbid (principal, action, resource == Operation::\"pager.send\");";
    PolicyBundle {
        contract_version: ContractVersion::CURRENT,
        name: "acme".into(),
        version,
        created_ms: 1,
        description: "for the tests".into(),
        policy: PolicyConfig { denylist_tools: vec![tool.into()], ..PolicyConfig::default() },
        files: [("team.policy", team), ("pager.cedar", cedar)]
            .map(|(name, text)| (name.to_owned(), text.to_owned()))
            .into(),
    }
}

fn text(file: &BundleFile) -> String {
    serde_json::to_string_pretty(file).unwrap()
}

fn signed(bundle: &PolicyBundle) -> String {
    text(&BundleFile::new(bundle).unwrap().sign(&publisher()).unwrap())
}

/// Signs any text as a bundle, also what the tools refuse to sign.
fn sealed(content: &str, key: &SigningKey) -> String {
    let sha256 = sha256_hex(content);
    let signature = sign_statement(DOMAIN, &sha256, key).unwrap();
    let raw = RawValue::from_string(content.to_owned()).unwrap();
    let publisher = hex_key(key);
    format!(
        r#"{{"bundle":{raw},"sha256":"{sha256}","publisher":"{publisher}","signature":"{signature}"}}"#
    )
}

/// The content of a good bundle with one field changed.
fn content(field: &str, value: Value) -> String {
    let mut content = json!(bundle(1, "x"));
    content[field] = value;
    content.to_string()
}

/// A gateway that takes only the bundle `acme.bundle`, which is not there yet.
struct Site(Setup);

impl Site {
    fn new() -> Self {
        let site = Self(balanced());
        fs::write(site.0.path("publisher.pub"), hex_key(&publisher())).unwrap();
        site.configure(json!({}));
        site
    }

    /// `more` is added to `policy_bundle`.
    fn configure(&self, more: Value) {
        let mut bundle = json!({
            "file": "acme.bundle", "name": "acme", "publisher_public_keys": ["publisher.pub"],
        });
        bundle.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.set("policy_bundle", bundle);
    }

    fn set(&self, key: &str, value: Value) {
        let path = self.0.path("agenttaint.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        config[key] = value;
        fs::write(path, config.to_string()).unwrap();
    }

    fn put(&self, text: &str) {
        fs::write(self.0.path("acme.bundle"), text).unwrap();
    }

    fn load(&self) -> Result<Config, String> {
        Config::load(&self.0.path("agenttaint.json")).map_err(|e| e.to_string())
    }

    /// Starts a gateway, as far as its policy lets it.
    fn start(&self) -> Result<McpFirewall, String> {
        McpFirewall::open(&self.load()?, SESSION).map_err(|e| e.to_string())
    }

    #[track_caller]
    fn refuses(&self, why: &str) {
        let before = self.log();
        let error = self.start().err().expect("it started");
        assert!(error.contains(why), "{error}");
        assert_eq!(self.log(), before, "a refusal changes nothing");
    }

    fn install(&self, text: &str) -> Result<u64, String> {
        let config = Config::load_without_policy(&self.0.path("agenttaint.json")).unwrap();
        install(&config, text).map(|new| new.version).map_err(|e| e.to_string())
    }

    fn log(&self) -> Vec<Value> {
        let log = fs::read_to_string(&self.0.config.audit_log).unwrap_or_default();
        log.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    /// The versions that the log says were activated.
    fn activated(&self) -> Vec<u64> {
        let log = self.log();
        let found = log.iter().filter(|e| e["event"]["kind"] == "policy_activated");
        found.map(|e| e["payload"]["version"].as_u64().unwrap()).collect()
    }
}

/// The last decision about a call of `tool`.
fn decide(site: &Site, firewall: &mut McpFirewall, tool: &str, arguments: Value) -> Value {
    firewall.from_client(&call(1, tool, arguments));
    firewall.close_channel("");
    site.log().last().unwrap()["payload"]["decision"].clone()
}

#[test]
fn a_signed_bundle_is_the_policy_and_its_activation_is_recorded() {
    let site = Site::new();
    let text = signed(&bundle(3, "notes.wipe"));
    site.put(&text);
    let mut firewall = site.start().unwrap();
    see_user(firewall.gateway(), "Write to dana@partner.example");

    let log = site.log();
    let (event, payload) = (&log[0]["event"], &log[0]["payload"]);
    assert_eq!((&event["kind"], &event["session_id"]), (&json!("policy_activated"), &json!("")));
    let file: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(payload["sha256"], file["sha256"]);
    assert_eq!(payload["publisher"], hex_key(&publisher()));
    assert_eq!((&payload["name"], &payload["version"]), (&json!("acme"), &json!(3)));
    assert_eq!(payload["contract_version"], json!(ContractVersion::CURRENT));

    // Its settings and its rules in both languages count, and every decision
    // names the policy that the activation ties to the bundle.
    for (tool, arguments, rule) in [
        ("notes.wipe", json!({}), "denylisted"),
        ("pager.send", json!({}), "no-pager"),
        ("email.send", json!({"to": "dana@partner.example"}), "no-partner"),
    ] {
        let decision = decide(&site, &mut firewall, tool, arguments);
        assert_eq!(decision["verdict"], "BLOCK", "{decision}");
        assert!(decision["matched_rules"].to_string().contains(rule), "{decision}");
        assert_eq!(decision["policy_digest"], payload["policy_digest"]);
    }
    drop(firewall);

    // The same again is no new activation, a newer one is.
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [3]);
    site.put(&signed(&bundle(7, "notes.wipe")));
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [3, 7]);
    let key = read_verifying_key(&site.0.path("log.pub")).unwrap();
    verify_log(&site.0.config.audit_log, &key, &[]).unwrap();
}

#[test]
fn invariant_02_a_bundle_that_is_not_the_publishers_does_not_load() {
    let site = Site::new();
    site.refuses("No such file");
    let good = signed(&bundle(1, "x"));
    let parsed: Value = serde_json::from_str(&good).unwrap();
    let other = SigningKey::from_bytes(&[6; 32]);
    let change = |field: &str, value: Value| {
        // The content keeps its bytes, or its hash would be wrong already.
        let file: BundleFile = serde_json::from_str(&good).unwrap();
        let old = format!("\"{field}\": {}", parsed[field]);
        text(&file).replace(&old, &format!("\"{field}\": {value}"))
    };
    let unsigned = BundleFile::new(&bundle(1, "x")).unwrap();
    let foreign = text(&unsigned.clone().sign(&other).unwrap());
    let another = signed(&bundle(2, "x"));
    let another: Value = serde_json::from_str(&another).unwrap();
    let weaker = good.replace("\"notes\"", "").replace("\"balanced\"", "\"permissive\"");
    assert_ne!(weaker, good);
    let weaker_hash = {
        let file: Value = serde_json::from_str(&weaker).unwrap();
        let start = weaker.find("{\n  \"contract_version\"").unwrap();
        let end = weaker.find(",\n  \"sha256\"").unwrap();
        weaker.replace(file["sha256"].as_str().unwrap(), &sha256_hex(&weaker[start..end]))
    };
    let own_key = json!(hex_key(&publisher()));
    let wrong_domain = sign_statement("agent-os/approval/v1\n", &parsed["sha256"], &publisher());
    for (text, why) in [
        (text(&unsigned), "not signed"),
        (weaker, "not what its SHA-256 says"),
        (weaker_hash, "signature is not valid"),
        (foreign.clone(), "is not one of `publisher_public_keys`"),
        // Signed by somebody else in the publisher's name.
        (foreign.replace(&hex_key(&other), &hex_key(&publisher())), "signature is not valid"),
        (change("signature", another["signature"].clone()), "signature is not valid"),
        (change("signature", json!(wrong_domain.unwrap())), "signature is not valid"),
        (change("signature", json!("")), "signature is not valid"),
        (change("sha256", another["sha256"].clone()), "not what its SHA-256 says"),
        (good.replace(&format!(",\n  \"publisher\": {own_key}"), ""), "not signed"),
        (good.replacen('{', "{\"more\": 1,", 1), "cannot be read"),
        (String::new(), "cannot be read"),
        ("forbid (principal, action, resource);".into(), "cannot be read"),
        ("[".repeat(100_000), "cannot be read"),
        (format!("{good}{}", " ".repeat(1 << 20)), "longer than"),
    ] {
        site.put(&text);
        site.refuses(why);
    }
    for end in (0..good.len()).step_by(97) {
        site.put(&good[..end]);
        site.refuses("cannot be read");
    }
    fs::write(site.0.path("acme.bundle"), [0xff, 0xfe, 0]).unwrap();
    site.refuses("UTF-8");
    // Nothing was wrong with the site itself.
    site.put(&good);
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [1]);
}

#[test]
fn invariant_16_a_bundle_for_another_contract_version_does_not_load() {
    let site = Site::new();
    for version in ["2.0", "1.999", "0.9", "1", "", "1.5.0", "latest"] {
        // Its other fields may be unknown as well.
        let mut content: Value =
            serde_json::from_str(&content("contract_version", json!(version))).unwrap();
        content["new"] = json!(true);
        site.put(&sealed(&content.to_string(), &publisher()));
        site.refuses("it is for contract version");
    }
    site.put(&sealed(&content("contract_version", json!("1.0")), &publisher()));
    drop(site.start().unwrap());
}

#[test]
fn a_signature_does_not_make_a_bad_policy_good() {
    let site = Site::new();
    for (content, why) in [
        (content("files", json!({"a.policy": "guard"})), "a.policy\n1:"),
        (content("files", json!({"a.cedar": "permit ("})), "does not parse"),
        (content("files", json!({"a.cedar": "permit (principal, action, resource);"})), "@id"),
        (content("name", json!("globex")), "it is called \"globex\""),
        (content("version", json!(-1)), "cannot be read"),
        (content("version", json!("2")), "cannot be read"),
        (content("policy", json!({"preset": "lax"})), "cannot be read"),
        (content("policy", json!({"allow_everything": true})), "cannot be read"),
        (content("more", json!(1)), "cannot be read"),
        ("[]".into(), "cannot be read"),
        ("null".into(), "cannot be read"),
    ] {
        site.put(&sealed(&content, &publisher()));
        site.refuses(why);
    }
    let bad = PolicyBundle {
        files: [("a.policy".to_owned(), "guard".to_owned())].into(),
        ..bundle(1, "x")
    };
    assert!(matches!(BundleFile::new(&bad), Err(BundleError::Policy(_))));
    let unloadable = json!({"bundle": bad, "sha256": sha256_hex(json!(bad).to_string())});
    let unloadable = BundleFile::parse(&unloadable.to_string()).unwrap();
    assert!(matches!(unloadable.sign(&publisher()), Err(BundleError::Policy(_))));
}

#[test]
fn invariant_07_an_older_bundle_does_not_come_back() {
    let site = Site::new();
    let [old, active] = [4, 5].map(|version| signed(&bundle(version, "x")));
    site.put(&active);
    drop(site.start().unwrap());
    site.put(&old);
    site.refuses("version 4 is older than version 5");
    site.put(&signed(&bundle(5, "y")));
    site.refuses("version 5 is active with other content");

    // Only the version that is named, and it is on record.
    site.configure(json!({"allow_rollback_to": 3}));
    site.put(&old);
    site.refuses("version 4 is older than version 5");
    site.configure(json!({"allow_rollback_to": 5}));
    site.put(&signed(&bundle(5, "y")));
    site.refuses("with other content");
    site.configure(json!({"allow_rollback_to": 4}));
    site.put(&old);
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [5, 4]);
    // From there on, it is the active one.
    site.configure(json!({}));
    drop(site.start().unwrap());
    site.put(&active);
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [5, 4, 5]);

    // Versions count per name, also when another one was active in between.
    site.configure(json!({"name": "globex"}));
    site.put(&signed(&PolicyBundle { name: "globex".into(), ..bundle(1, "x") }));
    drop(site.start().unwrap());
    site.configure(json!({}));
    site.put(&old);
    site.refuses("version 4 is older than version 5");
    site.put(&active);
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [5, 4, 5, 1, 5]);
}

#[test]
fn installing_keeps_the_last_good_bundle() {
    let site = Site::new();
    let path = site.0.path("acme.bundle");
    let good = signed(&bundle(2, "x"));
    // The first one gets in although the gateway cannot start yet.
    assert_eq!(site.install(&good), Ok(2));
    for (bad, why) in [
        (signed(&bundle(1, "x")), "older than version 2"),
        (signed(&bundle(2, "y")), "with other content"),
        (text(&BundleFile::new(&bundle(3, "x")).unwrap()), "not signed"),
        (sealed(&content("name", json!("globex")), &publisher()), "is called"),
        (good[..good.len() / 2].to_owned(), "cannot be read"),
    ] {
        assert!(site.install(&bad).unwrap_err().contains(why));
        assert_eq!(fs::read_to_string(&path).unwrap(), good);
    }
    assert_eq!(site.install(&good), Ok(2));
    assert_eq!(site.install(&signed(&bundle(3, "x"))), Ok(3));
    // A broken one can be replaced, but the log still knows what was active.
    drop(site.start().unwrap());
    site.put("broken");
    assert_eq!(site.install(&good), Ok(2));
    site.refuses("version 2 is older than version 3");

    // A link stays one.
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(site.0.path("elsewhere"), &path).unwrap();
    fs::write(site.0.path("elsewhere"), &good).unwrap();
    assert_eq!(site.install(&signed(&bundle(4, "x"))), Ok(4));
    assert!(path.is_symlink());
    drop(site.start().unwrap());
    assert_eq!(site.activated(), [3, 4]);

    let without = balanced();
    let error = install(&without.config, &good).unwrap_err();
    assert!(error.to_string().contains("no `policy_bundle`"), "{error}");
}

#[test]
fn invariant_02_a_signed_policy_is_not_mixed_with_an_unsigned_one() {
    let site = Site::new();
    site.put(&signed(&bundle(1, "x")));
    let alone = "cannot be used with `policy_bundle`";
    fs::write(site.0.path("own.cedar"), "").unwrap();
    site.set("policy_file", json!("own.cedar"));
    site.refuses(alone);
    site.set("policy_file", Value::Null);
    for policy in [json!({"preset": "permissive"}), json!({"denylist_tools": ["x"]})] {
        site.set("policy", policy);
        site.refuses(alone);
    }
    site.set("policy", json!({}));
    site.configure(json!({"publisher_public_keys": []}));
    site.refuses("is not one of `publisher_public_keys`");
    site.configure(json!({"publisher_public_keys": ["gone.pub"]}));
    site.refuses("gone.pub");
    site.configure(json!({}));

    // A configuration whose policy is still to be loaded opens no gateway.
    let config = Config::load_without_policy(&site.0.path("agenttaint.json")).unwrap();
    let error = Gateway::open(&config).err().unwrap().to_string();
    assert!(error.contains("was not loaded"), "{error}");
    drop(site.start().unwrap());

    // Files without a signature work as before where none is demanded.
    let plain = balanced();
    drop(plain.firewall());
    assert!(fs::read_to_string(&plain.config.audit_log).unwrap().is_empty());
}

#[test]
fn invariant_11_the_workspace_cannot_hold_the_bundle_or_the_publishers_key() {
    let site = Site(Setup::with_workspace(Preset::Balanced, Vec::new()));
    fs::write(site.0.path("publisher.pub"), hex_key(&publisher())).unwrap();
    for (key, path) in [
        ("file", json!("workspace/acme.bundle")),
        ("publisher_public_keys", json!(["publisher.pub", "workspace/other.pub"])),
    ] {
        site.configure(json!({ key: path }));
        site.refuses("is inside the workspace");
    }
}

#[test]
fn invariant_12_a_replay_reproduces_decisions_under_a_bundle() {
    let site = Site::new();
    site.set("recording", json!("recording"));
    for version in [1, 2] {
        site.put(&signed(&bundle(version, "notes.wipe")));
        let mut firewall = site.start().unwrap();
        assert_eq!(decide(&site, &mut firewall, "notes.wipe", json!({}))["verdict"], "BLOCK");
    }
    let setup = Setup { config: site.load().unwrap(), dir: site.0.dir };
    let report = setup.replay().unwrap().check().unwrap();
    // The first activation came before the recording, the second between runs.
    assert_eq!((report.decisions, report.skipped), (2, 1));
}

fn run(site: &Site, arguments: &[&str]) -> Output {
    let mut program = Command::new(gateway_program());
    program.args(arguments).current_dir(site.0.dir.path()).output().unwrap()
}

#[test]
fn a_bundle_is_made_checked_and_installed_on_the_command_line() {
    let site = Site::new();
    fs::remove_file(site.0.path("publisher.pub")).unwrap();
    let good = |arguments: &[&str]| {
        let output = run(&site, arguments);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    };
    let bad = |arguments: &[&str], code: i32| {
        let output = run(&site, arguments);
        assert_eq!(output.status.code(), Some(code), "{arguments:?}");
        assert!(output.stdout.is_empty());
        String::from_utf8(output.stderr).unwrap()
    };
    let save = |name: &str, text: &str| fs::write(site.0.path(name), text).unwrap();

    good(&["policy-bundle", "init", "keys/new"]);
    fs::rename(site.0.path("keys/new/publisher.pub"), site.0.path("publisher.pub")).unwrap();
    save("team.policy", "block no-partner when some destination in [\"partner.example\"];\n");
    let create = ["policy-bundle", "create", "--name", "acme", "--version", "1"];
    let more = ["--preset", "strict", "--deny-tool", "notes.wipe", "team.policy"];
    save("draft", &good(&[&create[..], &more].concat()));
    save("bad.policy", "guard");
    assert!(bad(&[&create[..], &["bad.policy"]].concat(), 2).contains("bad.policy"));
    let twice = [&create[..], &["team.policy", "./team.policy"]].concat();
    assert!(bad(&twice, 2).contains("two files called team.policy"));

    let verify = ["policy-bundle", "verify", "--public-key", "publisher.pub"];
    assert!(bad(&[&verify[..], &["draft"]].concat(), 1).contains("not signed"));
    let install = ["policy-bundle", "install", "--config", "agenttaint.json"];
    assert!(bad(&[&install[..], &["draft"]].concat(), 2).contains("not signed"));
    save("signed", &good(&["policy-bundle", "sign", "--key", "keys/new/publisher.key", "draft"]));
    let checked = good(&[&verify[..], &["signed"]].concat());
    let checked: Value = serde_json::from_str(&checked).unwrap();
    assert_eq!((&checked["name"], &checked["version"]), (&json!("acme"), &json!(1)));
    let stranger = ["policy-bundle", "verify", "--public-key", "approver.pub", "signed"];
    assert!(bad(&stranger, 1).contains("publisher"));

    let seen = run(&site, &["policy-bundle", "inspect", "signed"]);
    assert!(String::from_utf8_lossy(&seen.stderr).contains("not checked"));
    let seen: Value = serde_json::from_slice(&seen.stdout).unwrap();
    assert_eq!(seen["file"]["bundle"]["policy"]["preset"], "strict");
    assert_eq!(seen["policy_digest"], checked["policy_digest"]);
    // Also one that this gateway could not load.
    save("future", &sealed(&content("contract_version", json!("9.0")), &publisher()));
    let future = good(&["policy-bundle", "inspect", "future"]);
    assert!(future.contains("\"problem\": \"it is for contract version"), "{future}");

    assert_eq!(
        good(&[&install[..], &["signed"]].concat()),
        good(&[&verify[..], &["signed"]].concat())
    );
    good(&["evaluate", "--config", "agenttaint.json"]);
    assert_eq!(site.log()[0]["payload"], checked);
}
