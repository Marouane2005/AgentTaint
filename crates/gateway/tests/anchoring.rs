//! A gateway whose checkpoints go to a witness and a timestamp authority.
#![cfg(unix)]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

mod support;

use agent_os_audit_log::{
    AnchorReport, Authority, Outside, VerifyError, read_verifying_key, verify_anchored,
};
use agent_os_contracts::RiskTier;
use agent_os_gateway::{
    AnchoringConfig, Config, ConfigError, Gateway, Outcome, StartError, TimestampConfig, anchor,
};
use agent_os_policy_engine::Preset;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use support::{Setup, mail, see_user};

fn anchored(witness: Option<PathBuf>, authority: Option<TimestampConfig>) -> Setup {
    let mut setup = Setup::new(Preset::Balanced, Vec::new());
    setup.config.checkpoint_every = 3;
    let witness = witness.map(|name| setup.path(name.to_str().unwrap()));
    setup.config.anchoring = Some(AnchoringConfig { witness, timestamp_authority: authority });
    setup
}

/// Asks for something that is allowed.
fn ask(gateway: &mut Gateway) -> Outcome {
    gateway.authorize(mail("dana@corp.example"), RiskTier::High, None)
}

fn is_unavailable(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Blocked(d) if d.reason_code == "audit-unavailable")
}

fn check(setup: &Setup, outside: &Outside) -> Result<AnchorReport, VerifyError> {
    let key = read_verifying_key(&setup.path("log.pub")).unwrap();
    verify_anchored(&setup.config.audit_log, &key, &[], outside)
}

#[test]
fn invariant_06_nothing_is_released_that_the_witness_cannot_vouch_for() {
    let setup = anchored(Some("witness".into()), None).recorded();
    let witness = setup.path("witness");
    assert!(matches!(Gateway::open(&setup.config), Err(StartError::Audit(_))), "no witness");
    fs::write(&witness, "").unwrap();
    let mut gateway = Gateway::open(&setup.config).unwrap();
    see_user(&mut gateway, "Write to dana@corp.example");
    assert!(matches!(ask(&mut gateway), Outcome::Released(_)));
    fs::rename(&witness, setup.path("away")).unwrap();
    // The first is decided and logged, but its checkpoint gets nowhere. After
    // that, not even the log takes anything.
    for _ in 0..3 {
        assert!(is_unavailable(&ask(&mut gateway)));
        assert_eq!(fs::read_to_string(&setup.config.audit_log).unwrap().lines().count(), 3);
    }
    drop(gateway);
    fs::rename(setup.path("away"), &witness).unwrap();
    assert_eq!(anchor(&setup.config).unwrap(), 3);
    // A replay comes to the same log, failures included.
    setup.check_replay();
    let held = Some(fs::read_to_string(&witness).unwrap());
    let outside = Outside { witness: held, authority: None, max_delay_ms: 0 };
    assert_eq!(check(&setup, &outside).unwrap().anchors[0].events, 3);

    // Whoever puts back an older state, or none at all, stops the gateway.
    for name in ["audit.log", "audit.log.head", "audit.log.checkpoints", "audit.log.anchors"] {
        fs::remove_file(setup.path(name)).unwrap();
    }
    let result = Gateway::open(&setup.config);
    let error = result.err().unwrap().to_string();
    assert!(error.contains("3 events were signed, 0 are present"), "{error}");
}

fn openssl(folder: &Path, arguments: &str) {
    let done = Command::new("openssl")
        .args(arguments.split(' '))
        .current_dir(folder)
        .output()
        .expect("this test needs the openssl command");
    assert!(done.status.success(), "{arguments}: {}", String::from_utf8_lossy(&done.stderr));
}

/// An authority on this machine that signs with `openssl`, as long as it is up.
struct Desk {
    folder: tempfile::TempDir,
    is_up: Arc<AtomicBool>,
    port: u16,
}

impl Desk {
    fn open() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path();
        let config = "[ca]\nbasicConstraints=critical,CA:TRUE\n\
            [tsa]\nextendedKeyUsage=critical,timeStamping\n\
            [t]\nserial=serial\ndefault_policy=1.2.3.4\ndigests=sha256\nsigner_digest=sha256\n\
            [req]\ndistinguished_name=name\n[name]\n";
        fs::write(path.join("cnf"), config).unwrap();
        fs::write(path.join("serial"), "01\n").unwrap();
        for (name, key) in [("root", "root"), ("tsa", "tsa")] {
            openssl(
                path,
                &format!("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {key}.key"),
            );
            openssl(
                path,
                &format!("req -config cnf -new -key {key}.key -subj /CN={name} -out {name}.csr"),
            );
        }
        openssl(
            path,
            "x509 -req -in root.csr -key root.key -days 2 -extfile cnf -extensions ca -out root.crt",
        );
        openssl(
            path,
            "x509 -req -in tsa.csr -CA root.crt -CAkey root.key -days 1 -extfile cnf -extensions tsa -out tsa.crt",
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let is_up = Arc::new(AtomicBool::new(true));
        let (state, place) = (Arc::clone(&is_up), path.to_owned());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                answer(&stream.unwrap(), &place, state.load(Ordering::SeqCst));
            }
        });
        Self { folder, is_up, port }
    }
}

fn answer(mut stream: &TcpStream, folder: &Path, is_up: bool) {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        reader.read_line(&mut head).unwrap();
    }
    assert!(head.starts_with("POST /tsa HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("content-type: application/timestamp-query\r\n"), "{head}");
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap();
    let mut query = vec![0; length.parse().unwrap()];
    reader.read_exact(&mut query).unwrap();
    if !is_up {
        stream.write_all(b"HTTP/1.1 503 \r\nContent-Length: 0\r\n\r\n").unwrap();
        return;
    }
    fs::write(folder.join("query"), query).unwrap();
    let sign = "ts -reply -config cnf -section t -queryfile query -signer tsa.crt -inkey tsa.key";
    openssl(folder, &format!("{sign} -out reply"));
    let reply = fs::read(folder.join("reply")).unwrap();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", reply.len());
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&reply).unwrap();
}

#[test]
fn invariant_07_checkpoints_get_timestamps_from_an_authority() {
    let desk = Desk::open();
    let authority = TimestampConfig {
        url: format!("http://127.0.0.1:{}/tsa", desk.port).parse().unwrap(),
        certificates: desk.folder.path().join("root.crt"),
    };
    let setup = anchored(None, Some(authority));
    let mut gateway = Gateway::open(&setup.config).unwrap();
    see_user(&mut gateway, "Write to dana@corp.example");
    for _ in 0..3 {
        assert!(matches!(ask(&mut gateway), Outcome::Released(_)));
    }
    desk.is_up.store(false, Ordering::SeqCst);
    assert!(matches!(ask(&mut gateway), Outcome::Released(_)), "no checkpoint was due");
    for _ in 0..2 {
        assert!(is_unavailable(&ask(&mut gateway)));
    }
    drop(gateway);
    let error = Gateway::open(&setup.config).err().unwrap().to_string();
    assert!(error.contains("rfc3161") && error.contains("503"), "{error}");
    desk.is_up.store(true, Ordering::SeqCst);
    let mut gateway = Gateway::open(&setup.config).unwrap();
    see_user(&mut gateway, "Write to dana@corp.example");
    drop(gateway);

    let roots = || Authority::from_pem(&fs::read(desk.folder.path().join("root.crt")).unwrap());
    let outside =
        Outside { witness: None, authority: Some(roots().unwrap()), max_delay_ms: 600_000 };
    let report = check(&setup, &outside).unwrap();
    let covered = &report.anchors[0];
    assert_eq!((covered.anchor, covered.checkpoints, covered.events), ("rfc3161", 2, 6));
    assert_eq!(report.log.events, 7);
}

#[test]
fn anchors_have_to_make_sense_and_be_out_of_reach_for_commands() {
    let load = |setup: &Setup, anchoring: serde_json::Value| {
        let path = setup.path("agenttaint.json");
        let mut config: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        config["anchoring"] = anchoring;
        fs::write(&path, config.to_string()).unwrap();
        Config::load(&path)
    };
    let setup = Setup::with_workspace(Preset::Balanced, Vec::new());
    assert!(matches!(load(&setup, serde_json::json!({})), Err(ConfigError::NoAnchor)));
    let url = "https://tsa.example/";
    for exposed in [
        serde_json::json!({"witness": "workspace/w"}),
        serde_json::json!({"timestamp_authority": {"url": url, "certificates": "workspace/c"}}),
    ] {
        assert!(matches!(load(&setup, exposed), Err(ConfigError::Exposed(_))));
    }
    let config = load(&setup, serde_json::json!({"witness": "w"})).unwrap();
    assert_eq!(config.anchoring.unwrap().witness, Some(setup.path("w")));
    assert!(matches!(anchor(&support::balanced().config), Err(StartError::Config(_))));
}
