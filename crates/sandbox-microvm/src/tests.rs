//! Everything but the machine itself: these tests run no guest kernel. The
//! guest program serves on Unix sockets, with a script in place of the process
//! sandbox. `tests/sandbox.rs` has the ones that start machines.

use super::*;
use crate::files::{Granted, Part};
use crate::guest::{Guest, Outside};
use agent_os_contracts::{ContractVersion, NetworkPolicy, ResourceLimits};
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::Arc;
use tempfile::TempDir;

const PATIENCE: Duration = Duration::from_secs(5);

fn spec(agent: &str) -> SandboxSpec {
    SandboxSpec {
        contract_version: ContractVersion::CURRENT,
        agent_id: agent.into(),
        session_id: format!("session of {agent}"),
        command: vec!["true".into()],
        working_dir: "/work".into(),
        environment: vec![],
        read_only_paths: vec!["/read".into()],
        writable_paths: vec!["/work".into()],
        network: NetworkPolicy::DenyAll,
        limits: ResourceLimits {
            memory_bytes: 1 << 20,
            max_processes: 1,
            cpu_millis_per_second: 1000,
            wall_clock_ms: 1000,
        },
    }
}

/// `/read/file`, `/work/old` and `/work/gone`, below a folder of their own.
fn host() -> TempDir {
    let host = tempfile::tempdir().unwrap();
    for folder in ["read", "work"] {
        fs::create_dir(host.path().join(folder)).unwrap();
    }
    fs::write(host.path().join("read/file"), "read only").unwrap();
    fs::write(host.path().join("work/old"), "old").unwrap();
    fs::write(host.path().join("work/gone"), "gone").unwrap();
    fs::write(host.path().join("secret"), "secret").unwrap();
    host
}

// ------------------------------------------------- one machine, one identity

/// Vsock, as Unix sockets in a folder.
struct Sockets {
    folder: TempDir,
    listeners: HashMap<u32, UnixListener>,
}

impl Sockets {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let listen =
            |port| (port, UnixListener::bind(folder.path().join(u32::to_string(&port))).unwrap());
        let listeners = [CONTROL, STDIN, STDOUT, STDERR].map(listen).into();
        Self { folder, listeners }
    }

    fn to(&self, port: u32) -> UnixStream {
        UnixStream::connect(self.folder.path().join(port.to_string())).unwrap()
    }
}

impl Outside for Sockets {
    fn accept(&self, port: u32) -> io::Result<File> {
        Ok(OwnedFd::from(self.listeners[&port].accept()?.0).into())
    }

    fn connect(&self, port: u32) -> io::Result<File> {
        Ok(OwnedFd::from(UnixStream::connect(self.folder.path().join(port.to_string()))?).into())
    }

    fn wake(&self, order: &Order) -> Result<(), String> {
        assert!(order.time_ms > 1_600_000_000_000 && order.entropy.len() == 64);
        Ok(())
    }
}

/// A guest that nobody has given an order to, as a snapshot holds it.
struct Idle {
    /// Its file system, and next to it what plays the process sandbox.
    root: TempDir,
    sockets: Arc<Sockets>,
    thread: Option<JoinHandle<Result<(), String>>>,
}

impl Idle {
    /// `script` runs in `/work`, and has the spec in `$spec`.
    fn new(check: &str, script: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let sandbox = root.path().join("sandbox");
        let text = format!(
            "#!/bin/sh\nspec=$3\nif [ \"$1\" = check ]; then {check}; fi\n\
             cd \"$(dirname \"$0\")/disk/work\"\n{script}\n"
        );
        fs::write(&sandbox, text).unwrap();
        fs::set_permissions(&sandbox, fs::Permissions::from_mode(0o755)).unwrap();
        let guest = Guest { base: root.path().join("disk"), sandbox, knows_copies: true };
        fs::create_dir(&guest.base).unwrap();
        let sockets = Arc::new(Sockets::new());
        let outside = Arc::clone(&sockets);
        let thread = Some(thread::spawn(move || guest.serve(&outside)));
        Self { root, sockets, thread }
    }

    fn order(&self, host: &TempDir, spec: &SandboxSpec) -> Result<Session, SandboxError> {
        let control = self.sockets.to(CONTROL);
        let hello: Hello = read_line(&mut BufReader::new(&control)).unwrap().unwrap();
        assert!(hello.knows_copies);
        Session::order(control, spec, host.path(), PATIENCE)
    }

    /// Runs it to the end. Returns its exit code and what it wrote.
    fn finish(mut self, mut session: Session, input: &str) -> (Option<i32>, String) {
        session.start().unwrap();
        let mut stdin = self.sockets.to(STDIN);
        let (mut stdout, _stderr) = (self.sockets.to(STDOUT), self.sockets.to(STDERR));
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let mut output = String::new();
        stdout.read_to_string(&mut output).unwrap();
        let code = session.ended().unwrap();
        session.take_back(1 << 20).unwrap();
        self.thread.take().unwrap().join().unwrap().unwrap();
        (code, output)
    }
}

/// Says who it works for, both out loud and in a file.
const WHO: &str = "grep -o '\"agent_id\":\"[^\"]*\"' \"$spec\" | tee who; cat; rm gone; exit 7";

#[test]
fn machines_from_one_snapshot_keep_their_own_identity_files_and_proxy() {
    // Two guests in the same state, both ready before either has an order.
    let machines = ["first", "second"].map(|agent| (agent, host(), Idle::new("exit 0", WHO)));
    let ready = machines.map(|(agent, host, idle)| {
        let mut spec = spec(agent);
        // A free port for the guest, which shares the host's network here.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        spec.network = NetworkPolicy::ProxyOnly { address: format!("127.0.0.1:{port}") };
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener = UnixListener::bind(idle.sockets.folder.path().join(PROXY.to_string()));
        relay_to(listener.unwrap(), proxy.local_addr().unwrap()).unwrap();
        thread::spawn(move || {
            let (mut connection, _) = proxy.accept().unwrap();
            write!(connection, "proxy of {agent}").unwrap();
        });
        let session = idle.order(&host, &spec).unwrap();
        (agent, host, idle, session, port)
    });
    assert_ne!(ready[0].3.nonce, ready[1].3.nonce);
    for (agent, host, idle, session, port) in ready {
        let mut answer = String::new();
        TcpStream::connect(("127.0.0.1", port)).unwrap().read_to_string(&mut answer).unwrap();
        assert_eq!(answer, format!("proxy of {agent}"));

        let who = format!("\"agent_id\":\"{agent}\"\n");
        let (code, output) = idle.finish(session, "input");
        assert_eq!((code, output), (Some(7), format!("{who}input")));
        let work = host.path().join("work");
        assert_eq!(fs::read_to_string(work.join("who")).unwrap(), who);
        assert_eq!(fs::read_to_string(work.join("old")).unwrap(), "old");
        assert!(!work.join("gone").exists());
    }
}

#[test]
fn a_machine_takes_one_order_only() {
    let (host, idle) = (host(), Idle::new("exit 0", WHO));
    // Somebody who only looks does not use it up.
    drop(idle.sockets.to(CONTROL));
    let session = idle.order(&host, &spec("first")).unwrap();
    let second = idle.sockets.to(CONTROL);
    second.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let greeting = read_line::<Hello>(&mut BufReader::new(&second));
    assert_eq!(greeting.unwrap_err().kind(), ErrorKind::WouldBlock);
    assert_eq!(idle.finish(session, "").0, Some(7));
}

#[test]
fn what_the_process_sandbox_refuses_never_starts() {
    let host = host();
    let idle = Idle::new("echo 'agenttaint-sandbox: no Landlock' >&2; exit 125", "touch ran");
    let error = idle.order(&host, &spec("agent")).err().unwrap();
    assert_eq!(error, SandboxError::Unenforceable("in the machine: no Landlock".into()));
    assert!(!idle.root.path().join("disk/work/ran").exists());
}

#[test]
fn an_answer_in_another_name_is_refused() {
    let host = host();
    let answer = |change: fn(&Order) -> Answer| {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let guest = thread::spawn(move || {
            let mut input = BufReader::new(theirs.try_clone().unwrap());
            let order = read_line::<Order>(&mut input).unwrap().unwrap();
            write_line(&mut &theirs, &change(&order)).unwrap();
            // Reads the files, so that the host can send all of them.
            let _ = io::copy(&mut input, &mut io::sink());
        });
        let result = Session::order(ours, &spec("agent"), host.path(), PATIENCE).map(drop);
        guest.join().unwrap();
        result
    };
    answer(|o| Answer::Prepared {
        nonce: o.nonce.clone(),
        agent_id: o.spec.agent_id.clone(),
        session_id: o.spec.session_id.clone(),
    })
    .unwrap();
    let wrong: [fn(&Order) -> Answer; 4] = [
        |o| Answer::Prepared {
            nonce: "0".repeat(32),
            agent_id: o.spec.agent_id.clone(),
            session_id: o.spec.session_id.clone(),
        },
        |o| Answer::Prepared {
            nonce: o.nonce.clone(),
            agent_id: "other".into(),
            session_id: o.spec.session_id.clone(),
        },
        |o| Answer::Prepared {
            nonce: o.nonce.clone(),
            agent_id: o.spec.agent_id.clone(),
            session_id: "other".into(),
        },
        |o| Answer::Ended { nonce: o.nonce.clone(), code: Some(0) },
    ];
    for (index, change) in wrong.into_iter().enumerate() {
        assert!(matches!(answer(change), Err(SandboxError::Backend(_))), "{index}");
    }
}

#[test]
fn a_guest_that_says_nothing_is_given_up() {
    let (ours, _theirs) = UnixStream::pair().unwrap();
    let started = Instant::now();
    let limit = Duration::from_millis(100);
    let error = Session::order(ours, &spec("agent"), host().path(), limit).err().unwrap();
    assert!(matches!(error, SandboxError::Backend(_)), "{error}");
    assert!(started.elapsed() < PATIENCE);
}

// ------------------------------------------------------------------- files

fn list(folder: &Path) -> Vec<(PathBuf, u32, String)> {
    let mut found = Vec::new();
    let mut left = vec![folder.to_owned()];
    while let Some(path) = left.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        let contents = if meta.is_dir() {
            left.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            String::new()
        } else if meta.is_symlink() {
            fs::read_link(&path).unwrap().to_str().unwrap().into()
        } else {
            format!("{:?} {}", meta.modified().unwrap(), fs::read_to_string(&path).unwrap())
        };
        found.push((path.strip_prefix(folder).unwrap().into(), meta.mode(), contents));
    }
    found.sort();
    found
}

#[test]
fn files_arrive_as_they_were_and_come_back_as_they_are() {
    let (host, machine) = (host(), tempfile::tempdir().unwrap());
    let work = host.path().join("work");
    let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    for (folder, file) in [("deep/er", "file"), ("closed", "file"), ("vanishes/too", "x")] {
        fs::create_dir_all(work.join(folder)).unwrap();
        fs::write(work.join(folder).join(file), folder).unwrap();
    }
    symlink("../read/file", work.join("link")).unwrap();
    mode(&work.join("deep/er/file"), 0o751).unwrap();
    mode(&work.join("closed"), 0o555).unwrap();
    // Nobody waits for the other end of a pipe.
    nix::unistd::mkfifo(&work.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
    // A single file, next to one that is not granted, and one inside a grant
    // that may only be read.
    fs::write(host.path().join("single"), "single").unwrap();
    fs::create_dir(host.path().join("read/inner")).unwrap();
    let mut spec = spec("agent");
    spec.writable_paths.extend(["/single".into(), "/read/inner".into()]);

    let outside = Granted::new(host.path(), &spec);
    let inside = Granted::new(machine.path(), &spec);
    assert!(outside.size().unwrap() >= 4096 * 6);
    let mut sent = Vec::new();
    let names = outside.send(Part::All, &HashMap::new(), &mut sent).unwrap();
    inside.unpack(&*sent, None).unwrap();
    fs::remove_file(work.join("pipe")).unwrap();
    fs::remove_file(host.path().join("secret")).unwrap();
    assert_eq!(list(&machine.path().join("work")), list(&work));
    assert_eq!(list(&machine.path().join("read")), list(&host.path().join("read")));
    assert!(!machine.path().join("secret").exists());

    let before = inside.stamps(Part::Writable).unwrap();
    let there = machine.path().join("work");
    fs::write(there.join("old"), "changed").unwrap();
    fs::remove_dir_all(there.join("vanishes")).unwrap();
    fs::remove_file(there.join("link")).unwrap();
    fs::create_dir(there.join("link")).unwrap();
    fs::write(there.join("link/new"), "a folder now").unwrap();
    fs::remove_file(there.join("gone")).unwrap();
    symlink("/etc/passwd", there.join("gone")).unwrap();
    mode(&there.join("deep"), 0o700).unwrap();
    fs::write(machine.path().join("single"), "also changed").unwrap();
    fs::write(machine.path().join("read/inner/new"), "new").unwrap();
    // Not writable in there. Were it changed all the same, nobody would hear.
    fs::write(machine.path().join("read/file"), "changed").unwrap();
    // Made on the host in the meantime: not the machine's to remove.
    fs::write(work.join("deep/meanwhile"), "").unwrap();
    let inode = fs::metadata(host.path().join("single")).unwrap().ino();
    let untouched = fs::metadata(work.join("deep/er/file")).unwrap().ctime_nsec();

    let mut back = Vec::new();
    inside.send(Part::Writable, &before, &mut back).unwrap();
    assert!(!String::from_utf8_lossy(&back).contains("deep/er"), "sent what had not changed");
    outside.take_back(&*back, &names, 1 << 20).unwrap();
    fs::remove_file(work.join("deep/meanwhile")).unwrap();
    assert_eq!(list(&work), list(&there));
    assert_eq!(fs::metadata(work.join("deep/er/file")).unwrap().ctime_nsec(), untouched);
    assert_eq!(fs::read_to_string(host.path().join("read/file")).unwrap(), "read only");
    assert_eq!(fs::read_to_string(host.path().join("read/inner/new")).unwrap(), "new");
    assert_eq!(fs::read_to_string(host.path().join("single")).unwrap(), "also changed");
    assert_eq!(fs::metadata(host.path().join("single")).unwrap().ino(), inode);
    for folder in [&work, &there] {
        mode(&folder.join("closed"), 0o755).unwrap();
    }
}

/// One line of a list, as a guest that has been taken over may write it.
fn line(path: &str, kind: &str) -> String {
    format!("{{\"path\":\"{}\",\"mode\":511,\"kind\":{kind}}}\n", hex::encode(path))
}

fn file(size: u64) -> String {
    format!("{{\"file\":{{\"size\":{size},\"modified\":{{\"secs\":1,\"nanos\":0}}}}}}")
}

fn link(to: &str) -> String {
    format!("{{\"link\":{{\"to\":\"{}\"}}}}", hex::encode(to))
}

#[test]
fn invariant_11_a_hostile_guest_reaches_only_what_was_writable() {
    let host = host();
    let secret = host.path().join("secret").to_str().unwrap().to_owned();
    symlink("../read", host.path().join("work/out")).unwrap();
    symlink(&secret, host.path().join("work/direct")).unwrap();
    let granted = Granted::new(host.path(), &spec("agent"));
    let sent = granted.send(Part::All, &HashMap::new(), io::sink()).unwrap();
    let everything = |rest: &str| {
        let kept = ["/work", "/work/old", "/work/gone", "/work/out", "/work/direct"];
        kept.map(|path| line(path, "\"unchanged\"")).concat() + rest
    };
    let folder = "\"folder\"";
    let refused = [
        // Outside, or not writable.
        line("/secret", &file(1)) + "null\nx",
        line("/read/file", &file(1)) + "null\nx",
        line("/", folder) + "null\n",
        line("/workshop", &file(1)) + "null\nx",
        // Written in a way that hides where it leads.
        line("/work/../secret", &file(1)) + "null\nx",
        line("/work/./x", &file(1)) + "null\nx",
        line("/work//x", &file(1)) + "null\nx",
        line("work/x", &file(1)) + "null\nx",
        line("/work/x\0y", &file(1)) + "null\nx",
        // Through a link, one that was there and one it made.
        everything(&(line("/work/out/file", &file(1)) + "null\nx")),
        everything(
            &(line("/work/mine", &link("../read"))
                + &line("/work/mine/file", &file(1))
                + "null\nx"),
        ),
        // Claims that are not true, and what nobody could hold.
        line("/work/never", "\"unchanged\"") + "null\n",
        line("/work/x", &file(10)) + "null\nshort",
        line("/work/x", &file(u64::MAX)) + "null\n",
        line("/work/x", &file(1 << 19)) + &line("/work/y", &file((1 << 19) + 1)) + "null\n",
        line("/work", folder),
        "{}\nnull\n".into(),
        "x".repeat(2 << 20),
    ];
    for (index, answer) in refused.iter().enumerate() {
        let result = granted.take_back(answer.as_bytes(), &sent, 1 << 20);
        assert!(result.is_err(), "{index} was accepted");
        assert_eq!(fs::read_to_string(&secret).unwrap(), "secret", "{index}");
        let read = host.path().join("read");
        assert_eq!(fs::read_dir(&read).unwrap().count(), 1, "{index}");
        assert_eq!(fs::read_to_string(read.join("file")).unwrap(), "read only", "{index}");
        let rest: Vec<_> = list(&host.path().join("work"))
            .into_iter()
            .filter(|(path, ..)| path.to_str().unwrap().contains(".agenttaint"))
            .collect();
        assert!(rest.is_empty(), "{index} left {rest:?}");
    }
    // A file in place of a link replaces the link, not what it leads to.
    symlink(&secret, host.path().join("work/again")).unwrap();
    let answer = line("/work", folder) + &line("/work/again", &file(1)) + "null\nx";
    granted.take_back(answer.as_bytes(), &sent, 1 << 20).unwrap();
    assert_eq!(fs::read_to_string(host.path().join("work/again")).unwrap(), "x");
    assert_eq!(fs::read_to_string(&secret).unwrap(), "secret");
    // Nor can the bits be set that would run a program as its owner.
    let answer = line("/work/again", &file(1)).replace("511", "2559") + "null\nx";
    granted.take_back(answer.as_bytes(), &BTreeSet::new(), 1 << 20).unwrap();
    assert_eq!(fs::metadata(host.path().join("work/again")).unwrap().mode() & 0o7777, 0o777);
}

#[test]
fn a_grant_through_a_link_is_refused() {
    let host = host();
    symlink("work", host.path().join("alias")).unwrap();
    for path in ["/alias", "/alias/old", "/missing"] {
        let mut spec = spec("agent");
        spec.writable_paths = vec![path.into()];
        assert!(Granted::new(host.path(), &spec).size().is_err(), "{path}");
    }
}
