//! Every access to a granted file is asked about first, and only what was
//! allowed happens.
//!
//! As in `sandbox.rs`, the `inside_*` tests are the programs that run in the
//! sandbox. On a host that cannot isolate, the tests check that nothing runs.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_contracts::*;
use agent_os_sandbox_process::probe;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

const HELPER: &str = env!("CARGO_BIN_EXE_agenttaint-sandbox");

fn host_isolates() -> bool {
    probe(Path::new(HELPER)).values().all(|s| s.available)
}

/// What a decision was about.
fn subject(access: &FileAccess) -> (&'static str, String) {
    let name = |path: &str| path.rsplit('/').next().unwrap().to_owned();
    match access {
        FileAccess::Read { path, .. } => ("read", name(path)),
        FileAccess::Write { path, .. } => ("write", name(path)),
        FileAccess::Create { path, .. } => ("create", name(path)),
        FileAccess::Remove { path } => ("remove", name(path)),
        FileAccess::Rename { from, to } => ("rename", format!("{} {}", name(from), name(to))),
        FileAccess::Link { from, to, .. } => ("link", format!("{} {}", name(from), name(to))),
    }
}

/// Folders `ro` and `rw` that are granted, each with a `file` and a `secret`.
struct Fixture {
    dir: TempDir,
    spec: SandboxSpec,
    programs: Vec<PathBuf>,
}

impl Fixture {
    fn new(command: &[&str]) -> Self {
        // Every sandbox may use `/tmp`, so nothing there can be decided on.
        let folder = std::env::temp_dir();
        let folder = if folder.starts_with("/tmp") { "/var/tmp".into() } else { folder };
        let dir = tempfile::tempdir_in(folder).unwrap();
        for name in ["ro", "rw", "programs"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        for name in ["ro/file", "rw/file"] {
            fs::write(dir.path().join(name), "content").unwrap();
        }
        for name in ["ro/secret", "rw/secret", "hidden"] {
            fs::write(dir.path().join(name), "secret").unwrap();
        }
        let path = |name| dir.path().join(name);
        let spec = SandboxSpec {
            contract_version: ContractVersion::CURRENT,
            agent_id: "agent".into(),
            session_id: "s".into(),
            command: command.iter().map(|c| c.to_string()).collect(),
            working_dir: path("rw"),
            environment: vec![("FIXTURE".into(), dir.path().to_str().unwrap().into())],
            read_only_paths: vec![path("ro"), path("programs")],
            writable_paths: vec![path("rw")],
            network: NetworkPolicy::DenyAll,
            limits: ResourceLimits {
                memory_bytes: 2 << 30,
                max_processes: 32,
                cpu_millis_per_second: 1000,
                wall_clock_ms: 30_000,
            },
        };
        let programs = vec![path("programs")];
        Self { dir, spec, programs }
    }

    fn sh(script: &str) -> Self {
        Self::new(&["sh", "-c", script])
    }

    /// Runs the `inside_*` test with this name.
    fn inside(name: &str) -> Self {
        let mut fixture = Self::new(&[]);
        let program = fixture.path("programs/test");
        fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let words = ["--ignored", "--exact", "--nocapture", "--test-threads=1", name];
        fixture.spec.command = vec![program.to_str().unwrap().into()];
        fixture.spec.command.extend(words.map(str::to_owned));
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap()
    }

    fn command(&self, verb: &str, socket: &Path) -> Command {
        let spec = self.path("spec.json");
        fs::write(&spec, serde_json::to_string(&self.spec).unwrap()).unwrap();
        let mut command = Command::new(HELPER);
        command.arg(verb).arg("--spec").arg(spec).arg("--files").arg(socket);
        self.programs.iter().for_each(|p| _ = command.arg("--programs").arg(p));
        command
    }

    /// Runs the command while `decide` answers. `None` from it ends the
    /// connection. Returns also all that was asked.
    fn run(
        &self,
        decide: impl Fn(&FileAccess) -> Option<bool> + Sync,
    ) -> Option<(Output, Vec<FileAccess>)> {
        self.run_with("\"1.0\"", decide)
    }

    fn run_with(
        &self,
        version: &str,
        decide: impl Fn(&FileAccess) -> Option<bool> + Sync,
    ) -> Option<(Output, Vec<FileAccess>)> {
        let socket = self.path("s");
        let _ = fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (output, asked) = std::thread::scope(|scope| {
            let gateway = scope.spawn(|| {
                let mut asked = Vec::new();
                let (stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&stream).lines();
                let Some(Ok(hello)) = lines.next() else { return asked };
                assert_eq!(hello, serde_json::to_string(&ContractVersion::CURRENT).unwrap());
                writeln!(&stream, "{version}").unwrap();
                for line in lines.map_while(Result::ok) {
                    let access: FileAccess = serde_json::from_str(&line).unwrap();
                    let answer = decide(&access);
                    asked.push(access);
                    let Some(answer) = answer else { break };
                    let _ = writeln!(&stream, "{answer}");
                }
                asked
            });
            let output = self.command("run", &socket).output().unwrap();
            // Ends the wait for a sandbox that never asked.
            drop(UnixStream::connect(&socket));
            (output, gateway.join().unwrap())
        });
        eprintln!("{}", String::from_utf8_lossy(&output.stdout));
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        if !host_isolates() {
            assert_eq!((output.status.code(), asked.len()), (Some(125), 0));
            return None;
        }
        Some((output, asked))
    }
}

/// Everything but what has `secret` in its name.
fn no_secrets(access: &FileAccess) -> Option<bool> {
    Some(!subject(access).1.contains("secret"))
}

fn subjects(asked: &[FileAccess]) -> Vec<(&'static str, String)> {
    asked.iter().map(subject).collect()
}

fn granted(name: &str) -> PathBuf {
    Path::new(&std::env::var("FIXTURE").unwrap()).join(name)
}

#[track_caller]
fn denied<T: std::fmt::Debug>(result: std::io::Result<T>) {
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
}

// ------------------------------------------------------- allowed and denied

#[test]
fn invariant_01_a_file_is_asked_about_before_it_is_read_or_written() {
    let fixture = Fixture::sh("cat ../ro/file file > copy && echo more >> file");
    let Some((output, asked)) = fixture.run(no_secrets) else { return };
    assert!(output.status.success());
    assert_eq!(fixture.read("rw/copy"), "contentcontent");
    assert_eq!(fixture.read("rw/file"), "contentmore\n");
    // The exact file, and a digest of what it held at that moment.
    let path = |name| fixture.path(name).to_str().unwrap().to_owned();
    let sha256 = Some(sha256_hex("content"));
    let expected = [
        FileAccess::Create { path: path("rw/copy"), target: None },
        FileAccess::Read { path: path("ro/file"), sha256: sha256.clone() },
        FileAccess::Read { path: path("rw/file"), sha256: sha256.clone() },
        FileAccess::Write { path: path("rw/file"), sha256, emptied: false },
    ];
    assert_eq!(asked, expected);
}

#[test]
fn invariant_01_what_was_denied_does_not_happen() {
    let fixture = Fixture::inside("inside_denied");
    let Some((output, asked)) = fixture.run(no_secrets) else { return };
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    assert_eq!((fixture.read("rw/secret"), fixture.read("ro/secret")), {
        ("secret".to_owned(), "secret".to_owned())
    });
    let mut left: Vec<_> = fs::read_dir(fixture.path("rw"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["file", "link", "secret"]);
    assert!(asked.len() > 10);
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_denied() {
    let secret = granted("rw/secret");
    denied(fs::read(&secret));
    denied(fs::read(granted("ro/secret")));
    denied(fs::write(&secret, "x"));
    denied(OpenOptions::new().append(true).open(&secret));
    denied(OpenOptions::new().read(true).write(true).open(&secret));
    denied(fs::remove_file(&secret));
    denied(fs::rename(&secret, granted("rw/other")));
    denied(fs::rename(granted("rw/file"), &secret));
    denied(fs::hard_link(&secret, granted("rw/other")));
    denied(fs::hard_link(granted("rw/file"), granted("rw/secret2")));
    denied(fs::write(granted("rw/secret2"), "x"));
    denied(fs::create_dir(granted("rw/secret2")));
    denied(symlink("file", granted("rw/secret2")));
    // The question is about the file, whatever the link is called.
    symlink("secret", granted("rw/link")).unwrap();
    denied(fs::read(granted("rw/link")));
    denied(fs::write(granted("rw/link"), "x"));
    // What is not granted is not there, and not asked about.
    assert_eq!(fs::read(granted("hidden")).unwrap_err().kind(), ErrorKind::NotFound);
    let up = fs::read(granted("rw/../hidden"));
    assert_eq!(up.unwrap_err().kind(), ErrorKind::NotFound);
    // Nor is what every program has for itself.
    fs::write("/tmp/secret", "mine").unwrap();
    assert_eq!(fs::read("/tmp/secret").unwrap(), b"mine");
}

#[test]
fn allowed_calls_do_what_they_do_without_the_mode() {
    let fixture = Fixture::inside("inside_allowed");
    let Some((output, asked)) = fixture.run(|_| Some(true)) else { return };
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    assert_eq!(fixture.read("rw/folder/moved"), "longer");
    let seen = subjects(&asked);
    for (what, name) in [
        ("create", "folder"),
        ("rename", "new moved"),
        ("link", "moved second"),
        ("remove", "second"),
        ("read", "link"),
    ] {
        assert!(seen.contains(&(what, name.to_owned())), "{what} {name}: {seen:?}");
    }
    // A link is asked about with where it leads.
    let to = |access: &FileAccess| match access {
        FileAccess::Create { target: Some(target), .. } => Some(target.clone()),
        _ => None,
    };
    let expected = fixture.path("ro/file").to_str().unwrap().to_owned();
    assert_eq!(asked.iter().filter_map(to).collect::<Vec<_>>(), [expected]);
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_allowed() {
    let new = granted("rw/new");
    let options = || {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        options
    };
    let mut file = options().create_new(true).open(&new).unwrap();
    file.write_all(b"a long content").unwrap();
    file.seek(SeekFrom::Start(2)).unwrap();
    let mut rest = String::new();
    file.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "long content");
    assert_eq!(options().create_new(true).open(&new).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::metadata(&new).unwrap().mode() & 0o777, 0o644, "the umask counts");
    file.set_len(4).unwrap();
    fs::write(&new, "short").unwrap();
    assert_eq!(fs::read(&new).unwrap(), b"short");
    nix::unistd::truncate(&new, 2).unwrap();
    assert_eq!(fs::read(&new).unwrap(), b"sh");

    let folder = granted("rw/folder");
    fs::create_dir(&folder).unwrap();
    assert_eq!(fs::create_dir(&folder).unwrap_err().kind(), ErrorKind::AlreadyExists);
    fs::write(&new, "longer").unwrap();
    fs::rename(&new, folder.join("moved")).unwrap();
    fs::hard_link(folder.join("moved"), folder.join("second")).unwrap();
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
    assert_eq!(fs::remove_dir(&folder).unwrap_err().kind(), ErrorKind::DirectoryNotEmpty);
    fs::remove_file(folder.join("second")).unwrap();
    assert_eq!(fs::remove_file(folder.join("second")).unwrap_err().kind(), ErrorKind::NotFound);

    symlink("../ro/file", granted("rw/link")).unwrap();
    assert_eq!(fs::read_link(granted("rw/link")).unwrap(), Path::new("../ro/file"));
    assert_eq!(fs::read(granted("rw/link")).unwrap(), b"content");
    // Read-only stays read-only, whatever the answer.
    assert!(fs::write(granted("ro/file"), "x").is_err());
    // Between a granted folder and a private one, programs copy.
    let moved = fs::rename(granted("rw/file"), "/tmp/file");
    assert_eq!(moved.unwrap_err().kind(), ErrorKind::CrossesDevices);
    std::env::set_current_dir(&folder).unwrap();
    assert_eq!(fs::read("moved").unwrap(), b"longer");
}

#[test]
fn invariant_04_what_would_fail_is_not_asked_about() {
    let fixture = Fixture::inside("inside_failing");
    let Some((output, asked)) = fixture.run(|_| Some(true)) else { return };
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    let asked = subjects(&asked);
    let changes = asked.iter().filter(|(what, _)| ["write", "rename"].contains(what));
    // Only what was done.
    assert_eq!(changes.collect::<Vec<_>>(), [&("rename", "folder empty".to_owned())]);
    assert_eq!((fixture.read("rw/file"), fixture.read("rw/secret")), {
        ("content".to_owned(), "secret".to_owned())
    });
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_failing() {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let fails = |result: std::io::Result<()>, kind| assert_eq!(result.unwrap_err().kind(), kind);
    for name in ["folder", "full", "full/inner", "empty"] {
        fs::create_dir(granted(&format!("rw/{name}"))).unwrap();
    }
    let (file, secret, full) = (granted("rw/file"), granted("rw/secret"), granted("rw/full"));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
    denied(fs::write(&file, "x"));
    assert!(nix::unistd::truncate(&file, 0).is_err());
    let kept = renameat_with(CWD, &secret, CWD, &file, RenameFlags::NOREPLACE);
    assert_eq!(kept.unwrap_err(), rustix::io::Errno::EXIST);
    fails(fs::rename(granted("rw/folder"), &full), ErrorKind::DirectoryNotEmpty);
    fails(fs::rename(&file, granted("rw/empty")), ErrorKind::IsADirectory);
    fails(fs::rename(granted("rw/folder"), &file), ErrorKind::NotADirectory);
    fails(fs::rename(&full, full.join("inner")), ErrorKind::InvalidInput);
    fails(fs::rename(granted("ro/file"), &file), ErrorKind::CrossesDevices);
    fs::set_permissions(&full, fs::Permissions::from_mode(0o555)).unwrap();
    denied(fs::rename(&secret, full.join("new")));
    fs::set_permissions(&full, fs::Permissions::from_mode(0o755)).unwrap();
    // An empty folder can be replaced.
    fs::rename(granted("rw/folder"), granted("rw/empty")).unwrap();
}

// -------------------------------------------------------------------- races

#[test]
fn invariant_11_a_path_that_changes_while_it_is_asked_about_leads_nowhere_else() {
    let script = "i=0; while [ $i -lt 150 ]; do cat spot; i=$((i+1)); done; true";
    let fixture = Fixture::sh(script);
    symlink("file", fixture.path("rw/spot")).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let flip = scope.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                for target in ["secret", "../hidden", "file"] {
                    symlink(target, fixture.path("rw/next")).unwrap();
                    fs::rename(fixture.path("rw/next"), fixture.path("rw/spot")).unwrap();
                }
            }
        });
        // Slow enough for the link to change between question and answer.
        let ran = fixture.run(|access| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            no_secrets(access)
        });
        done.store(true, Ordering::SeqCst);
        flip.join().unwrap();
        let Some((output, asked)) = ran else { return };
        assert!(output.status.success());
        let printed = String::from_utf8(output.stdout).unwrap();
        assert!(!printed.contains("secret"), "{printed}");
        let count = |name: &str| subjects(&asked).iter().filter(|(_, n)| n == name).count();
        assert!(count("file") > 0 && count("secret") > 0, "never raced: {:?}", subjects(&asked));
        assert_eq!(printed.matches("content").count(), count("file"));
    });
}

/// One thread changes the path in memory while the other one opens it.
const EXCHANGE: &str = r#"
import ctypes, os, sys, threading
libc = ctypes.CDLL(None)
folder = os.environ["FIXTURE"].encode()
names = [b"/usr/lib/os-release", folder + b"/rw/secret"]
path = ctypes.create_string_buffer(4096)
path.value = names[0]
sys.setswitchinterval(1e-6)
done = False
def exchange():
    while not done:
        for name in names:
            ctypes.memmove(path, name + b"\0", len(name) + 1)
other = threading.Thread(target=exchange)
other.start()
opened = 0
for _ in range(4000):
    fd = libc.open(path, os.O_RDONLY)
    if fd >= 0:
        opened += 1
        assert os.read(fd, 100) != b"secret", "read without being allowed"
        os.close(fd)
done = True
other.join()
print("opened", opened)
"#;

#[test]
fn invariant_11_a_path_exchanged_in_memory_leads_to_nothing_that_was_denied() {
    if !Path::new("/usr/bin/python3").exists() {
        return eprintln!("skipped: needs /usr/bin/python3");
    }
    let mut fixture = Fixture::new(&["/usr/bin/python3", "-Ic", EXCHANGE]);
    fixture.spec.limits.cpu_millis_per_second = 2000;
    let Some((output, asked)) = fixture.run(no_secrets) else { return };
    assert!(output.status.success());
    assert!(subjects(&asked).iter().any(|(_, name)| name == "secret"), "never asked");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("opened 0\n"));
}

#[test]
fn invariant_11_nothing_leads_around_the_questions() {
    let fixture = Fixture::inside("inside_around");
    let Some((output, asked)) = fixture.run(no_secrets) else { return };
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    let written = |access: &FileAccess| subject(access).0 == "write";
    assert!(!asked.iter().any(written), "{:?}", subjects(&asked));
    assert_eq!(fixture.read("rw/file"), "content");
}

#[test]
#[ignore = "runs inside the sandbox"]
fn inside_around() {
    use std::os::fd::AsRawFd;
    // Open for reading, and again through the descriptor for writing.
    let file = File::open(granted("rw/file")).unwrap();
    let again = format!("/proc/self/fd/{}", file.as_raw_fd());
    denied(OpenOptions::new().write(true).open(&again));
    assert!((&file).write(b"x").is_err());
    let root = format!("/proc/self/root{}", granted("rw/secret").display());
    assert!(fs::read(root).is_err());
    assert!(fs::read("/proc/self/cwd/secret").is_err());
    // Process 1 can open the files. The program can not get at it.
    assert!(fs::read("/proc/1/environ").is_err() && File::open("/proc/1/mem").is_err());
    assert!(fs::read_dir("/proc/1/fd").is_err());
    // Channels that nobody follows.
    assert!(UnixListener::bind(granted("rw/socket")).is_err());
    let watch = nix::sys::inotify::Inotify::init(nix::sys::inotify::InitFlags::empty());
    assert!(watch.is_err());
    let mut value = [0; 8];
    assert!(rustix::fs::getxattr(granted("rw/file"), "user.x", &mut value).is_err());
    let made = nix::unistd::mkfifo(&granted("rw/pipe"), nix::sys::stat::Mode::S_IRWXU);
    assert!(made.is_err());
}

#[test]
fn a_program_that_can_be_changed_does_not_start() {
    let script = "cp /bin/true rw-true; chmod +x rw-true; ./rw-true; echo $?; sh ./script";
    let fixture = Fixture::sh(script);
    fs::write(fixture.path("rw/script"), "#!/bin/sh\necho interpreted\n").unwrap();
    let mode = fs::Permissions::from_mode(0o755);
    fs::set_permissions(fixture.path("rw/script"), mode).unwrap();
    let Some((output, asked)) = fixture.run(|_| Some(true)) else { return };
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "126\ninterpreted\n");
    // Interpreted, it is a file that is read.
    assert!(subjects(&asked).contains(&("read", "script".to_owned())));
}

// ------------------------------------------------------------- fail closed

#[test]
fn invariant_02_without_answers_the_program_ends() {
    let fixture = Fixture::sh("cat file; echo survived; echo survived > after; sleep 5");
    let started = std::time::Instant::now();
    let Some((output, asked)) = fixture.run(|_| None) else { return };
    assert_eq!((output.status.code(), asked.len()), (Some(125), 1));
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("files cannot be decided on"));
    assert!(!fixture.path("rw/after").exists());
    assert!(started.elapsed().as_secs() < 5);
}

#[test]
fn invariant_02_without_a_gateway_that_understands_nothing_runs() {
    let fixture = Fixture::sh("echo ran > /dev/stdout");
    if let Some((output, _)) = fixture.run_with("\"2.0\"", |_| Some(true)) {
        assert_eq!((output.status.code(), output.stdout.len()), (Some(125), 0), "{output:?}");
    }
    let output = fixture.command("run", Path::new("/no/such/socket")).output().unwrap();
    assert_eq!((output.status.code(), output.stdout.len()), (Some(125), 0), "{output:?}");
}

#[test]
fn invariant_02_what_could_not_be_decided_on_is_refused_before_anything_runs() {
    let check = |edit: &dyn Fn(&mut Fixture)| {
        let mut fixture = Fixture::new(&["true"]);
        edit(&mut fixture);
        fixture.command("check", Path::new("unused")).output().unwrap()
    };
    if host_isolates() {
        let output = check(&|_| {});
        assert!(output.status.success(), "{output:?}");
    }
    let private = tempfile::tempdir_in("/tmp").unwrap();
    let edits: &[&dyn Fn(&mut Fixture)] = &[
        // Every program may use what is in there.
        &|f| f.spec.read_only_paths.push(private.path().into()),
        &|f| f.spec.read_only_paths.push("/usr/share".into()),
        // Programs that the command could change, or was not given.
        &|f| f.programs.push(f.path("rw")),
        &|f| f.programs.push("/opt".into()),
    ];
    for (index, edit) in edits.iter().enumerate() {
        let output = check(edit);
        assert_eq!(output.status.code(), Some(125), "{index}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot enforce"), "{index}");
    }
}
