//! Loads the kernel programs for one sandbox and reads what they report.

use crate::policy::Rules;
use agent_os_contracts::SandboxError;
use aya::maps::lpm_trie::Key;
use aya::maps::{Array, LpmTrie, MapData, RingBuf};
use aya::programs::{BtfTracePoint, CgroupAttachMode, CgroupSock, CgroupSockAddr, Lsm};
use aya::{Btf, Ebpf, EbpfLoader};
use std::error::Error;
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

/// Part of a path the kernel compares. `PREFIX` in `sandbox.bpf.c`.
pub(crate) const PREFIX: usize = 256;

/// Where programs and their libraries come from, and what the process sandbox
/// puts into the root it builds. The same list as in `sandbox-process`: what
/// is missing here is refused although the process sandbox allows it.
const READABLE: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc/alternatives",
    "/etc/group",
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/passwd",
    "/etc/pki/ca-trust",
    "/etc/pki/tls/certs",
    "/etc/ssl/certs",
    "/proc",
    "/run",
];
const WRITABLE: &[&str] =
    &["/dev/full", "/dev/null", "/dev/random", "/dev/shm", "/dev/urandom", "/dev/zero", "/tmp"];

/// One program for each of these hooks, of the same name.
const FILE_HOOKS: &[&str] = &[
    "file_open",
    "path_chmod",
    "path_chown",
    "path_link",
    "path_mkdir",
    "path_rmdir",
    "path_symlink",
    "path_truncate",
    "path_unlink",
];
/// These only know the rules of a policy.
const RULE_HOOKS: &[&str] = &["bprm_check_security", "path_mknod", "socket_connect"];

const READ: u8 = 1;
const WRITE: u8 = 2;

/// More than fit into DENIALS at once.
const DENIALS_PER_CALL: usize = 4096;

pub(crate) struct Programs {
    denials: RingBuf<MapData>,
    lost: Array<MapData, u64>,
    last_path: Array<MapData, [u8; PREFIX]>,
    last_meta: Array<MapData, u64>,
    /// Only if there is a policy.
    pub rules: Option<Rules>,
    // Detaches the programs when dropped.
    _loaded: Ebpf,
}

impl Programs {
    pub fn load(
        cgroup: &Path,
        cgroup_id: u64,
        read_only: &[impl AsRef<Path>],
        writable: &[impl AsRef<Path>],
        proxy: Option<SocketAddr>,
        with_rules: bool,
    ) -> Result<Self, SandboxError> {
        // Attaching works without this, but then nothing would be enforced.
        let active = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        if !active.trim().split(',').any(|name| name == "bpf") {
            return Err(SandboxError::Unenforceable(format!(
                "BPF LSM is not active; add bpf to the lsm= kernel parameter (now: {})",
                active.trim()
            )));
        }
        let read_only = read_only.iter().map(AsRef::as_ref);
        let writable = writable.iter().map(AsRef::as_ref);
        let grants = READABLE
            .iter()
            .map(|path| (Path::new(path), READ))
            .chain(WRITABLE.iter().map(|path| (Path::new(path), WRITE)))
            .chain(read_only.map(|path| (path, READ)))
            .chain(writable.map(|path| (path, WRITE)));
        load(cgroup, cgroup_id, grants, proxy, with_rules)
            .map_err(|e| SandboxError::Unenforceable(format!("load the kernel programs: {e}")))
    }

    /// What was refused since the last call. Ends also if the program is refused
    /// things faster than they are read: it must not be able to hold off a new
    /// policy or the time limit.
    pub fn denials(&mut self) -> Vec<Raw> {
        let mut denials = Vec::new();
        for _ in 0..DENIALS_PER_CALL {
            let Some(record) = self.denials.next() else { break };
            denials.extend(Raw::parse(&record));
        }
        denials
    }

    /// Denials so far that could not be kept.
    pub fn lost(&self) -> u64 {
        self.lost.get(&0, 0).unwrap_or(0)
    }

    /// The last file a confined thread opened, how many such opens there were,
    /// and whether the last one was refused.
    pub fn last_open(&self) -> Option<(String, u32, bool)> {
        let meta = self.last_meta.get(&0, 0).ok()?;
        let path = self.last_path.get(&0, 0).ok()?;
        let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
        let path = String::from_utf8_lossy(path.get(..end).unwrap_or_default()).into_owned();
        Some((path, meta as u32, meta & (1 << 32) != 0))
    }
}

fn load<'a>(
    cgroup: &Path,
    cgroup_id: u64,
    grants: impl Iterator<Item = (&'a Path, u8)>,
    proxy: Option<SocketAddr>,
    with_rules: bool,
) -> Result<Programs, Box<dyn Error>> {
    let port = proxy.map_or(0, |p| u32::from(p.port().to_be()));
    let (v4, v6) = match proxy.map(|p| p.ip()) {
        Some(IpAddr::V4(ip)) => (u32::from_ne_bytes(ip.octets()), [0; 4]),
        Some(IpAddr::V6(ip)) => (0, in_words(ip)),
        None => (0, [0; 4]),
    };
    let btf = Btf::from_sys_fs()?;
    let mut programs = EbpfLoader::new()
        .btf(Some(&btf))
        // The per-thread storage is used by the programs only.
        .allow_unsupported_maps()
        .set_global("CGROUP", &cgroup_id, true)
        .set_global("PROXY_PORT", &port, true)
        .set_global("PROXY_V4", &v4, true)
        .set_global("PROXY_V6", &v6, true)
        .set_global("RULED", &u32::from(with_rules), true)
        .load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sandbox.bpf.o")))?;

    let mut granted: LpmTrie<_, [u8; PREFIX], u8> =
        LpmTrie::try_from(programs.map_mut("GRANTS").ok_or("no map GRANTS")?)?;
    for (path, access) in grants {
        granted.insert(&key(path)?, access, 0)?;
    }

    let group = File::open(cgroup)?;
    let one = CgroupAttachMode::Single;
    let sockets: &mut CgroupSock = program(&mut programs, "sock_create")?.try_into()?;
    sockets.load()?;
    sockets.attach(&group, one)?;
    for name in ["connect4", "connect6"] {
        let connections: &mut CgroupSockAddr = program(&mut programs, name)?.try_into()?;
        connections.load()?;
        connections.attach(&group, one)?;
    }
    // shortcut: the kernel takes 38 programs per hook, so at most 38 sandboxes
    // run at once; further ones are refused. Share one program between
    // sandboxes when that is too few.
    for hook in FILE_HOOKS.iter().chain(RULE_HOOKS.iter().filter(|_| with_rules)) {
        let files: &mut Lsm = program(&mut programs, hook)?.try_into()?;
        files.load(hook, &btf)?;
        files.attach()?;
    }
    // The kernel refuses the first one if it does not pass on the flags.
    let mut renames = "path_rename";
    let first: &mut Lsm = program(&mut programs, renames)?.try_into()?;
    if first.load("path_rename", &btf).is_err() {
        renames = "path_rename_old";
        let second: &mut Lsm = program(&mut programs, renames)?.try_into()?;
        second.load("path_rename", &btf)?;
    }
    let files: &mut Lsm = program(&mut programs, renames)?.try_into()?;
    files.attach()?;
    let reports: &mut BtfTracePoint = program(&mut programs, "sys_exit")?.try_into()?;
    reports.load("sys_exit", &btf)?;
    reports.attach()?;

    let rules = with_rules.then(|| -> Result<Rules, Box<dyn Error>> {
        Rules::new(
            LpmTrie::try_from(programs.take_map("RULES").ok_or("no map RULES")?)?,
            Array::try_from(programs.take_map("CLASSES").ok_or("no map CLASSES")?)?,
            Array::try_from(programs.take_map("ACTIVE").ok_or("no map ACTIVE")?)?,
        )
    });
    Ok(Programs {
        rules: rules.transpose()?,
        denials: RingBuf::try_from(programs.take_map("DENIALS").ok_or("no map DENIALS")?)?,
        lost: Array::try_from(programs.take_map("LOST").ok_or("no map LOST")?)?,
        last_path: Array::try_from(programs.take_map("LAST_PATH").ok_or("no map LAST_PATH")?)?,
        last_meta: Array::try_from(programs.take_map("LAST_META").ok_or("no map LAST_META")?)?,
        _loaded: programs,
    })
}

fn program<'a>(
    programs: &'a mut Ebpf,
    name: &str,
) -> Result<&'a mut aya::programs::Program, String> {
    programs.program_mut(name).ok_or_else(|| format!("no program {name}"))
}

/// Matches the path and everything below it.
fn key(path: &Path) -> Result<Key<[u8; PREFIX]>, String> {
    let mut bytes = path.as_os_str().as_encoded_bytes().to_vec();
    bytes.push(b'/');
    let length = bytes.len();
    let mut data = [0; PREFIX];
    data.get_mut(..length)
        .ok_or_else(|| format!("{} is longer than {} bytes", path.display(), PREFIX - 1))?
        .copy_from_slice(&bytes);
    Ok(Key::new(length as u32 * 8, data))
}

fn in_words(ip: Ipv6Addr) -> [u32; 4] {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = ip.octets();
    [[a, b, c, d], [e, f, g, h], [i, j, k, l], [m, n, o, p]].map(u32::from_ne_bytes)
}

/// `struct denial` in `sandbox.bpf.c`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Raw {
    pub pid: u32,
    pub call: u32,
    pub error: i32,
    /// The number of the rule that refused it, or 0, and where that rule is.
    pub rule: u32,
    pub slot: u32,
    pub family: u16,
    pub address: Option<SocketAddr>,
    pub program: String,
    pub path: String,
}

impl Raw {
    fn parse(record: &[u8]) -> Option<Self> {
        let (pid, rest) = record.split_first_chunk()?;
        let (call, rest) = rest.split_first_chunk()?;
        let (error, rest) = rest.split_first_chunk()?;
        let (rule, rest) = rest.split_first_chunk()?;
        let (slot, rest) = rest.split_first_chunk()?;
        let (family, rest) = rest.split_first_chunk()?;
        let (port, rest) = rest.split_first_chunk()?;
        let (address, rest) = rest.split_first_chunk::<16>()?;
        let (program, path) = rest.split_first_chunk::<16>()?;
        let family = u16::from_ne_bytes(*family);
        let ip = match i32::from(family) {
            libc::AF_INET => address.first_chunk::<4>().map(|a| IpAddr::V4(Ipv4Addr::from(*a))),
            libc::AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(*address))),
            _ => None,
        };
        let call = u32::from_ne_bytes(*call);
        let text = |bytes: &[u8]| {
            let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            String::from_utf8_lossy(bytes.get(..end).unwrap_or_default()).into_owned()
        };
        Some(Self {
            pid: u32::from_ne_bytes(*pid),
            call,
            error: i32::from_ne_bytes(*error),
            rule: u32::from_ne_bytes(*rule),
            slot: u32::from_ne_bytes(*slot),
            family,
            address: ip
                .filter(|_| i64::from(call) == libc::SYS_connect)
                .map(|ip| SocketAddr::new(ip, u16::from_be_bytes(*port))),
            program: text(program),
            path: text(path),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_of_the_kernel_is_read() {
        let mut record = Vec::new();
        for number in [7u32, 42, 13, 3, 9] {
            record.extend(number.to_ne_bytes());
        }
        record.extend(2u16.to_ne_bytes());
        record.extend(443u16.to_be_bytes());
        record.extend([192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        record.extend(b"curl\0\0\0\0\0\0\0\0\0\0\0\0");
        record.extend([0; PREFIX]);
        let raw = Raw::parse(&record).unwrap();
        assert_eq!((raw.pid, raw.call, raw.error, raw.family), (7, 42, 13, 2));
        assert_eq!((raw.rule, raw.slot), (3, 9));
        assert_eq!(raw.address, Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!((raw.program.as_str(), raw.path.as_str()), ("curl", ""));
        assert_eq!(Raw::parse(&record[..40]), None);
    }

    #[test]
    fn a_grant_ends_at_a_directory() {
        let key = key(Path::new("/srv/a")).unwrap();
        assert_eq!((key.prefix_len(), &key.data()[..8]), (56, b"/srv/a/\0".as_slice()));
        assert!(super::key(Path::new(&"x".repeat(PREFIX))).is_err());
    }
}
