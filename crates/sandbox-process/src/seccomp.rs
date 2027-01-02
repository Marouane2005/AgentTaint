//! The system call filter: a list of permitted calls, everything else fails.

use crate::stage::{Step, step};
use libc::*;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};
use std::collections::{BTreeMap, BTreeSet};

macro_rules! named {
    ($($call:ident),* $(,)?) => { &[$((stringify!($call), $call)),*] };
}

/// What ordinary programs need: files, memory, processes and threads of their
/// own, signals, clocks, polling and sockets.
///
/// Left out on purpose, because they reach beyond the sandbox or open large
/// parts of the kernel: `ptrace` and `process_vm_*`, `kcmp`, `pidfd_getfd`;
/// mounting, `chroot`, `pivot_root`; `unshare` and `setns`; modules, `kexec`,
/// `bpf`, `perf_event_open`, `userfaultfd`; the key ring; `io_uring`, whose
/// operations no filter sees; file handles; clocks, host name, swap, quotas,
/// `reboot`; `personality`; and `sched_setaffinity`, which would undo the
/// processor limit. `clone3` is left out because its flags cannot be
/// inspected; the C library falls back to `clone`.
#[rustfmt::skip]
const ALLOWED: &[(&str, c_long)] = named![
    SYS_accept, SYS_accept4, SYS_bind, SYS_brk, SYS_capget, SYS_capset, SYS_chdir, SYS_clock_getres,
    SYS_clock_gettime, SYS_clock_nanosleep, SYS_clone, SYS_close, SYS_close_range, SYS_connect,
    SYS_copy_file_range, SYS_dup, SYS_dup3, SYS_epoll_create1, SYS_epoll_ctl, SYS_epoll_pwait,
    SYS_epoll_pwait2, SYS_eventfd2, SYS_execve, SYS_execveat, SYS_exit, SYS_exit_group,
    SYS_faccessat, SYS_faccessat2, SYS_fadvise64, SYS_fallocate, SYS_fchdir, SYS_fchmod,
    SYS_fchmodat, SYS_fchmodat2, SYS_fchown, SYS_fchownat, SYS_fcntl, SYS_fdatasync, SYS_fgetxattr,
    SYS_flistxattr, SYS_flock, SYS_fremovexattr, SYS_fsetxattr, SYS_fstat, SYS_fstatfs, SYS_fsync,
    SYS_ftruncate, SYS_futex, SYS_futex_waitv, SYS_get_mempolicy, SYS_get_robust_list, SYS_getcpu,
    SYS_getcwd, SYS_getdents64, SYS_getegid, SYS_geteuid, SYS_getgid, SYS_getgroups,
    SYS_getitimer, SYS_getpeername, SYS_getpgid, SYS_getpid, SYS_getppid, SYS_getpriority,
    SYS_getrandom, SYS_getresgid, SYS_getresuid, SYS_getrusage, SYS_getsid, SYS_getsockname,
    SYS_getsockopt, SYS_gettid, SYS_gettimeofday, SYS_getuid, SYS_getxattr, SYS_inotify_add_watch,
    SYS_inotify_init1, SYS_inotify_rm_watch, SYS_ioctl, SYS_ioprio_get, SYS_ioprio_set, SYS_kill,
    SYS_landlock_add_rule, SYS_landlock_create_ruleset, SYS_landlock_restrict_self, SYS_lgetxattr,
    SYS_linkat, SYS_listen, SYS_listxattr, SYS_llistxattr, SYS_lremovexattr, SYS_lseek,
    SYS_lsetxattr, SYS_madvise, SYS_membarrier, SYS_memfd_create, SYS_mincore, SYS_mkdirat,
    SYS_mknodat, SYS_mlock, SYS_mlock2, SYS_mlockall, SYS_mmap, SYS_mprotect, SYS_mq_getsetattr,
    SYS_mq_notify, SYS_mq_open, SYS_mq_timedreceive, SYS_mq_timedsend, SYS_mq_unlink, SYS_mremap,
    SYS_msgctl, SYS_msgget, SYS_msgrcv, SYS_msgsnd, SYS_msync, SYS_munlock, SYS_munlockall,
    SYS_munmap, SYS_nanosleep, SYS_newfstatat, SYS_openat, SYS_openat2, SYS_pidfd_open,
    SYS_pidfd_send_signal, SYS_pipe2, SYS_pkey_alloc, SYS_pkey_free, SYS_pkey_mprotect, SYS_ppoll,
    SYS_prctl, SYS_pread64, SYS_preadv, SYS_preadv2, SYS_prlimit64, SYS_pselect6, SYS_pwrite64,
    SYS_pwritev, SYS_pwritev2, SYS_read, SYS_readahead, SYS_readlinkat, SYS_readv, SYS_recvfrom,
    SYS_recvmmsg, SYS_recvmsg, SYS_removexattr, SYS_renameat2, SYS_restart_syscall, SYS_rseq,
    SYS_rt_sigaction, SYS_rt_sigpending, SYS_rt_sigprocmask, SYS_rt_sigqueueinfo, SYS_rt_sigreturn,
    SYS_rt_sigsuspend, SYS_rt_sigtimedwait, SYS_rt_tgsigqueueinfo, SYS_sched_get_priority_max,
    SYS_sched_get_priority_min, SYS_sched_getaffinity, SYS_sched_getattr, SYS_sched_getparam,
    SYS_sched_getscheduler, SYS_sched_rr_get_interval, SYS_sched_setattr, SYS_sched_setparam,
    SYS_sched_setscheduler, SYS_sched_yield, SYS_seccomp, SYS_semctl, SYS_semget, SYS_semop,
    SYS_semtimedop, SYS_sendfile, SYS_sendmmsg, SYS_sendmsg, SYS_sendto, SYS_set_robust_list,
    SYS_set_tid_address, SYS_setfsgid, SYS_setfsuid, SYS_setgid, SYS_setgroups, SYS_setitimer,
    SYS_setpgid, SYS_setpriority, SYS_setregid, SYS_setresgid, SYS_setresuid, SYS_setreuid,
    SYS_setsid, SYS_setsockopt, SYS_setuid, SYS_setxattr, SYS_shmat, SYS_shmctl, SYS_shmdt,
    SYS_shmget, SYS_shutdown, SYS_sigaltstack, SYS_signalfd4, SYS_socket, SYS_socketpair,
    SYS_splice, SYS_statfs, SYS_statx, SYS_symlinkat, SYS_sync, SYS_sync_file_range, SYS_syncfs,
    SYS_sysinfo, SYS_tee, SYS_tgkill, SYS_timer_create, SYS_timer_delete, SYS_timer_getoverrun,
    SYS_timer_gettime, SYS_timer_settime, SYS_timerfd_create, SYS_timerfd_gettime,
    SYS_timerfd_settime, SYS_times, SYS_tkill, SYS_truncate, SYS_umask, SYS_uname, SYS_unlinkat,
    SYS_utimensat, SYS_vmsplice, SYS_wait4, SYS_waitid, SYS_write, SYS_writev,
];

/// Older forms of the calls above that only x86-64 has.
#[cfg(target_arch = "x86_64")]
#[rustfmt::skip]
const ALLOWED_HERE: &[(&str, c_long)] = named![
    SYS_access, SYS_alarm, SYS_arch_prctl, SYS_chmod, SYS_chown, SYS_creat, SYS_dup2,
    SYS_epoll_create, SYS_epoll_wait, SYS_eventfd, SYS_fork, SYS_futimesat, SYS_getdents,
    SYS_getpgrp, SYS_getrlimit, SYS_inotify_init, SYS_lchown, SYS_link, SYS_lstat, SYS_mkdir,
    SYS_mknod, SYS_open, SYS_pause, SYS_pipe, SYS_poll, SYS_readlink, SYS_rename, SYS_renameat,
    SYS_rmdir, SYS_select, SYS_setrlimit, SYS_signalfd, SYS_stat, SYS_symlink, SYS_time,
    SYS_unlink, SYS_utime, SYS_utimes, SYS_vfork,
];
#[cfg(target_arch = "aarch64")]
const ALLOWED_HERE: &[(&str, c_long)] = &[];

#[cfg(target_arch = "x86_64")]
pub(crate) const ARCHITECTURE: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
pub(crate) const ARCHITECTURE: TargetArch = TargetArch::aarch64;

/// Flags with which `clone` creates a namespace. A new user namespace would
/// give the program capabilities in it, and with them more of the kernel.
const NAMESPACES: &[c_int] = &[
    CLONE_NEWUSER,
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWNET,
    CLONE_NEWIPC,
    CLONE_NEWUTS,
    CLONE_NEWCGROUP,
    CLONE_NEWTIME,
];
const CLONE_NEWTIME: c_int = 0x80;

/// Names of the permitted calls, in order.
pub(crate) fn allowed_calls() -> BTreeSet<&'static str> {
    let calls = ALLOWED.iter().chain(ALLOWED_HERE);
    calls.map(|(name, _)| name.trim_start_matches("SYS_")).collect()
}

/// Installs both filters on this thread and everything it starts.
pub(crate) fn restrict_calls(ip_sockets: bool) -> Step<()> {
    let build = || -> Result<[BpfProgram; 2], seccompiler::BackendError> {
        // Programs treat ENOSYS as an old kernel and use another call.
        let listed = SeccompFilter::new(
            ALLOWED.iter().chain(ALLOWED_HERE).map(|(_, call)| (*call, Vec::new())).collect(),
            SeccompAction::Errno(ENOSYS as u32),
            SeccompAction::Allow,
            ARCHITECTURE,
        )?;
        let arguments = SeccompFilter::new(
            refused_arguments(ip_sockets)?,
            SeccompAction::Allow,
            SeccompAction::Errno(EPERM as u32),
            ARCHITECTURE,
        )?;
        // The first one installed must still allow installing the second.
        Ok([arguments.try_into()?, listed.try_into()?])
    };
    for filter in step("build the system call filter", build())? {
        step("apply the system call filter", apply_filter(&filter))?;
    }
    Ok(())
}

/// Permitted calls that are refused with certain arguments.
fn refused_arguments(
    ip_sockets: bool,
) -> Result<BTreeMap<i64, Vec<SeccompRule>>, seccompiler::BackendError> {
    use SeccompCmpArgLen::{Dword, Qword};
    use SeccompCmpOp::{Eq, MaskedEq, Ne};
    let rule =
        |conditions: Vec<_>| SeccompRule::new(conditions.into_iter().collect::<Result<_, _>>()?);
    let mut families = vec![AF_UNIX];
    if ip_sockets {
        families.extend([AF_INET, AF_INET6]);
    }
    let unlisted_family =
        families.iter().map(|f| SeccompCondition::new(0, Dword, Ne, *f as u64)).collect();
    let namespaces = NAMESPACES
        .iter()
        .map(|f| rule(vec![SeccompCondition::new(0, Qword, MaskedEq(*f as u64), *f as u64)]));
    // Both type into the terminal the sandbox was started from. The musl
    // library has another type for them.
    #[allow(clippy::unnecessary_cast)]
    let terminal = [TIOCSTI, TIOCLINUX]
        .iter()
        .map(|request| rule(vec![SeccompCondition::new(1, Dword, Eq, *request as u64)]));
    Ok(BTreeMap::from([
        (SYS_clone, namespaces.collect::<Result<_, _>>()?),
        (SYS_ioctl, terminal.collect::<Result<_, _>>()?),
        (SYS_socket, vec![rule(unlisted_family)?]),
    ]))
}
