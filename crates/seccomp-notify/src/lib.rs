//! Seccomp user notification: a thread hands over some of its system calls, and
//! whoever holds the [`Listener`] answers them.
//!
//! The only crate of the workspace with `unsafe` code, because no library offers
//! these calls without it. It has no opinion on what is answered.
//!
//! [`Listener::proceed`] is no permission: the kernel reads the arguments of the
//! call again, and another thread can have changed them by then. Use it only
//! where the kernel itself refuses everything that must not happen. What was
//! checked is safe to hand out with [`Listener::give`].
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// A system call that waits for an answer.
#[derive(Clone, Copy, Debug)]
pub struct Call {
    id: u64,
    /// The thread, as a number in the pid namespace of who asks.
    pub thread: u32,
    pub number: libc::c_long,
    /// Pointers are addresses in the memory of that thread.
    pub arguments: [u64; 6],
}

/// Answers the calls. Once it is dropped, all of them fail with `ENOSYS`.
#[derive(Debug)]
pub struct Listener(OwnedFd);

/// Hands over the system calls in `calls` of this thread and of everything it
/// starts from now on. All other calls, and those of another architecture, are
/// left to the filters that are there already.
///
/// The thread must have given up new privileges. There can be one listener only,
/// so nothing that is started can answer in its place.
pub fn hand_over(calls: &[libc::c_long]) -> io::Result<Listener> {
    check_sizes()?;
    let statement = |code: u32, jf, k| libc::sock_filter { code: code as u16, jt: 0, jf, k };
    let answer = |action| statement(libc::BPF_RET | libc::BPF_K, 0, action);
    // The number of the call is the first field of `seccomp_data`.
    let mut filter = vec![statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0)];
    for call in calls {
        let number = u32::try_from(*call).map_err(io::Error::other)?;
        filter.push(statement(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, number));
        filter.push(answer(libc::SECCOMP_RET_USER_NOTIF));
    }
    filter.push(answer(libc::SECCOMP_RET_ALLOW));
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(io::Error::other)?,
        filter: filter.as_mut_ptr(),
    };
    // Otherwise a signal would make a thread ask again for what was answered.
    let flags =
        libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
    // SAFETY: `program` points to `len` instructions, which outlive the call. The
    // kernel copies them.
    let listener = unsafe {
        libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &raw const program)
    };
    let listener = i32::try_from(checked(listener)?).map_err(io::Error::other)?;
    // SAFETY: the kernel has just made this descriptor, and nobody else has it.
    let listener = unsafe { OwnedFd::from_raw_fd(listener) };
    Ok(Listener(listener))
}

/// The kernel writes as much as its own structures have, which may grow.
fn check_sizes() -> io::Result<()> {
    let mut sizes =
        libc::seccomp_notif_sizes { seccomp_notif: 0, seccomp_notif_resp: 0, seccomp_data: 0 };
    // SAFETY: `sizes` is what this operation writes to.
    let done = unsafe {
        libc::syscall(libc::SYS_seccomp, libc::SECCOMP_GET_NOTIF_SIZES, 0, &raw mut sizes)
    };
    checked(done)?;
    let fits = usize::from(sizes.seccomp_notif) == size_of::<libc::seccomp_notif>()
        && usize::from(sizes.seccomp_notif_resp) == size_of::<libc::seccomp_notif_resp>();
    fits.then_some(()).ok_or_else(|| io::Error::other("this kernel has other notifications"))
}

fn checked(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

impl Listener {
    /// Waits for the next call. `None` if there is none after all, because its
    /// thread was killed or this one was interrupted.
    pub fn receive(&self) -> io::Result<Option<Call>> {
        let mut call = libc::seccomp_notif {
            id: 0,
            pid: 0,
            flags: 0,
            data: libc::seccomp_data { nr: 0, arch: 0, instruction_pointer: 0, args: [0; 6] },
        };
        // SAFETY: `call` is zeroed, as the kernel demands, and has the size it
        // writes, which `hand_over` has checked.
        let done = unsafe {
            libc::ioctl(self.0.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_RECV, &raw mut call)
        };
        match checked(done.into()) {
            Ok(_) => Ok(Some(Call {
                id: call.id,
                thread: call.pid,
                number: call.data.nr.into(),
                arguments: call.data.args,
            })),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether the thread still waits. If so, its number was not given to
    /// another one, and what was opened under `/proc` by that number is its own.
    pub fn is_waiting(&self, call: &Call) -> bool {
        // SAFETY: the kernel reads one `u64`.
        let done = unsafe {
            libc::ioctl(self.0.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &raw const call.id)
        };
        done == 0
    }

    /// Lets the kernel carry out the call as if nobody had been asked.
    pub fn proceed(&self, call: &Call) -> io::Result<()> {
        self.send(call, 0, libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32)
    }

    /// The call is over: it returns 0, or fails with this error number.
    pub fn finish(&self, call: &Call, result: Result<(), i32>) -> io::Result<()> {
        // Zero would be success, and a positive number is none.
        self.send(call, result.map_or_else(|error| -error.abs().max(1), |()| 0), 0)
    }

    fn send(&self, call: &Call, error: i32, flags: u32) -> io::Result<()> {
        let mut answer = libc::seccomp_notif_resp { id: call.id, val: 0, error, flags };
        // SAFETY: `answer` is a whole structure that outlives the call.
        let done = unsafe {
            libc::ioctl(self.0.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_SEND, &raw mut answer)
        };
        delivered(done)
    }

    /// The call returns a new descriptor for the same open file as `file`.
    pub fn give(&self, call: &Call, file: BorrowedFd<'_>, close_on_exec: bool) -> io::Result<()> {
        let gift = libc::seccomp_notif_addfd {
            id: call.id,
            // Adds it and answers in one step, so it cannot be added in vain.
            flags: libc::SECCOMP_ADDFD_FLAG_SEND as u32,
            srcfd: u32::try_from(file.as_raw_fd()).map_err(io::Error::other)?,
            newfd: 0,
            newfd_flags: if close_on_exec { libc::O_CLOEXEC as u32 } else { 0 },
        };
        // SAFETY: `gift` is a whole structure that outlives the call.
        let done = unsafe {
            libc::ioctl(self.0.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_ADDFD, &raw const gift)
        };
        match delivered(done) {
            // The thread has too many files open, and still waits.
            Err(e) if e.raw_os_error() == Some(libc::EMFILE) => {
                self.finish(call, Err(libc::EMFILE))
            }
            done => done,
        }
    }
}

/// A thread that was killed meanwhile needs no answer.
fn delivered(done: libc::c_int) -> io::Result<()> {
    match checked(done.into()) {
        Err(e) if e.raw_os_error() != Some(libc::ENOENT) => Err(e),
        _ => Ok(()),
    }
}
