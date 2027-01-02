//! One thread hands its calls over, this one answers them.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use agent_os_seccomp_notify::{Listener, hand_over};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::AsFd;
use std::sync::mpsc::channel;
use std::thread::JoinHandle;

/// A thread whose `openat` and `mkdirat` calls come to the listener.
fn handing_over<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> (Listener, JoinHandle<T>) {
    let (send, receive) = channel();
    let thread = std::thread::spawn(move || {
        std::fs::read_to_string("/proc/self/status").unwrap();
        rustix::thread::set_no_new_privs(true).unwrap();
        send.send(hand_over(&[libc::SYS_openat, libc::SYS_mkdirat]).unwrap()).unwrap();
        work()
    });
    (receive.recv().unwrap(), thread)
}

#[test]
fn a_call_can_go_on_fail_or_get_a_file() {
    let (listener, thread) = handing_over(|| {
        let hosts = std::fs::read("/etc/hosts");
        let refused = File::open("/etc/hosts").unwrap_err().raw_os_error();
        let mut given = String::new();
        File::open("/there/is/no/such/file").unwrap().read_to_string(&mut given).unwrap();
        (hosts.is_ok(), refused, given)
    });
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"given").unwrap();
    file.rewind().unwrap();

    let next = || listener.receive().unwrap().unwrap();
    let call = next();
    assert_eq!(call.number, libc::SYS_openat);
    assert!(listener.is_waiting(&call));
    listener.proceed(&call).unwrap();
    assert!(!listener.is_waiting(&call), "answered twice");
    listener.finish(&next(), Err(libc::EACCES)).unwrap();
    listener.give(&next(), file.as_fd(), true).unwrap();
    assert_eq!(thread.join().unwrap(), (true, Some(libc::EACCES), "given".to_owned()));
}

#[test]
fn invariant_02_without_a_listener_the_calls_fail() {
    let (listener, thread) = handing_over(|| File::open("/etc/hosts").unwrap_err());
    let call = listener.receive().unwrap().unwrap();
    drop(listener);
    assert_eq!(thread.join().unwrap().raw_os_error(), Some(libc::ENOSYS), "{call:?}");
}

#[test]
fn nobody_can_take_the_place_of_the_listener() {
    let (_listener, thread) = handing_over(|| hand_over(&[libc::SYS_openat]).unwrap_err());
    assert_eq!(thread.join().unwrap().raw_os_error(), Some(libc::EBUSY));
}
