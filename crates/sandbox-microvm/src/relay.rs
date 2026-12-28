//! Joins connections, and carries those of a `ProxyOnly` program across the
//! border of the machine: from a listener that takes the proxy's place inside,
//! over vsock, to the real proxy outside.

use nix::sys::socket::{Shutdown, shutdown};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const MAX_CONNECTIONS: usize = 32;

/// Copies until `from` ends, and says so to the other side.
pub(crate) fn pass_on(mut from: File, mut to: File) {
    let _ = io::copy(&mut from, &mut to);
    // Not a socket, or closed already: then nobody waits for it.
    let _ = shutdown(to.as_raw_fd(), Shutdown::Write);
}

/// Longest piece of a framed stream.
const MAX_FRAME: usize = u16::MAX as usize;

/// Passes on a stream in pieces with their length in front. An empty one is the
/// end. A vsock connection cannot say so on its own: not every monitor passes
/// on that one direction was closed.
fn frame(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buffer = vec![0; MAX_FRAME];
    loop {
        // A connection that broke has ended, too.
        let count = from.read(&mut buffer).unwrap_or(0);
        let piece = buffer.get(..count).unwrap_or_default();
        to.write_all(&u16::try_from(count).unwrap_or_default().to_le_bytes())?;
        to.write_all(piece)?;
        if count == 0 {
            return Ok(());
        }
    }
}

/// The reverse of [`frame`]. Fails if the stream breaks off.
fn unframe(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buffer = vec![0; MAX_FRAME];
    loop {
        let mut length = [0; 2];
        from.read_exact(&mut length)?;
        let length = usize::from(u16::from_le_bytes(length));
        let Some(piece) = buffer.get_mut(..length).filter(|piece| !piece.is_empty()) else {
            return Ok(());
        };
        from.read_exact(piece)?;
        to.write_all(piece)?;
    }
}

/// Joins a connection inside or outside with its other half on vsock.
pub(crate) fn join(plain: File, framed: File) {
    let (Ok(from), Ok(to)) = (plain.try_clone(), framed.try_clone()) else { return };
    let there = thread::Builder::new().spawn(move || frame(from, to));
    if let Ok(there) = there {
        let how = match unframe(BufReader::new(&framed), &plain) {
            Ok(()) => Shutdown::Write,
            // Nobody is there any more to hear the rest.
            Err(_) => Shutdown::Both,
        };
        let _ = shutdown(plain.as_raw_fd(), how);
        let _ = there.join();
    }
}

/// Joins each connection from `accept` with a new one from `connect`, until
/// `accept` has no more. `join` gets the two in this order.
pub(crate) fn relay(
    accept: impl Fn() -> Option<File> + Send + 'static,
    connect: impl Fn() -> io::Result<File> + Send + Sync + 'static,
    join: fn(File, File),
) -> io::Result<()> {
    let connect = Arc::new(connect);
    thread::Builder::new().spawn(move || {
        let open = Arc::<AtomicUsize>::default();
        while let Some(inside) = accept() {
            if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                open.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let (counter, connect) = (Arc::clone(&open), Arc::clone(&connect));
            let started = thread::Builder::new().spawn(move || {
                if let Ok(outside) = connect() {
                    join(inside, outside);
                }
                counter.fetch_sub(1, Ordering::SeqCst);
            });
            if started.is_err() {
                open.fetch_sub(1, Ordering::SeqCst);
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    fn pair() -> (UnixStream, File) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (ours, OwnedFd::from(theirs).into())
    }

    #[test]
    fn each_direction_ends_on_its_own_and_a_broken_one_ends_both() {
        let (mut client, inner) = pair();
        let (mut server, outer) = pair();
        let (left, right) = UnixStream::pair().unwrap();
        thread::spawn(move || join(inner, OwnedFd::from(left).into()));
        thread::spawn(move || join(outer, OwnedFd::from(right).into()));
        let request = "0123456789".repeat(MAX_FRAME / 5);
        let sent = request.clone();
        let sender = client.try_clone().unwrap();
        thread::spawn(move || {
            (&sender).write_all(sent.as_bytes()).unwrap();
            sender.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let (mut asked, mut answer) = (String::new(), String::new());
        server.read_to_string(&mut asked).unwrap();
        assert!(asked == request, "{} bytes arrived", asked.len());
        server.write_all(b"after the end of the request").unwrap();
        drop(server);
        client.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "after the end of the request");

        // Hangs up in the middle of a piece.
        let (mut client, inner) = pair();
        let (mut left, right) = UnixStream::pair().unwrap();
        thread::spawn(move || join(inner, OwnedFd::from(right).into()));
        left.write_all(&[9, 0, b'x']).unwrap();
        drop(left);
        assert_eq!(client.read(&mut [0; 9]).unwrap(), 0);
    }
}
