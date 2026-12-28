//! The one way out of a `ProxyOnly` sandbox.
//!
//! The sandbox has its own network namespace, in which nothing but its own
//! loopback exists. Inside, a listener takes the proxy's place on
//! `127.0.0.1`; it hands each connection to a Unix socket, and outside, a
//! relay connects that to the real proxy. No other address is reachable from
//! either end.

use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tempfile::TempDir;

const MAX_CONNECTIONS: usize = 32;
/// Threads the relay inside the sandbox may use, on top of the program's own.
pub(crate) const INNER_THREADS: u32 = 1 + 2 * MAX_CONNECTIONS as u32;

/// Where the socket appears inside the sandbox.
pub(crate) const INNER_SOCKET: &str = "/run/agenttaint-proxy.sock";

/// The part outside the sandbox. Stops when dropped.
pub(crate) struct HostRelay {
    directory: TempDir,
    stopped: Arc<AtomicBool>,
}

impl HostRelay {
    pub fn start(proxy: SocketAddr) -> io::Result<Self> {
        let directory = tempfile::Builder::new().prefix("agenttaint-").tempdir()?;
        let relay = Self { directory, stopped: Arc::default() };
        let listener = UnixListener::bind(relay.socket())?;
        let stopped = Arc::clone(&relay.stopped);
        std::thread::spawn(move || {
            let open = Arc::<AtomicUsize>::default();
            for connection in listener.incoming() {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(inside) = connection else { continue };
                serve(&open, move || {
                    if let Ok(outside) = TcpStream::connect(proxy) {
                        join(inside, outside);
                    }
                });
            }
        });
        Ok(relay)
    }

    pub fn socket(&self) -> PathBuf {
        self.directory.path().join("proxy.sock")
    }
}

impl Drop for HostRelay {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wakes the listener so that it sees the flag.
        let _ = UnixStream::connect(self.socket());
    }
}

/// Takes the proxy's place inside the sandbox.
pub(crate) fn listen_inside(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}

pub(crate) fn relay_inside(listener: TcpListener) -> io::Result<()> {
    std::thread::Builder::new().spawn(move || {
        let open = Arc::<AtomicUsize>::default();
        for connection in listener.incoming() {
            let Ok(inside) = connection else { continue };
            serve(&open, move || {
                if let Ok(outside) = UnixStream::connect(Path::new(INNER_SOCKET)) {
                    join(outside, inside);
                }
            });
        }
    })?;
    Ok(())
}

/// Runs one connection on its own thread. Connections over the limit, or that
/// no thread can be had for, are closed.
fn serve(open: &Arc<AtomicUsize>, connection: impl FnOnce() + Send + 'static) {
    if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        open.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let counter = Arc::clone(open);
    let started = std::thread::Builder::new().spawn(move || {
        connection();
        counter.fetch_sub(1, Ordering::SeqCst);
    });
    if started.is_err() {
        open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Copies in both directions until both are closed.
fn join(unix: UnixStream, tcp: TcpStream) {
    let (Ok(mut from_unix), Ok(mut to_tcp)) = (unix.try_clone(), tcp.try_clone()) else { return };
    let forward = std::thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut from_unix, &mut to_tcp);
        let _ = to_tcp.shutdown(Shutdown::Write);
    });
    if let Ok(forward) = forward {
        let _ = io::copy(&mut &tcp, &mut &unix);
        let _ = unix.shutdown(Shutdown::Write);
        let _ = forward.join();
    }
}
