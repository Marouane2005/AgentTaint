use agent_os_contracts::ContractVersion;
use serde_json::{Value, json};
use std::fs::Permissions;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

const MAX_REQUEST: u64 = 4 << 20;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Creates the socket, readable and writable for this user only.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(ErrorKind::AddrInUse, "another gateway uses it"));
    }
    // A socket that nobody answers was left behind. Anything else is not ours.
    if path.symlink_metadata().is_ok_and(|found| !found.file_type().is_socket()) {
        return Err(io::Error::new(ErrorKind::AlreadyExists, "it exists and is no socket"));
    }
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // Made in a private folder first, so that at no time others can connect.
    let private = tempfile::Builder::new()
        .prefix(".agenttaint")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(folder)?;
    let made = private.path().join("s");
    let listener = UnixListener::bind(&made)?;
    std::fs::set_permissions(&made, Permissions::from_mode(0o600))?;
    std::fs::rename(&made, path)?;
    Ok(listener)
}

/// Sends one request to the gateway behind `socket`. An answer in another major
/// version is an error: nobody here knows what it means.
pub fn ask(socket: &Path, request: &Value) -> io::Result<Value> {
    let mut stream = UnixStream::connect(socket)?;
    // A refusal can come before the request was read, which resets the
    // connection once the answer is through.
    let sent = writeln!(stream, "{request}");
    let mut answer = Vec::new();
    let received = stream.read_to_end(&mut answer);
    let mut answer = serde_json::from_slice(&answer).or_else(|error| {
        sent?;
        received?;
        Err(io::Error::from(error))
    })?;
    take_version(&mut answer).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    Ok(answer)
}

/// Takes out the contract version that a message was written for. None if it does
/// not say, which means some version 1. Another major version is an error.
fn take_version(message: &mut Value) -> serde_json::Result<Option<ContractVersion>> {
    let version = message.as_object_mut().and_then(|m| m.remove("contract_version"));
    version.map(serde_json::from_value).transpose()
}

/// Answers requests, one JSON object per connection, each on a thread of its
/// own. An error becomes `{"error": …}`.
///
/// A request for another major version is refused before `handle` sees it. Every
/// answer says which version this side speaks.
pub fn serve(
    listener: &UnixListener,
    max_connections: usize,
    handle: impl Fn(Option<ContractVersion>, Value) -> Result<Value, String> + Send + Sync + 'static,
) -> io::Result<()> {
    let handle = Arc::new(handle);
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = stream?;
        if open.fetch_add(1, Ordering::SeqCst) >= max_connections {
            open.fetch_sub(1, Ordering::SeqCst);
            answer(&stream, json!({"error": "too many requests at once"}));
            continue;
        }
        let (handle, open) = (Arc::clone(&handle), Arc::clone(&open));
        thread::spawn(move || {
            let reply = read_request(&stream).and_then(|mut request| {
                let version = take_version(&mut request);
                handle(version.map_err(|e| format!("malformed request: {e}"))?, request)
            });
            answer(&stream, reply.unwrap_or_else(|error| json!({ "error": error })));
            open.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn read_request(stream: &UnixStream) -> Result<Value, String> {
    let mut line = String::new();
    stream.set_read_timeout(Some(REQUEST_TIMEOUT)).map_err(|e| e.to_string())?;
    BufReader::new(stream.take(MAX_REQUEST)).read_line(&mut line).map_err(|e| e.to_string())?;
    match line.ends_with('\n') {
        true => serde_json::from_str(&line).map_err(|e| format!("malformed request: {e}")),
        false => Err("the request is incomplete or too large".to_owned()),
    }
}

/// A client that went away does not need its answer.
fn answer(mut stream: &UnixStream, mut reply: Value) {
    if let Some(reply) = reply.as_object_mut() {
        reply.insert("contract_version".to_owned(), json!(ContractVersion::CURRENT));
    }
    let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
    let _ = stream.write_all(reply.to_string().as_bytes());
}
