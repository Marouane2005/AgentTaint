use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{self, Read};

pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Digest of a whole file, or `None` if it has more than `limit` bytes.
pub fn sha256_of_file(file: impl Read, limit: u64) -> io::Result<Option<String>> {
    let mut hasher = Sha256::new();
    let read = io::copy(&mut file.take(limit.saturating_add(1)), &mut hasher)?;
    Ok((read <= limit).then(|| hex::encode(hasher.finalize())))
}

/// JSON text with object keys sorted at every level. `serde_json` maps keep
/// insertion order when any dependency enables `preserve_order`, so digests
/// must not rely on their iteration order.
pub fn canonical_json(value: &Value) -> String {
    fn write(value: &Value, out: &mut String) {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by_key(|(key, _)| *key);
                out.push('{');
                for (index, (key, item)) in entries.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::from(key.as_str()).to_string());
                    out.push(':');
                    write(item, out);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write(item, out);
                }
                out.push(']');
            }
            scalar => out.push_str(&scalar.to_string()),
        }
    }
    let mut out = String::new();
    write(value, &mut out);
    out
}
