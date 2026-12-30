//! Bounded JSON files: a contract, and the source of a compensation.

use std::fmt;

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

use crate::Refused;

pub const MAX_BYTES: usize = 256 * 1024;
const MAX_DEPTH: usize = 16;

/// Parses a file of at most 256 KiB and 16 levels that repeats no key. A
/// repeated key would mean one thing to a reader and another to the parser.
pub fn parse(bytes: &[u8]) -> Result<Value, Refused> {
    if bytes.len() > MAX_BYTES {
        return Err(Refused("the file is larger than 256 KiB".into()));
    }
    let Unique(value) = serde_json::from_slice(bytes)
        .map_err(|error| Refused(format!("the file is not valid JSON: {error}")))?;
    if nesting(&value, 0) > MAX_DEPTH {
        return Err(Refused("the file is nested deeper than 16 levels".into()));
    }
    Ok(value)
}

/// Levels of lists and objects, with `scalar` for the level of a plain value.
pub(crate) fn nesting(value: &Value, scalar: usize) -> usize {
    let below = |deepest: Option<usize>| 1 + deepest.unwrap_or(0);
    match value {
        Value::Object(map) => below(map.values().map(|item| nesting(item, scalar)).max()),
        Value::Array(items) => below(items.iter().map(|item| nesting(item, scalar)).max()),
        _ => scalar,
    }
}

struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Json;

        impl<'de> Visitor<'de> for Json {
            type Value = Value;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON")
            }

            fn visit_unit<E: Error>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
                Ok(value.into())
            }

            fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
                Ok(value.into())
            }

            fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
                Ok(value.into())
            }

            fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
                Ok(value.into())
            }

            fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
                Ok(value.into())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
                let mut list = Vec::new();
                while let Some(Unique(item)) = items.next_element()? {
                    list.push(item);
                }
                Ok(list.into())
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
                let mut map = Map::new();
                while let Some((key, Unique(item))) = entries.next_entry::<String, _>()? {
                    if map.insert(key, item).is_some() {
                        return Err(A::Error::custom("a key is repeated"));
                    }
                }
                Ok(map.into())
            }
        }

        deserializer.deserialize_any(Json).map(Self)
    }
}
