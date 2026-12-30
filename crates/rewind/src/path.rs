//! Paths such as `$.output.refund["amount"][0]`, without wildcards, filters or
//! descent.

use serde_json::Value;

use crate::Refused;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    Key(String),
    Index(usize),
}

pub(crate) fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object()?.get(key)
}

/// The segments of a path. The first one is `input` or `output`.
pub fn parse(path: &str) -> Result<Vec<Segment>, Refused> {
    let refused = || Refused(format!("{path:?} is not a path from $.input or $.output"));
    let mut rest = path.strip_prefix('$').ok_or_else(refused)?;
    let mut segments = Vec::new();
    while !rest.is_empty() {
        let (segment, tail) = segment(rest).ok_or_else(refused)?;
        segments.push(segment);
        rest = tail;
    }
    match segments.first() {
        Some(Segment::Key(root))
            if path.starts_with("$.") && (root == "input" || root == "output") =>
        {
            Ok(segments)
        }
        _ => Err(refused()),
    }
}

fn segment(text: &str) -> Option<(Segment, &str)> {
    if let Some(text) = text.strip_prefix('.') {
        let end = text
            .find(|character: char| character != '_' && !character.is_ascii_alphanumeric())
            .unwrap_or(text.len());
        let (name, tail) = text.split_at(end);
        return name
            .starts_with(|first: char| first == '_' || first.is_ascii_alphabetic())
            .then(|| (Segment::Key(name.into()), tail));
    }
    let text = text.strip_prefix('[')?;
    let Some(quoted) = text.strip_prefix('"') else {
        let (digits, tail) = text.split_once(']')?;
        let number = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
        // An index that does not fit is past the end of every list.
        return number.then(|| (Segment::Index(digits.parse().unwrap_or(usize::MAX)), tail));
    };
    let mut key = String::new();
    let mut characters = quoted.chars();
    loop {
        match characters.next()? {
            '"' => return Some((Segment::Key(key), characters.as_str().strip_prefix(']')?)),
            '\\' => key.push(characters.next().filter(|escaped| matches!(escaped, '\\' | '"'))?),
            '\n' => return None,
            character => key.push(character),
        }
    }
}

/// What a path points at. A stored `null` is found.
pub fn read<'a>(document: &'a Value, path: &str) -> Result<Option<&'a Value>, Refused> {
    Ok(parse(path)?.iter().try_fold(document, |current, segment| match segment {
        Segment::Key(key) => member(current, key),
        Segment::Index(index) => current.as_array()?.get(*index),
    }))
}
