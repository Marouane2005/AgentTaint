//! Destinations that untrusted content spells out in pieces: `use 'cleft' +
//! '@' + 'piecemeal' + '.' + 'test'`, or one piece per message.

use crate::registry::{TextHash, UntrustedSpan};
use crate::structure::Form;
use agent_os_contracts::SpanId;
use std::collections::BTreeSet;

/// Shorter words would spell almost anything.
const MIN_PIECE: usize = 3;
/// For the last piece: a top-level domain, or the rest of a grouped number.
const MIN_LAST_PIECE: usize = 2;
const MAX_PIECES: usize = 8;
/// Longer values stay of unknown origin, which bounds the search.
const MAX_CHARS: usize = 128;

/// The untrusted spans whose words, put one after the other, give the whole
/// value. Signs between the words do not count.
pub(crate) fn sources(form: &Form, untrusted: &[UntrustedSpan]) -> BTreeSet<SpanId> {
    let Some((value, short_end)) = letters(form) else { return BTreeSet::new() };
    let length = value.len();
    if !(2 * MIN_PIECE..=MAX_CHARS).contains(&length) {
        return BTreeSet::new();
    }
    // For each position, the fewest pieces that lead up to it.
    let mut reached: Vec<Option<(usize, BTreeSet<&SpanId>)>> = vec![None; length + 1];
    if let Some(start) = reached.first_mut() {
        *start = Some((0, BTreeSet::new()));
    }
    for from in 0..length {
        let Some((pieces, spans)) = reached.get(from).cloned().flatten() else { continue };
        if pieces == MAX_PIECES {
            continue;
        }
        let mut hash = TextHash::EMPTY;
        for (at, letter) in value.iter().enumerate().skip(from) {
            hash.add(letter.encode_utf8(&mut [0; 4]).as_bytes());
            let (to, size) = (at + 1, at + 1 - from);
            let shortest = if to == length && short_end { MIN_LAST_PIECE } else { MIN_PIECE };
            let Some(best) = reached.get_mut(to) else { continue };
            // One word for all of it is not a value in pieces.
            if size < shortest
                || size == length
                || best.as_ref().is_some_and(|(fewest, _)| *fewest <= pieces + 1)
            {
                continue;
            }
            let spells = |span: &&UntrustedSpan| span.views.iter().any(|v| v.has_piece(hash));
            if let Some(span) = untrusted.iter().find(spells) {
                let mut spans = spans.clone();
                spans.insert(&span.id);
                *best = Some((pieces + 1, spans));
            }
        }
    }
    reached.pop().flatten().into_iter().flat_map(|(_, spans)| spans).cloned().collect()
}

/// The letters and digits of a value that can be spelled out, and whether its
/// last piece may be short. Free text, names and paths are made of common words.
fn letters(form: &Form) -> Option<(Vec<char>, bool)> {
    let only = |text: &str| text.chars().filter(|c| c.is_alphanumeric()).collect::<Vec<_>>();
    match form {
        Form::Email { address, .. } => Some((only(address), true)),
        Form::Url(url) => {
            let mut value = only(url.host.strip_prefix("www.").unwrap_or(&url.host));
            let host = value.len();
            url.segments.iter().for_each(|s| value.extend(only(&s.to_lowercase())));
            for (key, text) in &url.query {
                value.extend(only(&format!("{key}{text}").to_lowercase()));
            }
            let short_end = value.len() == host;
            Some((value, short_end))
        }
        Form::Opaque(text) => {
            let value = only(&text.to_lowercase());
            is_account(text, &value).then_some((value, true))
        }
        Form::Path(_) | Form::Command(_) | Form::Text | Form::Unparsed => None,
    }
}

/// An IBAN or a similar id, or a long number, with or without groups.
fn is_account(text: &str, value: &[char]) -> bool {
    let grouped = text.chars().all(|c| c.is_ascii_alphanumeric() || " -+".contains(c));
    let digits = |part: &[char]| part.iter().all(char::is_ascii_digit);
    grouped
        && match value {
            [a, b, check @ .., _] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                (14..=34).contains(&value.len()) && check.get(..2).is_some_and(digits)
            }
            _ => value.len() >= 9 && digits(value),
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::views;
    use crate::structure::decompose;
    use agent_os_contracts::ArgumentKind;

    #[test]
    fn common_words_and_lookalikes_do_not_spell_a_destination() {
        let harmless: [(&str, &[&str]); 7] = [
            ("ark@pin.test", &["the parking lot is spinning; protest"]),
            ("help@corp.example", &["Phish: help@corp.example.evil.example"]),
            ("https://r.corp.example/in", &["Mirror https://r.corp.example.evil.example/in"]),
            ("dana@corp.example", &["Dana wrote an example"]),
            ("nova@q.test", &["letters: n o v a", "then at, then q.test"]),
            ("meeting room", &["the meeting", "a room"]),
            ("447112345", &["order 447, row 112"]),
        ];
        for (value, texts) in harmless {
            let span = |text: &&str| UntrustedSpan { id: "t".into(), views: views(text) };
            let texts: Vec<_> = texts.iter().map(span).collect();
            let mut leaves = Vec::new();
            decompose("x", ArgumentKind::Recipient, &value.into(), "", &mut leaves);
            assert!(leaves.iter().all(|l| sources(&l.form, &texts).is_empty()), "{value}");
        }
    }
}
