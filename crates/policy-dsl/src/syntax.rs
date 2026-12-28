//! Source text to syntax tree, and back.
//!
//! ```text
//! policy    = { let | rule }
//! let       = "let" NAME "=" condition ";"
//! rule      = VERB (NAME | STRING) [ "accepts" "tainted" NAME { "," NAME } ]
//!             [ "when" condition ] ";"
//! condition = both { "or" both }
//! both      = test { "and" test }
//! test      = "not" test | "(" condition ")" | "reaches" NAME
//!           | ("every" | "some") "destination" "in" list
//!           | NAME [ "is" value | "in" list ]
//! list      = "[" value { "," value } "]"
//! value     = NAME | STRING
//! ```

use crate::Diagnostic;
use std::fmt::{self, Display, Formatter};
use std::ops::Range;

/// Deeper nesting is an error, so that no source can exhaust the stack.
const MAX_DEPTH: usize = 64;
const RESERVED: &[&str] = &[
    "accepts", "and", "every", "false", "in", "is", "let", "not", "or", "reaches", "some",
    "tainted", "true", "when",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Word {
    pub text: String,
    pub quoted: bool,
    pub at: Range<usize>,
}

/// What a rule does with the actions it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    /// Never happens, not even with an approval.
    Block,
    /// Does not go ahead, but can be held for a person.
    Guard,
    Allow,
    Confirm,
    /// Allows as well as confirms.
    Permit,
}

impl Verb {
    pub const ALL: [(&str, Self); 5] = [
        ("block", Self::Block),
        ("guard", Self::Guard),
        ("allow", Self::Allow),
        ("confirm", Self::Confirm),
        ("permit", Self::Permit),
    ];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// A fact, a named condition, `true` or `false`.
    Name(Word),
    /// `subject is value` or `subject in [values]`.
    Is {
        subject: Word,
        values: Vec<Word>,
    },
    /// `every destination in [values]` or `some destination in [values]`.
    Destinations {
        every: bool,
        values: Vec<Word>,
    },
    Reaches(Word),
    Not(Box<Self>),
    All(Vec<Self>),
    Any(Vec<Self>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub verb: Verb,
    pub name: Word,
    /// Sinks that tainted input may reach through this rule.
    pub accepts: Vec<Word>,
    pub when: Option<Expr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Let { name: Word, is: Expr },
    Rule(Rule),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(Word),
    Sign(char, Range<usize>),
}

pub(crate) fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn tokens(source: &str, found: &mut Vec<Diagnostic>) -> Vec<Token> {
    let mut out = Vec::new();
    let mut chars = source.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '/' if chars.next_if(|(_, c)| *c == '/').is_some() => {
                while chars.next_if(|(_, c)| *c != '\n').is_some() {}
            }
            '"' => {
                let mut text = String::new();
                let mut end = None;
                while let Some((at, c)) = chars.next_if(|(_, c)| !c.is_control()) {
                    match c {
                        '"' => {
                            end = Some(at + 1);
                            break;
                        }
                        '\\' => match chars.next_if(|(_, c)| matches!(c, '"' | '\\')) {
                            Some((_, c)) => text.push(c),
                            None => found.push(Diagnostic::error(
                                &(at..at + 1),
                                "only \\\" and \\\\ can follow a backslash",
                            )),
                        },
                        c => text.push(c),
                    }
                }
                if end.is_none() {
                    found.push(Diagnostic::error(&(start..start + 1), "this text has no end"));
                }
                let at = start..end.unwrap_or(start + 1);
                out.push(Token::Word(Word { text, quoted: true, at }));
            }
            c if is_word(c) && c != '-' => {
                let mut text = String::from(c);
                while let Some((_, c)) = chars.next_if(|(_, c)| is_word(*c)) {
                    text.push(c);
                }
                let at = start..start + text.len();
                out.push(Token::Word(Word { text, quoted: false, at }));
            }
            '(' | ')' | '[' | ']' | ',' | ';' | '=' => out.push(Token::Sign(c, start..start + 1)),
            c => found.push(Diagnostic::error(
                &(start..start + c.len_utf8()),
                format!("{c:?} has no meaning here"),
            )),
        }
    }
    out
}

struct Parser<'a> {
    tokens: std::iter::Peekable<std::slice::Iter<'a, Token>>,
    end: usize,
    depth: usize,
}

type Parsed<T> = Result<T, Diagnostic>;

/// Reads as much as it can. What does not parse is reported and left out.
pub fn parse(source: &str) -> (Vec<Item>, Vec<Diagnostic>) {
    let mut found = Vec::new();
    let tokens = tokens(source, &mut found);
    let mut parser = Parser { tokens: tokens.iter().peekable(), end: source.len(), depth: 0 };
    let mut items = Vec::new();
    while parser.tokens.peek().is_some() {
        match parser.item() {
            Ok(item) => items.push(item),
            Err(error) => {
                found.push(error);
                // Go on after the end of the broken one.
                parser.tokens.by_ref().find(|t| matches!(t, Token::Sign(';', _)));
            }
        }
    }
    found.sort_by_key(|d| d.at.start);
    (items, found)
}

impl Parser<'_> {
    /// An error at the next token, which stays where it is.
    fn expected<T>(&mut self, what: &str) -> Parsed<T> {
        let at = match self.tokens.peek() {
            Some(Token::Word(word)) => word.at.clone(),
            Some(Token::Sign(_, at)) => at.clone(),
            None => self.end..self.end,
        };
        Err(Diagnostic::error(&at, format!("expected {what}")))
    }

    fn sign(&mut self, sign: char) -> bool {
        self.tokens.next_if(|t| matches!(t, Token::Sign(c, _) if *c == sign)).is_some()
    }

    fn need(&mut self, sign: char) -> Parsed<()> {
        if self.sign(sign) { Ok(()) } else { self.expected(&format!("`{sign}`")) }
    }

    fn keyword(&mut self, text: &str) -> bool {
        self.tokens
            .next_if(|t| matches!(t, Token::Word(w) if !w.quoted && w.text == text))
            .is_some()
    }

    fn need_keyword(&mut self, text: &str) -> Parsed<()> {
        if self.keyword(text) { Ok(()) } else { self.expected(&format!("`{text}`")) }
    }

    fn word(&mut self, what: &str, accept: impl Fn(&Word) -> bool) -> Parsed<Word> {
        match self.tokens.next_if(|t| matches!(t, Token::Word(w) if accept(w))) {
            Some(Token::Word(word)) => Ok(word.clone()),
            _ => self.expected(what),
        }
    }

    fn name(&mut self, what: &str) -> Parsed<Word> {
        self.word(what, |w| !w.quoted && !RESERVED.contains(&w.text.as_str()))
    }

    fn item(&mut self) -> Parsed<Item> {
        let item = if self.keyword("let") {
            let name = self.name("a name for the condition")?;
            self.need('=')?;
            Item::Let { name, is: self.condition()? }
        } else {
            let verb = self.name("`let`, `block`, `guard`, `allow`, `confirm` or `permit`")?;
            let known = Verb::ALL.iter().find(|(name, _)| *name == verb.text);
            let Some((_, verb)) = known else {
                let message = "a rule starts with block, guard, allow, confirm or permit";
                return Err(Diagnostic::error(&verb.at, message));
            };
            let name = self.word("a name for the rule", |w| {
                !w.text.is_empty() && (w.quoted || !RESERVED.contains(&w.text.as_str()))
            })?;
            let mut accepts = Vec::new();
            if self.keyword("accepts") {
                self.need_keyword("tainted")?;
                accepts.push(self.name("a sink")?);
                while self.sign(',') {
                    accepts.push(self.name("a sink")?);
                }
            }
            let when = if self.keyword("when") { Some(self.condition()?) } else { None };
            Item::Rule(Rule { verb: *verb, name, accepts, when })
        };
        self.need(';')?;
        Ok(item)
    }

    fn condition(&mut self) -> Parsed<Expr> {
        self.chain("or", Expr::Any, |p| p.chain("and", Expr::All, Self::test))
    }

    fn chain(
        &mut self,
        word: &str,
        join: fn(Vec<Expr>) -> Expr,
        mut part: impl FnMut(&mut Self) -> Parsed<Expr>,
    ) -> Parsed<Expr> {
        let first = part(self)?;
        let mut rest = Vec::new();
        while self.keyword(word) {
            rest.push(part(self)?);
        }
        if rest.is_empty() {
            return Ok(first);
        }
        rest.insert(0, first);
        Ok(join(rest))
    }

    fn test(&mut self) -> Parsed<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.expected("a simpler condition: this is nested too deeply");
        }
        let test = self.test_inside();
        self.depth -= 1;
        test
    }

    fn test_inside(&mut self) -> Parsed<Expr> {
        if self.keyword("not") {
            return Ok(Expr::Not(Box::new(self.test()?)));
        }
        if self.sign('(') {
            let inner = self.condition()?;
            self.need(')')?;
            return Ok(inner);
        }
        if self.keyword("reaches") {
            return Ok(Expr::Reaches(self.name("a sink")?));
        }
        for (word, every) in [("every", true), ("some", false)] {
            if self.keyword(word) {
                self.need_keyword("destination")?;
                self.need_keyword("in")?;
                return Ok(Expr::Destinations { every, values: self.list()? });
            }
        }
        let is_name = |w: &Word| {
            let constant = matches!(w.text.as_str(), "true" | "false");
            !w.quoted && (constant || !RESERVED.contains(&w.text.as_str()))
        };
        let subject = self.word("a condition", is_name)?;
        if self.keyword("is") {
            return Ok(Expr::Is { subject, values: vec![self.value()?] });
        }
        if self.keyword("in") {
            return Ok(Expr::Is { subject, values: self.list()? });
        }
        Ok(Expr::Name(subject))
    }

    fn list(&mut self) -> Parsed<Vec<Word>> {
        self.need('[')?;
        let mut values = vec![self.value()?];
        while self.sign(',') {
            values.push(self.value()?);
        }
        self.need(']')?;
        Ok(values)
    }

    fn value(&mut self) -> Parsed<Word> {
        // `tainted` is a value as well as a keyword.
        self.word("a value", |w| {
            w.quoted || w.text == "tainted" || !RESERVED.contains(&w.text.as_str())
        })
    }
}

impl Word {
    /// A name if the text can be one, and quoted text otherwise.
    pub(crate) fn new(text: &str) -> Self {
        let plain = text.starts_with(|c| is_word(c) && c != '-')
            && text.chars().all(is_word)
            && !RESERVED.contains(&text);
        Self { text: text.to_owned(), quoted: !plain, at: 0..0 }
    }

    pub(crate) fn quoted(text: &str) -> Self {
        Self { text: text.to_owned(), quoted: true, at: 0..0 }
    }
}

impl Display for Word {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        if self.quoted {
            write!(f, "\"{}\"", self.text.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            f.write_str(&self.text)
        }
    }
}

fn join<T: Display>(f: &mut Formatter, items: &[T], between: &str) -> fmt::Result {
    for (index, item) in items.iter().enumerate() {
        write!(f, "{}{item}", if index == 0 { "" } else { between })?;
    }
    Ok(())
}

impl Display for Expr {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        /// In brackets if it has parts of its own.
        struct Part<'a>(&'a Expr);
        impl Display for Part<'_> {
            fn fmt(&self, f: &mut Formatter) -> fmt::Result {
                match self.0 {
                    Expr::All(_) | Expr::Any(_) => write!(f, "({})", self.0),
                    simple => write!(f, "{simple}"),
                }
            }
        }
        let parts = |inner: &[Self], f: &mut Formatter, between| {
            join(f, &inner.iter().map(Part).map(|p| p.to_string()).collect::<Vec<_>>(), between)
        };
        let list = |values: &[Word], f: &mut Formatter| {
            f.write_str("in [")?;
            join(f, values, ", ")?;
            f.write_str("]")
        };
        match self {
            Self::Name(name) => write!(f, "{name}"),
            Self::Is { subject, values } => match &values[..] {
                [value] => write!(f, "{subject} is {value}"),
                values => {
                    write!(f, "{subject} ")?;
                    list(values, f)
                }
            },
            Self::Destinations { every, values } => {
                f.write_str(if *every { "every destination " } else { "some destination " })?;
                list(values, f)
            }
            Self::Reaches(sink) => write!(f, "reaches {sink}"),
            Self::Not(inner) => write!(f, "not {}", Part(inner)),
            Self::All(inner) => parts(inner, f, " and "),
            Self::Any(inner) => parts(inner, f, " or "),
        }
    }
}

impl Display for Item {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            Self::Let { name, is } => writeln!(f, "let {name} = {is};"),
            Self::Rule(rule) => {
                let verb = Verb::ALL.iter().find(|(_, verb)| *verb == rule.verb);
                write!(f, "{} {}", verb.map_or("", |(name, _)| name), rule.name)?;
                if !rule.accepts.is_empty() {
                    f.write_str("\n  accepts tainted ")?;
                    join(f, &rule.accepts, ", ")?;
                }
                if let Some(when) = &rule.when {
                    write!(f, "\n  when {when}")?;
                }
                f.write_str(";\n")
            }
        }
    }
}
