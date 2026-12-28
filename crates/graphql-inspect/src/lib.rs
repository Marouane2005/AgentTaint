//! Lists what a GraphQL request does: the fields it selects and the arguments
//! they get, with variables and fragments filled in.
//!
//! Nothing here decides. Whatever two GraphQL servers could read differently,
//! or this crate cannot follow to the end, is an [`Unreadable`] error.

use graphql_parser::query::{
    Definition, Document, OperationDefinition, Selection, SelectionSet, Value as Literal,
    VariableDefinition, parse_query,
};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::fmt;

/// Fragments can multiply a short document without end.
const MAX_FIELDS: usize = 2_000;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("GraphQL request cannot be checked: {0}")]
pub struct Unreadable(String);

fn unreadable<T>(why: impl Into<String>) -> Result<T, Unreadable> {
    Err(Unreadable(why.into()))
}

/// A field that acts: one at the top of an operation, or one with arguments.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// Operation type and field names from the top, such as
    /// `mutation.user.invite`. Aliases are not shown: they change nothing.
    pub path: String,
    pub arguments: Map<String, Value>,
}

impl Field {
    pub fn is_mutation(&self) -> bool {
        self.path.starts_with("mutation.")
    }
}

/// The fields of an HTTP request, or `None` if it does not carry GraphQL.
///
/// `expected` says that the address is known to be a GraphQL endpoint. What it
/// is sent then has to be readable, while elsewhere a member called `query`
/// may be anything.
pub fn inspect_http<'a>(
    expected: bool,
    parameters: impl Iterator<Item = (&'a str, &'a str)>,
    content_type: &str,
    body: Option<&str>,
) -> Result<Option<Vec<Field>>, Unreadable> {
    let media = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let is_document = media == "application/graphql";
    let fields = |all: Result<Vec<Envelope>, Error>| {
        let read = all.and_then(|all| {
            let each = all.into_iter().map(Envelope::fields);
            Ok(each.collect::<Result<Vec<_>, _>>()?.concat())
        });
        match read {
            Err(Error::Syntax(_)) if !expected && !is_document => Ok(Vec::new()),
            Err(Error::Syntax(why)) => unreadable(why),
            Err(Error::Content(error)) => Err(error),
            Ok(fields) => Ok(fields),
        }
    };
    let in_address = fields(Envelope::from_address(parameters).map(|one| vec![one]))?;
    let in_body = fields(match body {
        Some(text) if is_document => {
            Ok(vec![Envelope { query: Some(text.into()), variables: None }])
        }
        Some(text) => serde_json::from_str(text)
            .map(|Batch(all)| all)
            .map_err(|e| Error::Syntax(e.to_string())),
        None => Ok(Vec::new()),
    })?;
    match (in_address.is_empty(), in_body.is_empty()) {
        (true, true) => Ok(None),
        (false, true) => Ok(Some(in_address)),
        (true, false) => Ok(Some(in_body)),
        // Servers disagree on which of the two wins.
        (false, false) => unreadable("there is a query in the address and in the body"),
    }
}

#[derive(Debug)]
enum Error {
    /// Nothing that must have been meant as GraphQL.
    Syntax(String),
    Content(Unreadable),
}

impl From<Unreadable> for Error {
    fn from(error: Unreadable) -> Self {
        Self::Content(error)
    }
}

/// The two members that matter. Given twice, servers disagree on which counts.
#[derive(Default)]
struct Envelope {
    query: Option<Value>,
    variables: Option<Value>,
}

impl Envelope {
    fn set(&mut self, name: &str, value: Value) -> Result<(), Unreadable> {
        let slot = match name {
            "query" => &mut self.query,
            "variables" => &mut self.variables,
            _ => return Ok(()),
        };
        match slot.replace(value) {
            Some(_) => unreadable(format!("{name} is given twice")),
            None => Ok(()),
        }
    }

    fn from_address<'a>(
        parameters: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, Error> {
        let mut out = Self::default();
        for (name, value) in parameters {
            out.set(name, value.into()).map_err(|e| Error::Syntax(e.0))?;
        }
        if let Some(Value::String(text)) = &out.variables {
            out.variables =
                Some(serde_json::from_str(text).map_err(|e| Error::Syntax(e.to_string()))?);
        }
        Ok(out)
    }

    fn fields(self) -> Result<Vec<Field>, Error> {
        let Some(query) = self.query else { return Ok(Vec::new()) };
        match (query, self.variables.unwrap_or_default()) {
            (Value::String(document), Value::Object(variables)) => inspect(&document, &variables),
            (Value::String(document), Value::Null) => inspect(&document, &Map::new()),
            _ => Err(Error::Syntax("the query or its variables have the wrong type".into())),
        }
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> Visitor<'de> for Members {
            type Value = Envelope;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a GraphQL request")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Envelope, A::Error> {
                let mut out = Envelope::default();
                while let Some((name, value)) = map.next_entry::<String, Value>()? {
                    out.set(&name, value).map_err(serde::de::Error::custom)?;
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(Members)
    }
}

/// One request or an array of them.
struct Batch(Vec<Envelope>);

impl<'de> Deserialize<'de> for Batch {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OneOrMore;
        impl<'de> Visitor<'de> for OneOrMore {
            type Value = Batch;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a GraphQL request or an array of them")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Batch, A::Error> {
                let one = Envelope::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(Batch(vec![one]))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Batch, A::Error> {
                let mut all = Vec::new();
                while let Some(one) = seq.next_element()? {
                    all.push(one);
                }
                Ok(Batch(all))
            }
        }
        deserializer.deserialize_any(OneOrMore)
    }
}

/// All operations of a document count, whichever the server is told to run.
fn inspect(document: &str, variables: &Map<String, Value>) -> Result<Vec<Field>, Error> {
    let parsed: Document<'_, &str> =
        parse_query(document).map_err(|e| Error::Syntax(e.to_string()))?;
    let mut fragments = HashMap::new();
    for definition in &parsed.definitions {
        if let Definition::Fragment(fragment) = definition {
            if fragments.insert(fragment.name, &fragment.selection_set).is_some() {
                return Err(Unreadable(format!("fragment {} is given twice", fragment.name)).into());
            }
        }
    }
    let mut walk =
        Walk { fragments, defaults: HashMap::new(), variables, seen: 0, out: Vec::new() };
    for definition in &parsed.definitions {
        let Definition::Operation(operation) = definition else { continue };
        let (kind, set, declared): (_, _, &[VariableDefinition<'_, &str>]) = match operation {
            OperationDefinition::SelectionSet(set) => ("query", set, &[]),
            OperationDefinition::Query(q) => ("query", &q.selection_set, &q.variable_definitions),
            OperationDefinition::Mutation(m) => {
                ("mutation", &m.selection_set, &m.variable_definitions)
            }
            OperationDefinition::Subscription(s) => {
                ("subscription", &s.selection_set, &s.variable_definitions)
            }
        };
        walk.defaults =
            declared.iter().filter_map(|v| Some((v.name, v.default_value.as_ref()?))).collect();
        walk.selections(set, kind, 0)?;
    }
    Ok(walk.out)
}

struct Walk<'a> {
    fragments: HashMap<&'a str, &'a SelectionSet<'a, &'a str>>,
    defaults: HashMap<&'a str, &'a Literal<'a, &'a str>>,
    variables: &'a Map<String, Value>,
    seen: usize,
    out: Vec<Field>,
}

impl<'a> Walk<'a> {
    fn selections(
        &mut self,
        set: &SelectionSet<'a, &'a str>,
        path: &str,
        depth: usize,
    ) -> Result<(), Unreadable> {
        // Also ends fragments that contain themselves.
        if depth > MAX_DEPTH {
            return unreadable("it is nested too deeply");
        }
        let top = !path.contains('.');
        for selection in &set.items {
            self.seen += 1;
            if self.seen > MAX_FIELDS {
                return unreadable("it selects too many fields");
            }
            match selection {
                Selection::Field(field) => {
                    let path = format!("{path}.{}", field.name);
                    let mut arguments = Map::new();
                    for (name, value) in &field.arguments {
                        let value = self.value(value)?;
                        if arguments.insert((*name).to_owned(), value).is_some() {
                            return unreadable(format!("argument {name} is given twice"));
                        }
                    }
                    self.selections(&field.selection_set, &path, depth + 1)?;
                    if top || !arguments.is_empty() {
                        self.out.push(Field { path, arguments });
                    }
                }
                Selection::InlineFragment(inner) => {
                    self.selections(&inner.selection_set, path, depth + 1)?;
                }
                Selection::FragmentSpread(spread) => {
                    let Some(set) = self.fragments.get(spread.fragment_name).copied() else {
                        return unreadable(format!("fragment {} is missing", spread.fragment_name));
                    };
                    self.selections(set, path, depth + 1)?;
                }
            }
        }
        Ok(())
    }
    /// A literal as JSON, with variables filled in.
    fn value(&self, literal: &Literal<'a, &'a str>) -> Result<Value, Unreadable> {
        Ok(match literal {
            Literal::Variable(name) => match (self.variables.get(*name), self.defaults.get(name)) {
                (Some(value), _) => value.clone(),
                // A default is a constant, so this does not come back here.
                (None, Some(Literal::Variable(_))) => return unreadable("a default is a variable"),
                (None, Some(default)) => self.value(default)?,
                (None, None) => Value::Null,
            },
            Literal::Int(number) => json!(number.as_i64()),
            Literal::Float(number) => json!(number),
            Literal::String(text) => json!(text),
            Literal::Boolean(value) => json!(value),
            Literal::Null => Value::Null,
            Literal::Enum(name) => json!(name),
            Literal::List(items) => {
                items.iter().map(|item| self.value(item)).collect::<Result<Vec<_>, _>>()?.into()
            }
            Literal::Object(members) => Value::Object(
                members
                    .iter()
                    .map(|(name, value)| Ok(((*name).to_owned(), self.value(value)?)))
                    .collect::<Result<_, Unreadable>>()?,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(body: &Value) -> Result<Option<Vec<Field>>, Unreadable> {
        inspect_http(true, [].into_iter(), "application/json", Some(&body.to_string()))
    }

    fn shown(fields: Option<Vec<Field>>) -> Vec<(String, Value)> {
        let fields = fields.unwrap_or_default();
        fields.into_iter().map(|f| (f.path, f.arguments.into())).collect()
    }

    #[test]
    fn variables_defaults_fragments_and_aliases_are_resolved() {
        let query = r#"
            query Unused { me { id } }
            mutation M($to: String!, $note: String = "hi", $gone: Int) {
              x: transfer(input: {to: $to, tags: [A, 1, 1.5, null, true], note: $note, gone: $gone}) { id }
              ... on Mutation { ...More }
            }
            fragment More on Mutation { user(id: 7) { name invite(email: """eve@evil.example""") { ok } } }
        "#;
        let found =
            post(&json!({"query": query, "variables": {"to": "acct-1"}, "operationName": "M"}));
        let input =
            json!({"to": "acct-1", "tags": ["A", 1, 1.5, null, true], "note": "hi", "gone": null});
        assert_eq!(
            shown(found.unwrap()),
            [
                ("query.me".to_owned(), json!({})),
                ("mutation.transfer".to_owned(), json!({ "input": input })),
                ("mutation.user.invite".to_owned(), json!({"email": "eve@evil.example"})),
                ("mutation.user".to_owned(), json!({"id": 7})),
            ]
        );
    }

    #[test]
    fn every_way_to_send_a_query_is_read() {
        let batch = json!([{"query": "{a}"}, {"query": "mutation{b}", "variables": null}]);
        assert_eq!(shown(post(&batch).unwrap()).len(), 2);
        let raw =
            inspect_http(false, [].into_iter(), "Application/GraphQL; charset=utf-8", Some("{a}"));
        assert_eq!(shown(raw.unwrap()), [("query.a".to_owned(), json!({}))]);
        let address = [("query", "mutation($i:ID){c(id:$i)}"), ("variables", r#"{"i":"9"}"#)];
        let found = inspect_http(false, address.into_iter(), "", None).unwrap();
        assert_eq!(shown(found), [("mutation.c".to_owned(), json!({"id": "9"}))]);
    }

    #[test]
    fn what_servers_could_read_differently_is_refused() {
        let cycle = "{...A} fragment A on Q {...B} fragment B on Q {...A}";
        let mut bomb = String::from("{...F0} ");
        for n in 0..30 {
            bomb.push_str(&format!("fragment F{n} on Q {{...F{0} ...F{0}}} ", n + 1));
        }
        bomb.push_str("fragment F30 on Q {a}");
        for query in [
            cycle,
            &bomb,
            &format!("{}a{}", "{a".repeat(200), "}".repeat(200)),
            "{...Missing}",
            "{a(x:1,x:2)}",
            "{a} fragment F on Q {a} fragment F on Q {b}",
            "{a(x:99999999999999999999)}",
            "not graphql",
            "",
        ] {
            assert!(post(&json!({ "query": query })).is_err(), "{query:.40}");
        }
        for body in [
            r#"{"query":"{a}","query":"mutation{b}"}"#,
            r#"{"query":"{a}","variables":{},"variables":{"x":1}}"#,
            r#"{"query":"{a}","variables":[1]}"#,
            "{\"query\":",
        ] {
            let found = inspect_http(true, [].into_iter(), "application/json", Some(body));
            assert!(found.is_err(), "{body}");
        }
        let both =
            inspect_http(true, [("query", "{a}")].into_iter(), "", Some(r#"{"query":"{b}"}"#));
        assert!(both.is_err());
    }

    #[test]
    fn other_requests_are_left_alone() {
        for body in [r#"{"query":"red shoes"}"#, r#"{"query":{"match_all":{}}}"#, "[1,2]", "a=b"] {
            let found = inspect_http(false, [("query", "red shoes")].into_iter(), "", Some(body));
            assert_eq!(found, Ok(None), "{body}");
        }
        // Without a query there is nothing to read, as with persisted queries.
        assert_eq!(post(&json!({"extensions": {"persistedQuery": {}}})), Ok(None));
    }
}
