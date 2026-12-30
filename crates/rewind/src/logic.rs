//! The bounded JSON logic of contract rules: no coercion, no code, limits on
//! size, nodes and depth.

use std::cmp::Ordering;

use serde_json::{Number, Value, json};

use crate::{Refused, document::nesting, path::member};

const MAX_BYTES: usize = 16_384;
const MAX_NODES: usize = 64;
const MAX_DEPTH: usize = 8;

type Evaluated = Result<Value, Refused>;

fn refuse<T>(reason: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(reason.into()))
}

/// Refuses an expression that is too large or that is not one of the known
/// operators with the right number of operands.
pub fn validate(expression: &Value) -> Result<(), Refused> {
    if expression.to_string().len() > MAX_BYTES {
        return refuse("a rule is larger than 16384 bytes");
    }
    if nodes(expression) > MAX_NODES {
        return refuse("a rule has more than 64 nodes");
    }
    if nesting(expression, 1) > MAX_DEPTH {
        return refuse("a rule is nested deeper than 8 levels");
    }
    if expression.is_array() {
        return refuse("a list is not a rule");
    }
    validate_shape(expression)
}

fn nodes(value: &Value) -> usize {
    1 + match value {
        Value::Object(map) => map.values().map(nodes).sum(),
        Value::Array(items) => items.iter().map(nodes).sum::<usize>(),
        _ => 0,
    }
}

fn validate_shape(expression: &Value) -> Result<(), Refused> {
    match expression {
        Value::Object(_) => {
            let (operator, operands) = operation(expression)?;
            let count = operands.len();
            let fits = match operator {
                "*" | "/" | "%" | "in" | "missing_some" | "all" | "none" | "some" | "=="
                | "===" | "!=" | "!==" | ">" | ">=" | "<" | "<=" => count == 2,
                "!" | "!!" => count == 1,
                "-" | "var" => count == 1 || count == 2,
                "substr" => count == 2 || count == 3,
                "+" | "if" => count >= 2,
                "or" | "and" | "min" | "max" | "cat" | "missing" => count >= 1,
                _ => return refuse(format!("the rule operator {operator:?} is not allowed")),
            };
            if !fits {
                return refuse(format!("{operator} does not take {count} operands"));
            }
            operands.iter().try_for_each(validate_shape)
        }
        Value::Array(items) => items.iter().try_for_each(validate_shape),
        _ => Ok(()),
    }
}

fn operation(expression: &Value) -> Result<(&str, &[Value]), Refused> {
    let mut entries = expression.as_object().into_iter().flatten();
    match (entries.next(), entries.next()) {
        (Some((operator, Value::Array(operands))), None) => Ok((operator, operands)),
        (Some((operator, operand)), None) => Ok((operator, std::slice::from_ref(operand))),
        _ => refuse("a rule object must contain exactly one operator"),
    }
}

/// Evaluates an expression that `validate` accepted.
pub fn evaluate(expression: &Value, data: &Value) -> Evaluated {
    match expression {
        Value::Array(items) => items
            .iter()
            .map(|item| evaluate(item, data))
            .collect::<Result<_, _>>()
            .map(Value::Array),
        Value::Object(_) => {
            let (operator, operands) = operation(expression)?;
            match operator {
                "and" | "or" => {
                    let mut current = Value::Null;
                    for operand in operands {
                        current = evaluate(operand, data)?;
                        if is_truthy(&current) == (operator == "or") {
                            break;
                        }
                    }
                    Ok(current)
                }
                "if" => {
                    for branch in operands.chunks(2) {
                        match branch {
                            [condition, then] => {
                                if is_truthy(&evaluate(condition, data)?) {
                                    return evaluate(then, data);
                                }
                            }
                            [otherwise] => return evaluate(otherwise, data),
                            _ => {}
                        }
                    }
                    Ok(Value::Null)
                }
                "all" | "none" | "some" => quantify(operator, operands, data),
                _ => {
                    let values = operands
                        .iter()
                        .map(|operand| evaluate(operand, data))
                        .collect::<Result<Vec<_>, _>>()?;
                    apply(operator, &values, data)
                }
            }
        }
        scalar => Ok(scalar.clone()),
    }
}

fn quantify(operator: &str, operands: &[Value], data: &Value) -> Evaluated {
    let [collection, condition] = operands else {
        return refuse(format!("{operator} expects a list and a condition"));
    };
    let Value::Array(items) = evaluate(collection, data)? else {
        return refuse(format!("{operator} expects a list"));
    };
    // Every item is evaluated, so a condition that fails on one is an error.
    let mut held = 0;
    for item in &items {
        held += usize::from(is_truthy(&evaluate(condition, item)?));
    }
    Ok(Value::Bool(match operator {
        // Over an empty list `all` is false, so that no rule passes on nothing.
        "all" => !items.is_empty() && held == items.len(),
        "none" => held == 0,
        _ => held > 0,
    }))
}

fn apply(operator: &str, values: &[Value], data: &Value) -> Evaluated {
    let truth = |value: bool| Ok(Value::Bool(value));
    match (operator, values) {
        ("var", [Value::String(path), default @ ..]) => {
            Ok(lookup(data, path).or(default.first()).cloned().unwrap_or(Value::Null))
        }
        ("missing", keys) => {
            let mut names = Vec::new();
            for key in keys {
                match key {
                    Value::Array(items) => names.extend(strings(items)?),
                    key => names.extend(strings(std::slice::from_ref(key))?),
                }
            }
            Ok(absent(data, &names))
        }
        ("missing_some", [Value::Number(needed), Value::Array(keys)]) if !needed.is_f64() => {
            let missing = absent(data, &strings(keys)?);
            let present = keys.len() - missing.as_array().map_or(0, Vec::len);
            let needed = needed.as_i64().unwrap_or(i64::MAX);
            let enough = i64::try_from(present).is_ok_and(|present| present >= needed);
            Ok(if enough { json!([]) } else { missing })
        }
        ("==" | "===", [left, right]) => truth(equal(left, right)),
        ("!=" | "!==", [left, right]) => truth(!equal(left, right)),
        (">" | ">=" | "<" | "<=", [left, right]) => {
            let order = match (left, right) {
                (Value::String(left), Value::String(right)) => left.cmp(right),
                (Value::Number(left), Value::Number(right)) => {
                    Num::of(left)?.order(Num::of(right)?)
                }
                _ => return refuse("a comparison requires two numbers or two strings"),
            };
            truth(match operator {
                ">" => order.is_gt(),
                ">=" => order.is_ge(),
                "<" => order.is_lt(),
                _ => order.is_le(),
            })
        }
        ("!", [value]) => truth(!is_truthy(value)),
        ("!!", [value]) => truth(is_truthy(value)),
        ("+" | "-" | "*" | "/" | "%" | "min" | "max", values) => arithmetic(operator, values),
        ("cat", values) => Ok(strings(values)?.concat().into()),
        ("substr", [Value::String(text), start, length @ ..]) => {
            let Some(start) = start.as_i64() else {
                return refuse("substr expects an integer start");
            };
            let distance = usize::try_from(start.unsigned_abs()).unwrap_or(usize::MAX);
            let skip =
                if start < 0 { text.chars().count().saturating_sub(distance) } else { distance };
            let take = match length.first() {
                None => usize::MAX,
                Some(length) => match length.as_u64() {
                    Some(length) => usize::try_from(length).unwrap_or(usize::MAX),
                    None => return refuse("substr expects a length that is not negative"),
                },
            };
            Ok(text.chars().skip(skip).take(take).collect::<String>().into())
        }
        ("in", [Value::String(item), Value::String(text)]) => truth(text.contains(item.as_str())),
        ("in", [item, Value::Array(items)]) => truth(items.iter().any(|entry| equal(item, entry))),
        _ => refuse(format!("{operator} was given a value of the wrong type")),
    }
}

fn strings(values: &[Value]) -> Result<Vec<&str>, Refused> {
    values
        .iter()
        .map(|value| value.as_str().ok_or_else(|| Refused("a string was expected".into())))
        .collect()
}

fn absent(data: &Value, keys: &[&str]) -> Value {
    keys.iter().filter(|key| lookup(data, key).is_none()).copied().collect()
}

fn lookup<'a>(data: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(data);
    }
    path.split('.').try_fold(data, |current, part| match current {
        Value::Array(items) if part.bytes().all(|byte| byte.is_ascii_digit()) => {
            items.get(part.parse::<usize>().ok()?)
        }
        _ => member(current, part),
    })
}

/// Equality without coercion, except that `1` equals `1.0`.
fn equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => match (Num::of(left), Num::of(right)) {
            (Ok(left), Ok(right)) => left.order(right).is_eq(),
            _ => false,
        },
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left.iter().zip(right).all(|(left, right)| equal(left, right))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .all(|(key, value)| right.get(key).is_some_and(|other| equal(value, other)))
        }
        _ => left == right,
    }
}

fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

#[derive(Clone, Copy)]
enum Num {
    Integer(i128),
    Float(f64),
}

impl Num {
    fn of(number: &Number) -> Result<Self, Refused> {
        number
            .as_i64()
            .map(i128::from)
            .or(number.as_u64().map(i128::from))
            .map(Self::Integer)
            .or(number.as_f64().map(Self::Float))
            .ok_or_else(|| Refused("a number is out of range".into()))
    }

    #[allow(clippy::cast_precision_loss)]
    fn float(self) -> f64 {
        match self {
            Self::Integer(value) => value as f64,
            Self::Float(value) => value,
        }
    }

    /// Exact, also between an integer and a float that cannot hold it.
    #[allow(clippy::cast_possible_truncation)]
    fn order(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Integer(left), Self::Integer(right)) => left.cmp(&right),
            (Self::Integer(left), Self::Float(right)) => {
                let part = if right.fract() == 0.0 { Ordering::Equal } else { Ordering::Less };
                left.cmp(&(right.floor() as i128)).then(part)
            }
            (Self::Float(_), Self::Integer(_)) => other.order(self).reverse(),
            (Self::Float(left), Self::Float(right)) => {
                left.partial_cmp(&right).unwrap_or(Ordering::Equal)
            }
        }
    }

    fn value(self) -> Evaluated {
        match self {
            Self::Integer(value) => i64::try_from(value)
                .map(Value::from)
                .or_else(|_| u64::try_from(value).map(Value::from))
                .ok(),
            Self::Float(value) => Number::from_f64(value).map(Value::Number),
        }
        .ok_or_else(|| Refused("a result is out of range".into()))
    }
}

fn arithmetic(operator: &str, values: &[Value]) -> Evaluated {
    let numbers = values
        .iter()
        .map(|value| match value {
            Value::Number(number) => Num::of(number),
            _ => refuse(format!("{operator} requires numbers")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let both =
        |left: Num, right: Num, integers: fn(i128, i128) -> i128, floats: fn(f64, f64) -> f64| {
            match (left, right) {
                (Num::Integer(left), Num::Integer(right)) => Num::Integer(integers(left, right)),
                _ => Num::Float(floats(left.float(), right.float())),
            }
        };
    let subtract = |left, right| both(left, right, i128::wrapping_sub, |left, right| left - right);
    match (operator, numbers.as_slice()) {
        ("+", numbers) => numbers.iter().fold(Num::Integer(0), |left, right| {
            both(left, *right, i128::saturating_add, |left, right| left + right)
        }),
        ("-", [Num::Float(value)]) => Num::Float(-value),
        ("-", [value]) => subtract(Num::Integer(0), *value),
        ("-", [left, right]) => subtract(*left, *right),
        ("*", [left, right]) => {
            both(*left, *right, i128::saturating_mul, |left, right| left * right)
        }
        ("/" | "%", [_, divisor]) if divisor.float() == 0.0 => return refuse("division by zero"),
        ("/", [left, right]) => Num::Float(left.float() / right.float()),
        // The remainder takes the sign of the divisor.
        ("%", [left, right]) => both(
            *left,
            *right,
            |left, right| ((left % right) + right) % right,
            |left, right| {
                let rest = left % right;
                if rest == 0.0 {
                    0.0_f64.copysign(right)
                } else if (rest < 0.0) == (right < 0.0) {
                    rest
                } else {
                    rest + right
                }
            },
        ),
        (_, [first, rest @ ..]) => {
            let wanted = if operator == "min" { Ordering::Less } else { Ordering::Greater };
            rest.iter()
                .fold(*first, |best, next| if next.order(best) == wanted { *next } else { best })
        }
        _ => return refuse(format!("{operator} was given the wrong number of operands")),
    }
    .value()
}
