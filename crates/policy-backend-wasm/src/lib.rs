//! Compiles a checked policy to a WebAssembly module, so that a host without
//! Cedar gets the same answers. The module imports nothing: it cannot read a
//! clock, a file or anything else but the question in its memory.
//!
//! README.md describes the memory layout. Strings are their length and their
//! bytes, lists are their length and their items. All numbers are 32 bits, the
//! low byte first.

use agent_os_contracts::ContractVersion;
use agent_os_policy_dsl::ir::{
    Condition, Policy, Question, State, facts, operation_name, role_name, tier_name,
};
use agent_os_policy_dsl::syntax::Verb;
use serde_json::{Value, json};
use std::borrow::Cow;
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, CustomSection, DataSection, ExportKind, ExportSection,
    Function, FunctionSection, GlobalSection, GlobalType, InstructionSink, MemArg, MemorySection,
    MemoryType, Module, TypeSection, ValType,
};

/// The section that says how a question is laid out.
pub const LAYOUT_SECTION: &str = "agenttaint.question";

/// What a question starts with after its flags: where each of these is, counted
/// from the start of the question.
const FIELDS: [&str; 11] = [
    "agent",
    "target",
    "tier",
    "operation",
    "parts",
    "parts_tainted",
    "parts_unverified",
    "destinations",
    "ports",
    "paths",
    "programs",
];
const PAGE: usize = 1 << 16;

fn flags() -> impl Iterator<Item = &'static str> {
    std::iter::once("with_confirmation").chain(facts())
}

fn push_string(out: &mut Vec<u8>, text: &str) -> Result<(), String> {
    let length = u32::try_from(text.len()).map_err(|_| "a text is too long")?;
    out.extend(length.to_le_bytes());
    out.extend(text.as_bytes());
    Ok(())
}

fn push_list<'a>(
    out: &mut Vec<u8>,
    items: impl ExactSizeIterator<Item = &'a str>,
) -> Result<(), String> {
    out.extend(u32::try_from(items.len()).map_err(|_| "a list is too long")?.to_le_bytes());
    items.into_iter().try_for_each(|item| push_string(out, item))
}

/// A question as the module reads it. Fails if a fact is missing or of the
/// wrong type: the module could not tell that from `false`.
pub fn encode(question: &Question) -> Result<Vec<u8>, String> {
    let fact = |name: &str| question.facts.get(name).ok_or(format!("{name} is missing"));
    let mut bits = 0u32;
    for (index, name) in flags().enumerate() {
        let is_set = match name {
            "with_confirmation" => question.with_confirmation,
            name => fact(name)?.as_bool().ok_or(format!("{name} is not true or false"))?,
        };
        bits |= u32::from(is_set) << index;
    }
    let (mut offsets, mut data) = (Vec::new(), Vec::new());
    let start = 4 * (1 + FIELDS.len());
    for name in FIELDS {
        offsets.push(start + data.len());
        match name {
            "agent" => push_string(&mut data, question.agent)?,
            "target" => push_string(&mut data, question.target)?,
            name => match fact(name)? {
                Value::String(text) => push_string(&mut data, text)?,
                Value::Array(items) => {
                    let items: Option<Vec<&str>> = items.iter().map(Value::as_str).collect();
                    let items = items.ok_or(format!("{name} holds something else than text"))?;
                    push_list(&mut data, items.into_iter())?;
                }
                _ => return Err(format!("{name} is neither a text nor a list")),
            },
        }
    }
    let mut out = bits.to_le_bytes().to_vec();
    for offset in offsets {
        out.extend(u32::try_from(offset).map_err(|_| "the question is too long")?.to_le_bytes());
    }
    out.extend(data);
    Ok(out)
}

/// The functions of a module, by index.
const EQUAL: u32 = 0;
const HAS: u32 = 1;
const WITHIN: u32 = 2;
const MATCHED: u32 = 3;
const DECIDE: u32 = 4;

/// Its globals: the two addresses that depend on how much there is to compare
/// with.
const QUESTION: u32 = 0;
const ANSWER: u32 = 1;

/// Compiles a policy. The module exports `memory`, the addresses `question` and
/// `answer`, and `decide`.
pub fn compile(policy: &Policy) -> Result<Vec<u8>, String> {
    let policy = policy.optimized();
    let mut constants = Constants::default();
    let names = policy.rules.iter().map(|rule| constants.string(&rule.id));
    let names = names.collect::<Result<Vec<_>, _>>()?;
    let decide = decide(&policy, &names, &mut constants)?;
    let answer = constants.end().next_multiple_of(4);
    let question = answer + 4 * (1 + policy.rules.len());

    let mut types = TypeSection::new();
    types.ty().function([ValType::I32, ValType::I32], [ValType::I32]);
    types.ty().function([ValType::I32], []);
    types.ty().function([], [ValType::I32]);
    let mut functions = FunctionSection::new();
    functions.function(0).function(0).function(0).function(1).function(2);
    let mut memories = MemorySection::new();
    // Room for a question of 64 KiB. A host with a longer one makes more.
    let pages = question.div_ceil(PAGE) + 1;
    memories.memory(MemoryType {
        minimum: pages as u64,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    let mut globals = GlobalSection::new();
    for address in [question, answer] {
        let kind = GlobalType { val_type: ValType::I32, mutable: false, shared: false };
        globals.global(kind, &ConstExpr::i32_const(number(address)?));
    }
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("question", ExportKind::Global, QUESTION);
    exports.export("answer", ExportKind::Global, ANSWER);
    exports.export("decide", ExportKind::Func, DECIDE);
    let mut code = CodeSection::new();
    for function in [equal(), has(), within(), matched(), decide] {
        code.function(&function);
    }
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(Constants::START as i32), constants.bytes);
    let layout = json!({
        "contract_version": ContractVersion::CURRENT,
        "flags": flags().collect::<Vec<_>>(),
        "fields": FIELDS,
    });
    let layout = CustomSection {
        name: Cow::Borrowed(LAYOUT_SECTION),
        data: Cow::Owned(layout.to_string().into_bytes()),
    };
    let mut module = Module::new();
    module.section(&types).section(&functions).section(&memories).section(&globals);
    module.section(&exports).section(&code).section(&data).section(&layout);
    Ok(module.finish())
}

fn number(value: usize) -> Result<i32, String> {
    i32::try_from(value).map_err(|_| "the policy is too large".to_owned())
}

/// Texts that the module compares with, each one once.
#[derive(Default)]
struct Constants {
    bytes: Vec<u8>,
    known: std::collections::HashMap<Vec<u8>, i32>,
}

impl Constants {
    /// Nothing is at address 0.
    const START: usize = 8;

    fn end(&self) -> usize {
        Self::START + self.bytes.len()
    }

    fn add(&mut self, bytes: Vec<u8>) -> Result<i32, String> {
        if let Some(address) = self.known.get(&bytes) {
            return Ok(*address);
        }
        let address = number(self.end())?;
        self.bytes.extend(&bytes);
        self.known.insert(bytes, address);
        Ok(address)
    }

    fn string(&mut self, text: &str) -> Result<i32, String> {
        let mut bytes = Vec::new();
        push_string(&mut bytes, text)?;
        self.add(bytes)
    }

    fn list(&mut self, items: &[&str]) -> Result<i32, String> {
        let mut bytes = Vec::new();
        push_list(&mut bytes, items.iter().copied())?;
        self.add(bytes)
    }
}

const WORD: MemArg = MemArg { offset: 0, align: 0, memory_index: 0 };
/// The bytes of a string follow its length.
const TEXT: MemArg = MemArg { offset: 4, align: 0, memory_index: 0 };

/// Returns `result` if the value on the stack is not 0.
fn return_if(code: &mut InstructionSink, result: i32) {
    code.if_(BlockType::Empty).i32_const(result).return_().end();
}

/// `equal(a, b)`: the same text.
fn equal() -> Function {
    let mut function = Function::new([(1, ValType::I32)]);
    let mut code = function.instructions();
    code.local_get(0).i32_load(WORD).local_tee(2).local_get(1).i32_load(WORD).i32_ne();
    return_if(&mut code, 0);
    code.loop_(BlockType::Empty).local_get(2).i32_eqz();
    return_if(&mut code, 1);
    // From the last byte to the first.
    code.local_get(2).i32_const(1).i32_sub().local_set(2);
    for text in [0, 1] {
        code.local_get(text).local_get(2).i32_add().i32_load8_u(TEXT);
    }
    code.i32_eq().br_if(0).end().i32_const(0).end();
    function
}

/// Calls `body` for each item of the list in local 0, with the address of the
/// item in local 3. Local 2 counts.
fn each_item(code: &mut InstructionSink, body: impl Fn(&mut InstructionSink)) {
    code.local_get(0).i32_load(WORD).local_set(2);
    code.local_get(0).i32_const(4).i32_add().local_set(3);
    code.block(BlockType::Empty).loop_(BlockType::Empty);
    code.local_get(2).i32_eqz().br_if(1);
    body(code);
    code.local_get(3).i32_load(WORD).i32_const(4).i32_add().local_get(3).i32_add().local_set(3);
    code.local_get(2).i32_const(1).i32_sub().local_set(2).br(0).end().end();
}

/// `has(list, text)`: one item is this text.
fn has() -> Function {
    let mut function = Function::new([(2, ValType::I32)]);
    let mut code = function.instructions();
    each_item(&mut code, |code| {
        code.local_get(3).local_get(1).call(EQUAL);
        return_if(code, 1);
    });
    code.i32_const(0).end();
    function
}

/// `within(list, set)`: there are items, and each is in the set.
fn within() -> Function {
    let mut function = Function::new([(2, ValType::I32)]);
    let mut code = function.instructions();
    each_item(&mut code, |code| {
        code.local_get(1).local_get(3).call(HAS).i32_eqz();
        return_if(code, 0);
    });
    code.local_get(0).i32_load(WORD).i32_const(0).i32_ne().end();
    function
}

/// `matched(name)`: adds a rule to the answer.
fn matched() -> Function {
    let mut function = Function::new([(1, ValType::I32)]);
    let mut code = function.instructions();
    code.global_get(ANSWER).i32_load(WORD).local_set(1);
    code.local_get(1).i32_const(4).i32_mul().global_get(ANSWER).i32_add();
    code.local_get(0).i32_store(TEXT);
    code.global_get(ANSWER).local_get(1).i32_const(1).i32_add().i32_store(WORD).end();
    function
}

/// `decide()`: 1 if a rule permits it and none forbids it.
fn decide(policy: &Policy, names: &[i32], constants: &mut Constants) -> Result<Function, String> {
    let mut function = Function::new([]);
    let mut code = function.instructions();
    let mut code = Conditions { code: &mut code, constants };
    code.code.global_get(ANSWER).i32_const(0).i32_store(WORD);
    for forbids in [true, false] {
        for (rule, name) in policy.rules.iter().zip(names) {
            // `None` is for both kinds of question.
            let (effect, with_confirmation) = match rule.verb {
                Verb::Block => (true, None),
                Verb::Guard => (true, Some(false)),
                Verb::Allow => (false, Some(false)),
                Verb::Confirm => (false, Some(true)),
                Verb::Permit => (false, None),
            };
            if effect != forbids {
                continue;
            }
            if let Some(wanted) = with_confirmation {
                code.flag("with_confirmation")?;
                if !wanted {
                    code.code.i32_eqz();
                }
                code.code.if_(BlockType::Empty);
            }
            code.condition(&rule.when)?;
            code.code.if_(BlockType::Empty).i32_const(*name).call(MATCHED).end();
            if with_confirmation.is_some() {
                code.code.end();
            }
        }
        code.code.global_get(ANSWER).i32_load(WORD);
        if forbids {
            return_if(code.code, 0);
        }
    }
    code.code.i32_const(0).i32_ne().end();
    Ok(function)
}

fn texts(values: &[String]) -> Vec<&str> {
    values.iter().map(String::as_str).collect()
}

/// Writes code that leaves 0 or 1 on the stack.
struct Conditions<'a, 'b> {
    code: &'a mut InstructionSink<'b>,
    constants: &'a mut Constants,
}

impl Conditions<'_, '_> {
    fn flag(&mut self, name: &str) -> Result<(), String> {
        let index = flags().position(|flag| flag == name).ok_or(format!("no fact {name}"))?;
        self.code.global_get(QUESTION).i32_load(WORD);
        self.code.i32_const(number(index)?).i32_shr_u().i32_const(1).i32_and();
        Ok(())
    }

    /// The address of a field.
    fn field(&mut self, name: &str) -> Result<(), String> {
        let index = FIELDS.iter().position(|field| *field == name);
        let index = index.ok_or(format!("no field {name}"))?;
        let entry = MemArg { offset: 4 * (index as u64 + 1), ..WORD };
        self.code.global_get(QUESTION).i32_load(entry).global_get(QUESTION).i32_add();
        Ok(())
    }

    fn one_of(&mut self, field: &str, values: &[&str]) -> Result<(), String> {
        let values = self.constants.list(values)?;
        self.code.i32_const(values);
        self.field(field)?;
        self.code.call(HAS);
        Ok(())
    }

    fn contains(&mut self, field: &str, value: &str) -> Result<(), String> {
        let value = self.constants.string(value)?;
        self.field(field)?;
        self.code.i32_const(value).call(HAS);
        Ok(())
    }

    /// Joined with `and` if `all`, or else with `or`. Stops at the first part
    /// that settles it.
    fn join<T>(
        &mut self,
        parts: &[T],
        all: bool,
        write: impl Fn(&mut Self, &T) -> Result<(), String>,
    ) -> Result<(), String> {
        self.code.block(BlockType::Result(ValType::I32));
        for part in parts {
            self.code.i32_const(i32::from(!all));
            write(self, part)?;
            if all {
                self.code.i32_eqz();
            }
            self.code.br_if(0).drop();
        }
        self.code.i32_const(i32::from(all)).end();
        Ok(())
    }

    fn condition(&mut self, condition: &Condition) -> Result<(), String> {
        match condition {
            Condition::Constant(value) => {
                self.code.i32_const(i32::from(*value));
            }
            Condition::Fact(name) => self.flag(name)?,
            Condition::Tier(tiers) => {
                let names: Vec<_> = tiers.iter().map(|tier| tier_name(*tier)).collect();
                self.one_of("tier", &names)?;
            }
            Condition::Operation(kinds) => {
                let names: Vec<_> = kinds.iter().map(|kind| operation_name(*kind)).collect();
                self.one_of("operation", &names)?;
            }
            Condition::Agent(names) => self.one_of("agent", &texts(names))?,
            Condition::Target(names) => self.one_of("target", &texts(names))?,
            Condition::Part(role, state) => {
                let role = role_name(*role);
                match state {
                    State::Present => self.contains("parts", role)?,
                    State::Tainted => self.contains("parts_tainted", role)?,
                    State::Unverified => self.contains("parts_unverified", role)?,
                    State::Trusted => {
                        self.contains("parts", role)?;
                        self.contains("parts_unverified", role)?;
                        self.code.i32_eqz().i32_and();
                    }
                }
            }
            Condition::Destinations { every: true, values } => {
                let values = self.constants.list(&texts(values))?;
                self.field("destinations")?;
                self.code.i32_const(values).call(WITHIN);
            }
            Condition::Destinations { every: false, values } => {
                self.join(values, false, |code, value| code.contains("destinations", value))?;
            }
            Condition::Listed(name, values) => {
                self.join(values, false, |code, value| code.contains(name, value))?;
            }
            Condition::Not(inner) => {
                self.condition(inner)?;
                self.code.i32_eqz();
            }
            Condition::All(parts) => self.join(parts, true, Self::condition)?,
            Condition::Any(parts) => self.join(parts, false, Self::condition)?,
        }
        Ok(())
    }
}
