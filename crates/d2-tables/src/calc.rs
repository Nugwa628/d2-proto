//! Skill, missile and item formula cells: a compiler to the stack bytecode the game evaluates, and the evaluator for it.

use std::{collections::HashMap, fmt};

use crate::DataProfile;

/// The largest bytecode one formula may compile to.
pub const MAX_CODE: usize = 0x400;
/// Depth limit for formula slots that call other formula slots.
pub const MAX_CALL_DEPTH: u8 = 16;
const STACK: usize = 64;

const OP_END: u8 = 0;
const OP_CALL: u8 = 1;
const OP_PAREN: u8 = 2;
const OP_SEPARATOR: u8 = 3;
const OP_PARAM: u8 = 4;
const OP_CONST: u8 = 7;
const OP_LT: u8 = 10;
const OP_GT: u8 = 11;
const OP_LE: u8 = 12;
const OP_GE: u8 = 13;
const OP_EQ: u8 = 14;
const OP_NE: u8 = 15;
const OP_ADD: u8 = 16;
const OP_SUB: u8 = 17;
const OP_MUL: u8 = 18;
const OP_DIV: u8 = 19;
const OP_POW: u8 = 20;
const OP_NEG: u8 = 21;
const OP_TERNARY: u8 = 22;
const OP_COLON: u8 = 23;

/// Binding strength of each operator that may wait on the stack.
const BINDING: [u8; 24] =
    [0x17, 1, 2, 3, 9, 9, 9, 9, 9, 9, 0xf, 0xf, 0xf, 0xf, 0xf, 0xf, 0x11, 0x11, 0x13, 0x13, 0x14, 0x15, 0x16, 0];

/// Function indices a formula can call; the bytecode stores the index after the call opcode.
pub mod method {
    pub const MIN: usize = 0;
    pub const MAX: usize = 1;
    pub const RAND: usize = 2;
    pub const SKILL: usize = 3;
    pub const MISSILE: usize = 4;
    pub const STAT: usize = 5;
    pub const SKILL_LEVEL: usize = 6;
    /// Argument counts per function index.
    pub const ARG_COUNTS: [u8; 7] = [2, 2, 2, 2, 2, 2, 3];
}

/// Parameter codes of the classic skill calc table the evaluator interprets itself.
pub mod code {
    /// The level the formula is evaluated at (`lvl`).
    pub const LEVEL: u8 = 0x10;
    /// The unit's character level (`ulvl`).
    pub const CHARACTER_LEVEL: u8 = 0x28;
    /// The unit's own rank without item bonuses (`blvl`).
    pub const BASE_LEVEL: u8 = 0x29;
    /// The `skpoints` formula slot (`skpt`).
    pub const SKPOINTS: u8 = 0x48;

    /// Codes that name a formula slot of the skill row; the context supplies that slot's bytecode.
    pub const fn is_calc_slot(code: u8) -> bool {
        matches!(code, 0x36..=0x48 | 0x4e | 0x4f | 0x58..=0x63 | 0x65..=0x68)
    }
}

/// The `base` selector the compiler gives `stat('name'.base)`.
pub const STAT_PART_BASE: i32 = 1;
/// The `mod` selector the compiler gives `stat('name'.mod)`.
pub const STAT_PART_MOD: i32 = 2;

/// Why a formula did not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalcError {
    /// The formula is empty, misses an operand or operator, or is too long.
    Malformed,
    /// A name the resolver does not know (strict compilation only).
    UnknownSymbol(String),
    /// A character that starts no token (strict compilation only).
    UnexpectedChar { at: usize, found: char },
    /// A parenthesis or call is never closed (strict compilation only).
    Unbalanced,
}

impl fmt::Display for CalcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("formula does not compile"),
            Self::UnknownSymbol(name) => write!(f, "unknown symbol {name:?}"),
            Self::UnexpectedChar { at, found } => write!(f, "unexpected {found:?} at {at}"),
            Self::Unbalanced => f.write_str("unclosed parenthesis"),
        }
    }
}

impl std::error::Error for CalcError {}

/// Name lookups the compiler needs; every method returns `None` for a name the tables do not hold.
pub trait CalcSymbolResolver {
    /// Index of a skills.txt row by its `skill` name.
    fn skill_index(&self, name: &[u8]) -> Option<i32>;
    /// Index of a missiles.txt row by name.
    fn missile_index(&self, name: &[u8]) -> Option<i32>;
    /// Index of an itemstatcost.txt row by `Stat` name.
    fn stat_index(&self, name: &[u8]) -> Option<i32>;
    /// Code of a skillcalc.txt row by its `code` (`lvl`, `par1`, `ln12`, ...).
    fn skill_calc_code(&self, name: &[u8]) -> Option<i32>;
    /// Code of a misscalc.txt row by its `code`.
    fn missile_calc_code(&self, name: &[u8]) -> Option<i32>;
    /// Whether the skills.txt column header is loaded, so missile formulas can name skill columns.
    fn has_skills_columns(&self) -> bool {
        false
    }
    /// Index of a skills.txt column header by name.
    fn skills_column_index(&self, _name: &[u8]) -> Option<i32> {
        None
    }
    /// Whether the tables use the D2R schema (`sksrc` is callable from missile formulas).
    fn uses_d2r_schema(&self) -> bool {
        false
    }
}

/// The first four bytes of `text` up to its end, padded with spaces, as a little-endian code.
pub fn pad_code(text: &[u8]) -> u32 {
    let mut code = [b' '; 4];
    for (slot, &byte) in code.iter_mut().zip(text.iter().take_while(|&&b| b != 0)) {
        *slot = byte;
    }
    u32::from_le_bytes(code)
}

/// The formula column vocabulary: function names, their argument counts and how plain names resolve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalcKind {
    /// Skill and skill description formulas.
    Skills,
    /// Missile formulas.
    Missiles,
    /// Item property formulas.
    Items,
}

/// A name resolved while compiling; `known` is false when the tables do not hold it.
#[derive(Clone, Copy)]
struct Operand {
    value: i32,
    constant: bool,
    known: bool,
}

impl Operand {
    const UNKNOWN: Self = Self { value: -1, constant: false, known: false };

    fn found(value: i32, constant: bool) -> Self {
        Self { value, constant, known: true }
    }

    fn calc_code(code: Option<i32>) -> Self {
        code.map_or(Self::UNKNOWN, |code| Self::found(code, false))
    }

    fn index_or_calc(index: Option<i32>, calc: Option<i32>) -> Self {
        index.map_or_else(|| Self::calc_code(calc), |index| Self::found(index, true))
    }
}

impl CalcKind {
    fn function(self, name: &[u8]) -> i32 {
        let names: &[&[u8]] = match self {
            Self::Skills => &[b"min", b"max", b"rand", b"skill", b"miss", b"stat", b"sklvl"],
            Self::Missiles => &[b"min", b"max", b"rand", b"skill", b"miss"],
            Self::Items => &[b"min", b"max", b"rand", b"stat"],
        };
        names.iter().position(|n| n.eq_ignore_ascii_case(name)).map_or(-1, |i| i as i32)
    }

    fn arg_count(self, function: u32) -> i32 {
        match self {
            Self::Skills if function == 6 => 3,
            _ => 2,
        }
    }

    /// Resolves a name read as an operand; `op` and `value` describe the top of the operator stack.
    fn operand(self, r: &dyn CalcSymbolResolver, name: &[u8], op: u8, value: u32) -> Operand {
        let in_call = op == OP_CALL;
        let skill_calc = || r.skill_calc_code(name);
        let missile = || Operand::index_or_calc(r.missile_index(name), r.missile_calc_code(name));
        let stat = || {
            if let Some(index) = r.stat_index(name) {
                Operand::found(index, true)
            } else if name.eq_ignore_ascii_case(b"accr") {
                Operand::found(0, false)
            } else if name.eq_ignore_ascii_case(b"base") {
                Operand::found(1, false)
            } else if name.eq_ignore_ascii_case(b"mod") {
                Operand::found(2, false)
            } else {
                Operand { value: 0, constant: false, known: false }
            }
        };
        match self {
            Self::Skills => match (in_call, value) {
                (true, 3 | 6) => Operand::index_or_calc(r.skill_index(name), skill_calc()),
                (true, 4) => missile(),
                (true, 5) => stat(),
                _ => Operand::calc_code(skill_calc()),
            },
            Self::Missiles => match (in_call, value) {
                (true, 3) if r.has_skills_columns() => Operand::index_or_calc(r.skills_column_index(name), skill_calc()),
                (true, 4) => missile(),
                _ => Operand::calc_code(r.missile_calc_code(name)),
            },
            Self::Items => {
                if in_call && value == 3 {
                    stat()
                } else {
                    Operand::found(0, false)
                }
            }
        }
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Open,
    Close,
    Comma,
    Plus,
    Minus,
    Star,
    Slash,
    Question,
    Colon,
    Caret,
    LessEq,
    Less,
    GreaterEq,
    Greater,
    Equal,
    NotEqual,
    Constant(i32),
    Parameter(i32),
    Function(i32),
}

struct OpStack {
    ops: [u8; STACK],
    values: [u32; STACK],
    top: usize,
    depth: i32,
}

impl OpStack {
    /// The operator on top and its value; an empty stack reads as no operator.
    fn peek(&self) -> (u8, u32) {
        if self.top == 0 { (0, 0) } else { (self.ops[self.top - 1], self.values[self.top - 1]) }
    }
}

struct Compiler<'a> {
    text: &'a [u8],
    kind: CalcKind,
    resolver: &'a dyn CalcSymbolResolver,
    stack: OpStack,
    out: Vec<u8>,
    unknown: Option<Vec<u8>>,
}

impl Compiler<'_> {
    fn byte(&self, at: usize) -> u8 {
        self.text.get(at).copied().unwrap_or(0)
    }

    /// Reads a name: the first byte unconditionally, then bytes while `more` holds, up to 255.
    fn name(&self, mut at: usize, more: impl Fn(u8) -> bool) -> (Vec<u8>, usize) {
        let mut name = vec![self.byte(at)];
        at += 1;
        while more(self.byte(at)) {
            if name.len() < 255 {
                name.push(self.byte(at));
            }
            at += 1;
        }
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        name.truncate(end);
        (name, at)
    }

    /// Resolves a name against the operator on top of the stack and remembers the first unknown one.
    fn resolve(&mut self, name: &[u8]) -> Operand {
        let (op, value) = self.stack.peek();
        let operand = self.kind.operand(self.resolver, name, op, value);
        if !operand.known {
            self.unknown.get_or_insert_with(|| name.to_vec());
        }
        operand
    }

    fn skip_blanks(&self, mut at: usize) -> usize {
        while self.byte(at) != 0 && (is_space(self.byte(at)) || self.byte(at) == b'"') {
            at += 1;
        }
        at
    }

    fn operand_token(&mut self, name: &[u8]) -> Token {
        let operand = self.resolve(name);
        match (operand.value >= 0, operand.constant) {
            (true, true) => Token::Constant(operand.value),
            (true, false) => Token::Parameter(operand.value),
            (false, _) => Token::Constant(0),
        }
    }

    /// The next token and the position after it, or `None` at the end of the formula.
    fn token(&mut self, at: usize) -> Option<(Token, usize)> {
        let mut at = self.skip_blanks(at);
        let first = self.byte(at);
        if first.is_ascii_digit() {
            let mut value = (first - b'0') as i32;
            at += 1;
            while self.byte(at).is_ascii_digit() {
                value = value.wrapping_mul(10).wrapping_add((self.byte(at) - b'0') as i32);
                at += 1;
            }
            return Some((Token::Constant(value), at));
        }
        if first == b'\'' {
            let (name, mut at) = self.name(at + 1, |b| b != 0 && b != b'\'');
            if self.byte(at) != 0 {
                at += 1;
            }
            return Some((self.operand_token(&name), at));
        }
        if first.is_ascii_alphabetic() {
            let (name, mut after) = self.name(at, |b| b.is_ascii_alphanumeric());
            while self.byte(after) != 0 && is_space(self.byte(after)) {
                after += 1;
            }
            if self.byte(after) == b'(' {
                if self.kind == CalcKind::Missiles && self.resolver.uses_d2r_schema() && name.eq_ignore_ascii_case(b"sksrc") {
                    return Some((Token::Function(3), after + 1));
                }
                let function = self.kind.function(&name);
                if function >= 0 {
                    return Some((Token::Function(function), after + 1));
                }
            }
            return Some((self.operand_token(&name), after));
        }
        let next = self.byte(at + 1);
        let token = match first {
            b'(' => Token::Open,
            b')' => Token::Close,
            b'+' => Token::Plus,
            b'-' => Token::Minus,
            b'*' => Token::Star,
            b'/' => Token::Slash,
            b'?' => Token::Question,
            b':' => Token::Colon,
            b'^' => Token::Caret,
            b',' => Token::Comma,
            b'<' if next == b'=' => return Some((Token::LessEq, at + 2)),
            b'<' => Token::Less,
            b'>' if next == b'=' => return Some((Token::GreaterEq, at + 2)),
            b'>' => Token::Greater,
            b'!' if next == b'=' => return Some((Token::NotEqual, at + 2)),
            b'=' if next == b'=' => return Some((Token::Equal, at + 2)),
            b'.' => {
                let (name, at) = self.name(at + 1, |b| b.is_ascii_alphanumeric());
                let operand = self.resolve(&name);
                return (operand.value >= 0).then_some((Token::Constant(operand.value), at));
            }
            _ => return None,
        };
        Some((token, at + 1))
    }

    fn operands(&self, op: u8, value: u32, call_args: bool) -> i32 {
        match op {
            OP_TERNARY => 3,
            OP_LT..=OP_POW => 2,
            OP_NEG => 1,
            OP_CALL if call_args => self.kind.arg_count(value),
            OP_CALL => 2,
            _ => 0,
        }
    }

    fn write_value(&mut self, base: u8, value: i32) -> Result<(), CalcError> {
        let len = self.out.len();
        if (value as u32).wrapping_add(0x80) <= 0xff {
            if len >= MAX_CODE {
                return Err(CalcError::Malformed);
            }
            self.out.extend_from_slice(&[base, value as u8]);
        } else if (value as u32).wrapping_add(0x8000) <= 0xffff {
            if len + 3 >= MAX_CODE {
                return Err(CalcError::Malformed);
            }
            self.out.push(base + 1);
            self.out.extend_from_slice(&(value as i16).to_le_bytes());
        } else {
            if len + 5 >= MAX_CODE {
                return Err(CalcError::Malformed);
            }
            self.out.push(base + 2);
            self.out.extend_from_slice(&value.to_le_bytes());
        }
        self.stack.depth += 1;
        Ok(())
    }

    /// Moves every waiting operator that binds at least as tightly as `op` to the output, then queues `op`; `OP_END` terminates the output.
    fn emit(&mut self, op: u8) -> Result<(), CalcError> {
        while self.stack.top > 0 {
            let (prev, _) = self.stack.peek();
            if prev == OP_CALL || op == OP_CALL || prev >= 0x17 || BINDING[prev as usize] < op {
                break;
            }
            let count = self.operands(prev, 0, false);
            if self.stack.depth < count || self.out.len() >= MAX_CODE {
                return Err(CalcError::Malformed);
            }
            self.out.push(prev);
            self.stack.top -= 1;
            self.stack.depth += 1 - count;
        }
        if op != OP_COLON && op != OP_SEPARATOR && op != OP_END {
            if self.stack.top >= STACK {
                return Err(CalcError::Malformed);
            }
            self.stack.ops[self.stack.top] = op;
            self.stack.values[self.stack.top] = 0;
            self.stack.top += 1;
        }
        if op == OP_END {
            if self.out.is_empty() || self.out.len() >= MAX_CODE {
                return Err(CalcError::Malformed);
            }
            self.out.push(OP_END);
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), CalcError> {
        if self.stack.top == 0 {
            return Err(CalcError::Malformed);
        }
        while self.stack.top > 0 {
            let (op, value) = self.stack.peek();
            if op == OP_PAREN {
                break;
            }
            let count = self.operands(op, value, true);
            if self.stack.depth < count || self.out.len() >= MAX_CODE {
                return Err(CalcError::Malformed);
            }
            self.stack.depth += 1 - count;
            self.out.push(op);
            if op == OP_CALL {
                if self.out.len() >= MAX_CODE {
                    return Err(CalcError::Malformed);
                }
                self.out.push(value as u8);
                break;
            }
            self.stack.top -= 1;
        }
        if self.stack.top == 0 {
            return Err(CalcError::Malformed);
        }
        match self.stack.peek().0 {
            OP_PAREN | OP_CALL => {
                self.stack.top -= 1;
                Ok(())
            }
            _ => Err(CalcError::Malformed),
        }
    }

    fn run(&mut self, strict: bool) -> Result<(), CalcError> {
        let mut at = 0;
        let mut last_was_value = false;
        let mut has_reference = false;
        while let Some((token, next)) = self.token(at) {
            at = next;
            match token {
                Token::Open => {
                    if self.stack.top >= STACK {
                        return Err(CalcError::Malformed);
                    }
                    self.stack.ops[self.stack.top] = OP_PAREN;
                    self.stack.top += 1;
                }
                Token::Close => self.close()?,
                Token::Constant(value) => {
                    self.write_value(OP_CONST, value)?;
                    last_was_value = true;
                }
                Token::Parameter(value) => {
                    self.write_value(OP_PARAM, value)?;
                    last_was_value = true;
                    has_reference = true;
                }
                Token::Function(value) => {
                    if self.stack.top >= STACK {
                        return Err(CalcError::Malformed);
                    }
                    self.stack.ops[self.stack.top] = OP_CALL;
                    self.stack.values[self.stack.top] = value as u32;
                    self.stack.top += 1;
                    last_was_value = true;
                    has_reference = true;
                }
                Token::Question => self.emit(OP_TERNARY)?,
                Token::Colon => self.emit(OP_COLON)?,
                Token::Comma => self.emit(OP_SEPARATOR)?,
                other => {
                    let op = match other {
                        Token::Plus => OP_ADD,
                        Token::Minus if last_was_value => OP_SUB,
                        Token::Minus => OP_NEG,
                        Token::Star => OP_MUL,
                        Token::Slash => OP_DIV,
                        Token::Caret => OP_POW,
                        Token::Less => OP_LT,
                        Token::LessEq => OP_LE,
                        Token::Greater => OP_GT,
                        Token::GreaterEq => OP_GE,
                        Token::Equal => OP_EQ,
                        Token::NotEqual => OP_NE,
                        _ => unreachable!("handled above"),
                    };
                    self.emit(op)?;
                    last_was_value = false;
                }
            }
        }
        if strict {
            if let Some(name) = &self.unknown {
                return Err(CalcError::UnknownSymbol(String::from_utf8_lossy(name).into_owned()));
            }
            let end = self.skip_blanks(at);
            if self.byte(end) != 0 {
                return Err(CalcError::UnexpectedChar { at: end, found: self.byte(end) as char });
            }
            if self.stack.ops[..self.stack.top].iter().any(|&op| op == OP_PAREN || op == OP_CALL) {
                return Err(CalcError::Unbalanced);
            }
        }
        self.emit(OP_END)?;
        if !has_reference {
            let value = eval_with_host(&self.out, &mut ConstantHost);
            self.out.clear();
            self.write_value(OP_CONST, value)?;
            self.emit(OP_END)?;
        }
        Ok(())
    }
}

fn compile_with(text: &[u8], kind: CalcKind, resolver: &dyn CalcSymbolResolver, strict: bool) -> Result<Vec<u8>, CalcError> {
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    let mut compiler = Compiler {
        text: &text[..end],
        kind,
        resolver,
        stack: OpStack { ops: [0; STACK], values: [0; STACK], top: 0, depth: 0 },
        out: Vec::new(),
        unknown: None,
    };
    compiler.run(strict)?;
    Ok(compiler.out)
}

/// Compiles a formula cell exactly as the shipped `.bin` tables encode it: unknown names become 0 and an unknown character ends the formula.
pub fn compile(text: &[u8], kind: CalcKind, resolver: &dyn CalcSymbolResolver) -> Result<Vec<u8>, CalcError> {
    compile_with(text, kind, resolver, false)
}

/// Compiles a formula cell and rejects unknown names, unknown characters and unclosed parentheses.
pub fn compile_strict(text: &[u8], kind: CalcKind, resolver: &dyn CalcSymbolResolver) -> Result<Vec<u8>, CalcError> {
    compile_with(text, kind, resolver, true)
}

/// Method calls and parameter reads for the bytecode evaluator.
pub trait CalcHost {
    /// The parameter callback for opcodes 4, 5 and 6; the code is truncated to a byte.
    fn param(&mut self, code: u8) -> i32;
    /// Method `index` called with the popped operands, oldest first.
    fn method(&mut self, index: usize, a: i32, b: i32, c: i32) -> i32;
    /// The method's argument count, `None` past the table.
    fn arg_count(&self, index: usize) -> Option<u8>;
}

struct ConstantHost;

impl CalcHost for ConstantHost {
    fn param(&mut self, _code: u8) -> i32 {
        0
    }

    fn method(&mut self, _index: usize, _a: i32, _b: i32, _c: i32) -> i32 {
        0
    }

    fn arg_count(&self, _index: usize) -> Option<u8> {
        None
    }
}

/// Evaluates stack bytecode: empty pops read 0, full stacks drop pushes, division by zero gives 0, nonpositive powers give 1, and running off the end gives 0.
pub fn eval_with_host<H: CalcHost + ?Sized>(code: &[u8], host: &mut H) -> i32 {
    let len = code.len();
    if len == 0 {
        return 0;
    }
    let mut stack = [0i32; STACK];
    let mut n = 0usize;
    let pop = |stack: &[i32; STACK], n: &mut usize| -> i32 {
        if *n == 0 {
            0
        } else {
            *n -= 1;
            stack[*n]
        }
    };
    let push = |stack: &mut [i32; STACK], n: &mut usize, value: i32| {
        if *n < STACK {
            stack[*n] = value;
            *n += 1;
        }
    };
    let byte = |at: usize| code.get(at).copied().unwrap_or(0);
    let half = |at: usize| i16::from_le_bytes([byte(at), byte(at + 1)]);
    let word = |at: usize| i32::from_le_bytes([byte(at), byte(at + 1), byte(at + 2), byte(at + 3)]);
    let mut pc = 0usize;
    loop {
        let operand = pc + 1;
        let mut next = operand;
        match code[pc] {
            op @ (4..=9) => {
                if operand >= len {
                    return 0;
                }
                let (value, size) = match op {
                    4 => (host.param(byte(operand)), 1),
                    5 => (host.param(half(operand) as u8), 2),
                    6 => (host.param(word(operand) as u8), 4),
                    7 => (i32::from(byte(operand) as i8), 1),
                    8 => (i32::from(half(operand)), 2),
                    _ => (word(operand), 4),
                };
                push(&mut stack, &mut n, value);
                next = operand + size;
            }
            OP_CALL => {
                let index = usize::from(byte(operand));
                next = operand + 1;
                match host.arg_count(index) {
                    Some(3) => {
                        let c = pop(&stack, &mut n);
                        let b = pop(&stack, &mut n);
                        let a = pop(&stack, &mut n);
                        let value = host.method(index, a, b, c);
                        push(&mut stack, &mut n, value);
                    }
                    Some(count @ 0..=2) => {
                        let (a, b) = match count {
                            2 => {
                                let b = pop(&stack, &mut n);
                                (pop(&stack, &mut n), b)
                            }
                            1 => (pop(&stack, &mut n), 0),
                            _ => (0, 0),
                        };
                        let value = host.method(index, a, b, 0);
                        push(&mut stack, &mut n, value);
                    }
                    _ => push(&mut stack, &mut n, 0),
                }
            }
            op @ OP_LT..=OP_POW => {
                let b = pop(&stack, &mut n);
                let a = pop(&stack, &mut n);
                let value = match op {
                    OP_LT => i32::from(a < b),
                    OP_GT => i32::from(a > b),
                    OP_LE => i32::from(a <= b),
                    OP_GE => i32::from(a >= b),
                    OP_EQ => i32::from(a == b),
                    OP_NE => i32::from(a != b),
                    OP_ADD => a.wrapping_add(b),
                    OP_SUB => a.wrapping_sub(b),
                    OP_MUL => a.wrapping_mul(b),
                    OP_DIV if b == 0 => 0,
                    OP_DIV => a.wrapping_div(b),
                    _ if b > 0 => (1..b).fold(a, |acc, _| acc.wrapping_mul(a)),
                    _ => 1,
                };
                push(&mut stack, &mut n, value);
            }
            OP_NEG => {
                let a = pop(&stack, &mut n);
                push(&mut stack, &mut n, a.wrapping_neg());
            }
            OP_TERNARY => {
                let c = pop(&stack, &mut n);
                let b = pop(&stack, &mut n);
                let value = if n == 0 {
                    c
                } else {
                    n -= 1;
                    if stack[n] == 0 { c } else { b }
                };
                push(&mut stack, &mut n, value);
            }
            _ => return if n > 0 { stack[n - 1] } else { 0 },
        }
        pc = next;
        if pc >= len {
            return 0;
        }
    }
}

/// The skill row and level a formula is evaluated for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalcFrame {
    /// The skills.txt row id, -1 for none.
    pub skill: i32,
    /// The level `lvl` reads.
    pub level: i32,
}

impl Default for CalcFrame {
    fn default() -> Self {
        Self { skill: -1, level: 0 }
    }
}

/// The unit and table state a skill formula reads; the evaluator handles the stack, `min`, `max`, `lvl`, `ulvl`, `blvl` and formula slots.
pub trait CalcEvalContext {
    /// The row and level `eval_formula_str` and `eval_bytecode` start from.
    fn frame(&self) -> CalcFrame {
        CalcFrame::default()
    }
    /// Selects how many stat ids `stat(...)` accepts (`DataProfile::max_stat_count`).
    fn profile(&self) -> DataProfile {
        DataProfile::default()
    }
    /// The unit's character level (`ulvl`, code 0x28).
    fn character_level(&self) -> i32;
    /// A skill's level with item bonuses, 0 when absent (`skill('x'.lvl)`).
    fn skill_level(&self, skill: i32) -> i32;
    /// A skill's rank without item bonuses, 0 when absent (`blvl`, code 0x29).
    fn base_skill_level(&self, skill: i32) -> i32;
    /// A stat read by `stat(id, part)` with `part` 1 for `.base`, 2 for `.mod` and 0 otherwise; ids outside the profile never reach it.
    fn stat_value(&self, stat: i32, part: i32) -> i32;
    /// A table-driven parameter (`par1`, `ln12`, `dm12`, `edmn`, ...) of `skill` at `level`.
    fn skill_param(&mut self, _skill: i32, _code: u8, _level: i32) -> i32 {
        0
    }
    /// The bytecode of the formula slot `code` names (see [`code::is_calc_slot`]) for `skill` at `level`, `None` for no formula.
    fn skill_calc(&self, _skill: i32, _code: u8, _level: i32) -> Option<Vec<u8>> {
        None
    }
    /// A missile parameter for `miss(missile, code)` at `level`.
    fn missile_param(&mut self, _missile: i32, _code: u8, _level: i32) -> i32 {
        0
    }
    /// A draw from 0 up to but excluding `bound` for `rand(a, b)`; the default always draws 0.
    fn random_below(&mut self, _bound: i32) -> i32 {
        0
    }
}

struct ContextHost<'c> {
    ctx: &'c mut dyn CalcEvalContext,
    skill: i32,
    level: i32,
    depth: u8,
}

impl ContextHost<'_> {
    /// Resolves a parameter code for a skill at a level.
    fn param_of(&mut self, code: u8, skill: i32, level: i32) -> i32 {
        match code {
            code::LEVEL => level,
            code::CHARACTER_LEVEL => self.ctx.character_level(),
            code::BASE_LEVEL => self.ctx.base_skill_level(skill),
            slot if code::is_calc_slot(slot) => match self.ctx.skill_calc(skill, slot, level) {
                Some(bytecode) if self.depth < MAX_CALL_DEPTH => {
                    let mut inner = ContextHost { ctx: &mut *self.ctx, skill, level, depth: self.depth + 1 };
                    eval_with_host(&bytecode, &mut inner)
                }
                _ => 0,
            },
            other => self.ctx.skill_param(skill, other, level),
        }
    }
}

impl CalcHost for ContextHost<'_> {
    fn param(&mut self, code: u8) -> i32 {
        self.param_of(code, self.skill, self.level)
    }

    fn method(&mut self, index: usize, a: i32, b: i32, c: i32) -> i32 {
        match index {
            method::MIN => a.min(b),
            method::MAX => a.max(b),
            method::RAND if a >= b => a,
            method::RAND => self.ctx.random_below(b.wrapping_sub(a).wrapping_add(1)).wrapping_add(a),
            method::SKILL => {
                let level = self.ctx.skill_level(a);
                self.param_of(b as u8, a, level)
            }
            method::MISSILE => self.ctx.missile_param(a, b as u8, self.level),
            method::STAT => {
                if (0..self.ctx.profile().max_stat_count() as i32).contains(&a) {
                    self.ctx.stat_value(a, b)
                } else {
                    0
                }
            }
            _ => {
                let inner = self.param_of(b as u8, self.skill, self.level);
                self.param_of(c as u8, a, inner)
            }
        }
    }

    fn arg_count(&self, index: usize) -> Option<u8> {
        method::ARG_COUNTS.get(index).copied()
    }
}

/// Evaluates compiled bytecode for an explicit skill row and level.
pub fn eval_bytecode_for(code: &[u8], ctx: &mut dyn CalcEvalContext, frame: CalcFrame) -> i32 {
    eval_with_host(code, &mut ContextHost { ctx, skill: frame.skill, level: frame.level, depth: 0 })
}

/// Evaluates compiled bytecode for the context's own frame.
pub fn eval_bytecode(code: &[u8], ctx: &mut dyn CalcEvalContext) -> i32 {
    let frame = ctx.frame();
    eval_bytecode_for(code, ctx, frame)
}

/// Compiles a skills.txt formula cell (`skpoints`, `reqskill` calcs, ...) strictly and evaluates it for the context's frame.
pub fn eval_formula_str(formula: &str, resolver: &dyn CalcSymbolResolver, ctx: &mut dyn CalcEvalContext) -> Result<i32, CalcError> {
    let code = compile_strict(formula.as_bytes(), CalcKind::Skills, resolver)?;
    Ok(eval_bytecode(&code, ctx))
}

/// A resolver over name maps with ASCII case-insensitive names; the first entry of a name wins.
#[derive(Clone, Debug, Default)]
pub struct MapResolver {
    skills: HashMap<String, i32>,
    missiles: HashMap<String, i32>,
    stats: HashMap<String, i32>,
    skill_calc: HashMap<String, i32>,
    missile_calc: HashMap<String, i32>,
    skills_columns: Option<HashMap<String, i32>>,
    d2r_schema: bool,
}

fn key(name: &[u8]) -> String {
    String::from_utf8_lossy(name).to_ascii_lowercase()
}

fn first_wins(map: &mut HashMap<String, i32>, name: &str, index: i32) {
    map.entry(name.to_ascii_lowercase()).or_insert(index);
}

impl MapResolver {
    pub fn skill(mut self, name: &str, index: i32) -> Self {
        first_wins(&mut self.skills, name, index);
        self
    }

    pub fn missile(mut self, name: &str, index: i32) -> Self {
        first_wins(&mut self.missiles, name, index);
        self
    }

    pub fn stat(mut self, name: &str, index: i32) -> Self {
        first_wins(&mut self.stats, name, index);
        self
    }

    pub fn skill_calc(mut self, code: &str, index: i32) -> Self {
        first_wins(&mut self.skill_calc, code, index);
        self
    }

    pub fn missile_calc(mut self, code: &str, index: i32) -> Self {
        first_wins(&mut self.missile_calc, code, index);
        self
    }

    pub fn skills_column(mut self, name: &str, index: i32) -> Self {
        first_wins(self.skills_columns.get_or_insert_with(HashMap::new), name, index);
        self
    }

    pub fn d2r_schema(mut self, enabled: bool) -> Self {
        self.d2r_schema = enabled;
        self
    }
}

impl CalcSymbolResolver for MapResolver {
    fn skill_index(&self, name: &[u8]) -> Option<i32> {
        self.skills.get(&key(name)).copied()
    }

    fn missile_index(&self, name: &[u8]) -> Option<i32> {
        self.missiles.get(&key(name)).copied()
    }

    fn stat_index(&self, name: &[u8]) -> Option<i32> {
        self.stats.get(&key(name)).copied()
    }

    fn skill_calc_code(&self, name: &[u8]) -> Option<i32> {
        self.skill_calc.get(&key(name)).copied()
    }

    fn missile_calc_code(&self, name: &[u8]) -> Option<i32> {
        self.missile_calc.get(&key(name)).copied()
    }

    fn has_skills_columns(&self) -> bool {
        self.skills_columns.is_some()
    }

    fn skills_column_index(&self, name: &[u8]) -> Option<i32> {
        self.skills_columns.as_ref()?.get(&key(name)).copied()
    }

    fn uses_d2r_schema(&self) -> bool {
        self.d2r_schema
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver() -> MapResolver {
        let mut r = MapResolver::default()
            .skill("Alpha Strike", 1)
            .skill("Beta Guard", 2)
            .skill("Gamma Aura", 3)
            .missile("Bolt", 5)
            .missile_calc("par1", 8)
            .stat("strength", 0)
            .stat("tohit", 19)
            .stat("ext_low", 511)
            .stat("ext_high", 538)
            .stat("accr", 600)
            .skill_calc("ln12", 0)
            .skill_calc("dm12", 1)
            .skill_calc("lvl", 0x10)
            .skill_calc("edmn", 0x11)
            .skill_calc("ulvl", 0x28)
            .skill_calc("blvl", 0x29)
            .skill_calc("clc1", 0x37)
            .skill_calc("skpt", 0x48);
        for i in 1..=8 {
            r = r.skill_calc(&format!("par{i}"), 7 + i);
        }
        r
    }

    fn compiled(text: &str) -> Vec<u8> {
        compile(text.as_bytes(), CalcKind::Skills, &resolver()).unwrap()
    }

    #[derive(Default)]
    struct Unit {
        frame: Option<CalcFrame>,
        profile: Option<DataProfile>,
        char_level: i32,
        levels: HashMap<i32, i32>,
        base: HashMap<i32, i32>,
        stats: HashMap<i32, i32>,
        params: HashMap<i32, [i32; 8]>,
        slots: HashMap<(i32, u8), Vec<u8>>,
        draws: Vec<i32>,
        mod_bonus: HashMap<i32, i32>,
    }

    impl CalcEvalContext for Unit {
        fn frame(&self) -> CalcFrame {
            self.frame.unwrap_or_default()
        }

        fn profile(&self) -> DataProfile {
            self.profile.unwrap_or(DataProfile::D2r34Extended)
        }

        fn character_level(&self) -> i32 {
            self.char_level
        }

        fn skill_level(&self, skill: i32) -> i32 {
            self.levels.get(&skill).copied().unwrap_or(0)
        }

        fn base_skill_level(&self, skill: i32) -> i32 {
            self.base.get(&skill).copied().unwrap_or(0)
        }

        fn stat_value(&self, stat: i32, part: i32) -> i32 {
            let bonus = if part == STAT_PART_MOD { self.mod_bonus.get(&stat).copied().unwrap_or(0) } else { 0 };
            self.stats.get(&stat).copied().unwrap_or(0) + bonus
        }

        fn skill_param(&mut self, skill: i32, code: u8, level: i32) -> i32 {
            let Some(p) = self.params.get(&skill) else { return 0 };
            match code {
                0 if level <= 0 => 0,
                0 => (level - 1) * p[1] + p[0],
                1 if level <= 0 => 0,
                1 => (level * 0x6E / (level + 6)).wrapping_mul(p[1] - p[0]) / 100 + p[0],
                8..=0xF => p[usize::from(code - 8)],
                _ => 0,
            }
        }

        fn skill_calc(&self, skill: i32, code: u8, _level: i32) -> Option<Vec<u8>> {
            self.slots.get(&(skill, code)).cloned()
        }

        fn random_below(&mut self, bound: i32) -> i32 {
            self.draws.push(bound);
            bound - 1
        }
    }

    impl Unit {
        fn with_frame(skill: i32, level: i32) -> Self {
            Self { frame: Some(CalcFrame { skill, level }), ..Self::default() }
        }

        fn eval(&mut self, formula: &str) -> i32 {
            eval_formula_str(formula, &resolver(), self).unwrap_or_else(|e| panic!("{formula}: {e}"))
        }
    }

    #[test]
    fn constants_fold_into_the_bytecode_the_server_tables_hold() {
        let skills = |text: &str| compiled(text);
        assert_eq!(skills("1+2*3"), [7, 7, 0]);
        assert_eq!(skills("(1+2)*3"), [7, 9, 0]);
        assert_eq!(skills("2^3"), [7, 8, 0]);
        assert_eq!(skills("-5"), [7, 0xfb, 0]);
        assert_eq!(skills("10/0"), [7, 0, 0]);
        assert_eq!(skills("3>3"), [7, 0, 0]);
        assert_eq!(skills("3>=3"), [7, 1, 0]);
        assert_eq!(skills("2<3"), [7, 1, 0]);
        assert_eq!(skills("1?2:3"), [7, 2, 0]);
        assert_eq!(skills("300"), [8, 0x2c, 1, 0]);
        assert_eq!(skills("100000"), [9, 0xa0, 0x86, 1, 0, 0]);
        assert_eq!(skills("\"4\""), [7, 4, 0]);
        assert_eq!(skills("(1"), [7, 1, 0]);
        assert_eq!(skills("1 = 2"), [7, 1, 0]);
    }

    #[test]
    fn parameters_and_calls_encode_like_the_server_tables() {
        assert_eq!(compiled("ln12"), [4, 0, 0]);
        assert_eq!(compiled("ln12+1"), [4, 0, 7, 1, 16, 0]);
        assert_eq!(compiled("min(1,2)"), [7, 1, 7, 2, 1, 0, 0]);
        assert_eq!(compiled("skill('Alpha Strike'.ln12)"), [7, 1, 7, 0, 1, 3, 0]);
        assert_eq!(compiled("sklvl(1,2,3)"), [7, 1, 7, 2, 7, 3, 1, 6, 0]);
        assert_eq!(compiled("stat('strength'.base)"), [7, 0, 7, 1, 1, 5, 0]);
        let items = compile(b"stat('strength'.mod)", CalcKind::Items, &resolver()).unwrap();
        assert_eq!(items, [7, 0, 7, 2, 1, 3, 0]);
        assert_eq!(compile(b"other", CalcKind::Items, &resolver()).unwrap(), [4, 0, 0]);
    }

    #[test]
    fn missile_formulas_resolve_skill_columns_and_sksrc() {
        let r = resolver().skills_column("mana", 4).d2r_schema(true);
        let miss = |text: &str| compile(text.as_bytes(), CalcKind::Missiles, &r).unwrap();
        assert_eq!(miss("skill('mana'.par1)"), [7, 4, 7, 8, 1, 3, 0]);
        assert_eq!(miss("sksrc(1,2)"), [7, 1, 7, 2, 1, 3, 0]);
        assert_eq!(miss("par1"), [4, 8, 0]);
    }

    #[test]
    fn arithmetic_precedence_ternary_and_min_max_evaluate() {
        let mut u = Unit::with_frame(1, 5);
        assert_eq!(u.eval("2 + 3 * 4 - 1"), 13);
        assert_eq!(u.eval("lvl * 2 + 1"), 11);
        assert_eq!(u.eval("(lvl + 1) * 2"), 12);
        assert_eq!(u.eval("lvl ^ 2"), 25);
        assert_eq!(u.eval("lvl / 2"), 2);
        assert_eq!(u.eval("lvl / (lvl - 5)"), 0, "division by zero reads 0");
        assert_eq!(u.eval("-lvl + 1"), -4);
        assert_eq!(u.eval("(lvl >= 5) ? 10 : 20"), 10);
        assert_eq!(u.eval("(lvl > 5) ? 10 : 20"), 20);
        assert_eq!(u.eval("(lvl == 5) ? (lvl * 2) : (lvl + 100)"), 10);
        assert_eq!(u.eval("(lvl != 5) ? 1 : ((lvl < 6) ? 2 : 3)"), 2);
        assert_eq!(u.eval("lvl >= 5 ? 10 : 20"), 0, "the game binds ?: tighter than a comparison: lvl >= (5 ? 10 : 20)");
        assert_eq!(u.eval("min(lvl, 3)"), 3);
        assert_eq!(u.eval("max(lvl, 30) + min(2, 9)"), 32);
        assert_eq!(u.eval("min(max(lvl, 1), 4)"), 4);
    }

    #[test]
    fn table_parameters_evaluate_for_the_frame_skill() {
        let mut u = Unit::with_frame(1, 3);
        u.params.insert(1, [10, 100, 7, 0, 0, 0, 0, 9]);
        assert_eq!(u.eval("ln12"), 210, "linear: (3-1)*100 + 10");
        assert_eq!(u.eval("dm12"), 3 * 0x6E / 9 * 90 / 100 + 10);
        assert_eq!(u.eval("par1 + par3 + par8"), 10 + 7 + 9);
        assert_eq!(u.eval("(par2 > par1) ? par2 : par1"), 100);
        assert_eq!(u.eval("edmn"), 0, "an unmodelled code reads the context default");
    }

    #[test]
    fn level_codes_read_the_frame_the_unit_and_other_skills() {
        let mut u = Unit::with_frame(1, 7);
        u.char_level = 31;
        u.base.insert(1, 4);
        u.levels.insert(2, 9);
        u.base.insert(2, 6);
        assert_eq!([u.eval("lvl"), u.eval("blvl"), u.eval("ulvl")], [7, 4, 31]);
        assert_eq!(u.eval("skill('Beta Guard'.lvl)"), 9);
        assert_eq!(u.eval("skill('Beta Guard'.blvl)"), 6);
        assert_eq!(u.eval("skill('Gamma Aura'.blvl)"), 0, "an absent skill reads 0");
        assert_eq!(u.eval("skill('Beta Guard'.lvl) * 10 + blvl"), 94);
    }

    #[test]
    fn skill_calls_pass_the_other_skills_total_level_to_its_parameters() {
        let mut u = Unit::with_frame(1, 1);
        u.params.insert(2, [20, 5, 0, 0, 0, 0, 0, 0]);
        u.levels.insert(2, 4);
        assert_eq!(u.eval("skill('Beta Guard'.ln12)"), 35, "(4-1)*5 + 20");
        assert_eq!(u.eval("skill('Beta Guard'.par1)"), 20);
        u.base.insert(1, 3);
        assert_eq!(u.eval("sklvl('Beta Guard', .blvl, .ln12)"), 30, "inner is this skill's base rank 3, then Beta Guard's ln12 at level 3");
    }

    #[test]
    fn stat_reads_use_ids_and_part_selectors() {
        let mut u = Unit::with_frame(1, 1);
        u.stats.insert(0, 25);
        u.stats.insert(19, 140);
        assert_eq!(u.eval("stat('strength'.base)"), 25);
        assert_eq!(u.eval("stat('strength'.mod) + stat('tohit'.base)"), 165);
        u.mod_bonus.insert(0, 5);
        assert_eq!([u.eval("stat('strength'.base)"), u.eval("stat('strength'.mod)"), u.eval("stat(0, 0)")], [25, 30, 25], "the part selector reaches the context");
        assert_eq!(u.eval("(stat('strength'.base) >= 20) ? 2 : 1"), 2);
        assert_eq!(u.eval("stat('accr'.base)"), 0, "an id with no stored value reads 0");
    }

    #[test]
    fn extended_stat_ids_resolve_through_the_resolver_and_the_profile() {
        let code = compiled("stat('ext_low'.base) + stat('ext_high'.base)");
        let mut extended = Unit::with_frame(1, 1);
        extended.stats.insert(511, 3);
        extended.stats.insert(538, 40);
        assert_eq!(eval_bytecode(&code, &mut extended), 43);
        assert_eq!(compiled("stat('ext_high'.base)"), [8, 0x1a, 2, 7, 1, 1, 5, 0]);
        let mut vanilla = Unit::with_frame(1, 1);
        vanilla.profile = Some(DataProfile::D2r34Vanilla);
        vanilla.stats = extended.stats.clone();
        assert_eq!(eval_bytecode(&code, &mut vanilla), 0, "ids past the 9-bit range read 0");
        vanilla.stats.insert(510, 7);
        assert_eq!(vanilla.eval("stat(510, 1)"), 7, "the last 9-bit id still reads");
        let mut edge = Unit::with_frame(1, 1);
        edge.stats.insert(1022, 8);
        edge.stats.insert(1023, 9);
        assert_eq!([edge.eval("stat(1022, 1)"), edge.eval("stat(1023, 1)"), edge.eval("stat(0 - 1, 1)")], [8, 0, 0]);
    }

    #[test]
    fn dynamic_skill_point_costs_depend_on_ranks_and_levels() {
        let cost = "1 + (blvl >= 1 ? 1 : 0)";
        let mut u = Unit::with_frame(1, 0);
        assert_eq!(u.eval(cost), 1);
        u.base.insert(1, 1);
        assert_eq!(u.eval(cost), 2);
        let gated = "(ulvl >= 30) ? 2 : ((ulvl >= 12) ? 1 : 0)";
        let costs = [5, 12, 29, 30, 99].map(|level| {
            u.char_level = level;
            u.eval(gated)
        });
        assert_eq!(costs, [0, 1, 1, 2, 2], "a formula can cost 0, 1 or 2 points");
        let mut level_cost = Unit::with_frame(1, 20);
        assert_eq!(level_cost.eval("(lvl >= 20) ? 0 : 1"), 0, "a capped skill costs nothing");
        level_cost.frame = Some(CalcFrame { skill: 1, level: 19 });
        assert_eq!(level_cost.eval("(lvl >= 20) ? 0 : 1"), 1);
    }

    #[test]
    fn exclusive_skill_paths_check_the_rival_skills_rank() {
        let exclusive = "(skill('Beta Guard'.blvl) == 0) ? 1 : 99";
        let mut u = Unit::with_frame(1, 0);
        assert_eq!(u.eval(exclusive), 1);
        u.base.insert(2, 3);
        assert_eq!(u.eval(exclusive), 99);
        let both = "(skill('Beta Guard'.blvl) == 0) * (skill('Gamma Aura'.blvl) == 0)";
        u.base.insert(2, 0);
        assert_eq!(u.eval(both), 1);
        u.base.insert(3, 1);
        assert_eq!(u.eval(both), 0);
    }

    #[test]
    fn skpoints_slots_evaluate_through_the_context_for_any_skill() {
        let r = resolver();
        let mut u = Unit::with_frame(1, 0);
        u.slots.insert((2, code::SKPOINTS), compile_strict(b"1 + blvl", CalcKind::Skills, &r).unwrap());
        u.base.insert(2, 3);
        u.levels.insert(2, 3);
        assert_eq!(u.eval("skill('Beta Guard'.skpt)"), 4, "the slot runs with the other skill's base rank");
        assert_eq!(u.eval("skill('Gamma Aura'.skpt)"), 0, "a skill with no slot formula reads 0");
        assert!(code::is_calc_slot(code::SKPOINTS) && !code::is_calc_slot(code::LEVEL));
    }

    #[test]
    fn calc_slots_that_call_themselves_stop_at_the_depth_limit() {
        let r = resolver();
        let mut u = Unit::with_frame(1, 0);
        u.slots.insert((1, 0x37), compile_strict(b"1 + clc1", CalcKind::Skills, &r).unwrap());
        assert_eq!(u.eval("clc1"), i32::from(MAX_CALL_DEPTH), "each level adds 1 until the cutoff returns 0");
    }

    #[test]
    fn rand_draws_from_the_context_only_for_a_real_range() {
        let mut u = Unit::with_frame(1, 1);
        assert_eq!(u.eval("rand(4, 9)"), 4 + 5, "the draw (bound-1) is offset by the lower bound");
        assert_eq!(u.draws, [6]);
        assert_eq!(u.eval("rand(9, 4)"), 9);
        assert_eq!(u.draws, [6], "an empty range draws nothing");
    }

    #[test]
    fn host_evaluation_matches_the_stack_machine_rules() {
        struct Fixed;
        impl CalcHost for Fixed {
            fn param(&mut self, code: u8) -> i32 {
                i32::from(code) * 100
            }

            fn method(&mut self, index: usize, a: i32, b: i32, c: i32) -> i32 {
                (index as i32) * 1000 + a * 100 + b * 10 + c
            }

            fn arg_count(&self, index: usize) -> Option<u8> {
                method::ARG_COUNTS.get(index).copied()
            }
        }
        assert_eq!(eval_with_host(&[], &mut Fixed), 0);
        assert_eq!(eval_with_host(&[4, 3, 0], &mut Fixed), 300);
        assert_eq!(eval_with_host(&[7, 0xfb, 7, 2, 18, 0], &mut Fixed), -10);
        assert_eq!(eval_with_host(&[7, 2, 7, 3, 7, 4, 1, 6, 0], &mut Fixed), 6000 + 234);
        assert_eq!(eval_with_host(&[7, 2, 7, 0, 20, 0], &mut Fixed), 1, "a nonpositive power is 1");
        assert_eq!(eval_with_host(&[7, 5], &mut Fixed), 0, "running off the end reads 0");
        assert_eq!(eval_with_host(&[1, 99, 0], &mut Fixed), 0, "an unknown method pushes 0");
        assert_eq!(eval_with_host(&[7, 0, 7, 8, 7, 9, 22, 0], &mut Fixed), 9);
    }

    #[test]
    fn blank_and_malformed_formulas_fail_to_compile() {
        let r = resolver();
        for text in ["", " ", ")", "1+"] {
            assert_eq!(compile(text.as_bytes(), CalcKind::Skills, &r), Err(CalcError::Malformed), "{text:?}");
            assert_eq!(compile_strict(text.as_bytes(), CalcKind::Skills, &r), Err(CalcError::Malformed), "{text:?}");
        }
        let mut u = Unit::default();
        assert_eq!(eval_formula_str("", &r, &mut u), Err(CalcError::Malformed));
        assert_eq!(eval_formula_str("lvl +", &r, &mut u), Err(CalcError::Malformed));
        let long = "1+".repeat(MAX_CODE) + "ln12";
        assert_eq!(compile(long.as_bytes(), CalcKind::Skills, &r), Err(CalcError::Malformed));
    }

    #[test]
    fn unknown_symbols_are_errors_strictly_and_zero_leniently() {
        let r = resolver();
        let mut u = Unit::with_frame(1, 4);
        assert_eq!(eval_formula_str("bogus + 1", &r, &mut u), Err(CalcError::UnknownSymbol("bogus".into())));
        assert_eq!(eval_formula_str("skill('Nope'.blvl)", &r, &mut u), Err(CalcError::UnknownSymbol("Nope".into())));
        assert_eq!(eval_formula_str("skill('Beta Guard'.nothing)", &r, &mut u), Err(CalcError::UnknownSymbol("nothing".into())));
        assert_eq!(eval_formula_str("stat('missing'.base)", &r, &mut u), Err(CalcError::UnknownSymbol("missing".into())));
        assert_eq!(eval_formula_str("lvl + firstunknown + secondunknown", &r, &mut u), Err(CalcError::UnknownSymbol("firstunknown".into())));
        assert_eq!(compile(b"bogus + 1", CalcKind::Skills, &r).unwrap(), [7, 1, 0]);
        assert_eq!(compile(b"lvl + bogus", CalcKind::Skills, &r).unwrap(), [4, 0x10, 7, 0, 16, 0]);
        assert_eq!(compile(b"other", CalcKind::Items, &r).unwrap(), [4, 0, 0]);
        assert_eq!(compile_strict(b"other", CalcKind::Items, &r).unwrap(), [4, 0, 0]);
    }

    #[test]
    fn strict_compilation_rejects_stray_characters_and_open_groups() {
        let r = resolver();
        let strict = |text: &str| compile_strict(text.as_bytes(), CalcKind::Skills, &r);
        assert_eq!(strict("1 = 2"), Err(CalcError::UnexpectedChar { at: 2, found: '=' }));
        assert_eq!(strict("lvl # 2"), Err(CalcError::UnexpectedChar { at: 4, found: '#' }));
        assert_eq!(strict("(1"), Err(CalcError::Unbalanced));
        assert_eq!(strict("min(lvl, 2"), Err(CalcError::Unbalanced));
        assert_eq!(strict("(lvl + 1) * 2").unwrap(), compiled("(lvl + 1) * 2"));
        assert_eq!(strict("\"lvl\"  ").unwrap(), [4, 0x10, 0]);
        let shown = [CalcError::Malformed, CalcError::UnknownSymbol("x".into()), CalcError::Unbalanced, CalcError::UnexpectedChar { at: 1, found: '#' }];
        assert!(shown.iter().all(|e| !e.to_string().is_empty()));
    }

    #[test]
    fn a_formula_over_the_size_limit_is_malformed_not_truncated() {
        let r = resolver();
        let big = format!("lvl{}", "+lvl".repeat(MAX_CODE));
        assert_eq!(compile_strict(big.as_bytes(), CalcKind::Skills, &r), Err(CalcError::Malformed));
        let fits = format!("lvl{}", "+lvl".repeat(20));
        assert!(compile_strict(fits.as_bytes(), CalcKind::Skills, &r).unwrap().len() < MAX_CODE);
        assert_eq!(pad_code(b"lvl"), u32::from_le_bytes(*b"lvl "));
        assert_eq!(pad_code(b"par12"), u32::from_le_bytes(*b"par1"));
    }

    #[test]
    fn map_resolver_matches_names_without_case_and_keeps_the_first_row() {
        let r = MapResolver::default().skill("Alpha Strike", 4).skill("alpha strike", 9).stat("MaxHP", 7);
        assert_eq!(r.skill_index(b"ALPHA STRIKE"), Some(4));
        assert_eq!(r.stat_index(b"maxhp"), Some(7));
        assert_eq!(r.skill_index(b"beta"), None);
        assert!(!r.has_skills_columns() && r.skills_column_index(b"x").is_none() && !r.uses_d2r_schema());
    }

    #[test]
    fn stat_accr_selector_compiles_strictly_to_part_zero() {
        // Real itemstatcost.txt has no stat named "accr"; .accr is the accrued (part 0) selector.
        let r = MapResolver::default().stat("strength", 0);
        let strict = compile_strict(b"stat('strength'.accr)", CalcKind::Skills, &r).expect("accr compiles strictly");
        let lenient = compile(b"stat('strength'.accr)", CalcKind::Skills, &r).expect("accr compiles leniently");
        assert_eq!(strict, lenient);
        let mut u = Unit::with_frame(1, 4);
        u.stats.insert(0, 77);
        assert_eq!(eval_formula_str("stat('strength'.accr)", &r, &mut u).unwrap(), 77);
        assert_eq!(eval_formula_str("stat('strength'.base)", &r, &mut u).unwrap(), 77);
        assert_eq!(
            compile_strict(b"stat('strength'.bogus)", CalcKind::Skills, &r),
            Err(CalcError::UnknownSymbol("bogus".into()))
        );
    }
}
