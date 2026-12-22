//! A JSON reader with the exact acceptance rules of JavaScript `JSON.parse`, and a serializer that
//! reproduces `JSON.stringify` byte for byte for the only shapes the trust core accepts.
//!
//! Strings keep their UTF-16 code units, so a lone surrogate (legal in `JSON.parse`) never compares
//! equal to a well-formed key identifier. Numbers keep their source text: the trust core accepts only
//! safe non-negative integers written canonically, and every other number leads to the same refusal
//! as in the reference (a non-canonical text, or a failed integer check, give one and the same reason).

/// Maximum nesting accepted. A header is at most 256 bytes, so a parsable header nests at most 128
/// reference can parse is parsed here; deeper payloads or bodies are refused, as the reference also
/// refuses them (with the same reason) once parsed.
const MAX_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Source text of the number, already checked against the JSON number grammar.
    Num(String),
    /// UTF-16 code units of the decoded string.
    Str(Vec<u16>),
    Arr(Vec<Value>),
    /// Members in source order; duplicates are kept, lookups take the last one like `JSON.parse`.
    Obj(Vec<(Vec<u16>, Value)>),
}

pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

impl Value {
    /// Property access `value.key` for an object, `None` otherwise (`undefined`).
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(members) => {
                let k: Vec<u16> = key.encode_utf16().collect();
                members.iter().rev().find(|(name, _)| *name == k).map(|(_, v)| v)
            }
            _ => None,
        }
    }

    /// The string as Rust text, when it is well-formed UTF-16.
    pub fn as_string(&self) -> Option<String> {
        match self {
            Value::Str(units) => String::from_utf16(units).ok(),
            _ => None,
        }
    }

    /// `Number.isSafeInteger(x) && x >= 0`, for a value that went through the canonical check.
    pub fn as_safe_uint(&self) -> Option<u64> {
        match self {
            Value::Num(text) => canonical_uint(text),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(items) => Some(items),
            _ => None,
        }
    }
}

fn canonical_uint(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.is_empty() || b.len() > 16 || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    let n: u64 = text.parse().ok()?;
    (n <= MAX_SAFE_INTEGER).then_some(n)
}

/// `JSON.parse(bytes.toString('utf8'))`: invalid UTF-8 is replaced by U+FFFD first, like Node.
pub fn parse_bytes(bytes: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(bytes);
    parse(&text)
}

/// `JSON.parse(text)`; `None` when it would throw.
pub fn parse(text: &str) -> Option<Value> {
    let chars: Vec<char> = text.chars().collect();
    let mut p = Parser { s: &chars, i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    (p.i == chars.len()).then_some(v)
}

struct Parser<'a> {
    s: &'a [char],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.i += 1;
        }
    }
    fn lit(&mut self, word: &str) -> Option<()> {
        for c in word.chars() {
            if self.peek()? != c {
                return None;
            }
            self.i += 1;
        }
        Some(())
    }
    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            'n' => self.lit("null").map(|_| Value::Null),
            't' => self.lit("true").map(|_| Value::Bool(true)),
            'f' => self.lit("false").map(|_| Value::Bool(false)),
            '"' => self.string().map(Value::Str),
            '[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == ']' {
                    self.i += 1;
                    return Some(Value::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        ',' => self.i += 1,
                        ']' => {
                            self.i += 1;
                            return Some(Value::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            '{' => {
                self.i += 1;
                let mut members = Vec::new();
                self.ws();
                if self.peek()? == '}' {
                    self.i += 1;
                    return Some(Value::Obj(members));
                }
                loop {
                    self.ws();
                    if self.peek()? != '"' {
                        return None;
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.peek()? != ':' {
                        return None;
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    members.push((key, v));
                    self.ws();
                    match self.peek()? {
                        ',' => self.i += 1,
                        '}' => {
                            self.i += 1;
                            return Some(Value::Obj(members));
                        }
                        _ => return None,
                    }
                }
            }
            '-' | '0'..='9' => self.number(),
            _ => None,
        }
    }
    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some('0'..='9')) {
            self.i += 1;
        }
        self.i - start
    }
    fn number(&mut self) -> Option<Value> {
        let start = self.i;
        if self.peek() == Some('-') {
            self.i += 1;
        }
        match self.peek()? {
            '0' => self.i += 1,
            '1'..='9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.peek() == Some('.') {
            self.i += 1;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.i += 1;
            if matches!(self.peek(), Some('+' | '-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(Value::Num(self.s[start..self.i].iter().collect()))
    }
    fn hex4(&mut self) -> Option<u16> {
        let mut n: u16 = 0;
        for _ in 0..4 {
            let d = self.peek()?.to_digit(16)? as u16;
            n = (n << 4) | d;
            self.i += 1;
        }
        Some(n)
    }
    fn string(&mut self) -> Option<Vec<u16>> {
        self.i += 1; // opening quote
        let mut out = Vec::new();
        loop {
            let c = self.peek()?;
            self.i += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        '"' => out.push(0x22),
                        '\\' => out.push(0x5c),
                        '/' => out.push(0x2f),
                        'b' => out.push(0x08),
                        'f' => out.push(0x0c),
                        'n' => out.push(0x0a),
                        'r' => out.push(0x0d),
                        't' => out.push(0x09),
                        'u' => out.push(self.hex4()?),
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => {
                    let mut buf = [0u16; 2];
                    out.extend_from_slice(c.encode_utf16(&mut buf));
                }
            }
        }
    }
}

/// `JSON.stringify(value)` for the shapes the trust core accepts: arrays, `null`, booleans, safe
/// non-negative integers written canonically, and strings of printable ASCII that need no escape.
/// Returns `None` for anything else; every such value is refused by the reference as well.
pub fn stringify_canonical(value: &Value) -> Option<String> {
    let mut out = String::new();
    write(value, &mut out)?;
    Some(out)
}

fn write(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Num(text) => {
            canonical_uint(text)?;
            out.push_str(text);
        }
        Value::Str(units) => {
            out.push('"');
            for &u in units {
                if !(0x20..=0x7e).contains(&u) || u == 0x22 || u == 0x5c {
                    return None;
                }
                out.push(u as u8 as char);
            }
            out.push('"');
        }
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        Value::Obj(_) => return None,
    }
    Some(())
}

/// The canonical check of the reference: the bytes must parse and be exactly the compact
/// serialization of what they decode to. Returns the decoded value.
pub fn canonical_value(bytes: &[u8]) -> Option<Value> {
    let v = parse_bytes(bytes)?;
    let again = stringify_canonical(&v)?;
    (again.as_bytes() == bytes).then_some(v)
}

/// `JSON.stringify` of an ASCII string that needs no escape (identifiers, base64url, role names).
pub fn quote_plain(s: &str) -> String {
    debug_assert!(s.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\'));
    format!("\"{s}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_like_javascript() {
        assert!(parse("1e999").is_some());
        assert!(parse("01").is_none());
        assert!(parse("1.").is_none());
        assert!(parse("[1,]").is_none());
        assert!(parse(" [1 , 2] ").is_some());
        assert!(parse("\"\\ud800\"").is_some());
        assert!(parse("\"\u{1}\"").is_none());
        assert!(parse("{\"a\":1,\"a\":2}").unwrap().get("a") == Some(&Value::Num("2".into())));
        assert!(parse("\u{a0}1").is_none());
        assert_eq!(parse("{\"kid\":\"\\u0041\"}").unwrap().get("kid").unwrap().as_string().unwrap(), "A");
    }

    #[test]
    fn canonical_subset() {
        assert!(canonical_value(b"[1,\"a\",null,[\"b\"]]").is_some());
        assert!(canonical_value(b"[1.0]").is_none());
        assert!(canonical_value(b"[1e3]").is_none());
        assert!(canonical_value(b"[-0]").is_none());
        assert!(canonical_value(b"[9007199254740992]").is_none());
        assert!(canonical_value(b"[9007199254740991]").is_some());
        assert!(canonical_value(b"[ 1]").is_none());
        assert!(canonical_value(b"[\"\\u0041\"]").is_none());
        assert!(canonical_value(b"[\"a/b\"]").is_some());
    }
}
