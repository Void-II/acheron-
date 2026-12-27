//! Minimal JSON value, parser and serializer. Std only, emoji/unicode safe.

use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

pub fn obj(pairs: Vec<(&str, J)>) -> J {
    J::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}
pub fn s(v: &str) -> J {
    J::Str(v.to_string())
}
pub fn n(v: i64) -> J {
    J::Num(v as f64)
}
pub fn b(v: bool) -> J {
    J::Bool(v)
}
pub fn arr(v: Vec<J>) -> J {
    J::Arr(v)
}

static EMPTY_ARR: &[J] = &[];

impl J {
    pub fn parse(input: &str) -> Result<J, String> {
        let chars: Vec<char> = input.chars().collect();
        let mut p = Parser { chars, pos: 0 };
        p.skip_ws();
        let v = p.value(0)?;
        p.skip_ws();
        if p.pos != p.chars.len() {
            return Err(format!("trailing characters at position {}", p.pos));
        }
        Ok(v)
    }

    pub fn stringify(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, false, 0);
        out
    }

    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, true, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, pretty: bool, indent: usize) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            J::Num(v) => {
                if !v.is_finite() {
                    out.push_str("null");
                } else if *v == v.trunc() && v.abs() < 9_007_199_254_740_992.0 {
                    let _ = write!(out, "{}", *v as i64);
                } else {
                    let _ = write!(out, "{}", v);
                }
            }
            J::Str(v) => write_string(out, v),
            J::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        out.push_str(&"  ".repeat(indent + 1));
                    }
                    item.write(out, pretty, indent + 1);
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(indent));
                }
                out.push(']');
            }
            J::Obj(pairs) => {
                if pairs.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        out.push_str(&"  ".repeat(indent + 1));
                    }
                    write_string(out, k);
                    out.push(':');
                    if pretty {
                        out.push(' ');
                    }
                    v.write(out, pretty, indent + 1);
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(indent));
                }
                out.push('}');
            }
        }
    }

    pub fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(pairs) => pairs.iter().rev().find(|(key, _)| key == k).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Insert or replace a key (no-op converted to object if not an object).
    pub fn set(&mut self, k: &str, v: J) {
        if !matches!(self, J::Obj(_)) {
            *self = J::Obj(Vec::new());
        }
        if let J::Obj(pairs) = self {
            if let Some(slot) = pairs.iter_mut().find(|(key, _)| key == k) {
                slot.1 = v;
            } else {
                pairs.push((k.to_string(), v));
            }
        }
    }

    pub fn get_str(&self, k: &str) -> &str {
        self.get(k).map(|v| v.as_str()).unwrap_or("")
    }
    pub fn get_i64(&self, k: &str) -> i64 {
        self.get(k).map(|v| v.as_i64()).unwrap_or(0)
    }
    pub fn get_bool(&self, k: &str) -> bool {
        self.get(k).map(|v| v.as_bool()).unwrap_or(false)
    }
    pub fn get_arr(&self, k: &str) -> &[J] {
        match self.get(k) {
            Some(J::Arr(items)) => items,
            _ => EMPTY_ARR,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            J::Str(v) => v,
            _ => "",
        }
    }
    pub fn as_i64(&self) -> i64 {
        match self {
            J::Num(v) => *v as i64,
            J::Str(v) => v.trim().parse::<i64>().unwrap_or(0),
            J::Bool(v) => {
                if *v {
                    1
                } else {
                    0
                }
            }
            _ => 0,
        }
    }
    pub fn as_bool(&self) -> bool {
        match self {
            J::Bool(v) => *v,
            J::Num(v) => *v != 0.0,
            J::Str(v) => matches!(v.as_str(), "true" | "1" | "yes"),
            _ => false,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, J::Null)
    }
}

impl Default for J {
    fn default() -> Self {
        J::Obj(Vec::new())
    }
}

fn write_string(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, want: char) -> Result<(), String> {
        self.skip_ws();
        if self.next() == Some(want) {
            Ok(())
        } else {
            Err(format!("expected '{}' at position {}", want, self.pos))
        }
    }
    fn literal(&mut self, lit: &str) -> Result<(), String> {
        for c in lit.chars() {
            if self.next() != Some(c) {
                return Err(format!("invalid literal at position {}", self.pos));
            }
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<J, String> {
        if depth > 200 {
            return Err("JSON nesting too deep".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(J::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = self.string()?;
                    self.expect(':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    self.skip_ws();
                    match self.next() {
                        Some(',') => continue,
                        Some('}') => break,
                        _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
                    }
                }
                Ok(J::Obj(pairs))
            }
            Some('[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(J::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.next() {
                        Some(',') => continue,
                        Some(']') => break,
                        _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
                    }
                }
                Ok(J::Arr(items))
            }
            Some('"') => Ok(J::Str(self.string()?)),
            Some('t') => {
                self.literal("true")?;
                Ok(J::Bool(true))
            }
            Some('f') => {
                self.literal("false")?;
                Ok(J::Bool(false))
            }
            Some('n') => {
                self.literal("null")?;
                Ok(J::Null)
            }
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            _ => Err(format!("unexpected character at position {}", self.pos)),
        }
    }

    fn number(&mut self) -> Result<J, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-')) {
            self.pos += 1;
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        text.parse::<f64>()
            .map(J::Num)
            .map_err(|_| format!("invalid number '{}'", text))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self.next().ok_or("truncated \\u escape")?;
            let d = c.to_digit(16).ok_or("invalid \\u escape")?;
            v = v * 16 + d;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.next() != Some('"') {
            return Err(format!("expected string at position {}", self.pos));
        }
        let mut out = String::new();
        loop {
            let c = self.next().ok_or("unterminated string")?;
            match c {
                '"' => break,
                '\\' => match self.next().ok_or("unterminated escape")? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{08}'),
                    'f' => out.push('\u{0c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hi = self.hex4()?;
                        if (0xD800..0xDC00).contains(&hi) {
                            // High surrogate: try to read a low surrogate.
                            if self.peek() == Some('\\') {
                                let save = self.pos;
                                self.pos += 1;
                                if self.next() == Some('u') {
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                        continue;
                                    }
                                }
                                self.pos = save;
                            }
                            out.push('\u{FFFD}');
                        } else if (0xDC00..0xE000).contains(&hi) {
                            out.push('\u{FFFD}');
                        } else {
                            out.push(char::from_u32(hi).unwrap_or('\u{FFFD}'));
                        }
                    }
                    other => return Err(format!("invalid escape '\\{}'", other)),
                },
                c if (c as u32) < 0x20 => return Err("control character in string".to_string()),
                c => out.push(c),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_emoji_and_escapes() {
        let v = obj(vec![
            ("name", s("🔥 Mahdi \"x\" \\ \n\t\u{1}")),
            ("n", n(-42)),
            ("f", J::Num(1.5)),
            ("ok", b(true)),
            ("list", arr(vec![s("🚀"), J::Null])),
            ("nested", obj(vec![("emoji", s("🇳🇱"))])),
        ]);
        let text = v.stringify();
        let back = J::parse(&text).unwrap();
        assert_eq!(v, back);
        assert_eq!(back.get_str("name"), "🔥 Mahdi \"x\" \\ \n\t\u{1}");
        assert_eq!(back.get_i64("n"), -42);
        assert!(back.get_bool("ok"));
        assert_eq!(back.get_arr("list").len(), 2);
        let pretty_back = J::parse(&v.pretty()).unwrap();
        assert_eq!(v, pretty_back);
    }

    #[test]
    fn parse_surrogate_pair_and_defaults() {
        let v = J::parse(r#"{"a":"\ud83d\udd25","b":2}"#).unwrap();
        assert_eq!(v.get_str("a"), "🔥");
        assert_eq!(v.get_str("missing"), "");
        assert_eq!(v.get_i64("missing"), 0);
        assert!(!v.get_bool("missing"));
        assert!(v.get_arr("missing").is_empty());
        assert!(J::parse("{bad").is_err());
        assert!(J::parse("{} extra").is_err());
    }
}
