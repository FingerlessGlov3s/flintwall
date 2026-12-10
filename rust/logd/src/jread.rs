//! Reading JSON as Go's encoding/json reads it into structs: keys matched exactly or, failing that,
//! without regard to ASCII case, unknown keys skipped, a null leaving a field as it was, strings
//! with bad UTF-8 or lone surrogates read as U+FFFD. It reads straight into the caller's fields,
//! with no tree in between: a submit of 500 entries is most of what logd parses.

pub type Res<T> = Result<T, String>;

/// How deep objects and arrays may nest. Nothing logd reads goes past a few levels; a reader with
/// no limit is a stack overflow on `[[[[…`, which ends the process (L-3).
pub const MAX_DEPTH: usize = 64;

/// How many items a list read into memory may have: a filter's topics, a submit's entries. Each
/// costs far more held than its few bytes on the wire (L-3).
pub const MAX_ITEMS: usize = 10_000;

/// What an error from a limit starts with, so a caller can tell it from input that isn't JSON.
pub const OVER_LIMIT: &str = "over logd's limit";

pub struct P<'a> {
    pub b: &'a [u8],
    pub i: usize,
    depth: usize,
}

fn hexval(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'a'..=b'f' => Some((c - b'a' + 10) as u32),
        b'A'..=b'F' => Some((c - b'A' + 10) as u32),
        _ => None,
    }
}

impl<'a> P<'a> {
    pub fn new(b: &'a [u8]) -> P<'a> {
        P { b, i: 0, depth: 0 }
    }

    /// Into an object or an array, refused past MAX_DEPTH.
    fn enter(&mut self) -> Res<()> {
        if self.depth >= MAX_DEPTH {
            return Err(format!(
                "{OVER_LIMIT}: nested deeper than {MAX_DEPTH} at offset {}",
                self.i
            ));
        }
        self.depth += 1;
        Ok(())
    }

    pub fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn err<T>(&self, what: &str) -> Res<T> {
        Err(format!("{what} at offset {}", self.i))
    }

    pub fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.i).copied()
    }

    pub fn expect(&mut self, c: u8) -> Res<()> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            self.err(&format!("expected '{}'", c as char))
        }
    }

    /// The whole input is one value and nothing after it.
    pub fn end(&mut self) -> Res<()> {
        self.ws();
        if self.i != self.b.len() {
            return self.err("invalid character after top-level value");
        }
        Ok(())
    }

    /// null, which leaves a field as it was. Says whether it was one.
    pub fn null(&mut self) -> Res<bool> {
        if self.peek() == Some(b'n') {
            self.lit(b"null")?;
            return Ok(true);
        }
        Ok(false)
    }

    fn lit(&mut self, s: &[u8]) -> Res<()> {
        if self.b.len() - self.i >= s.len() && &self.b[self.i..self.i + s.len()] == s {
            self.i += s.len();
            Ok(())
        } else {
            self.err("invalid literal")
        }
    }

    pub fn string(&mut self) -> Res<String> {
        let mut s = String::new();
        self.string_into(&mut s)?;
        Ok(s)
    }

    /// A string, appended to out: no allocation of its own.
    pub fn string_into(&mut self, out_s: &mut String) -> Res<()> {
        if self.peek() != Some(b'"') {
            return self.err("expected a string");
        }
        self.i += 1;
        let start = self.i;
        // The plain case: no escape, no control byte, valid UTF-8.
        let mut j = start;
        while j < self.b.len() {
            let c = self.b[j];
            if c == b'"' {
                if let Ok(s) = std::str::from_utf8(&self.b[start..j]) {
                    self.i = j + 1;
                    out_s.push_str(s);
                    return Ok(());
                }
                break;
            }
            if c == b'\\' || c < 0x20 {
                break;
            }
            j += 1;
        }
        let mut out: Vec<u8> = Vec::with_capacity(j - start + 16);
        loop {
            let Some(&c) = self.b.get(self.i) else {
                return self.err("unexpected end of string");
            };
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    let Some(&e) = self.b.get(self.i + 1) else {
                        return self.err("unexpected end of string");
                    };
                    self.i += 2;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let r = self.u4()?;
                            let mut ch = r;
                            if (0xd800..0xdc00).contains(&r) {
                                // A pair, or U+FFFD for a lone half
                                if self.b.get(self.i) == Some(&b'\\')
                                    && self.b.get(self.i + 1) == Some(&b'u')
                                {
                                    let save = self.i;
                                    self.i += 2;
                                    let r2 = self.u4()?;
                                    if (0xdc00..0xe000).contains(&r2) {
                                        ch = 0x10000 + ((r - 0xd800) << 10) + (r2 - 0xdc00);
                                    } else {
                                        ch = 0xfffd;
                                        self.i = save;
                                    }
                                } else {
                                    ch = 0xfffd;
                                }
                            } else if (0xdc00..0xe000).contains(&r) {
                                ch = 0xfffd;
                            }
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(
                                char::from_u32(ch)
                                    .unwrap_or('\u{fffd}')
                                    .encode_utf8(&mut buf)
                                    .as_bytes(),
                            );
                        }
                        _ => return self.err("invalid escape"),
                    }
                }
                c if c < 0x20 => return self.err("invalid character in string"),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        match String::from_utf8(out) {
            Ok(s) => out_s.push_str(&s),
            Err(e) => out_s.push_str(&String::from_utf8_lossy(e.as_bytes())),
        }
        Ok(())
    }

    /// A string given to f as it is in the input when it's plain, or decoded when it isn't.
    pub fn with_str<T>(&mut self, f: impl FnOnce(&str) -> T) -> Res<T> {
        self.ws();
        if self.b.get(self.i) == Some(&b'"') {
            let b: &'a [u8] = self.b;
            let mut j = self.i + 1;
            while j < b.len() && b[j] != b'"' && b[j] != b'\\' && b[j] >= 0x20 {
                j += 1;
            }
            if j < b.len() && b[j] == b'"' {
                if let Ok(s) = std::str::from_utf8(&b[self.i + 1..j]) {
                    self.i = j + 1;
                    return Ok(f(s));
                }
            }
        }
        let s = self.string()?;
        Ok(f(&s))
    }

    fn u4(&mut self) -> Res<u32> {
        if self.i + 4 > self.b.len() {
            return self.err("short \\u escape");
        }
        let mut v = 0;
        for k in 0..4 {
            match hexval(self.b[self.i + k]) {
                Some(h) => v = v * 16 + h,
                None => return self.err("invalid \\u escape"),
            }
        }
        self.i += 4;
        Ok(v)
    }

    /// A number's text, checked against JSON's grammar.
    pub fn number(&mut self) -> Res<&'a [u8]> {
        self.ws();
        let s = self.i;
        let b = self.b;
        let mut i = self.i;
        if b.get(i) == Some(&b'-') {
            i += 1;
        }
        match b.get(i) {
            Some(b'0') => i += 1,
            Some(b'1'..=b'9') => {
                while matches!(b.get(i), Some(b'0'..=b'9')) {
                    i += 1;
                }
            }
            _ => return self.err("invalid number"),
        }
        if b.get(i) == Some(&b'.') {
            i += 1;
            if !matches!(b.get(i), Some(b'0'..=b'9')) {
                return self.err("invalid number");
            }
            while matches!(b.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        if matches!(b.get(i), Some(b'e' | b'E')) {
            i += 1;
            if matches!(b.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            if !matches!(b.get(i), Some(b'0'..=b'9')) {
                return self.err("invalid number");
            }
            while matches!(b.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        self.i = i;
        Ok(&b[s..i])
    }

    pub fn i64(&mut self) -> Res<i64> {
        let n = self.number()?;
        std::str::from_utf8(n)
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| {
                format!(
                    "cannot unmarshal number {} into an integer",
                    String::from_utf8_lossy(n)
                )
            })
    }

    pub fn u64(&mut self) -> Res<u64> {
        let n = self.number()?;
        std::str::from_utf8(n)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                format!(
                    "cannot unmarshal number {} into an unsigned integer",
                    String::from_utf8_lossy(n)
                )
            })
    }

    pub fn bool(&mut self) -> Res<bool> {
        match self.peek() {
            Some(b't') => self.lit(b"true").map(|_| true),
            Some(b'f') => self.lit(b"false").map(|_| false),
            _ => self.err("expected true or false"),
        }
    }

    /// An object: f is given each key and reads its value.
    pub fn object(&mut self, f: impl FnMut(&mut Self, &str) -> Res<()>) -> Res<()> {
        self.enter()?;
        let r = self.object_in(f);
        self.depth -= 1;
        r
    }

    fn object_in(&mut self, mut f: impl FnMut(&mut Self, &str) -> Res<()>) -> Res<()> {
        self.expect(b'{')?;
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(());
        }
        loop {
            // A key is nearly always plain: read in place, with no copy
            self.ws();
            let mut j = self.i + 1;
            let plain = self.b.get(self.i) == Some(&b'"') && {
                while j < self.b.len()
                    && self.b[j] != b'"'
                    && self.b[j] != b'\\'
                    && self.b[j] >= 0x20
                {
                    j += 1;
                }
                j < self.b.len() && self.b[j] == b'"'
            };
            let owned;
            let b: &'a [u8] = self.b;
            let k: &str = match plain
                .then(|| std::str::from_utf8(&b[self.i + 1..j]).ok())
                .flatten()
            {
                Some(k) => {
                    self.i = j + 1;
                    k
                }
                None => {
                    owned = self.string()?;
                    &owned
                }
            };
            self.expect(b':')?;
            f(self, k)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(());
                }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }

    pub fn array(&mut self, f: impl FnMut(&mut Self) -> Res<()>) -> Res<()> {
        self.enter()?;
        let r = self.array_in(f);
        self.depth -= 1;
        r
    }

    fn array_in(&mut self, mut f: impl FnMut(&mut Self) -> Res<()>) -> Res<()> {
        self.expect(b'[')?;
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(());
        }
        loop {
            f(self)?;
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(());
                }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }

    /// Any value, skipped, and its text returned.
    pub fn skip(&mut self) -> Res<&'a [u8]> {
        let s = {
            self.ws();
            self.i
        };
        match self.peek() {
            Some(b'"') => {
                self.string()?;
            }
            Some(b'{') => self.object(|p, _| p.skip().map(|_| ()))?,
            Some(b'[') => self.array(|p| p.skip().map(|_| ()))?,
            Some(b't' | b'f') => {
                self.bool()?;
            }
            Some(b'n') => {
                self.null()?;
            }
            _ => {
                self.number()?;
            }
        }
        Ok(&self.b[s..self.i])
    }

    pub fn strings(&mut self) -> Res<Vec<String>> {
        let mut v = Vec::new();
        if self.null()? {
            return Ok(v);
        }
        self.array(|p| {
            if v.len() >= MAX_ITEMS {
                return Err(format!(
                    "{OVER_LIMIT}: more than {MAX_ITEMS} strings in a list at offset {}",
                    p.i
                ));
            }
            v.push(if p.null()? {
                String::new()
            } else {
                p.string()?
            });
            Ok(())
        })?;
        Ok(v)
    }

    /// A string, or "" for null.
    pub fn ostring(&mut self) -> Res<Option<String>> {
        if self.null()? {
            return Ok(None);
        }
        self.string().map(Some)
    }
}

/// Matches a key to a field's name as encoding/json does: exactly, or else ignoring ASCII case.
pub fn key(k: &str, name: &str) -> bool {
    k == name || k.eq_ignore_ascii_case(name)
}

/// A value read as Go's `any` and written again by json.Marshal: compact, objects' keys sorted,
/// numbers as float64 writes them. For a non-string field value, which Fields keeps as its JSON.
pub fn remarshal(raw: &[u8]) -> Res<String> {
    let mut p = P::new(raw);
    let mut out = Vec::new();
    let mut left = MAX_ITEMS;
    any(&mut p, &mut out, &mut left)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// One object key or array element, counted against the value's budget of MAX_ITEMS: an object of
/// a million keys costs far more held than on the wire.
fn spend(left: &mut usize) -> Res<()> {
    if *left == 0 {
        return Err(format!(
            "{OVER_LIMIT}: more than {MAX_ITEMS} keys and elements in one field"
        ));
    }
    *left -= 1;
    Ok(())
}

fn any(p: &mut P, out: &mut Vec<u8>, left: &mut usize) -> Res<()> {
    match p.peek() {
        Some(b'"') => {
            let s = p.string()?;
            flintwall_connlog::json::append_str(out, s.as_bytes());
        }
        Some(b'{') => {
            // A map, as Go's is: the last of a key wins, and the keys come out sorted. Not a list
            // searched for each key, which is quadratic in a hostile object's keys (L-3).
            let mut kv: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
            p.object(|p, k| {
                spend(left)?;
                let mut v = Vec::new();
                any(p, &mut v, left)?;
                kv.insert(k.to_owned(), v);
                Ok(())
            })?;
            out.push(b'{');
            for (i, (k, v)) in kv.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                flintwall_connlog::json::append_str(out, k.as_bytes());
                out.push(b':');
                out.extend_from_slice(v);
            }
            out.push(b'}');
        }
        Some(b'[') => {
            out.push(b'[');
            let mut first = true;
            p.array(|p| {
                spend(left)?;
                if !first {
                    out.push(b',');
                }
                first = false;
                any(p, out, left)
            })?;
            out.push(b']');
        }
        Some(b't' | b'f') => out.extend_from_slice(if p.bool()? { b"true" } else { b"false" }),
        Some(b'n') => {
            p.null()?;
            out.extend_from_slice(b"null");
        }
        _ => {
            let n = p.number()?;
            let f: f64 = std::str::from_utf8(n).unwrap_or("0").parse().unwrap_or(0.0);
            // Go's decoder refuses a number float64 can't hold (1e400): so does this
            if !f.is_finite() {
                return p.err("number out of range");
            }
            append_float(out, f);
        }
    }
    Ok(())
}

/// encoding/json's float64: shortest digits, 'f' form between 1e-6 and 1e21, 'e' form outside it
/// with a two-digit exponent at least.
pub fn append_float(out: &mut Vec<u8>, f: f64) {
    let a = f.abs();
    if a != 0.0 && !(1e-6..1e21).contains(&a) {
        let s = format!("{f:e}"); // shortest, as 1.5e21 or 1e-7
        let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
        let (sign, digits) = match e.strip_prefix('-') {
            Some(d) => ('-', d),
            None => ('+', e),
        };
        out.extend_from_slice(m.as_bytes());
        out.push(b'e');
        out.push(sign as u8);
        if digits.len() < 2 {
            out.push(b'0');
        }
        out.extend_from_slice(digits.as_bytes());
    } else {
        out.extend_from_slice(format!("{f}").as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_as_go_reads_them() {
        let s = |j: &str| P::new(j.as_bytes()).string().unwrap();
        assert_eq!(s(r#""plain""#), "plain");
        assert_eq!(s(r#""a\"b\\c\/\n\t""#), "a\"b\\c/\n\t");
        assert_eq!(s(r#""é😀""#), "é😀");
        assert_eq!(s(r#""\ud83d x""#), "\u{fffd} x");
        assert_eq!(s(r#""\ude00""#), "\u{fffd}");
        assert_eq!(P::new(b"\"\xff\"").string().unwrap(), "\u{fffd}");
        assert!(P::new(b"\"a\nb\"").string().is_err());
        assert!(P::new(br#""\q""#).string().is_err());
    }

    #[test]
    fn floats_as_go_writes_them() {
        let f = |v: f64| {
            let mut o = Vec::new();
            append_float(&mut o, v);
            String::from_utf8(o).unwrap()
        };
        assert_eq!(f(3.0), "3");
        assert_eq!(f(1.5), "1.5");
        assert_eq!(f(1e21), "1e+21");
        assert_eq!(f(1e-7), "1e-07");
        assert_eq!(f(1794398400.123), "1794398400.123");
        assert_eq!(
            remarshal(br#"{"b":1,"a":[true,null,"x"]}"#).unwrap(),
            r#"{"a":[true,null,"x"],"b":1}"#
        );
    }

    #[test]
    fn a_number_float64_cannot_hold_is_refused() {
        // 1e400 was infinity, written "infe+00"
        assert!(remarshal(b"1e400").is_err());
        assert!(remarshal(b"-1e999").is_err());
        assert!(remarshal(br#"{"a":[1e400]}"#).is_err());
        // controls: the largest finite one and a tiny one still pass
        assert_eq!(
            remarshal(b"1.7976931348623157e308").unwrap(),
            "1.7976931348623157e+308"
        );
        assert_eq!(remarshal(b"1e-400").unwrap(), "0");
    }

    #[test]
    fn a_field_value_has_a_budget_of_keys() {
        // 1.5 million distinct keys in one field held about 170 MiB
        let mut big = String::from("{");
        for i in 0..=MAX_ITEMS {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!("\"k{i}\":1"));
        }
        big.push('}');
        let e = remarshal(big.as_bytes()).unwrap_err();
        assert!(e.starts_with(OVER_LIMIT), "{e}");
        let mut ok = String::from("[");
        for i in 0..MAX_ITEMS - 1 {
            if i > 0 {
                ok.push(',');
            }
            ok.push('1');
        }
        ok.push(']');
        assert!(remarshal(ok.as_bytes()).is_ok());
    }

    #[test]
    fn keys_ignore_case_as_go_does() {
        assert!(key("ID", "id"));
        assert!(key("id", "id"));
        assert!(!key("idx", "id"));
    }
}
