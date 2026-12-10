//! JSON as Go's encoding/json writes it, byte for byte: the lines the core keeps and reads back with
//! encoding/json, and what logd's submits look like from the core's own shipper.

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Go's utf8.DecodeRune on valid input: the rune and its width, or None where Go would read
/// RuneError with width 1 (a byte that starts no valid sequence).
fn decode(b: &[u8]) -> Option<(u32, usize)> {
    let c0 = b[0];
    let (n, lo, hi) = match c0 {
        0xc2..=0xdf => (2, 0x80, 0xbf),
        0xe0 => (3, 0xa0, 0xbf),
        0xe1..=0xec | 0xee..=0xef => (3, 0x80, 0xbf),
        0xed => (3, 0x80, 0x9f),
        0xf0 => (4, 0x90, 0xbf),
        0xf1..=0xf3 => (4, 0x80, 0xbf),
        0xf4 => (4, 0x80, 0x8f),
        _ => return None,
    };
    if b.len() < n || b[1] < lo || b[1] > hi {
        return None;
    }
    for &c in &b[2..n] {
        if !(0x80..=0xbf).contains(&c) {
            return None;
        }
    }
    let r = match n {
        2 => ((c0 as u32 & 0x1f) << 6) | (b[1] as u32 & 0x3f),
        3 => ((c0 as u32 & 0x0f) << 12) | ((b[1] as u32 & 0x3f) << 6) | (b[2] as u32 & 0x3f),
        _ => {
            ((c0 as u32 & 0x07) << 18)
                | ((b[1] as u32 & 0x3f) << 12)
                | ((b[2] as u32 & 0x3f) << 6)
                | (b[3] as u32 & 0x3f)
        }
    };
    Some((r, n))
}

/// encoding/json's string, with HTML escaping as Marshal does it: <, > and & as < and so on,
/// \b \f \n \r \t short, other control bytes as \u00XX, a byte of invalid UTF-8 as \ufffd, and
/// U+2028 and U+2029 escaped.
pub fn append_str(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            if b >= 0x20 && b != b'"' && b != b'\\' && b != b'<' && b != b'>' && b != b'&' {
                i += 1;
                continue;
            }
            out.extend_from_slice(&s[start..i]);
            match b {
                b'\\' | b'"' => out.extend_from_slice(&[b'\\', b]),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                _ => out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0xf) as usize],
                ]),
            }
            i += 1;
            start = i;
            continue;
        }
        match decode(&s[i..]) {
            None => {
                out.extend_from_slice(&s[start..i]);
                out.extend_from_slice(b"\\ufffd");
                i += 1;
                start = i;
            }
            Some((r, n)) if r == 0x2028 || r == 0x2029 => {
                out.extend_from_slice(&s[start..i]);
                out.extend_from_slice(b"\\u202");
                out.push(HEX[(r & 0xf) as usize]);
                i += n;
                start = i;
            }
            Some((_, n)) => i += n,
        }
    }
    out.extend_from_slice(&s[start..]);
    out.push(b'"');
}

pub fn append_u64(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

pub fn append_i64(out: &mut Vec<u8>, v: i64) {
    if v < 0 {
        out.push(b'-');
        append_u64(out, v.unsigned_abs());
    } else {
        append_u64(out, v as u64);
    }
}

/// json.Marshal of a list of strings.
pub fn append_strings<S: AsRef<[u8]>>(out: &mut Vec<u8>, v: &[S]) {
    out.push(b'[');
    for (i, s) in v.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        append_str(out, s.as_ref());
    }
    out.push(b']');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &[u8]) -> String {
        let mut v = Vec::new();
        append_str(&mut v, s);
        String::from_utf8(v).unwrap()
    }

    // What Go 1.22 and later's json.Marshal writes for each, from its source.
    #[test]
    fn strings_are_encoding_jsons() {
        assert_eq!(q(b"lan-web"), r#""lan-web""#);
        assert_eq!(q(b"a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(q(b"<a&b>"), r#""\u003ca\u0026b\u003e""#);
        assert_eq!(q(b"\x08\x0c\n\r\t\x01\x1f"), r#""\b\f\n\r\t\u0001\u001f""#);
        assert_eq!(q("é€😀".as_bytes()), "\"é€😀\"");
        assert_eq!(q("a\u{2028}b\u{2029}".as_bytes()), r#""a\u2028b\u2029""#);
        assert_eq!(q(b"\xff\xe2\x82x"), r#""\ufffd\ufffd\ufffdx""#);
        assert_eq!(q(b"\xed\xa0\x80"), r#""\ufffd\ufffd\ufffd""#); // a surrogate is not UTF-8
        assert_eq!(q(b"\x7f"), "\"\x7f\"");
        assert_eq!(q("\u{fffd}".as_bytes()), "\"\u{fffd}\"");
        // The control: an unescaped < is not what Go writes
        assert_ne!(q(b"<"), "\"<\"");
    }

    #[test]
    fn numbers() {
        let mut v = Vec::new();
        append_u64(&mut v, 0);
        v.push(b' ');
        append_u64(&mut v, u64::MAX);
        v.push(b' ');
        append_i64(&mut v, -42);
        assert_eq!(String::from_utf8(v).unwrap(), "0 18446744073709551615 -42");
    }
}
