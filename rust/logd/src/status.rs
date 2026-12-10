//! Values in status, as JSON.

use std::collections::BTreeMap;

use flintwall_connlog::json::{append_i64, append_str, append_u64};

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    U(u64),
    I(i64),
    S(String),
    B(bool),
}

impl V {
    pub fn append(&self, b: &mut Vec<u8>) {
        match self {
            V::U(n) => append_u64(b, *n),
            V::I(n) => append_i64(b, *n),
            V::S(s) => append_str(b, s.as_bytes()),
            V::B(t) => b.extend_from_slice(if *t { b"true" } else { b"false" }),
        }
    }
}

pub fn append_map(b: &mut Vec<u8>, m: &BTreeMap<String, V>) {
    b.push(b'{');
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            b.push(b',');
        }
        append_str(b, k.as_bytes());
        b.push(b':');
        v.append(b);
    }
    b.push(b'}');
}
