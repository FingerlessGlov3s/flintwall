//! Addresses as Go's net/netip has them: none, IPv4 or IPv6, written as netip writes them.

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Addr {
    #[default]
    None,
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Addr {
    /// netip.AddrFromSlice: 4 or 16 bytes, anything else isn't an address.
    pub fn from_slice(b: &[u8]) -> Option<Addr> {
        match b.len() {
            4 => Some(Addr::V4([b[0], b[1], b[2], b[3]])),
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Some(Addr::V6(a))
            }
            _ => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        !matches!(self, Addr::None)
    }

    fn is_4in6(b: &[u8; 16]) -> bool {
        b[..10].iter().all(|&x| x == 0) && b[10] == 0xff && b[11] == 0xff
    }

    /// netip's Unmap: an IPv4-mapped IPv6 address as IPv4.
    pub fn unmap(self) -> Addr {
        match self {
            Addr::V6(b) if Self::is_4in6(&b) => Addr::V4([b[12], b[13], b[14], b[15]]),
            a => a,
        }
    }

    /// netip's String, appended.
    pub fn append_to(&self, out: &mut Vec<u8>) {
        match self {
            Addr::None => out.extend_from_slice(b"invalid IP"),
            Addr::V4(b) => append_v4(out, b),
            Addr::V6(b) => {
                if Self::is_4in6(b) {
                    out.extend_from_slice(b"::ffff:");
                    append_v4(out, &[b[12], b[13], b[14], b[15]]);
                } else {
                    append_v6(out, b)
                }
            }
        }
    }

    /// What a record looks up: global unicast, as netip says, and not private (A-451).
    pub fn wants_lookup(&self) -> bool {
        match self.unmap() {
            Addr::None => false,
            Addr::V4(b) => {
                if b == [0, 0, 0, 0] || b == [255, 255, 255, 255] {
                    return false;
                }
                if b[0] == 127 || b[0] & 0xf0 == 224 || (b[0] == 169 && b[1] == 254) {
                    return false;
                }
                !(b[0] == 10 || (b[0] == 172 && b[1] & 0xf0 == 16) || (b[0] == 192 && b[1] == 168))
            }
            Addr::V6(b) => {
                if b == [0; 16] {
                    return false;
                }
                let mut lo = [0u8; 16];
                lo[15] = 1;
                if b == lo || b[0] == 0xff || (b[0] == 0xfe && b[1] & 0xc0 == 0x80) {
                    return false;
                }
                b[0] & 0xfe != 0xfc
            }
        }
    }
}

fn append_u8(out: &mut Vec<u8>, v: u8) {
    if v >= 100 {
        out.push(b'0' + v / 100);
    }
    if v >= 10 {
        out.push(b'0' + v / 10 % 10);
    }
    out.push(b'0' + v % 10);
}

fn append_v4(out: &mut Vec<u8>, b: &[u8; 4]) {
    for (i, &x) in b.iter().enumerate() {
        if i > 0 {
            out.push(b'.');
        }
        append_u8(out, x);
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn append_hex16(out: &mut Vec<u8>, v: u16) {
    let mut started = false;
    for shift in [12u16, 8, 4, 0] {
        let d = (v >> shift) & 0xf;
        if d != 0 || started || shift == 0 {
            out.push(HEX[d as usize]);
            started = true;
        }
    }
}

/// netip's string6: the first longest run of two or more zero groups is "::".
fn append_v6(out: &mut Vec<u8>, b: &[u8; 16]) {
    let g = |i: usize| u16::from_be_bytes([b[2 * i], b[2 * i + 1]]);
    let (mut zs, mut ze) = (255usize, 255usize);
    for i in 0..8 {
        let mut j = i;
        while j < 8 && g(j) == 0 {
            j += 1;
        }
        let l = j - i;
        if l >= 2 && l > ze.wrapping_sub(zs) % 256 {
            zs = i;
            ze = j;
        }
    }
    let mut i = 0;
    while i < 8 {
        if i == zs {
            out.extend_from_slice(b"::");
            i = ze;
            if i >= 8 {
                break;
            }
        } else if i > 0 {
            out.push(b':');
        }
        append_hex16(out, g(i));
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn s(a: Addr) -> String {
        let mut v = Vec::new();
        a.append_to(&mut v);
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn writes_as_netip() {
        assert_eq!(s(Addr::V4([192, 0, 2, 1])), "192.0.2.1");
        assert_eq!(s(Addr::None), "invalid IP");
        for (txt, want) in [
            ("2001:db8::1", "2001:db8::1"),
            ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:db8:0:1:0:0:0:1", "2001:db8:0:1::1"),
            ("::", "::"),
            ("::1", "::1"),
            ("2001:db8:a:b:c:d:e:f", "2001:db8:a:b:c:d:e:f"),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
        ] {
            let a: Ipv6Addr = txt.parse().unwrap();
            assert_eq!(s(Addr::V6(a.octets())), want, "{txt}");
        }
        // The control: a wrong compression is told apart
        assert_ne!(
            s(Addr::V6(
                "2001:db8:0:0:1:0:0:1".parse::<Ipv6Addr>().unwrap().octets()
            )),
            "2001:db8:0:0:1::1"
        );
    }

    #[test]
    fn lookups_skip_what_no_database_names() {
        assert!(Addr::V4([198, 51, 100, 7]).wants_lookup());
        assert!(Addr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()).wants_lookup());
        for a in [
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [192, 168, 1, 1],
            [127, 0, 0, 1],
            [169, 254, 1, 1],
            [224, 0, 0, 1],
            [0, 0, 0, 0],
            [255, 255, 255, 255],
        ] {
            assert!(!Addr::V4(a).wants_lookup(), "{a:?}");
        }
        for t in ["fd00:db8::1", "fe80::1", "ff02::1", "::1", "::"] {
            assert!(
                !Addr::V6(t.parse::<Ipv6Addr>().unwrap().octets()).wants_lookup(),
                "{t}"
            );
        }
        assert!(Addr::V4([172, 32, 0, 1]).wants_lookup());
        assert!(!Addr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap().octets()).wants_lookup());
    }
}
