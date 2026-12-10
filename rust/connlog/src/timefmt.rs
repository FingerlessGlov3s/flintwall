//! Times as Go's time.RFC3339Nano writes a UTC time: trailing zeros of the fraction dropped, and the
//! fraction left out when it's zero.

pub fn append_rfc3339nano(out: &mut Vec<u8>, unix_nanos: i64) {
    let secs = unix_nanos.div_euclid(1_000_000_000);
    let frac = unix_nanos.rem_euclid(1_000_000_000) as u32;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400) as u32;
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let two = |out: &mut Vec<u8>, v: u32| {
        out.push(b'0' + (v / 10) as u8);
        out.push(b'0' + (v % 10) as u8);
    };
    let y = y as u32;
    out.push(b'0' + (y / 1000 % 10) as u8);
    out.push(b'0' + (y / 100 % 10) as u8);
    two(out, y % 100);
    out.push(b'-');
    two(out, m as u32);
    out.push(b'-');
    two(out, d as u32);
    out.push(b'T');
    two(out, sod / 3600);
    out.push(b':');
    two(out, sod / 60 % 60);
    out.push(b':');
    two(out, sod % 60);
    if frac != 0 {
        let mut digits = [0u8; 9];
        let mut f = frac;
        for i in (0..9).rev() {
            digits[i] = b'0' + (f % 10) as u8;
            f /= 10;
        }
        let mut n = 9;
        while digits[n - 1] == b'0' {
            n -= 1;
        }
        out.push(b'.');
        out.extend_from_slice(&digits[..n]);
    }
    out.push(b'Z');
}

pub fn rfc3339nano(unix_nanos: i64) -> String {
    let mut v = Vec::with_capacity(32);
    append_rfc3339nano(&mut v, unix_nanos);
    String::from_utf8(v).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_go_writes_them() {
        // time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC).UnixNano() and others
        assert_eq!(
            rfc3339nano(1_794_398_400_000_000_000),
            "2026-11-11T12:00:00Z"
        );
        assert_eq!(
            rfc3339nano(1_794_398_400_120_000_000),
            "2026-11-11T12:00:00.12Z"
        );
        assert_eq!(
            rfc3339nano(1_794_398_400_000_000_001),
            "2026-11-11T12:00:00.000000001Z"
        );
        assert_eq!(rfc3339nano(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339nano(951_782_400_000_000_000), "2000-02-29T00:00:00Z");
        assert_eq!(
            rfc3339nano(4_102_444_799_999_999_999),
            "2099-12-31T23:59:59.999999999Z"
        );
        // The control: trailing zeros are dropped, so the long form isn't what's written
        assert_ne!(
            rfc3339nano(1_794_398_400_120_000_000),
            "2026-11-11T12:00:00.120000000Z"
        );
    }
}
