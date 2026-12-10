//! The control messages recvmsg returns, walked whole. A sender chooses what it attaches, so every
//! message is looked at, not only the first: descriptors (SCM_RIGHTS) are installed in the receiver
//! whether it wanted them or not, and one left open is one less for logd (L-2).
//!
//! Linux's layout on 64-bit: a cmsghdr of a length (size_t), a level and a type (int each), then the
//! data, each message starting on an 8-byte boundary. Pure, so it's tested anywhere.

pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const SCM_CREDENTIALS: i32 = 2;
/// recvmsg's flag for a control buffer too small for what came: the kernel didn't install the
/// descriptors that didn't fit, so there's nothing of them to close.
pub const MSG_CTRUNC: i32 = 8;
pub const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;

const HDR: usize = 16;

fn align(n: usize) -> usize {
    (n + 7) & !7
}

/// Each (level, type, data) in the control buffer's first len bytes. A length that doesn't fit ends
/// the walk, as the kernel's CMSG_NXTHDR does.
pub fn messages(b: &[u8]) -> Vec<(i32, i32, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + HDR <= b.len() {
        let l = u64::from_ne_bytes(b[at..at + 8].try_into().unwrap()) as usize;
        if l < HDR || l > b.len() - at {
            break;
        }
        let level = i32::from_ne_bytes(b[at + 8..at + 12].try_into().unwrap());
        let ty = i32::from_ne_bytes(b[at + 12..at + 16].try_into().unwrap());
        out.push((level, ty, &b[at + HDR..at + l]));
        at += align(l);
    }
    out
}

/// Every descriptor the buffer carries, in every SCM_RIGHTS message.
pub fn descriptors(b: &[u8]) -> Vec<i32> {
    let mut fds = Vec::new();
    for (level, ty, d) in messages(b) {
        if level == SOL_SOCKET && ty == SCM_RIGHTS {
            for c in d.as_chunks::<4>().0 {
                fds.push(i32::from_ne_bytes(*c));
            }
        }
    }
    fds
}

/// The sender's pid and uid from SCM_CREDENTIALS, or -1 each when there's none.
pub fn credentials(b: &[u8]) -> (i64, i64) {
    for (level, ty, d) in messages(b) {
        if level == SOL_SOCKET && ty == SCM_CREDENTIALS && d.len() >= 12 {
            let pid = i32::from_ne_bytes(d[0..4].try_into().unwrap()) as i64;
            let uid = u32::from_ne_bytes(d[4..8].try_into().unwrap()) as i64;
            return (pid, uid);
        }
    }
    (-1, -1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One control message as the kernel writes it, padded to its boundary.
    fn cmsg(level: i32, ty: i32, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((HDR + data.len()) as u64).to_ne_bytes());
        b.extend_from_slice(&level.to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(data);
        while b.len() % 8 != 0 {
            b.push(0);
        }
        b
    }

    fn creds(pid: i32, uid: u32, gid: u32) -> Vec<u8> {
        let mut d = pid.to_ne_bytes().to_vec();
        d.extend_from_slice(&uid.to_ne_bytes());
        d.extend_from_slice(&gid.to_ne_bytes());
        cmsg(SOL_SOCKET, SCM_CREDENTIALS, &d)
    }

    fn rights(fds: &[i32]) -> Vec<u8> {
        let d: Vec<u8> = fds.iter().flat_map(|f| f.to_ne_bytes()).collect();
        cmsg(SOL_SOCKET, SCM_RIGHTS, &d)
    }

    #[test]
    fn descriptors_after_the_credentials_are_found() {
        // What /dev/log gets from a sender that attaches descriptors: credentials first, as the
        // kernel writes them, then the descriptors.
        let mut b = creds(4321, 1000, 1000);
        b.extend_from_slice(&rights(&[7, 8, 9, 10]));
        assert_eq!(credentials(&b), (4321, 1000));
        assert_eq!(descriptors(&b), vec![7, 8, 9, 10]);
        // Two SCM_RIGHTS messages: both are found
        let mut b = rights(&[5]);
        b.extend_from_slice(&rights(&[6, 11]));
        assert_eq!(descriptors(&b), vec![5, 6, 11]);
        // The control: credentials alone carry no descriptor
        let b = creds(1, 0, 0);
        assert_eq!(descriptors(&b), Vec::<i32>::new());
        assert_eq!(credentials(&b), (1, 0));
    }

    #[test]
    fn a_bad_length_ends_the_walk() {
        let mut b = creds(1, 2, 3);
        let good = b.len();
        b.extend_from_slice(&rights(&[9]));
        // A length past the buffer: the second isn't read, the first still is
        b[good..good + 8].copy_from_slice(&1000u64.to_ne_bytes());
        assert_eq!(messages(&b).len(), 1);
        // A length under a header's: nothing
        let mut b = rights(&[9]);
        b[0..8].copy_from_slice(&3u64.to_ne_bytes());
        assert!(messages(&b).is_empty());
        assert!(messages(&[0u8; 7]).is_empty());
        assert_eq!(credentials(&[]), (-1, -1));
    }
}
