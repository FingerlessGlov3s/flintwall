//! A bound on bytes. A queue bounded by count alone holds as much as its largest item times its
//! count, which for /dev/log's 64 KiB datagrams and 16,384 items is a gigabyte.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

pub struct Budget {
    used: AtomicUsize,
    max: usize,
}

impl Budget {
    pub fn new(max: usize) -> Budget {
        Budget {
            used: AtomicUsize::new(0),
            max,
        }
    }

    /// Takes n bytes if they fit under the bound. An item larger than the whole bound is taken when
    /// nothing else is held, so it can't be refused for ever.
    pub fn take(&self, n: usize) -> bool {
        let mut cur = self.used.load(SeqCst);
        loop {
            if cur != 0 && cur.saturating_add(n) > self.max {
                return false;
            }
            match self
                .used
                .compare_exchange_weak(cur, cur + n, SeqCst, SeqCst)
            {
                Ok(_) => return true,
                Err(c) => cur = c,
            }
        }
    }

    /// Takes n bytes whether or not they fit, for a caller that waits instead of dropping.
    pub fn take_always(&self, n: usize) {
        self.used.fetch_add(n, SeqCst);
    }

    pub fn give(&self, n: usize) {
        self.used.fetch_sub(n, SeqCst);
    }

    pub fn held(&self) -> usize {
        self.used.load(SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_up_to_the_bound_and_gives_back() {
        let b = Budget::new(100);
        assert!(b.take(60));
        assert!(!b.take(41), "60 + 41 is over 100");
        assert!(b.take(40), "60 + 40 is exactly 100");
        assert_eq!(b.held(), 100);
        assert!(!b.take(1));
        b.give(60);
        assert!(b.take(50));
        assert_eq!(b.held(), 90);
    }

    #[test]
    fn an_item_over_the_whole_bound_is_taken_alone() {
        let b = Budget::new(10);
        assert!(b.take(25), "nothing held, so it can't be refused for ever");
        assert!(!b.take(1));
        b.give(25);
        assert!(b.take(1));
    }
}
