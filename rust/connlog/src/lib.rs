//! flintwall-connlog: the connection log, run and supervised by the core as a helper process (A-765).
//! It's the only engine since 2026-11-12 (A-802): the core keeps the file, the history and the
//! actions, and reads its records with encoding/json.

pub mod addr;
pub mod connlog;
pub mod json;
pub mod mmdb;
pub mod nl;
pub mod pool;
pub mod replay;
pub mod ship;
pub mod tick;
pub mod timefmt;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod sys;

/// The tests' allocator: the system's, counting the allocations a thread makes while it asks for a
/// count (RUST-2), so a test can say how many the join makes a connection. Other threads, and other
/// tests running at the same time, aren't counted.
#[cfg(test)]
pub mod alloc_count {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static COUNTING: Cell<bool> = const { Cell::new(false) };
        static N: Cell<u64> = const { Cell::new(0) };
    }

    fn count() {
        let _ = COUNTING.try_with(|c| {
            if c.get() {
                let _ = N.try_with(|n| n.set(n.get() + 1));
            }
        });
    }

    struct Counting;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            count();
            unsafe { System.alloc(l) }
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            count();
            unsafe { System.alloc_zeroed(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            count();
            unsafe { System.realloc(p, l, n) }
        }
    }

    #[global_allocator]
    static A: Counting = Counting;

    /// The allocations and reallocations this thread makes in f.
    pub fn during<R>(f: impl FnOnce() -> R) -> (R, u64) {
        N.with(|n| n.set(0));
        COUNTING.with(|c| c.set(true));
        let r = f();
        COUNTING.with(|c| c.set(false));
        (r, N.with(|n| n.get()))
    }
}
