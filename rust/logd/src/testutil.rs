//! For tests: a fresh directory of their own.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

static N: AtomicU64 = AtomicU64::new(0);

/// A fresh directory of the test's own, removed with everything in it when it goes out of scope
/// (also when the test panics), so a run leaves nothing in the temp directory.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn tempdir(name: &str) -> TempDir {
    let d = std::env::temp_dir().join(format!(
        "flintwall-logd-test-{}-{}-{}",
        std::process::id(),
        name,
        N.fetch_add(1, SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    TempDir(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The directory is gone when the guard is, with what the test put in it. The control: while
    // the guard is held, the directory and its file are there.
    #[test]
    fn tempdir_removes_itself() {
        let (path, kept) = {
            let d = tempdir("cleanup");
            std::fs::create_dir_all(d.join("sub")).unwrap();
            std::fs::write(d.join("sub").join("f"), b"x").unwrap();
            (d.to_path_buf(), d.join("sub").join("f").exists())
        };
        assert!(kept, "the file wasn't there while the guard was held");
        assert!(!path.exists(), "{} was left behind", path.display());
    }
}

/// L-11's check on a log of what happened to which file, in order ('o' made, 'w' written to, 's'
/// synced, 'd' the directory synced): every file written to was synced after its last write, and
/// the directory after the newest file was made. What isn't is said.
pub fn synced_after_writes(ev: &[(char, u64)]) -> Result<(), String> {
    let mut missing = vec![];
    let mut files: Vec<u64> = ev.iter().filter(|e| e.0 == 'w').map(|e| e.1).collect();
    files.dedup();
    for f in files {
        let last_w = ev.iter().rposition(|e| *e == ('w', f)).unwrap();
        if !ev[last_w..].contains(&('s', f)) {
            missing.push(format!("file {f} not synced after its last write"));
        }
    }
    if let Some(o) = ev.iter().rposition(|e| e.0 == 'o') {
        if !ev[o..].iter().any(|e| e.0 == 'd') {
            missing.push(format!(
                "the directory not synced after file {} was made",
                ev[o].1
            ));
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing.join("; "))
    }
}

/// The test binary's allocator: the system's, counting what each thread holds, so a test can read
/// the most its own thread held while it ran something.
pub struct Counting;

thread_local! {
    static HELD: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    static PEAK: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
    static ALLOCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn held(n: isize) {
    if n > 0 {
        let _ = ALLOCS.try_with(|a| a.set(a.get() + 1));
    }
    let _ = HELD.try_with(|h| {
        let v = h.get() + n;
        h.set(v);
        let _ = PEAK.try_with(|p| {
            if v > p.get() {
                p.set(v)
            }
        });
    });
}

unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        let p = std::alloc::System.alloc(l);
        if !p.is_null() {
            held(l.size() as isize);
        }
        p
    }

    unsafe fn alloc_zeroed(&self, l: std::alloc::Layout) -> *mut u8 {
        let p = std::alloc::System.alloc_zeroed(l);
        if !p.is_null() {
            held(l.size() as isize);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        std::alloc::System.dealloc(p, l);
        held(-(l.size() as isize));
    }

    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, n: usize) -> *mut u8 {
        let q = std::alloc::System.realloc(p, l, n);
        if !q.is_null() {
            held(n as isize - l.size() as isize);
        }
        q
    }
}

/// What f gives, and how much more this thread holds after it ran than before: what it gave, when
/// that was made here.
pub fn held_by<T>(f: impl FnOnce() -> T) -> (T, isize) {
    let base = HELD.with(|h| h.get());
    let r = f();
    (r, HELD.with(|h| h.get()) - base)
}

/// What f gives, and the most this thread held above what it held before, while f ran.
pub fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = HELD.with(|h| h.get());
    PEAK.with(|p| p.set(base));
    let r = f();
    (r, (PEAK.with(|p| p.get()) - base).max(0) as usize)
}

/// How many allocations (and growths) this thread made while f ran, and what f gives.
pub fn count_allocs<T>(f: impl FnOnce() -> T) -> (u64, T) {
    let base = ALLOCS.with(|a| a.get());
    let r = f();
    (ALLOCS.with(|a| a.get()) - base, r)
}
