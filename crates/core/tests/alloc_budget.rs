//! Heap-allocation budget guards for `bee-core` hot paths (inspired by Blood's
//! `@budget(max_heap_allocs: 0)` test attribute).
//!
//! Runs in its own integration-test binary so `#[global_allocator]` never touches shipping builds
//! or `bee-core`'s `#![forbid(unsafe_code)]`. Allocation counts are tracked per-thread so tests
//! stay deterministic under parallel `cargo test`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use bee_core::pattern::HostPattern;
use bee_core::safe_text::{safe_block, safe_line};

struct CountingAlloc;

thread_local! {
    static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
}

fn bump_thread_allocs() {
    let _ = THREAD_ALLOCS.try_with(|c| c.set(c.get().saturating_add(1)));
}

// SAFETY: delegates allocation/deallocation directly to `std::alloc::System` while incrementing a
// lock-free, const-initialized thread-local counter.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump_thread_allocs();
        // SAFETY: caller upholds `GlobalAlloc::alloc` preconditions for `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        bump_thread_allocs();
        // SAFETY: caller upholds `GlobalAlloc::alloc_zeroed` preconditions for `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        bump_thread_allocs();
        // SAFETY: caller upholds `GlobalAlloc::realloc` preconditions for `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller upholds `GlobalAlloc::dealloc` preconditions for `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = THREAD_ALLOCS.with(Cell::get);
    let out = f();
    let after = THREAD_ALLOCS.with(Cell::get);
    (out, after.saturating_sub(before))
}

fn assert_max_allocs<T>(label: &str, max: usize, f: impl FnOnce() -> T) -> T {
    let (out, count) = measure_allocs(f);
    assert!(
        count <= max,
        "allocation budget exceeded for `{label}`: expected <= {max} heap allocs, observed {count}"
    );
    out
}

#[test]
fn counting_allocator_catches_unexpected_allocation() {
    let (_v, allocs) = measure_allocs(|| {
        let mut v = Vec::with_capacity(64);
        v.push(42u8);
        v
    });
    assert!(
        allocs >= 1,
        "counting allocator must observe heap allocation, got {allocs}"
    );
}

#[test]
fn host_pattern_matching_and_containment_are_zero_alloc() {
    let exact = HostPattern::try_from("Example.COM.".to_string()).unwrap();
    let wildcard = HostPattern::try_from("*.Company.COM".to_string()).unwrap();
    let narrower = HostPattern::try_from("*.api.company.com".to_string()).unwrap();

    assert_max_allocs("HostPattern::matches (exact + wildcard)", 0, || {
        assert!(exact.matches("example.com"));
        assert!(exact.matches("  EXAMPLE.COM. "));
        assert!(!exact.matches("sub.example.com"));

        assert!(wildcard.matches("a.company.com"));
        assert!(wildcard.matches("A.B.Company.COM."));
        assert!(!wildcard.matches("company.com"));
        assert!(!wildcard.matches("evilcompany.com"));
        assert!(!wildcard.matches(".company.com"));
    });

    assert_max_allocs("HostPattern::covers", 0, || {
        assert_eq!(wildcard.covers(&narrower), Some(true));
        assert_eq!(narrower.covers(&wildcard), Some(false));
        assert_eq!(exact.covers(&wildcard), Some(false));
        assert_eq!(exact.covers(&exact), Some(true));
    });
}

#[test]
fn safe_text_is_zero_alloc_on_clean_input_and_bounded_on_dirty_input() {
    let clean = "a normal untrusted line — with UTF-8, punctuation, and 数字";
    assert_max_allocs("safe_block + safe_line on clean text", 0, || {
        assert_eq!(safe_block(clean), clean);
        assert_eq!(safe_line(clean), clean);
    });

    // Even a payload packed with 12 dangerous characters must allocate only for the output String
    // buffer — never a temporary `format!()` String per character.
    let dirty = "\x1b[2J\x1b[H\r\n\u{202e}spoof\x07\x00\x7f\u{2066}\u{feff}\x1b]0;title\x07";
    let escaped = assert_max_allocs("safe_line on dirty text (<= 2 buffer allocs)", 2, || {
        safe_line(dirty).into_owned()
    });
    assert!(escaped.contains("\\x1b"));
    assert!(escaped.contains("\\u{202e}"));
    assert!(!escaped.contains('\x1b'));
}
