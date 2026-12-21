//! Live requested native bytes for the test-only public handle measurement.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
// Diagnostic size bucket for the burst reader in the reference measurement.
// Count by requested layout, independently of the allocator's size classes.
static LARGE_BLOCKS: AtomicUsize = AtomicUsize::new(0);
const BURST_LAYOUT: usize = 128 * 1024;
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// SAFETY: forward the original pointer and layout unchanged to System.
// GlobalAlloc's default realloc and alloc_zeroed use these same operations.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller satisfies GlobalAlloc::alloc's contract.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            if layout.size() == BURST_LAYOUT {
                LARGE_BLOCKS.fetch_add(1, Ordering::Relaxed);
            }
            let old = LIVE.fetch_add(layout.size(), Ordering::Relaxed);
            PEAK.fetch_max(old + layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: allocations always come from System with this layout.
        unsafe { System.dealloc(ptr, layout) };
        if layout.size() == BURST_LAYOUT {
            LARGE_BLOCKS.fetch_sub(1, Ordering::Relaxed);
        }
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[pyo3::pyfunction]
#[pyo3(name = "_native_live_bytes")]
pub(crate) fn native_live_bytes() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// Start a measurement interval or read the high watermark since its start.
#[pyo3::pyfunction]
#[pyo3(signature = (*, reset=false))]
#[pyo3(name = "_native_peak_bytes")]
pub(crate) fn native_peak_bytes(reset: bool) -> usize {
    if reset {
        let live = native_live_bytes();
        PEAK.store(live, Ordering::Relaxed);
        live
    } else {
        PEAK.load(Ordering::Relaxed)
    }
}

/// Diagnostic count of live 128 KiB allocations across all native owners.
#[pyo3::pyfunction]
#[pyo3(name = "_native_large_blocks")]
pub(crate) fn native_large_blocks() -> usize {
    LARGE_BLOCKS.load(Ordering::Relaxed)
}

/// Shared idle read buffers excluded from the per-owner rows.
#[pyo3::pyfunction]
#[pyo3(name = "_native_pool_bytes")]
pub(crate) fn native_pool_bytes() -> usize {
    zmux::__private::test_hooks::read_pool_idle_bytes()
}

/// Both endpoints of the same in-memory carrier as the Rust standby row.
#[pyo3::pyfunction]
#[pyo3(name = "_footprint_pair")]
pub(crate) fn pair() -> (super::PipeIo, super::PipeIo) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    (
        super::PipeIo::wrap(zmux::PipeIo::new(a)),
        super::PipeIo::wrap(zmux::PipeIo::new(b)),
    )
}
