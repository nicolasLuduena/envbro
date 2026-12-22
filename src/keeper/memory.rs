//! Keeps the memory of the process that holds the key to itself.

use anyhow::{Context, Result};
use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};
use std::alloc::{GlobalAlloc, Layout, System};
use std::thread::{Builder, JoinHandle};

/// How much stack [`spawn_with_locked_stack`] keeps out of the swap. Far more than it needs, and
/// far less than the 8 MiB that a user may usually lock.
const LOCKED_STACK: usize = 512 * 1024;

/// No core dumps, and no other process of the user can read this one's memory or trace it.
pub fn harden() -> Result<()> {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)
        .and_then(|()| set_dumpable_behavior(DumpableBehavior::NotDumpable))
        .context("Failed to protect the memory of the process")
}

/// Runs `work` in a thread whose stack never gets into the swap. A key that stays on that stack,
/// and every copy that the ciphers make of it there, does so neither.
///
/// `work` gets an error instead if the system doesn't allow it.
pub fn spawn_with_locked_stack(
    work: impl FnOnce(Result<()>) + Send + 'static,
) -> std::io::Result<JoinHandle<()>> {
    // Room for what is above and below the part that gets locked.
    let builder = Builder::new().stack_size(LOCKED_STACK + 256 * 1024);
    builder.spawn(move || {
        let here = std::hint::black_box(0u8);
        let top = std::ptr::from_ref(&here);
        // SAFETY: only changes how the kernel treats the pages, all of which are in this stack.
        let locked = unsafe {
            let start = top.wrapping_sub(LOCKED_STACK);
            rustix::mm::mlock(start.cast_mut().cast(), LOCKED_STACK)
        };
        run_below(work, locked.context(
            "Can't keep the vault's key out of the swap. The limit for locked memory (`ulimit -l`) \
             has to be 512 KiB or more",
        ));
    })
}

/// A function of its own, so that all it puts on the stack is below its caller.
#[inline(never)]
fn run_below(work: impl FnOnce(Result<()>), locked: Result<()>) {
    work(locked)
}

/// Wipes memory before it is used for something else. The background process runs for days, and
/// would otherwise collect old values and passphrases.
pub struct WipingAllocator;

// SAFETY: leaves the work to the system's allocator, and only writes to memory that nobody uses
// any more. `realloc` is the default one, which goes through `alloc` and `dealloc`.
unsafe impl GlobalAlloc for WipingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        libc::explicit_bzero(memory.cast(), layout.size());
        System.dealloc(memory, layout)
    }
}
