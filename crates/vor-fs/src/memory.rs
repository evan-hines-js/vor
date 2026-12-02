//! Memory a Vor process lets go of holds nothing: every heap block is
//! zeroed as it is freed or moved by a reallocation, and a thread that just
//! answered a command zeroes the stack its work used.
//!
//! Secrets pass through buffers Vor does not own, such as a JSON decoder's
//! scratch space, a growing vector's earlier blocks, or a library's own
//! copies. Each one is freed through the global allocator, so wiping there
//! covers them all. Blocks still in use keep their contents; the code that
//! holds a secret wipes it when done.
//!
//! The C libraries in the process, GTK and its text widgets among them,
//! allocate from the C library's heap and free into it without wiping. On
//! Linux, [`wipe_c_heap_on_free`] has glibc overwrite every block it frees
//! as well, in this process and every process it starts.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(any(target_os = "linux", test))]
use std::ffi::{OsStr, OsString};

/// The glibc settings that make `free` overwrite every block: the byte
/// freed memory is filled with (`perturb`), and no per-thread cache of
/// freed blocks (`tcache_count=0`), since glibc returns a block to that
/// cache before it would overwrite it.
#[cfg(any(target_os = "linux", test))]
const WIPING_TUNABLES: [&str; 2] = ["glibc.malloc.tcache_count=0", "glibc.malloc.perturb=165"];

/// The `GLIBC_TUNABLES` value that adds [`WIPING_TUNABLES`] to `current`,
/// or `None` when `current` already ends with them. Later settings win, so
/// they go last.
#[cfg(any(target_os = "linux", test))]
fn wiping_tunables(current: Option<&OsStr>) -> Option<OsString> {
    let wiping = WIPING_TUNABLES.join(":");
    let current = current.map(OsStr::to_string_lossy).unwrap_or_default();
    if current == wiping || current.ends_with(&format!(":{wiping}")) {
        return None;
    }
    Some(if current.is_empty() {
        wiping.into()
    } else {
        format!("{current}:{wiping}").into()
    })
}

/// Make glibc overwrite every heap block it frees, in this process and in
/// every process it starts, such as the window's web view. glibc reads its
/// settings once, as a process starts, so when they are not set yet this
/// runs the same program again in this process's place with them set, and
/// does not return; it returns once they are set. Call it first in `main`,
/// before any thread starts or anything secret is in memory.
/// `GLib`'s older slice allocator otherwise retains freed text-widget blocks
/// in its own pool, bypassing glibc's wiping. Route those blocks through malloc
/// too (`GLib` 2.76 and later already do this unconditionally).
///
/// # Errors
/// Returns the operating system error if replacing this process through
/// `/proc/self/exe` fails.
#[cfg(target_os = "linux")]
pub fn wipe_c_heap_on_free() -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    const VARIABLE: &str = "GLIBC_TUNABLES";
    let tunables = wiping_tunables(std::env::var_os(VARIABLE).as_deref());
    let slices = std::env::var_os("G_SLICE");
    if tunables.is_none() && slices.as_deref() == Some(OsStr::new("always-malloc")) {
        return Ok(());
    }
    let mut arguments = std::env::args_os();
    let name = arguments.next().unwrap_or_default();
    let mut command = std::process::Command::new("/proc/self/exe");
    command
        .arg0(name)
        .args(arguments)
        .env("G_SLICE", "always-malloc");
    if let Some(tunables) = tunables {
        command.env(VARIABLE, tunables);
    }
    Err(command.exec())
}

/// An allocator, the system's by default, zeroing each block before it
/// goes back to it.
pub struct WipeOnFree<A = System>(pub A);

// SAFETY: every call forwards to the inner allocator with the caller's own
// layout and pointer; a block is zeroed while it is still the caller's.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, as `GlobalAlloc::alloc` requires.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as for `alloc`.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `block` is a live allocation of `layout.size()` bytes,
        // which the caller hands back here.
        unsafe {
            block.write_bytes(0, layout.size());
        }
        // The zeroes must reach memory although the block is freed next.
        std::hint::black_box(block);
        // SAFETY: the caller's block and layout.
        unsafe { self.0.dealloc(block, layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // A new block, then the old one wiped and freed: the system's own
        // realloc could free the old block in place, unwiped.
        // SAFETY: the caller guarantees `new_size` with `layout`'s alignment
        // is a valid layout.
        let grown = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: a valid layout, from above.
        let moved = unsafe { self.alloc(grown) };
        if !moved.is_null() {
            // SAFETY: both blocks are live and distinct, and each holds at
            // least the bytes copied.
            unsafe {
                std::ptr::copy_nonoverlapping(block, moved, layout.size().min(new_size));
                self.dealloc(block, layout);
            }
        }
        moved
    }
}

/// How much of a thread's stack [`scrub_stack`] zeroes: deeper than any one
/// command's own frames, and well inside the smallest thread stack Vor runs
/// commands on (2 MiB).
pub const SCRUB_BYTES: usize = 256 * 1024;

/// Zero the [`SCRUB_BYTES`] of stack below the caller, where the command it
/// just ran left its locals.
pub fn scrub_stack() {
    scrub_frames(SCRUB_BYTES / FRAME_BYTES);
}

/// The stack one call of [`scrub_frames`] zeroes.
const FRAME_BYTES: usize = 8 * 1024;

/// Zero [`FRAME_BYTES`] of this frame, then `more` frames below it.
#[inline(never)]
fn scrub_frames(more: usize) {
    let mut frame = [0u8; FRAME_BYTES];
    std::hint::black_box(&mut frame);
    if let Some(more) = more.checked_sub(1) {
        scrub_frames(std::hint::black_box(more));
    }
    // Keeps this frame live below the next one, so the calls nest.
    std::hint::black_box(&frame);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The system allocator, recording whether each block it got back held
    /// only zeroes.
    #[derive(Default)]
    struct Checking(Mutex<Vec<bool>>);
    // SAFETY: forwards to `System`, reading each block before freeing it.
    unsafe impl GlobalAlloc for Checking {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's layout.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            // SAFETY: a live block of `layout.size()` bytes.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            self.0
                .lock()
                .unwrap()
                .push(bytes.iter().all(|byte| *byte == 0));
            // SAFETY: the caller's block and layout.
            unsafe { System.dealloc(block, layout) }
        }
    }

    #[test]
    fn a_freed_or_moved_block_is_zeroed_before_it_goes_back() {
        let wiping = WipeOnFree(Checking::default());
        let layout = Layout::from_size_align(64, 8).unwrap();
        let grown = Layout::from_size_align(4096, 8).unwrap();
        // SAFETY: the test owns each block it allocates, and reads only the
        // bytes it wrote.
        unsafe {
            let block = wiping.alloc(layout);
            assert!(!block.is_null());
            block.write_bytes(0xA5, 64);
            let moved = wiping.realloc(block, layout, grown.size());
            assert!(!moved.is_null());
            assert!(std::slice::from_raw_parts(moved, 64)
                .iter()
                .all(|byte| *byte == 0xA5));
            moved.write_bytes(0x5A, grown.size());
            wiping.dealloc(moved, grown);
        }
        assert_eq!(*wiping.0 .0.lock().unwrap(), [true, true]);
    }

    #[test]
    fn the_wiping_settings_go_last_once() {
        let wiping = "glibc.malloc.tcache_count=0:glibc.malloc.perturb=165";
        assert_eq!(wiping_tunables(None), Some(wiping.into()));
        assert_eq!(wiping_tunables(Some(OsStr::new(""))), Some(wiping.into()));
        assert_eq!(
            wiping_tunables(Some(OsStr::new("glibc.malloc.check=3"))),
            Some(format!("glibc.malloc.check=3:{wiping}").into())
        );
        assert_eq!(wiping_tunables(Some(OsStr::new(wiping))), None);
        assert_eq!(
            wiping_tunables(Some(OsStr::new(&format!("glibc.malloc.check=3:{wiping}")))),
            None
        );
        // A later setting would undo them, so they are added again after it.
        let undone = format!("{wiping}:glibc.malloc.tcache_count=7");
        assert_eq!(
            wiping_tunables(Some(OsStr::new(&undone))),
            Some(format!("{undone}:{wiping}").into())
        );
    }

    #[test]
    fn the_stack_scrub_runs_within_a_small_thread_stack() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(scrub_stack)
            .unwrap()
            .join()
            .unwrap();
    }
}
