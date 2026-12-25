#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(any(feature = "library", test)))]
ckb_std::entry!(ckb_lean_lock::program_entry);

// Keep room for the proof, leanVM's work buffers and one compressed guest cell.
#[cfg(not(any(feature = "library", test)))]
const FIXED_HEAP: usize = 64 * 1024;
#[cfg(not(any(feature = "library", test)))]
const HEAP: usize = 2560 * 1024;
#[cfg(not(any(feature = "library", test)))]
ckb_std::default_alloc!(FIXED_HEAP, HEAP, 64);
