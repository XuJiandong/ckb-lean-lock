#![no_std]

extern crate alloc;

use ckb_std::ckb_types::packed as blockchain;

#[allow(clippy::all)]
pub mod lean_lock;

mod aggregate;
mod lock;
pub use lock::program_entry;

#[derive(Debug, Clone, Copy)]
#[repr(i8)]
pub enum Error {
    Syscall = 1,
    InvalidKey = 2,
    InvalidWitness = 3,
    InvalidRange = 4,
    InvalidLeader = 5,
    MissingProof = 6,
    InvalidProof = 7,
    Guest = 8,
}
