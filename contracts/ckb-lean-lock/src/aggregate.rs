//! Adapted from leanVM b3726b90e, bench/ckb/src/main.rs (see LICENSE-leanVM).
//! Only leanSPHINCS claims are allowed. The lock derives them from the OTXs.
use crate::Error;
use alloc::vec::Vec;
use ckb_std::{ckb_constants::Source, high_level::look_for_dep_with_data_hash, syscalls};
use keccak256::Hasher;
use verifier::{Bytecode, E, K};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/leanvm/guest.rs"
));

pub type Claim = ([u8; 40], [u8; 32]);

struct Part {
    hash: [u8; 32],
    // Index in the full table and byte range within this cell.
    blocks: &'static [(usize, usize, usize)],
}

fn evaluate(low: &[E], high: &[E]) -> E {
    let mut data = alloc::vec![0; MAX_PART];
    let mut scratch = alloc::vec![0; MAX_BLOCK];
    let mut result = E::default();
    for part in PARTS {
        let len = look_for_dep_with_data_hash(&part.hash)
            .and_then(|index| syscalls::load_cell_data(&mut data, 0, index, Source::CellDep))
            .unwrap_or_else(|_| syscalls::exit(Error::Guest as i8));
        let cell = &data[..len];
        for &(index, start, end) in part.blocks {
            let len = miniz_oxide::inflate::decompress_slice_iter_to_slice(
                &mut scratch,
                core::iter::once(&cell[start..end]),
                false,
                true,
            )
            .expect("authenticated guest block");
            result += high[index] * evaluate_block(&scratch[..len], low);
        }
    }
    result
}

/// Each group holds a word, its occurrence count and the deltas between positions within its block.
fn evaluate_block(mut groups: &[u8], low: &[E]) -> E {
    let mut block = E::default();
    while !groups.is_empty() {
        let word = u64::from_le_bytes(groups[..8].try_into().unwrap());
        let count = u16::from_le_bytes(groups[8..10].try_into().unwrap()) as usize;
        let (deltas, tail) = groups[10..].split_at(count * 2);
        groups = tail;
        let mut i = 0;
        let mut sum = E::default();
        for delta in deltas.as_chunks().0 {
            i += u16::from_le_bytes(*delta) as usize;
            sum += low[i];
        }
        block += sum * K(word);
    }
    block
}

pub fn verify(claims: &[Claim], aggregate: &[u8]) -> Option<()> {
    // The guest hashes PK.root | PK.seed | message, sorted by the wire key
    // PK.seed | PK.root and then message. Right-pad Keccak256 to 40 bytes.
    let mut list = Hasher::new();
    for (key, digest) in claims {
        list.update(&key[20..])
            .update(&key[..20])
            .update(digest)
            .update(&[0; 8]);
    }
    let mut statement = Hasher::new();
    statement.update(&IV);
    statement.update(&keccak256::hash(&[])); // Empty leanXMSS list
    statement.update(&list.finalize());
    statement.update(&verifier::da::digest(None));
    let guest = Bytecode::__from_embedded(1 << VARS, IV, evaluate);
    // The deferred claim is VARS coordinates and a value, each with three little-endian limbs.
    let (deferred, proof) = aggregate.split_at_checked((VARS + 1) * 24)?;
    let digest = statement.update(deferred).finalize();
    verifier::__verify_execution_only(&guest, &digest, proof).ok()?;

    let (point, value) = deferred.split_at(VARS * 24);
    let expected = if point.iter().all(|&b| b == 0) {
        E::from(K(FIRST))
    } else {
        let coordinates: Vec<E> = point
            .as_chunks::<8>()
            .0
            .as_chunks::<3>()
            .0
            .iter()
            .map(|limbs| {
                let [a, b, c] = limbs.map(u64::from_le_bytes);
                E::new(a, b, c)
            })
            .collect();
        guest.evaluate(&coordinates).ok()?
    };
    (expected.to_bytes() == value).then_some(())
}
