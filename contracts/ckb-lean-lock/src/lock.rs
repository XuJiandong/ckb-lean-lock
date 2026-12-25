use crate::{
    Error,
    aggregate::{self, Claim},
    lean_lock::{LeanLockWitness, LeanLockWitnessReader},
};
use alloc::vec::Vec;
use ckb_std::{
    ckb_constants::Source,
    ckb_types::{
        bytes::Bytes,
        packed::{CellOutput, Script, WitnessArgs, WitnessArgsReader},
        prelude::*,
    },
    error::SysError,
    high_level::{
        load_cell, load_cell_capacity, load_cell_lock, load_input, load_script, load_witness,
    },
    syscalls,
};
use keccak256::Hasher;

impl From<SysError> for Error {
    fn from(err: SysError) -> Self {
        match err {
            SysError::IndexOutOfBound => Self::InvalidRange,
            _ => Self::Syscall,
        }
    }
}

fn same_code(lock: &Script, script: &Script) -> bool {
    lock.code_hash() == script.code_hash() && lock.hash_type() == script.hash_type()
}

struct Witness {
    inputs: usize,
    outputs: usize,
    unsigned: WitnessArgs,
    proof: Option<Bytes>,
}

fn witness(index: usize) -> Result<Option<Witness>, Error> {
    let raw = Bytes::from(match load_witness(index, Source::Input) {
        Err(SysError::IndexOutOfBound) => return Ok(None),
        result => result?,
    });
    if raw.is_empty() {
        return Ok(None);
    }
    let args = WitnessArgsReader::from_slice(&raw).map_err(|_| Error::InvalidWitness)?;
    let lock = args.lock().to_opt().ok_or(Error::InvalidWitness)?;
    let lean =
        LeanLockWitnessReader::from_slice(lock.raw_data()).map_err(|_| Error::InvalidWitness)?;
    let inputs = lean.input_count().to_entity();
    let outputs = lean.output_count().to_entity();
    let unsigned_lock = LeanLockWitness::new_builder()
        .input_count(inputs.clone())
        .output_count(outputs.clone())
        .build();
    let unsigned = WitnessArgs::new_builder()
        .lock(Some(unsigned_lock.as_slice().pack()))
        .input_type(args.input_type().to_entity())
        .output_type(args.output_type().to_entity())
        .build();
    Ok(Some(Witness {
        inputs: u16::from_le_bytes(inputs.into()) as usize,
        outputs: u16::from_le_bytes(outputs.into()) as usize,
        unsigned,
        proof: if index == 0 {
            // Keep a view into witness zero instead of copying the entire proof.
            lean.signature()
                .to_opt()
                .map(|sig| raw.slice_ref(sig.raw_data()))
        } else {
            None
        },
    }))
}

fn hash_bytes(hash: &mut Hasher, bytes: &[u8]) {
    hash.update(&(bytes.len() as u32).to_le_bytes())
        .update(bytes);
}

fn hash_cell(hash: &mut Hasher, index: usize, source: Source) -> Result<CellOutput, Error> {
    let cell = load_cell(index, source)?;
    hash.update(cell.as_slice());
    // Stream the data so large resolved inputs don't compete with the proof for heap space.
    let mut buf = [0; 4096];
    let mut offset = 0;
    loop {
        let remaining = match syscalls::load_cell_data(&mut buf, offset, index, source) {
            Ok(n) | Err(SysError::LengthNotEnough(n)) => n,
            Err(e) => return Err(e.into()),
        };
        if offset == 0 {
            hash.update(&(remaining as u32).to_le_bytes());
        }
        hash.update(&buf[..remaining.min(buf.len())]);
        if remaining <= buf.len() {
            return Ok(cell);
        }
        offset += buf.len();
    }
}

// CKB runs once per distinct argument. Only the first matching group verifies.
fn is_first_group(script: &Script) -> Result<bool, Error> {
    let mut index = 0;
    loop {
        let lock = load_cell_lock(index, Source::Input)?;
        if same_code(&lock, script) {
            return Ok(lock.args() == script.args());
        }
        index += 1;
    }
}

fn verify() -> Result<(), Error> {
    let script = load_script()?;
    if !is_first_group(&script)? {
        return Ok(());
    }
    let mut claims: Vec<Claim> = Vec::new();
    let mut proof = None;
    let (mut input, mut output) = (0, 0);
    loop {
        let leader = match load_cell_lock(input, Source::Input) {
            Err(SysError::IndexOutOfBound) => break,
            result => result?,
        };
        if !same_code(&leader, &script) {
            return Err(Error::InvalidLeader);
        }
        let header = witness(input)?.ok_or(Error::InvalidWitness)?;
        if header.inputs == 0 {
            return Err(Error::InvalidRange);
        }
        if input == 0 {
            proof = Some(
                header
                    .proof
                    .filter(|p| !p.is_empty())
                    .ok_or(Error::MissingProof)?,
            );
        }
        let mut hash = Hasher::new();
        let mut signers = Vec::new();
        for i in input..input + header.inputs {
            hash.update(load_input(i, Source::Input)?.as_slice());
            let lock = hash_cell(&mut hash, i, Source::Input)?.lock();
            if same_code(&lock, &script) {
                let key: [u8; 40] = lock
                    .args()
                    .raw_data()
                    .as_ref()
                    .try_into()
                    .map_err(|_| Error::InvalidKey)?;
                signers.push((i, key));
            }
        }
        for i in output..output + header.outputs {
            hash_cell(&mut hash, i, Source::Output)?;
        }

        hash_bytes(&mut hash, header.unsigned.as_slice());
        for &(i, _) in signers.iter().skip(1) {
            match witness(i)? {
                Some(w) => hash_bytes(&mut hash, w.unsigned.as_slice()),
                None => hash_bytes(&mut hash, &[]),
            }
        }
        let digest = hash.finalize();
        claims.extend(signers.into_iter().map(|(_, key)| (key, digest)));
        input += header.inputs;
        output += header.outputs;
    }
    if load_cell_capacity(output, Source::Output) != Err(SysError::IndexOutOfBound) {
        return Err(Error::InvalidRange);
    }
    // Canonical leanVM order. A key shared across different OTXs keeps both messages.
    claims.sort_unstable();
    claims.dedup();
    #[cfg(feature = "enable_log")]
    ckb_std::log::info!("Verifying {} leanSPHINCS claims", claims.len());
    aggregate::verify(&claims, &proof.ok_or(Error::MissingProof)?).ok_or(Error::InvalidProof)
}

pub fn program_entry() -> i8 {
    #[cfg(feature = "enable_log")]
    let _ = ckb_std::logger::init();
    match verify() {
        Ok(()) => 0,
        Err(err) => {
            #[cfg(feature = "enable_log")]
            ckb_std::log::error!("Lean lock failed: {:?}", err);
            err as i8
        }
    }
}
