use ckb_lean_lock::{Error, lean_lock::LeanLockWitness};
use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_script::{ScriptError, TransactionScriptError},
    ckb_types::{
        bytes::Bytes,
        core::{TransactionBuilder, TransactionView},
        packed::{CellDep, CellInput, CellOutput, WitnessArgs},
        prelude::*,
    },
    context::Context,
};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update},
};
use std::{
    io::Write,
    ops::Range,
    path::Path,
    process::{Command, Stdio},
};

const MAX_CYCLES: u64 = 600_000_000;

fn witness(inputs: u16, outputs: u16, proof: Option<&[u8]>) -> Bytes {
    let lock = LeanLockWitness::new_builder()
        .input_count(inputs.to_le_bytes())
        .output_count(outputs.to_le_bytes())
        .signature(proof.map(|p| p.pack()))
        .build();
    WitnessArgs::new_builder()
        .lock(Some(lock.as_slice().pack()))
        .input_type(Some(b"in".as_slice().pack()))
        .output_type(Some(b"out".as_slice().pack()))
        .build()
        .as_bytes()
}

// None denotes a cell locked by a different contract.
fn transaction(keys: &[Option<&[u8]>], witnesses: &[Bytes]) -> (Context, TransactionView) {
    let mut context = Context::default();
    let code = context.deploy_cell_by_name("ckb-lean-lock");
    let other = context.deploy_cell(ALWAYS_SUCCESS.clone());
    let mut tx = TransactionBuilder::default();
    for (i, key) in keys.iter().enumerate() {
        let lock = match key {
            Some(pk) => context.build_script(&code, Bytes::copy_from_slice(pk)),
            None => context.build_script(&other, Bytes::new()),
        }
        .unwrap();
        let cell = CellOutput::new_builder()
            .lock(lock)
            .capacity(500_000_000_000u64)
            .build();
        let data = Bytes::from(vec![i as u8 + 1; if i == 0 { 4101 } else { i }]);
        let point = context.create_cell(cell, data);
        tx = tx.input(CellInput::new_builder().previous_output(point).build());
    }
    let dest = context.build_script(&other, Bytes::new()).unwrap();
    for i in 0..2 {
        tx = tx
            .output(
                CellOutput::new_builder()
                    .lock(dest.clone())
                    .capacity(40_000_000_000u64 + i)
                    .build(),
            )
            .output_data(Bytes::from(vec![i as u8; i as usize]).pack());
    }
    let tx = context.complete_tx(tx.witnesses(witnesses.iter().map(|w| w.pack())).build());
    (context, tx)
}

fn reject(ctx: &Context, tx: &TransactionView, expected: Error) {
    let err = ctx
        .verify_tx(tx, MAX_CYCLES)
        .expect_err("transaction should fail");
    let script = err
        .root_cause()
        .downcast_ref::<TransactionScriptError>()
        .expect("script failure");
    assert!(
        matches!(script.script_error(), ScriptError::ValidationFailure(_, code) if *code == expected as i8),
        "expected {expected:?}, got {err}"
    );
}

fn prover(input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/host/release/prove"
    ))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    result.stdout
}

// Independent signing implementation using packed CKB types and RustCrypto.
// Witnesses passed here already have their signature fields cleared.
fn digest(
    ctx: &Context,
    tx: &TransactionView,
    inputs: Range<usize>,
    outputs: Range<usize>,
    witnesses: &[Bytes],
) -> [u8; 40] {
    let mut hash = Shake256::default();
    for i in inputs {
        let input = tx.inputs().get(i).unwrap();
        let (cell, data) = ctx.get_cell(&input.previous_output()).unwrap();
        hash.update(input.as_slice());
        hash.update(cell.as_slice());
        hash.update(data.pack().as_slice());
    }
    for i in outputs {
        hash.update(tx.outputs().get(i).unwrap().as_slice());
        hash.update(tx.outputs_data().get(i).unwrap().as_slice());
    }
    for w in witnesses {
        hash.update(w.pack().as_slice());
    }
    let mut message = [0; 40];
    hash.finalize_xof_into(&mut message);
    message
}

fn with_guest(ctx: &mut Context, tx: &TransactionView) -> TransactionView {
    let mut builder = tx.as_advanced_builder();
    let binaries = Path::new(env!("CARGO_MANIFEST_DIR")).join("../binaries");
    // The verifier locates each guest part by hash, independent of dep order.
    for i in (0..4).rev() {
        let data =
            std::fs::read(binaries.join(format!("guest-{i}.bin"))).expect("leanVM guest part");
        let part = ctx.deploy_cell(data.into());
        builder = builder.cell_dep(CellDep::new_builder().out_point(part).build());
    }
    builder.build()
}

#[test]
fn single_otx_verifies_raw_signature_without_guest() {
    let key = prover(&[3]);
    let (ctx, tx) = transaction(&[Some(&key)], &[]);
    let hash = digest(&ctx, &tx, 0..1, 0..2, &[witness(1, 2, None)]);
    let mut signature = prover(&[&[3][..], &hash].concat());
    assert_eq!(signature.len(), 6772);
    let signed = |sig: &[u8]| {
        tx.as_advanced_builder()
            .witness(witness(1, 2, Some(sig)).pack())
            .build()
    };
    let valid = signed(&signature);
    let cycles = ctx.verify_tx(&valid, MAX_CYCLES).expect("raw signature");
    println!("single leanSPHINCS signature, {cycles} cycles");

    // A signature with the same first 32 message bytes must still bind the last byte.
    let mut wrong_message = hash;
    wrong_message[39] ^= 1;
    let wrong_signature = prover(&[&[3][..], &wrong_message].concat());
    reject(&ctx, &signed(&wrong_signature), Error::InvalidProof);

    let changed = valid
        .as_advanced_builder()
        .set_outputs_data(vec![
            Bytes::new().pack(),
            Bytes::from_static(b"changed").pack(),
        ])
        .build();
    reject(&ctx, &changed, Error::InvalidProof);
    reject(&ctx, &signed(&signature[1..]), Error::InvalidProof);
    signature.push(0);
    reject(&ctx, &signed(&signature), Error::InvalidProof);
    signature.pop();
    signature[0] ^= 1;
    reject(&ctx, &signed(&signature), Error::InvalidProof);
}

#[test]
fn single_otx_requires_one_signature_per_distinct_key() {
    let a = prover(&[1]);
    let b = prover(&[2]);
    let (ctx, tx) = transaction(&[Some(&a), None, Some(&b), Some(&a)], &[]);
    let hash = digest(
        &ctx,
        &tx,
        0..4,
        0..2,
        &[witness(4, 2, None), witness(1, 0, None), Bytes::new()],
    );
    let sig_a = prover(&[&[1][..], &hash].concat());
    let sig_b = prover(&[&[2][..], &hash].concat());
    let signed = |second: Option<&[u8]>| {
        tx.as_advanced_builder()
            .witnesses([
                witness(4, 2, Some(&sig_a)).pack(),
                Bytes::from_static(b"unrelated lock").pack(),
                witness(1, 0, second).pack(),
                // No witness for the repeated key.
            ])
            .build()
    };
    ctx.verify_tx(&signed(Some(&sig_b)), MAX_CYCLES)
        .expect("both signatures");
    reject(&ctx, &signed(None), Error::MissingProof);
    reject(&ctx, &signed(Some(&sig_a)), Error::InvalidProof);
}

#[test]
fn two_otxs_with_the_same_key_still_require_aggregation() {
    let key = prover(&[1]);
    let (ctx, tx) = transaction(&[Some(&key), Some(&key)], &[]);
    let mut signed = tx.as_advanced_builder();
    for i in 0..2 {
        let hash = digest(&ctx, &tx, i..i + 1, i..i + 1, &[witness(1, 1, None)]);
        let signature = prover(&[&[1][..], &hash].concat());
        signed = signed.witness(witness(1, 1, Some(&signature)).pack());
    }
    reject(&ctx, &signed.build(), Error::InvalidProof);
}

#[test]
fn aggregate_binds_all_otxs_and_signers() {
    let a = prover(&[1]);
    let b = prover(&[2]);
    let (mut ctx, tx) = transaction(
        &[Some(&a), None, Some(&b), Some(&a), Some(&a), Some(&a)],
        &[],
    );
    let tx = with_guest(&mut ctx, &tx);
    let first = digest(
        &ctx,
        &tx,
        0..4,
        0..1,
        &[witness(4, 1, None), witness(1, 0, None), Bytes::new()],
    );
    let second = digest(&ctx, &tx, 4..6, 1..2, &[witness(2, 1, None), Bytes::new()]);
    let mut request = vec![];
    for (signer, message) in [(1, first), (2, first), (1, second)] {
        request.push(signer);
        request.extend(message);
    }
    let mut proof = prover(&request);
    let signed = |proof: &[u8]| {
        tx.as_advanced_builder()
            .witnesses([
                witness(4, 1, Some(proof)).pack(),
                Bytes::from_static(b"unrelated lock").pack(),
                witness(1, 0, Some(b"excluded signature")).pack(),
                Bytes::new().pack(),
                witness(2, 1, None).pack(),
                // The last repeated key has no witness entry.
            ])
            .build()
    };
    let valid = signed(&proof);
    let cycles = ctx
        .verify_tx(&valid, MAX_CYCLES)
        .expect("real aggregate proof");
    println!(
        "aggregate of three claims, {} bytes, {cycles} cycles",
        proof.len()
    );

    let changed = valid
        .as_advanced_builder()
        .set_outputs_data(vec![
            Bytes::new().pack(),
            Bytes::from_static(b"changed").pack(),
        ])
        .build();
    reject(&ctx, &changed, Error::InvalidProof);

    let mut inputs: Vec<_> = valid.inputs().into_iter().collect();
    inputs[1] = inputs[1].clone().as_builder().since(42u64).build();
    let changed = valid.as_advanced_builder().set_inputs(inputs).build();
    reject(&ctx, &changed, Error::InvalidProof);

    let mut witnesses: Vec<_> = valid.witnesses().into_iter().collect();
    witnesses[2] = witness(2, 0, None).pack();
    let changed = valid.as_advanced_builder().set_witnesses(witnesses).build();
    reject(&ctx, &changed, Error::InvalidProof);

    proof[0] ^= 1;
    reject(&ctx, &signed(&proof), Error::InvalidProof);

    let mut deps: Vec<_> = valid.cell_deps_iter().collect();
    deps.pop(); // guest-0.bin, appended last by with_guest
    let missing = valid.as_advanced_builder().set_cell_deps(deps).build();
    reject(&ctx, &missing, Error::Guest);
}

#[test]
fn requires_exact_otx_boundaries() {
    let key = Some([1u8; 40].as_slice());
    for (inputs, outputs) in [(0, 2), (2, 2), (1, 3), (1, 1)] {
        let (ctx, tx) = transaction(&[key], &[witness(inputs, outputs, Some(b"proof"))]);
        reject(&ctx, &tx, Error::InvalidRange);
    }
    let (ctx, tx) = transaction(&[key, key], &[witness(1, 2, Some(b"proof"))]);
    reject(&ctx, &tx, Error::InvalidWitness);
}

#[test]
fn every_otx_must_start_with_lean_lock() {
    let key = Some([1u8; 40].as_slice());
    for keys in [[None, key], [key, None]] {
        let (ctx, tx) = transaction(&keys, &[witness(1, 1, Some(b"proof")), witness(1, 1, None)]);
        reject(&ctx, &tx, Error::InvalidLeader);
    }
}

#[test]
fn validates_all_public_key_lengths() {
    for len in [0, 39, 41] {
        let bad = vec![7; len];
        let (ctx, tx) = transaction(&[Some(&bad)], &[witness(1, 2, Some(b"proof"))]);
        reject(&ctx, &tx, Error::InvalidKey);
        let (ctx, tx) = transaction(
            &[Some(&[1; 40]), Some(&bad)],
            &[witness(2, 2, Some(b"proof"))],
        );
        reject(&ctx, &tx, Error::InvalidKey);
    }
}

#[test]
fn rejects_malformed_witnesses() {
    let key = Some([1u8; 40].as_slice());
    let bad_lock = WitnessArgs::new_builder()
        .lock(Some(b"bad".as_slice().pack()))
        .build();
    for bad in [
        Bytes::new(),
        Bytes::from_static(b"bad"),
        WitnessArgs::default().as_bytes(),
        bad_lock.as_bytes(),
    ] {
        let (ctx, tx) = transaction(&[key], &[bad]);
        reject(&ctx, &tx, Error::InvalidWitness);
    }
    let (ctx, tx) = transaction(
        &[key, key],
        &[witness(2, 2, Some(b"proof")), bad_lock.as_bytes()],
    );
    reject(&ctx, &tx, Error::InvalidWitness);
}

#[test]
fn proof_is_required_in_first_witness() {
    let key = Some([1u8; 40].as_slice());
    for proof in [None, Some(&[][..])] {
        let (ctx, tx) = transaction(&[key], &[witness(1, 2, proof)]);
        reject(&ctx, &tx, Error::MissingProof);
        let (ctx, tx) = transaction(
            &[key, key],
            &[witness(1, 1, proof), witness(1, 1, Some(b"proof"))],
        );
        reject(&ctx, &tx, Error::MissingProof);
    }
    let (ctx, tx) = transaction(&[key], &[witness(1, 2, Some(b"short"))]);
    reject(&ctx, &tx, Error::InvalidProof);
}
