# ckb-lean-lock

This lock verifies leanSPHINCS signatures directly for a single open transaction (OTX) and one leanVM aggregate proof for multiple OTXs. See [the spec](../../docs/spec.md) and the [CKB port of leanVM](https://github.com/XuJiandong/leanVM/tree/b3726b90ec733dad06e6dbf10939948d6f88d611).

## Build and deployment

Run `make build` and then `make test` at the repository root. The build uses Python 3, the pinned Rust toolchain, the RISC-V target and LLVM tools. To enable contract logging, run `make build CARGO_ARGS="--features enable_log"`.

Include the lock executable in every transaction's cell dependencies. Only transactions with multiple OTXs also need the four guest cells.

* `build/release/ckb-lean-lock` is the RISC-V executable. Use a hash type supporting CKB-VM's B extension, such as Data2.
* `binaries/guest-0.bin` through `binaries/guest-3.bin` hold the compressed leanVM guest. The executable identifies each part by its data hash, so dependency order is immaterial.

The build generates the parts and the verification constants from the same pinned source. `scripts/prepare-leanvm` stages a copy of the host tools in `target/leanvm` and replaces one integer operation with its Rust 1.95 equivalent there. The on-chain verifier comes directly from the pinned dependency. The native helper in `tests/prover` uses deterministic test keys and must only be used for tests.

## Signing conventions

* Script arguments are the 40-byte public key in leanSPHINCS wire order, seed followed by root.
* The first input of each OTX needs a [LeanLockWitness](schemas/lean_lock.mol) inside `WitnessArgs.lock`. Counts are little-endian. Each OTX has at least one input and the ranges together cover all inputs and outputs exactly.
* Hash all cells in each OTX as specified. Include only witnesses for inputs with the same code hash and hash type. An empty or absent secondary witness contributes a zero length. For each populated witness, clear the signature to `None` before hashing the length and bytes of the rebuilt `WitnessArgs`. Keep both type fields.
* The pinned leanSPHINCS implementation requires 40-byte messages. Append eight zero bytes to the 32-byte Keccak-256 digest. Each distinct key signs once per OTX.
* For one OTX, put each key's 6,772-byte `LeanSphincsSignature::to_bytes()` in `LeanLockWitness.signature` at the first input using that key. Repeated inputs with the same key need no additional signature.
* For multiple OTXs, aggregate the key and message pairs using leanVM with no XMSS or data availability claims, even if all OTXs use the same key. Put `AggregateProof::to_bytes()` in the first witness's signature.

The [end-to-end tests](../../tests/src/tests.rs) demonstrate both signing modes.

Regenerate the checked-in witness types from this directory with Molecule 0.9.2.

```sh
moleculec --language rust --schema-file schemas/lean_lock.mol | rustfmt --edition 2024 > src/lean_lock.rs
```
