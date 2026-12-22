# CKB Lean Lock
CKB Lean Lock is a lock script that utilizes [leanVM](https://github.com/leanEthereum/leanVM) to aggregate signatures efficiently.
It is based on the fact that leanVM can reduce signature size through aggregation. 


## Why & How
For example, at commit [8cc0d76](https://github.com/ethereum/lean-sphincs/tree/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a), 500 leanSPHINCS signatures take only 362K bytes, roughly 724 bytes each. This is much smaller than any other post-quantum signature scheme.
To adopt this solution on CKB, a careful design is required. CKB has no native signature aggregation mechanism, so we must design one from scratch.
Inspired by [open transaction](https://github.com/nervosnetwork/ckb/discussions/3607), this document introduces a new lock script aggregation scheme for leanVM.

Basically, each user sends an open transaction (OTX) instead of a full transaction. A batch of open transactions can be aggregated and then reconstructed into a new transaction. An OTX is very similar to a normal transaction: it has input cells, output cells, witnesses, etc. The only
difference is that it has special lock script processing.

The following diagram provides an overview of OTX and how it is organized:
<img src="./otx.png">

We will describe it in detail later.

## Script
ckb-lean-lock has following script structure:
```
code_hash: <code hash of ckb-lean-lock>
hash_type: <hash type of ckb-lean-lock>
args: <40-byte leanSPHINCS pubkey>
```
The `args` has 40-byte pubkey for leanSPHINCS.

## Witness
The corresponding witness is a WitnessArgs structure whose lock field has the following molecule structure:
```
table LeanLockWitness {
    input_count: Uint16,
    output_count: Uint16,
    signature: BytesOpt,
}
```
Each LeanLockWitness describes a corresponding OTX. The `input_count` and `output_count` fields denote the total number of input and output cells, respectively. The `signature` field holds the leanSPHINCS signatures.


## Unlock Process
When a ckb-lean-lock starts, it reads its lock script via `ckb_load_script`, denoted as `S`.
It then iterates over all lock scripts in the input cells, starting at offset zero, find first lock script's `code_hash`/`hash_type` same to `S`. 
continue when `args` is the same as `S.args`, otherwise exit with zero. In this way, only the first lock script with `S.code_hash` and `S.hash_type` is executed in a transaction; the others are skipped.

The script maintains two variables, `current_input_index` and `current_output_index`, as the starting offsets of a new OTX. Initially, both are zero.
It loads the witness via `ckb_load_witness` at `current_input_index`, then parses it as a molecule `LeanLockWitness`.

Then it follows [CKB_TX_MESSAGE_ALL](https://github.com/nervosnetwork/rfcs/pull/446) as the signing message, except for the following:
- The input cells start from `current_input_index` and end at `current_input_index + LeanLockWitness.input_count` (exclusive).
- The output cells start from `current_output_index` and end at `current_output_index + LeanLockWitness.output_count` (exclusive).
- `LeanLockWitness`'s `signature` must be set to `None`.
- The transaction hash is not included.
- For all witnesses whose corresponding lock script has the same `code_hash`/`hash_type` as `S`, the witness must be either `None` or a `WitnessArgs` whose lock field is a `LeanLockWitness`. Its `signature` must be set to `None` while calculating the signing message.
- For each witness in sequential order within the OTX (still following the convention in `CKB_TX_MESSAGE_ALL`):
   - Hash the length of the witness field, packed as a little-endian unsigned 32-bit integer.
   - Hash the full witness field, or the full content returned by the Load Witness syscall, given the correct index and source.

Use Keccak256 as the hashing function to obtain a message (M). In an OTX, for each lock script with the same `code_hash`/`hash_type` as `S`, collect its pubkey as PK, removing duplications. This yields an array of pubkeys [PKi, PKi+1, ..., PKi+n] and an array of messages [M, M, ..., M] of the same size.

Advance `current_input_index`/`current_output_index` by LeanLockWitness.input_count/LeanLockWitness.output_count and process next OTX.

Finally, use leanVM's signature verification with the following parameters:
- concatenate all public keys and messages into arrays
- parse the witness of the first lock script matching `S.code_hash` and `S.hash_type` to obtain the signature.

## Q & A
- skip cell_deps
- skip header_deps
- secp256k1/blake160

## Example

