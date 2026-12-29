# CKB Lean Lock
CKB Lean Lock is a lock script that utilizes [leanVM](https://github.com/leanEthereum/leanVM) to aggregate signatures efficiently.
It is based on the fact that leanVM can reduce signature size through aggregation. 

## Why & How
For example, at commit [8cc0d76](https://github.com/ethereum/lean-sphincs/tree/8cc0d76056d9a102bb08fd245d96bb08e77b3e0a), leanSPHINCS on leanVM has the following
signature tables:

| leanSPHINCS signatures | Proof size (bytes) | Proof size (KiB) |
|---:|---:|---:|
| 10 | 286,184 | 279.5 |
| 100 | 323,016 | 315.4 |
| 200 | 336,768 | 328.9 |
| 500 | 368,880 | 360.2 |
| 1,000 | 394,072 | 384.8 |
| 2,000 | 407,696 | 398.1 |

The more signatures it aggregates, the smaller each signature becomes.

To adopt this solution on CKB, a careful design is required. CKB has no native signature aggregation mechanism, so we must design one from scratch.
Inspired by [open transaction](https://github.com/nervosnetwork/ckb/discussions/3607), this document introduces a new lock script aggregation scheme for leanVM.

Basically, each user sends an open transaction (OTX) instead of a full transaction. A batch of open transactions can be aggregated and then reconstructed into a new transaction. An OTX is very similar to a normal transaction: it has input cells, output cells, witnesses, etc. The only
difference is that it has special lock script processing.

The following diagram provides an overview of OTX and how it is organized:

<img src="./otx.png" width="600" alt="OTX overview">

Different colors represent distinct OTXs. There are 3 OTXs in total shown above.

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
Each LeanLockWitness describes a corresponding OTX. The `input_count` and `output_count` fields denote the total number of input and output cells, respectively. The first OTX's `signature` field holds the aggregate proof for all OTXs.


## Unlock Process
When a ckb-lean-lock starts, it reads its lock script via `ckb_load_script`, denoted as `S`.
It then iterates over all lock scripts in the input cells, starting at offset zero, find first lock script's `code_hash`/`hash_type` same to `S`. 
It continues when `args` matches `S.args`, and otherwise exits with zero. This way, only the first ckb-lean-lock script in a transaction is executed; the others are skipped, so the aggregated signature is verified only once.

The script maintains two variables, `current_input_index` and `current_output_index`, as the starting offsets of a new OTX. Initially, both are zero.
It loads the witness via `ckb_load_witness` at `current_input_index`, then parses it as a molecule `LeanLockWitness`. The first cell in an OTX must use the ckb-lean-lock script. There can be multiple ckb-lean-lock cells, with pubkeys either the same as or different from that of the first one.
In an OTX, cells that share the same ckb-lean-lock script can be grouped. Except for the first cell in the group, the ckb-lean-lock script does not read anything from the corresponding witness of the remaining cells in the same group.

Then it follows [CKB_TX_MESSAGE_ALL](https://github.com/nervosnetwork/rfcs/pull/446) convention, as following:
- Process each input cell of the current transaction in sequential order, from `current_input_index` to `current_input_index + LeanLockWitness.input_count` (exclusive); then process each output cell, from `current_output_index` to `current_output_index + LeanLockWitness.output_count` (exclusive).
    * The full CellInput structure of each input cell, serialized in molecule format.
    * The full CellOutput structure of each cell, whether input or output, serialized in molecule format.
    * The length of the current cell's data, packed as a little-endian unsigned 32-bit integer.
    * The full data of the current cell, or the full content returned by the Load Cell Data syscall, given the correct index and source.

- For all witnesses (in the same range as the input cells) whose corresponding lock script has the same `code_hash`/`hash_type` as `S`, the witness must be either `None` or a `WitnessArgs` whose lock field is a `LeanLockWitness`. Its `signature` must be set to `None` when calculating the signing message. For each witness in sequential order within the OTX:
   - Hash the length of the witness field, packed as a little-endian unsigned 32-bit integer.
   - Hash the full witness field, or the full content returned by the Load Witness syscall, given the correct index and source.

Use SHAKE256(40-byte output) as the hashing function to obtain a message (M). In an OTX, for each lock script with the same `code_hash`/`hash_type` as `S`, collect its pubkey as PK, removing duplications. This yields an array of pubkeys [PKi, PKi+1, ..., PKi+n] and an array of messages [M, M, ..., M] of the same size.

Advance `current_input_index`/`current_output_index` by LeanLockWitness.input_count/LeanLockWitness.output_count and process next OTX.

## Signature verification with leanVM

CKB Lean Lock uses the [RISC-V port of leanVM](https://github.com/XuJiandong/leanVM/tree/port-riscv) to verify one aggregate proof per transaction.

For each OTX, `M` is the 40-byte SHAKE256 message required by leanSPHINCS. Each distinct public key signs this message once, and a key that appears in multiple OTXs signs each OTX's message separately.

Off-chain, the aggregator passes all `(public key, message, signature)` triples to leanVM and stores the resulting `AggregateProof::to_bytes()` in `LeanLockWitness.signature` of the first matching input.

On-chain, the lock reconstructs the expected `(public key, message)` pairs from all OTXs, sorts them lexicographically, and removes duplicates. Because the total compressed leanVM guest bytecode is too large (more than 1M), deploy four separate cells containing the compressed leanVM guest bytecode. Include all four in `cell_deps`. The lock locates each cell by its data hash and accepts only if the execution proof verifies against the expected pairs and the deferred bytecode evaluation matches the proof's claimed value.


## Non-aggregation mode
When the script detects that there is only one OTX, the `LeanLockWitness.signature` is the leanSPHINCS signature, and verification follows the leanSPHINCS scheme.
This supports non-aggregation signatures and can sometimes replace the [quantum-resistant-lock-script](https://github.com/nervosnetwork/quantum-resistant-lock-script).


## Aggregation Service
Normal users craft and sign OTXs locally, with the signature field holding a leanSPHINCS signature rather than a proof. They send the OTXs to an aggregation service that can combine them into one, or they can send them directly to a CKB node using non-aggregation mode.

Anyone can run an aggregation service, so it is decentralized. Operators may charge a fee for assembling a transaction, depending on the cost of generating the proof. The aggregation service combines all leanSPHINCS signatures to generate a proof and puts it in the first OTX's witness.


## Q & A
* Q: Why are cell_deps and header_deps not included in CKB_TX_MESSAGE_ALL?
- A: Because cell_deps and header_deps can be duplicated across OTXs, so we cannot handle them individually.

* Q: Can existing type scripts (like DAO, xUDT) be used in OTX?
- A: Unfortunately, they can't be used without modification. Previously, I wanted to modify a version based on [cobuild](https://github.com/cryptape/ckb-transaction-cobuild-poc), but cobuild also requires type scripts to be updated. Also, cobuild is a very complicated system that is hard to understand. So I choose a simple way to demonstrate this signature aggregation.

