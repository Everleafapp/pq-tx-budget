# pq-tx-budget

How many bytes and compute units a signature check takes inside a Solana transaction, for Ed25519 and three
post-quantum options: Falcon-512, ML-DSA-44 and WOTS+ (hash-based). Two parts:

- **A measurement lab.** Minimal verifier programs, run on a local validator. Every compute-unit number in this
  README comes from a run recorded in [runs/](runs/), with the commands that made it.
- **A small size library** (`@everleaf/pq-tx-budget`, TypeScript, no dependencies). It computes exact serialized sizes
  for legacy, v0 and v1 transactions, and how many verifications of each scheme fit under each size limit.

Nothing here touches a public cluster except one read of mainnet feature status.

## Results

<!-- results:start -->
Measured 2026-12-08 on a local `solana-test-validator` 4.4.2 (all features active). Bytes are the serialized transaction from `getTransaction`; compute units are the verifying program's own (`Program … consumed`), so a ComputeBudget instruction is not included.

| scheme | path | format | bytes | result | program CU |
|---|---|---|---:|---|---:|
| Ed25519 | precompile only (native) | legacy | 314 | verified |  |
| Ed25519 | precompile + program reads it (Instructions sysvar), SBPF v3 | legacy | 447 | verified | 845 |
| Ed25519 | 7 signatures in one precompile instruction | legacy | 1,166 | verified |  |
| Ed25519 | 8 signatures in one precompile instruction | legacy |  | refused: too large |  |
| Falcon-512 | inline, classic transaction | legacy |  | refused: too large |  |
| Falcon-512 | inline, v1 transaction, SBPF v2 | v1 | 1,778 | verified | 635,684 |
| Falcon-512 | staged: verify from a buffer (after 2 writes), SBPF v2 | legacy | 247 (+ 2,332 B staging in 3 tx) | verified | 636,045 |
| ML-DSA-44 | inline, v1 transaction, SBPF v2 | v1 | 3,951 | ran out of compute | 1,399,944 |
| ML-DSA-44 | part: ExpandA (16 SHAKE128 polynomials) | legacy | 242 | completed | 1,216,177 |
| ML-DSA-44 | part: tr = SHAKE256(public key) | v1 | 1,495 | completed | 128,562 |
| WOTS+ | inline, classic transaction | legacy |  | refused: too large |  |
| WOTS+ | inline, v1, typical digest (525 steps), SBPF v3 | v1 | 2,811 | verified | 90,432 |
| WOTS+ | inline, v1, fewest steps (45), SBPF v3 | v1 | 2,811 | verified | 15,479 |
| WOTS+ | inline, v1, most steps (990), SBPF v3 | v1 | 2,811 | verified | 162,970 |
| WOTS+ | staged: verify from a buffer (after 3 writes), SBPF v3 | legacy | 207 (+ 3,574 B staging in 4 tx) | verified | 90,775 |
<!-- results:end -->

Phase splits (from remaining-compute markers in the same run; each includes the marker's own small cost):

- Falcon-512: decoding the public key takes about 112,000 CU, the verification itself about 524,000.
- ML-DSA-44: the verification **does not finish** inside 1,400,000 CU, the most one transaction may ask for. It runs
  out while decoding the key: decoding expands the public matrix A from SHAKE128 (FIPS 204 ExpandA). Measured on its
  own (with the `sha3` crate standing in for the hashing inside `ml-dsa`), ExpandA takes about 304,000 CU per row of
  four polynomials (about 1,216,000 for all 16), and hashing the key (tr = SHAKE256(pk)) about 128,000. Those two steps alone leave less than 60,000 CU of the limit. Doing it would take
  splitting the work across several transactions (not built here).
- WOTS+: the cost depends on the signed digest (each of the 67 chains is finished from its signed position). For
  the lab message: chains and leaf about 88,000 CU, the 12-node Merkle path about 2,800.
- Ed25519: the native precompile itself reports 0 compute units; a program that reads it back through the
  Instructions sysvar uses under 1,000.

## Size model

One verification per transaction, one Ed25519 fee payer (every Solana transaction has one today), 32 bytes of
application data. "Key on chain" means the program keeps the key in an account. Each cell is the transaction size in
bytes, and in brackets how many verifications fit **by bytes alone** (compute is a separate limit, see above).
Computed by `src/budget.ts`; the test suite checks the model against the measured transactions byte for byte.

<!-- sizes:start -->
| scheme | signature | public key | 1,232 B: key in tx / key on chain | 4,096 B: key in tx / key on chain | 8,192 B (draft): key in tx / key on chain |
|---|---:|---:|---|---|---|
| Ed25519 | 64 | 32 | 383 (6/tx) / 350 (9/tx) | 396 (27/tx) / 364 (34/tx) | 396 (55/tx) / 364 (72/tx) |
| Falcon-512 | 666 | 897 | 1,806 does not fit / 909 (1/tx) | 1,778 (2/tx) / 881 (5/tx) | 1,778 (5/tx) / 881 (11/tx) |
| ML-DSA-44 | 2,420 | 1,312 | 3,975 does not fit / 2,663 does not fit | 3,947 (1/tx) / 2,635 (1/tx) | 3,947 (2/tx) / 2,635 (3/tx) |
| WOTS+ | 2,528 | 32 | 2,735 does not fit (root on chain) | 2,747 (1/tx) (root on chain) | 2,747 (3/tx) (root on chain) |
<!-- sizes:end -->

Size limits, as checked on 2026-12-08:

| limit | applies to | status |
|---|---|---|
| 1,232 bytes | legacy and v0 transactions | live |
| 4,096 bytes | v1 transactions only ([SIMD-0385](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md), with the size from [SIMD-0296](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0296-larger-transactions.md)) | live on mainnet: feature `txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL` active since epoch 1035 ([runs/2026-12-08/mainnet-features.txt](runs/2026-12-08/mainnet-features.txt)) |
| 8,192 bytes | v1 transactions | **draft**: [SIMD-0742](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0742-increase-txv1-size-limit.md), status Draft, created 2026-11-30. Sizes only; nothing can be measured against it yet |

## What the numbers say

- **Classic transactions (1,232 bytes)** carry an Ed25519 check easily, but none of the post-quantum signatures with
  their data: Falcon-512 with its key, ML-DSA-44 and WOTS+ all need either a v1 transaction or staging into an
  account over several transactions (the classic-size attempts above were refused by the RPC). Falcon-512 with its
  key kept on chain fits in a classic transaction by bytes.
- **v1 transactions (4,096 bytes)** fit each of them with its data: by bytes, two Falcon-512 checks with keys, or one
  ML-DSA-44 signature with key, or one WOTS+ proof.
- **Compute** is the harder limit. Falcon-512 verifies in about 636,000 CU: by adding up the measured number, two
  fit under the 1,400,000 CU a transaction may ask for, three do not (not run as one transaction). WOTS+ takes 15,000
  to 163,000 CU depending on the digest. ML-DSA-44 does not fit in one transaction with this verifier.
- **SBPF version matters.** The Falcon-512 and ML-DSA-44 verifiers used here keep buffers of several KiB on the stack.
  That overflows the fixed 4 KiB stack frames of SBPF v3 (`cargo build-sbf`'s default), so they are built as SBPF v2,
  which has dynamic frames. SBPF v1, v2 and v3 deployment are all active on mainnet (same file), but
  [SIMD-0500](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0500-disable-deployment-of-sbpf-v0-v1-v2.md)
  (status Idea, created 2026-03-17) proposes disabling new SBPF v0 to v2 deployments. A program meant to last should
  move those buffers to the heap. WOTS+ and the Ed25519 reader build as v3; the run measures both versions for them.
- Proposals in the same area, as of 2026-12-08: a Falcon-512 verification syscall
  ([SIMD-0461](https://github.com/solana-foundation/solana-improvement-documents/pull/461), closed without merging on
  2026-06-17) and "Deprecate Precompiles"
  ([SIMD-0568](https://github.com/solana-foundation/solana-improvement-documents/pull/568), open since 2026-06-17).
  A native Falcon check would change the Falcon-512 compute row completely; until one exists, this is what a program
  pays.

## What was measured, exactly

| scheme | implementation | message | program |
|---|---|---|---|
| Ed25519 | Solana's native Ed25519 precompile; the reading program checks key and message through the Instructions sysvar | 32 bytes | `programs/ed25519-introspect` |
| Falcon-512 | `fn-dsa-vrfy` 0.4.0 (FN-DSA-512 as drafted; FN-DSA is not a published NIST standard yet, and the crate says its encodings may change) | 32 bytes, raw, empty context | `programs/falcon512-verify` |
| ML-DSA-44 | RustCrypto `ml-dsa` 0.1.2 (FIPS 204), pure ML-DSA, empty context; probes use `sha3` 0.10.8 | 32 bytes | `programs/mldsa44-verify` |
| WOTS+ | `leaf-wots` from [leaf-vault-solana](https://github.com/Everleafapp/leaf-vault-solana) at tag `leaf-wots-v0.1.0` (keccak256 syscall, w = 16, 67 chains, height-12 tree) | 32-byte digest | `programs/wots-verify` |

Every program takes the same instructions (`crates/lab-entry`): verify a payload carried in the instruction, verify a
payload staged in a buffer account, or write a chunk to that buffer. Bit `0x80` on a verify turns on the
remaining-compute markers, so totals are measured without markers and phase splits with them.

The test keys come from fixed public seeds (`tools/lab`, written to `vectors/lab-vectors.json`). They are test
vectors: never use them for anything else.

The programs are a lab. They check a signature and return success or an error; they hold no funds, guard nothing and
are not audited. Do not deploy them as a security component.

## Reproduce

Needs Rust, the Agave 4.4 (or newer) tools (`cargo build-sbf`, `solana-test-validator`: v1 transactions need them),
and Node 20.19 or newer.

```sh
npm install
scripts/build.sh                     # the programs, SBPF v3 and v2
cargo test --release -p lab          # litesvm: valid signatures pass, tampered ones fail, staged = inline
npm test                             # the size model, checked against the measured transactions
scripts/run-local.sh runs/<date>     # fresh local validator on its own ports, every case, raw.json + run.log
npm run results -- runs/<date>       # results/results.json, src/results.ts and the README tables
```

`runs/2026-12-08/` holds the run behind this README: `raw.json` (every transaction: bytes, compute units, signature,
error), `run.log` and `versions.txt`. Program ids in it are random local addresses.

## Library

```ts
import { budget, staging, txBytes, SCHEMES, LIMITS, MEASURED } from "@everleaf/pq-tx-budget";

budget("falcon512", "classic");                   // { bytes, limitBytes: 1232, fits: false, spare, perTx: 0, ... }
budget("falcon512", "classic", { keyInTx: false }); // the key kept in an account
budget("mldsa44", "v1-8k-draft");                 // against the draft 8,192-byte limit
staging(1595);                                    // classic write transactions needed to stage a payload
MEASURED.rows;                                    // the measured results above
```

Not published to npm yet; install from GitHub for now.

## Limits of this lab

- One validator version (Agave 4.4.2), one machine. Compute units are deterministic for a given program binary and
  input, but a different compiler or crate version gives different numbers.
- Faster verifiers exist in principle (hand-tuned code, keys stored pre-decoded, native syscalls). This lab measures
  readily available Rust crates, as a program author would start.
- Compute units are not fees. Since the precompile reports 0 CU, the Ed25519 row says nothing about its fee.

## License

MIT
