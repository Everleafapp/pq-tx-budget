/**
 * The measurement run: sends every case to a local validator and records serialized bytes and compute units from
 * getTransaction. Started by scripts/run-local.sh, which builds the programs, starts solana-test-validator with them
 * and passes their ids in PROGRAMS (JSON).
 *
 * Every key here is generated for the run (the fee payer is funded by the local validator's own airdrop) or is a
 * public test vector (vectors/lab-vectors.json). Nothing is sent to any public cluster.
 */
import { readFileSync, writeFileSync } from "node:fs";
import {
  ComputeBudgetProgram,
  Connection,
  Ed25519Program,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  TransactionInstruction,
} from "@solana/web3.js";
import { concat, legacyWire, v1Wire, type V1Config } from "./tx.js";

const RPC = process.env.RPC ?? "http://127.0.0.1:8899";
const PROGRAMS: Record<string, string> = JSON.parse(process.env.PROGRAMS ?? "{}");
const OUT = process.argv[2] ?? "results/raw.json";
const conn = new Connection(RPC, "confirmed");
const vectors = JSON.parse(readFileSync(new URL("../../vectors/lab-vectors.json", import.meta.url), "utf8"));
const hex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

const MAX_CU = 1_400_000;
const V1: V1Config = { computeUnitLimit: MAX_CU, loadedAccountsDataSizeLimit: 4 * 1024 * 1024 };

interface Row {
  case: string;
  program?: string;
  format: "legacy" | "v1";
  bytes: number;
  ok: boolean;
  error?: string;
  txCu?: number;
  programCu?: number;
  remaining?: number[];
  signature?: string;
  note?: string;
}

const rows: Row[] = [];
const payer = Keypair.generate();

async function rpc(method: string, params: unknown[]): Promise<any> {
  const r = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  const j: any = await r.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}

async function landed(sig: string): Promise<any> {
  for (let i = 0; i < 60; i++) {
    const tx = await rpc("getTransaction", [sig, { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 1 }]);
    if (tx) return tx;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`transaction ${sig} did not land`);
}

/** Sends a wire transaction (no preflight, so failing ones land too) and records it. */
async function send(name: string, format: "legacy" | "v1", wire: Uint8Array, programId?: PublicKey, note?: string): Promise<Row> {
  const row: Row = { case: name, program: programId?.toBase58(), format, bytes: wire.length, ok: false, note };
  let sig: string;
  try {
    sig = await rpc("sendTransaction", [Buffer.from(wire).toString("base64"), { encoding: "base64", skipPreflight: true }]);
  } catch (e) {
    row.error = `refused by the RPC: ${String((e as Error).message).slice(0, 300)}`;
    rows.push(row);
    console.log(`${name}: ${row.error}`);
    return row;
  }
  const tx = await landed(sig);
  const logs: string[] = tx.meta.logMessages ?? [];
  row.signature = sig;
  row.bytes = Buffer.from(tx.transaction[0], "base64").length;
  row.ok = tx.meta.err === null;
  if (!row.ok) row.error = JSON.stringify(tx.meta.err);
  row.txCu = tx.meta.computeUnitsConsumed;
  if (programId) {
    const re = new RegExp(`^Program ${programId.toBase58()} consumed (\\d+) of`);
    const m = logs.map((l) => re.exec(l)).find(Boolean);
    if (m) row.programCu = Number(m[1]);
    const rem = logs.map((l) => /^Program consumption: (\d+) units remaining/.exec(l)).filter(Boolean) as RegExpExecArray[];
    if (rem.length) row.remaining = rem.map((x) => Number(x[1]));
  }
  rows.push(row);
  console.log(`${name}: ${row.format} ${row.bytes} B, ok=${row.ok}, tx ${row.txCu} CU, program ${row.programCu ?? "-"} CU${row.error ? ` (${row.error})` : ""}`);
  return row;
}

const blockhash = async () => (await conn.getLatestBlockhash("confirmed")).blockhash;
const cuIx = () => ComputeBudgetProgram.setComputeUnitLimit({ units: MAX_CU });
const verifyIx = (pid: PublicKey, payload: Uint8Array, phases = false) =>
  new TransactionInstruction({ programId: pid, keys: [], data: Buffer.from(concat(Uint8Array.of(phases ? 0x80 : 0), payload)) });

/** Creates a buffer owned by `pid`, writes `payload` in classic transactions of at most 1,232 bytes, verifies from it. */
async function staged(name: string, pid: PublicKey, payload: Uint8Array, budget: boolean) {
  const buffer = Keypair.generate();
  const size = 32 + payload.length;
  const rent = await conn.getMinimumBalanceForRentExemption(size);
  const create = SystemProgram.createAccount({ fromPubkey: payer.publicKey, newAccountPubkey: buffer.publicKey, lamports: rent, space: size, programId: pid });
  await send(`${name} staged: create buffer`, "legacy", legacyWire([create], [payer, buffer], await blockhash()));
  // Largest chunk that keeps a write transaction at 1,232 bytes (see staging() in src/budget.ts).
  const probe = (n: number) =>
    legacyWire([writeIx(pid, buffer.publicKey, 0, new Uint8Array(n))], [payer], "11111111111111111111111111111111").length;
  let chunk = 1232 - probe(0) - 2;
  while (probe(chunk + 1) <= 1232) chunk++;
  let i = 0;
  for (let off = 0; off < payload.length; off += chunk, i++) {
    const part = payload.subarray(off, off + chunk);
    await send(`${name} staged: write ${i + 1}`, "legacy", legacyWire([writeIx(pid, buffer.publicKey, off, part)], [payer], await blockhash()), pid);
  }
  const verify = new TransactionInstruction({
    programId: pid,
    keys: [{ pubkey: buffer.publicKey, isSigner: false, isWritable: false }],
    data: Buffer.from(concat(Uint8Array.of(1), u32(payload.length))),
  });
  await send(`${name} staged: verify`, "legacy", legacyWire(budget ? [cuIx(), verify] : [verify], [payer], await blockhash()), pid);
}

function u32(n: number) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function writeIx(pid: PublicKey, buffer: PublicKey, offset: number, bytes: Uint8Array) {
  return new TransactionInstruction({
    programId: pid,
    keys: [
      { pubkey: buffer, isSigner: false, isWritable: true },
      { pubkey: payer.publicKey, isSigner: true, isWritable: false },
    ],
    data: Buffer.from(concat(Uint8Array.of(2), u32(offset), bytes)),
  });
}

async function main() {
  const version = await rpc("getVersion", []);
  const sig = await conn.requestAirdrop(payer.publicKey, 100 * LAMPORTS_PER_SOL);
  await conn.confirmTransaction(sig, "confirmed");
  const msg = hex(vectors.message);

  // Ed25519: precompile only, then precompile + the program that reads it back.
  const signer = Keypair.generate();
  const edIx = Ed25519Program.createInstructionWithPrivateKey({ privateKey: signer.secretKey, message: msg });
  for (const arch of ["v3", "v2"]) {
    const pid = new PublicKey(PROGRAMS[`ed25519_introspect_${arch}`]);
    const read = new TransactionInstruction({
      programId: pid,
      keys: [{ pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false }],
      data: Buffer.from(concat(Uint8Array.of(0), signer.publicKey.toBytes(), msg)),
    });
    if (arch === "v3") await send("ed25519 precompile only", "legacy", legacyWire([edIx], [payer], await blockhash()));
    await send(`ed25519 precompile + introspection (${arch})`, "legacy", legacyWire([edIx, read], [payer], await blockhash()), pid);
    const readPh = new TransactionInstruction({ ...read, data: Buffer.from(concat(Uint8Array.of(0x80), signer.publicKey.toBytes(), msg)) });
    await send(`ed25519 precompile + introspection (${arch}), phases`, "legacy", legacyWire([edIx, readPh], [payer], await blockhash()), pid);
  }
  // How many Ed25519 signatures fit in one classic transaction: one precompile instruction with n signatures.
  for (const n of [1, 7, 8]) {
    const kps = Array.from({ length: n }, () => Keypair.generate());
    const ixs = kps.map((k) => Ed25519Program.createInstructionWithPrivateKey({ privateKey: k.secretKey, message: msg }));
    // Merge into one instruction: count n, then n offset records, then the n (key, signature, message) blocks.
    const blocks = ixs.map((ix) => new Uint8Array(ix.data).subarray(16));
    const head = new Uint8Array(2 + 14 * n);
    head[0] = n;
    let at = head.length;
    for (let i = 0; i < n; i++) {
      const v = new DataView(head.buffer, 2 + 14 * i, 14);
      const pk = at, sg = at + 32, ms = at + 96;
      v.setUint16(0, sg, true); v.setUint16(2, 0xffff, true);
      v.setUint16(4, pk, true); v.setUint16(6, 0xffff, true);
      v.setUint16(8, ms, true); v.setUint16(10, msg.length, true); v.setUint16(12, 0xffff, true);
      at += blocks[i].length;
    }
    const multi = new TransactionInstruction({ programId: Ed25519Program.programId, keys: [], data: Buffer.from(concat(head, ...blocks)) });
    await send(`ed25519 precompile, ${n} signatures in one instruction`, "legacy", legacyWire([multi], [payer], await blockhash()));
  }

  // Falcon-512 (SBPF v2).
  {
    const pid = new PublicKey(PROGRAMS.falcon512_verify_v2);
    const payload = hex(vectors.falcon512.payload);
    await send("falcon512 inline, classic", "legacy", legacyWire([cuIx(), verifyIx(pid, payload)], [payer], await blockhash()), pid, "expected to be refused: above 1,232 bytes");
    await send("falcon512 inline, v1", "v1", v1Wire([verifyIx(pid, payload)], [payer], await blockhash(), V1), pid);
    await send("falcon512 inline, v1, phases", "v1", v1Wire([verifyIx(pid, payload, true)], [payer], await blockhash(), V1), pid);
    const bad = payload.slice();
    bad[897 + 100] ^= 1;
    await send("falcon512 inline, v1, tampered signature", "v1", v1Wire([verifyIx(pid, bad)], [payer], await blockhash(), V1), pid, "expected to fail");
    await staged("falcon512", pid, payload, true);
  }

  // ML-DSA-44 (SBPF v2): does not finish inside 1,400,000 CU; the probes show where the compute goes.
  {
    const pid = new PublicKey(PROGRAMS.mldsa44_verify_v2);
    const payload = hex(vectors.mldsa44.payload);
    const cfg = { ...V1, heapSize: 256 * 1024 };
    await send("mldsa44 inline, v1, phases", "v1", v1Wire([verifyIx(pid, payload, true)], [payer], await blockhash(), cfg), pid, "expected to run out of compute");
    await send("mldsa44 inline, v1", "v1", v1Wire([verifyIx(pid, payload)], [payer], await blockhash(), cfg), pid, "expected to run out of compute");
    const pk = hex(vectors.mldsa44.pk);
    const expandA = new TransactionInstruction({ programId: pid, keys: [], data: Buffer.from(concat(Uint8Array.of(0x83), pk.subarray(0, 32))) });
    await send("mldsa44 probe: ExpandA (16 polynomials), phases per row", "legacy", legacyWire([cuIx(), expandA], [payer], await blockhash()), pid);
    const tr = new TransactionInstruction({ programId: pid, keys: [], data: Buffer.from(concat(Uint8Array.of(0x84), pk)) });
    await send("mldsa44 probe: tr = SHAKE256(pk), phases", "v1", v1Wire([tr], [payer], await blockhash(), V1), pid);
  }

  // WOTS+ (SBPF v3 and v2): the lab message plus the two extreme digests.
  for (const arch of ["v3", "v2"]) {
    const pid = new PublicKey(PROGRAMS[`wots_verify_${arch}`]);
    for (const k of ["message", "best", "worst"]) {
      const payload = hex(vectors.wots[k].payload);
      await send(`wots inline, v1, ${k} (${vectors.wots[k].steps} steps) (${arch})`, "v1", v1Wire([verifyIx(pid, payload)], [payer], await blockhash(), V1), pid);
    }
    if (arch === "v3") {
      const payload = hex(vectors.wots.message.payload);
      await send("wots inline, classic (v3)", "legacy", legacyWire([verifyIx(pid, payload)], [payer], await blockhash()), pid, "expected to be refused: above 1,232 bytes");
      await send("wots inline, v1, message, phases (v3)", "v1", v1Wire([verifyIx(pid, payload, true)], [payer], await blockhash(), V1), pid);
      const bad = payload.slice();
      bad[100 + 5] ^= 1;
      await send("wots inline, v1, tampered signature (v3)", "v1", v1Wire([verifyIx(pid, bad)], [payer], await blockhash(), V1), pid, "expected to fail");
      await staged("wots (v3)", pid, payload, false);
    }
  }

  writeFileSync(OUT, JSON.stringify({ rpc: "local solana-test-validator", version, programs: PROGRAMS, rows }, null, 2) + "\n");
  console.log(`wrote ${OUT}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
