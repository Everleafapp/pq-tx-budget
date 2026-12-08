/**
 * Hand-built wire transactions for the measurement run: @solana/web3.js 1.x neither serialises transactions above
 * 1,232 bytes nor knows the v1 format (SIMD-0385). Same layout as the Leaf Vault client's wire.ts.
 */
import { createPrivateKey, sign as ed25519Sign } from "node:crypto";
import { Keypair, PublicKey, Transaction, type TransactionInstruction } from "@solana/web3.js";

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function shortvec(n: number): Uint8Array {
  const out: number[] = [];
  for (;;) {
    let b = n & 0x7f;
    n >>= 7;
    if (n === 0) {
      out.push(b);
      return Uint8Array.from(out);
    }
    b |= 0x80;
    out.push(b);
  }
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function signEd25519(message: Uint8Array, signer: Keypair): Uint8Array {
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(signer.secretKey.subarray(0, 32))]);
  return new Uint8Array(ed25519Sign(null, message, createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" })));
}

function compile(ixs: TransactionInstruction[], feePayer: PublicKey, blockhash: string) {
  return new Transaction({ feePayer, recentBlockhash: blockhash }).add(...ixs).compileMessage();
}

function signAll(message: Uint8Array, keys: Uint8Array[], numSigners: number, signers: Keypair[]): Uint8Array[] {
  const sigs: Uint8Array[] = [];
  for (let i = 0; i < numSigners; i++) {
    const kp = signers.find((s) => Buffer.from(s.publicKey.toBytes()).equals(Buffer.from(keys[i])));
    if (!kp) throw new Error(`missing signer ${new PublicKey(keys[i]).toBase58()}`);
    sigs.push(signEd25519(message, kp));
  }
  return sigs;
}

/** A signed legacy transaction of any size (the cluster refuses it above 1,232 bytes). */
export function legacyWire(ixs: TransactionInstruction[], signers: Keypair[], blockhash: string): Uint8Array {
  const msg = compile(ixs, signers[0].publicKey, blockhash);
  const parts: Uint8Array[] = [
    Uint8Array.of(msg.header.numRequiredSignatures, msg.header.numReadonlySignedAccounts, msg.header.numReadonlyUnsignedAccounts),
    shortvec(msg.accountKeys.length),
    ...msg.accountKeys.map((k) => k.toBytes()),
    new PublicKey(msg.recentBlockhash).toBytes(),
    shortvec(msg.instructions.length),
  ];
  for (const [i, ix] of msg.instructions.entries()) {
    const data = new Uint8Array(ixs[i].data);
    parts.push(Uint8Array.of(ix.programIdIndex), shortvec(ix.accounts.length), Uint8Array.from(ix.accounts), shortvec(data.length), data);
  }
  const message = concat(...parts);
  const keys = msg.accountKeys.map((k) => k.toBytes());
  const sigs = signAll(message, keys, msg.header.numRequiredSignatures, signers);
  return concat(shortvec(sigs.length), ...sigs, message);
}

export interface V1Config {
  computeUnitLimit?: number;
  loadedAccountsDataSizeLimit?: number;
  heapSize?: number;
}

/** A signed v1 transaction (SIMD-0385, version byte 129). */
export function v1Wire(ixs: TransactionInstruction[], signers: Keypair[], blockhash: string, c: V1Config): Uint8Array {
  const msg = compile(ixs, signers[0].publicKey, blockhash);
  let mask = 0;
  const values: Uint8Array[] = [];
  if (c.computeUnitLimit !== undefined) {
    mask |= 1 << 2;
    values.push(u32le(c.computeUnitLimit));
  }
  if (c.loadedAccountsDataSizeLimit !== undefined) {
    mask |= 1 << 3;
    values.push(u32le(c.loadedAccountsDataSizeLimit));
  }
  if (c.heapSize !== undefined) {
    mask |= 1 << 4;
    values.push(u32le(c.heapSize));
  }
  const headers: Uint8Array[] = [];
  const payloads: Uint8Array[] = [];
  for (const [i, ix] of msg.instructions.entries()) {
    const data = new Uint8Array(ixs[i].data);
    const h = new Uint8Array(4);
    h[0] = ix.programIdIndex;
    h[1] = ix.accounts.length;
    new DataView(h.buffer).setUint16(2, data.length, true);
    headers.push(h);
    payloads.push(Uint8Array.from(ix.accounts), data);
  }
  const message = concat(
    Uint8Array.of(129, msg.header.numRequiredSignatures, msg.header.numReadonlySignedAccounts, msg.header.numReadonlyUnsignedAccounts),
    u32le(mask),
    new PublicKey(msg.recentBlockhash).toBytes(),
    Uint8Array.of(msg.instructions.length, msg.accountKeys.length),
    ...msg.accountKeys.map((k) => k.toBytes()),
    ...values,
    ...headers,
    ...payloads,
  );
  const keys = msg.accountKeys.map((k) => k.toBytes());
  return concat(message, ...signAll(message, keys, msg.header.numRequiredSignatures, signers));
}
