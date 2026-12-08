import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { budget, LIMITS, SCHEMES, shape, staging, table, txBytes, labPayload, shortvecLen } from "../src/index.js";

const raw = JSON.parse(readFileSync(new URL("../../runs/2026-12-08/raw.json", import.meta.url), "utf8"));
const row = (c: string) => {
  const r = raw.rows.find((x: { case: string }) => x.case === c);
  assert.ok(r, `case ${c}`);
  return r;
};
/** The RPC reports refused transactions by their base64 length. */
const refusedB64 = (c: string) => Number(/too large: (\d+) bytes/.exec(row(c).error)![1]);
const b64 = (n: number) => Math.ceil(n / 3) * 4;

test("scheme sizes", () => {
  assert.equal(SCHEMES.ed25519.signature + SCHEMES.ed25519.publicKey, 96);
  assert.equal(SCHEMES.falcon512.signature, 666);
  assert.equal(SCHEMES.falcon512.publicKey, 897);
  assert.equal(SCHEMES.mldsa44.signature, 2420);
  assert.equal(SCHEMES.mldsa44.publicKey, 1312);
  assert.equal(SCHEMES.wots.signature, 2528);
});

test("shortvec lengths", () => {
  assert.deepEqual([0, 127, 128, 16383, 16384].map(shortvecLen), [1, 1, 2, 2, 3]);
});

test("the model matches the measured v1 transactions byte for byte", () => {
  assert.equal(budget("falcon512", "v1").bytes, row("falcon512 inline, v1").bytes);
  assert.equal(budget("wots", "v1").bytes, row("wots inline, v1, message (525 steps) (v3)").bytes);
  assert.equal(budget("mldsa44", "v1", { heap: true }).bytes, row("mldsa44 inline, v1").bytes);
});

test("the model matches the measured classic transactions, and the refused ones by their reported size", () => {
  // precompile only: payer + Ed25519 program; 2 + 14 + 32 + 64 + 32 bytes of data
  assert.equal(txBytes("legacy", { signers: 1, keys: 2, instructions: [{ accounts: 0, data: 144 }] }), row("ed25519 precompile only").bytes);
  // + the reading program (accounts: Instructions sysvar; data: tag, expected key, message)
  assert.equal(
    txBytes("legacy", { signers: 1, keys: 4, instructions: [{ accounts: 0, data: 144 }, { accounts: 1, data: 65 }] }),
    row("ed25519 precompile + introspection (v3)").bytes,
  );
  // n signatures in one precompile instruction: 7 fit, 8 do not
  const multi = (n: number) => txBytes("legacy", { signers: 1, keys: 2, instructions: [{ accounts: 0, data: 2 + 142 * n }] });
  assert.equal(multi(7), row("ed25519 precompile, 7 signatures in one instruction").bytes);
  assert.ok(multi(8) > LIMITS.classic.bytes);
  assert.equal(b64(multi(8)), refusedB64("ed25519 precompile, 8 signatures in one instruction"));
  // classic Falcon-512 (with a ComputeBudget instruction) and WOTS+: refused, at the size the model predicts
  const f = budget("falcon512", "classic");
  assert.equal(f.fits, false);
  assert.equal(b64(f.bytes), refusedB64("falcon512 inline, classic"));
  const w = budget("wots", "classic");
  assert.equal(w.fits, false);
  assert.equal(b64(w.bytes), refusedB64("wots inline, classic (v3)"));
});

test("staging matches the measured write transactions", () => {
  for (const [scheme, prefix, writes] of [
    ["falcon512", "falcon512", 2],
    ["wots", "wots (v3)", 3],
  ] as const) {
    const p = staging(labPayload(scheme));
    assert.equal(p.writes, writes);
    for (let i = 1; i <= writes; i++) {
      const data = 5 + (i < writes ? p.chunk : labPayload(scheme) - p.chunk * (writes - 1));
      assert.equal(txBytes("legacy", { signers: 1, keys: 3, instructions: [{ accounts: 2, data }] }), row(`${prefix} staged: write ${i}`).bytes);
    }
  }
});

test("budgets: what fits where", () => {
  assert.equal(budget("ed25519", "classic").fits, true);
  for (const s of ["falcon512", "mldsa44", "wots"] as const) assert.equal(budget(s, "classic").fits, false, s);
  assert.equal(budget("falcon512", "classic", { keyInTx: false }).fits, true);
  for (const s of ["falcon512", "mldsa44", "wots"] as const) assert.equal(budget(s, "v1").perTx >= 1, true, s);
  assert.equal(budget("mldsa44", "v1").perTx, 1);
  // perTx is the largest n that fits
  for (const b of table()) {
    const f = b.format;
    assert.ok(txBytes(f, shape(b.scheme, f, b.perTx + 1)) > b.limitBytes, `${b.scheme} ${b.limit}`);
    if (b.perTx > 0) assert.ok(txBytes(f, shape(b.scheme, f, b.perTx)) <= b.limitBytes);
    // the draft limit never fits fewer than the live one
    if (b.limit === "v1-8k-draft") assert.ok(b.perTx >= budget(b.scheme, "v1").perTx);
  }
});

test("the draft limit is labelled as a draft", () => {
  assert.match(LIMITS["v1-8k-draft"].status, /^DRAFT/);
  assert.match(LIMITS["v1-8k-draft"].source, /0742/);
});
