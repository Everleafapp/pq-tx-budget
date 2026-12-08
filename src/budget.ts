/**
 * How much of a transaction one signature verification takes, by scheme and size limit. Byte counts are exact for the
 * shapes below (see wire.ts); compute units are not computed here: they are measured (results/).
 *
 * Shapes, all with one fee payer that signs with Ed25519 (every Solana transaction has one today):
 * - falcon512 / mldsa44 / wots: one instruction to a verifier program carrying the signature, optionally the public
 *   key, and `appData` bytes (the message or action). WOTS+ also carries a 4-byte leaf index; its key (root) is on chain.
 * - ed25519: an Ed25519 precompile instruction (offsets, key, signature, message) followed by the program that reads it
 *   through the Instructions sysvar (as programs that check Ed25519 signatures themselves do).
 * Classic (legacy) transactions add a ComputeBudget instruction when the verifier needs more than the default
 * 200,000 compute units; v1 transactions always carry compute and loaded-data limits as config values (8 bytes).
 */
import { LIMITS, type LimitId } from "./limits.js";
import { SCHEMES, type SchemeId } from "./schemes.js";
import { txBytes, type Format, type TxShape } from "./wire.js";

export interface BudgetOptions {
  /** Carry the public key in the transaction (true) or keep it in an account (false). Default true. */
  keyInTx?: boolean;
  /** Bytes of application data in the verifying instruction (default 32: a digest). */
  appData?: number;
  /** Classic only: add a ComputeBudget instruction (needed above 200,000 CU). Default: true for Falcon and ML-DSA. */
  computeBudget?: boolean;
  /** v1 only: request a larger heap (one more config value). Default false. */
  heap?: boolean;
}

export interface Budget {
  scheme: SchemeId;
  limit: LimitId;
  format: Format;
  /** Serialized size with one verification. */
  bytes: number;
  limitBytes: number;
  fits: boolean;
  /** limitBytes - bytes (negative if it does not fit). */
  spare: number;
  /** Most verifications that fit in one transaction (0 if not even one), counting bytes only. */
  perTx: number;
}

const ED_OFFSETS = 14;

function formatFor(limit: LimitId): Format {
  return limit === "classic" ? "legacy" : "v1";
}

/** The transaction shape for `n` verifications of `scheme`. */
export function shape(scheme: SchemeId, format: Format, n: number, o: BudgetOptions = {}): TxShape {
  const keyInTx = o.keyInTx ?? true;
  const app = o.appData ?? 32;
  const s = SCHEMES[scheme];
  const budget = o.computeBudget ?? (scheme === "falcon512" || scheme === "mldsa44");
  const ixs: TxShape["instructions"] = [];
  let keys: number;
  if (scheme === "ed25519") {
    // payer, Ed25519 program, the reading program, the Instructions sysvar
    keys = 4;
    // One precompile instruction holds all n signatures (count + padding, then per signature offsets, key, signature, message).
    ixs.push({ accounts: 0, data: 2 + n * (ED_OFFSETS + (keyInTx ? s.publicKey : 0) + s.signature + app) });
    ixs.push({ accounts: 1, data: 1 });
  } else {
    keys = 2; // payer, verifier program
    let data = 1 + s.signature + (keyInTx && scheme !== "wots" ? s.publicKey : 0) + app;
    if (scheme === "wots") data += 4 + (keyInTx ? 64 : 0);
    for (let i = 0; i < n; i++) ixs.push({ accounts: 0, data });
  }
  let v1ConfigBytes: number | undefined;
  if (format === "v1") {
    // v1 reads an unset limit as 0, so every real v1 transaction sets the compute and loaded-accounts limits.
    v1ConfigBytes = 8 + (o.heap ? 4 : 0);
  } else if (budget) {
    keys += 1;
    ixs.unshift({ accounts: 0, data: 5 });
  }
  return { signers: 1, keys, instructions: ixs, v1ConfigBytes };
}

export function budget(scheme: SchemeId, limit: LimitId, o: BudgetOptions = {}): Budget {
  const format = formatFor(limit);
  const limitBytes = LIMITS[limit].bytes;
  const bytes = txBytes(format, shape(scheme, format, 1, o));
  let perTx = 0;
  while (txBytes(format, shape(scheme, format, perTx + 1, o)) <= limitBytes) perTx++;
  return { scheme, limit, format, bytes, limitBytes, fits: bytes <= limitBytes, spare: limitBytes - bytes, perTx };
}

export interface StagingPlan {
  payload: number;
  /** Write transactions needed (classic size), each carrying at most `chunk` bytes. */
  writes: number;
  chunk: number;
  /** Plus one transaction that creates the buffer and one that verifies from it. */
  transactions: number;
}

/**
 * Staging a payload into a program-owned buffer with classic transactions: each write is
 * `[2, offset u32, bytes]` to the program with accounts [buffer, authority]; the fee payer is the authority.
 */
export function staging(payload: number, limitBytes = LIMITS.classic.bytes): StagingPlan {
  const size = (n: number) => txBytes("legacy", { signers: 1, keys: 3, instructions: [{ accounts: 2, data: 5 + n }] });
  let chunk = 0;
  while (size(chunk + 1) <= limitBytes) chunk++;
  const writes = Math.ceil(payload / chunk);
  return { payload, writes, chunk, transactions: writes + 2 };
}

/** The payload a lab verifier reads (see the programs): what must reach the program one way or another. */
export function labPayload(scheme: Exclude<SchemeId, "ed25519">): number {
  const s = SCHEMES[scheme];
  if (scheme === "wots") return 32 + 32 + 4 + 32 + s.signature;
  return s.publicKey + s.signature + 32;
}

/** Every scheme against every limit. */
export function table(o: BudgetOptions = {}): Budget[] {
  const out: Budget[] = [];
  for (const scheme of Object.keys(SCHEMES) as SchemeId[]) {
    for (const limit of Object.keys(LIMITS) as LimitId[]) out.push(budget(scheme, limit, o));
  }
  return out;
}
