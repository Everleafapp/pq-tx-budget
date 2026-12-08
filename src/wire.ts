/**
 * Exact serialized sizes of Solana transactions, by format. No network, no dependencies.
 *
 * - legacy and v0: shortvec(signatures) | signatures | header (3) | shortvec(keys) | keys | blockhash (32)
 *   | shortvec(instructions) | per instruction: program index (1) | shortvec(accounts) | accounts | shortvec(data) | data.
 *   (v0 adds a version byte and a lookup-table section; with no tables that is 2 more bytes.)
 * - v1 (SIMD-0385): version (1) | header (3) | config mask (4) | lifetime (32) | instruction count (1) | key count (1)
 *   | keys | config values (4 per mask bit; the priority fee takes 8) | per instruction: header (4) | accounts | data
 *   | signatures (64 each, no length prefix).
 */
export type Format = "legacy" | "v0" | "v1";

export interface InstructionShape {
  /** Account indexes this instruction lists. */
  accounts: number;
  /** Instruction data bytes. */
  data: number;
}

export interface TxShape {
  /** Required signatures (fee payer included). */
  signers: number;
  /** Distinct account keys in the message (signers, writable, read-only, program ids). */
  keys: number;
  instructions: InstructionShape[];
  /** v1 only: bytes of config values (compute limit 4, heap 4, loaded-accounts limit 4, priority fee 8). */
  v1ConfigBytes?: number;
}

export function shortvecLen(n: number): number {
  if (!Number.isInteger(n) || n < 0) throw new Error(`bad length ${n}`);
  return n < 0x80 ? 1 : n < 0x4000 ? 2 : 3;
}

export function txBytes(format: Format, s: TxShape): number {
  if (format === "v1") {
    let n = 1 + 3 + 4 + 32 + 1 + 1 + 32 * s.keys + (s.v1ConfigBytes ?? 0);
    for (const ix of s.instructions) n += 4 + ix.accounts + ix.data;
    return n + 64 * s.signers;
  }
  let n = shortvecLen(s.signers) + 64 * s.signers + 3 + shortvecLen(s.keys) + 32 * s.keys + 32 + shortvecLen(s.instructions.length);
  for (const ix of s.instructions) n += 1 + shortvecLen(ix.accounts) + ix.accounts + shortvecLen(ix.data) + ix.data;
  return format === "v0" ? n + 2 : n;
}
