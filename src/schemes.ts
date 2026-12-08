/**
 * Signature schemes and their sizes in bytes. Sizes are fixed by each scheme's parameters:
 * - Ed25519: RFC 8032.
 * - Falcon-512: the Falcon specification (round 3) and the FN-DSA draft as implemented by fn-dsa 0.4.0 (padded
 *   signature, fixed size). FN-DSA is not a published NIST standard yet.
 * - ML-DSA-44: FIPS 204 (final, August 2024), Table 2.
 * - WOTS+: the Leaf scheme (keccak256, n = 32, w = 16, 67 chains) under a height-12 Merkle tree of 4,096 one-time keys,
 *   as in the leaf-wots crate. The "signature" a transaction carries is the 67 chain values plus the 12-node path.
 */
export type SchemeId = "ed25519" | "falcon512" | "mldsa44" | "wots";

export interface Scheme {
  id: SchemeId;
  name: string;
  /** Bytes of one signature as a transaction carries it. */
  signature: number;
  /** Bytes of the public key. */
  publicKey: number;
  /** What the program must keep on chain so that the key need not travel in the transaction. */
  keyOnChain: string;
  /** Hash-based schemes sign once per key: a program must track used leaves. */
  oneTime: boolean;
  source: string;
}

export const SCHEMES: Record<SchemeId, Scheme> = {
  ed25519: {
    id: "ed25519",
    name: "Ed25519",
    signature: 64,
    publicKey: 32,
    keyOnChain: "the 32-byte key",
    oneTime: false,
    source: "RFC 8032",
  },
  falcon512: {
    id: "falcon512",
    name: "Falcon-512",
    signature: 666,
    publicKey: 897,
    keyOnChain: "the 897-byte key, or a 32-byte hash of it (then the key must travel)",
    oneTime: false,
    source: "Falcon specification (round 3); FN-DSA draft via fn-dsa 0.4.0",
  },
  mldsa44: {
    id: "mldsa44",
    name: "ML-DSA-44",
    signature: 2420,
    publicKey: 1312,
    keyOnChain: "the 1,312-byte key, or a 32-byte hash of it (then the key must travel)",
    oneTime: false,
    source: "FIPS 204 (August 2024), Table 2",
  },
  wots: {
    id: "wots",
    name: "WOTS+ (Leaf, height-12 tree)",
    signature: 67 * 32 + 12 * 32,
    publicKey: 32,
    keyOnChain: "the 32-byte tree root and a 32-byte public seed",
    oneTime: true,
    source: "leaf-wots crate (Everleafapp/leaf-vault-solana)",
  },
};
