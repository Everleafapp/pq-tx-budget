/**
 * Transaction size limits, with their status on the date they were checked. Drafts are labelled as drafts.
 */
export type LimitId = "classic" | "v1" | "v1-8k-draft";

export interface Limit {
  id: LimitId;
  bytes: number;
  formats: ("legacy" | "v0" | "v1")[];
  status: string;
  source: string;
  checked: string;
}

export const LIMITS: Record<LimitId, Limit> = {
  classic: {
    id: "classic",
    bytes: 1232,
    formats: ["legacy", "v0"],
    status: "live: legacy and v0 transactions (1,280-byte IPv6 MTU minus headers)",
    source: "https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0296-larger-transactions.md",
    checked: "2026-12-08",
  },
  v1: {
    id: "v1",
    bytes: 4096,
    formats: ["v1"],
    status:
      "live on mainnet for v1 transactions only: SIMD-0385 (Transaction V1 Format, status Activated) with the 4,096-byte size of SIMD-0296; feature txv1aq4pp281K9um3tnPgkfX8UqtFT6wcVW3hNezGLL active since epoch 1035 (read with the Agave CLI)",
    source: "https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md",
    checked: "2026-12-08",
  },
  "v1-8k-draft": {
    id: "v1-8k-draft",
    bytes: 8192,
    formats: ["v1"],
    status: "DRAFT: SIMD-0742 (Increase TxV1 Size Limit to 8192 Bytes), status Draft, created 2026-11-30; not on any cluster",
    source: "https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0742-increase-txv1-size-limit.md",
    checked: "2026-12-08",
  },
};

/** Compute units: the most one transaction may request, and the default per instruction when none is requested. */
export const COMPUTE = {
  maxPerTransaction: 1_400_000,
  defaultPerInstruction: 200_000,
};
