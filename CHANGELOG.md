# Changelog

## 0.1.0 (2026-12-08)

- Verifier programs for the lab: Ed25519 precompile reader, Falcon-512 (`fn-dsa-vrfy` 0.4.0), ML-DSA-44 (`ml-dsa`
  0.1.2, with ExpandA and key-hash probes) and WOTS+ (`leaf-wots` 0.1.0), sharing one instruction set (inline,
  staged, write).
- Public test vectors from fixed seeds (`tools/lab`), litesvm tests for every program.
- `scripts/run-local.sh`: the measurement run on a fresh local validator on its own ports; first run in
  `runs/2026-12-08/`.
- TypeScript size library: exact legacy/v0/v1 sizes, per-scheme budgets for 1,232, 4,096 and the draft 8,192-byte
  limit, staging plans, and the measured results (`MEASURED`).
