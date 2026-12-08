#!/usr/bin/env bash
# Builds the lab programs.
#   target/deploy/v3/  SBPF v3 (cargo build-sbf's default): ed25519-introspect, wots-verify
#   target/deploy/v2/  SBPF v2: every program. Falcon-512 and ML-DSA-44 need it: their verifiers keep buffers on the
#                      stack, which overflows the fixed 4 KiB frames of SBPF v3; v1/v2 programs have dynamic frames.
# Needs cargo-build-sbf (Agave 4.4 tools or newer).
set -euo pipefail
cd "$(dirname "$0")/.."
for p in ed25519-introspect wots-verify; do
  cargo build-sbf --manifest-path "programs/$p/Cargo.toml" --sbf-out-dir target/deploy/v3
done
for p in ed25519-introspect wots-verify falcon512-verify mldsa44-verify; do
  cargo build-sbf --arch v2 --manifest-path "programs/$p/Cargo.toml" --sbf-out-dir target/deploy/v2
done
ls -l target/deploy/v2/*.so target/deploy/v3/*.so
