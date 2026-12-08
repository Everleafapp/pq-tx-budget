//! Leaf WOTS+ verification in a Solana program, for measurement.
//!
//! Payload: root (32) | public seed (32) | leaf index (u32 LE) | digest (32) | proof (2,528 bytes: 67 x 32 chain
//! values, then the 12 x 32 authentication path). Uses the `leaf-wots` crate (keccak256 through the `sol_keccak256`
//! syscall, w = 16, tree height 12), kind 0, epoch 0.
//!
//! In a real program the root and the public seed live in an account and the digest is rebuilt from the action, so a
//! transaction carries only the leaf index and the proof. The lab passes them in so it needs no state.
use lab_entry::{err, mark, Verifier};
use leaf_wots::{leaf_from_sig, root_from_path, LEAVES, PROOF_BYTES, SIG_BYTES};
use solana_program::program_error::ProgramError;

pub const HEAD_LEN: usize = 32 + 32 + 4 + 32;
pub const PAYLOAD_LEN: usize = HEAD_LEN + PROOF_BYTES;

pub struct Wots;

impl Verifier for Wots {
    fn verify(payload: &[u8], phases: bool) -> Result<(), ProgramError> {
        if payload.len() != PAYLOAD_LEN {
            return Err(ProgramError::Custom(err::BAD_PAYLOAD));
        }
        let root: [u8; 32] = payload[0..32].try_into().unwrap();
        let seed: [u8; 32] = payload[32..64].try_into().unwrap();
        let leaf = u32::from_le_bytes(payload[64..68].try_into().unwrap());
        let digest: [u8; 32] = payload[68..100].try_into().unwrap();
        if leaf >= LEAVES {
            return Err(ProgramError::Custom(err::BAD_PAYLOAD));
        }
        let proof = &payload[HEAD_LEN..];
        let leaf_hash = leaf_from_sig(&proof[..SIG_BYTES], &digest, &seed, 0, 0, leaf);
        mark(phases, "chains + leaf");
        let got = root_from_path(&leaf_hash, leaf, &proof[SIG_BYTES..], &seed, 0, 0);
        mark(phases, "path");
        if got == root {
            Ok(())
        } else {
            Err(ProgramError::Custom(err::BAD_SIGNATURE))
        }
    }
}

lab_entry::lab_program!(Wots);
