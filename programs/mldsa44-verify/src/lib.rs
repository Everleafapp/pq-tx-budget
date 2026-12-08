//! ML-DSA-44 (FIPS 204) verification in a Solana program, for measurement.
//!
//! Payload: verifying key (1,312 bytes) | signature (2,420 bytes) | message (any length; the lab uses 32 bytes).
//! Pure ML-DSA with an empty context, as implemented by RustCrypto `ml-dsa` 0.1.2.
//!
//! Probes, to see how far the work gets inside the compute limit (the full verification does not fit):
//! - `3` | rho (32): ExpandA (FIPS 204 Algorithm 32), the 4 x 4 matrix of polynomials sampled from SHAKE128, with a
//!   compute-unit marker after each row. Uses the `sha3` 0.10 crate, as a stand-in for the hashing inside `ml-dsa`.
//! - `4` | verifying key (1,312): tr = SHAKE256(pk, 64 bytes), the key hash every verification needs.
extern crate alloc;

use alloc::boxed::Box;
use lab_entry::{err, mark, Verifier};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use solana_program::program_error::ProgramError;

pub const PK_LEN: usize = 1312;
pub const SIG_LEN: usize = 2420;

pub struct MlDsa44Lab;

impl Verifier for MlDsa44Lab {
    fn verify(payload: &[u8], phases: bool) -> Result<(), ProgramError> {
        if payload.len() < PK_LEN + SIG_LEN {
            return Err(ProgramError::Custom(err::BAD_PAYLOAD));
        }
        let (pk, rest) = payload.split_at(PK_LEN);
        let (sig, msg) = rest.split_at(SIG_LEN);
        let enc = EncodedVerifyingKey::<MlDsa44>::try_from(pk).map_err(|_| ProgramError::Custom(err::BAD_KEY))?;
        let vk = Box::new(VerifyingKey::<MlDsa44>::decode(&enc));
        mark(phases, "decoded key");
        let sig = Box::new(Signature::<MlDsa44>::try_from(sig).map_err(|_| ProgramError::Custom(err::BAD_SIGNATURE))?);
        mark(phases, "decoded signature");
        let ok = vk.verify_with_context(msg, &[], &sig);
        mark(phases, "verified");
        if ok {
            Ok(())
        } else {
            Err(ProgramError::Custom(err::BAD_SIGNATURE))
        }
    }

    fn probe(tag: u8, data: &[u8], phases: bool) -> Result<(), ProgramError> {
        match tag {
            3 => {
                let rho: &[u8; 32] =
                    data.get(..32).and_then(|s| s.try_into().ok()).ok_or(ProgramError::Custom(err::BAD_PAYLOAD))?;
                let mut acc: u32 = 0;
                for r in 0..4u8 {
                    for s in 0..4u8 {
                        acc = acc.wrapping_add(rej_ntt_poly(rho, s, r));
                    }
                    mark(phases, "expand-a row");
                }
                // Use the result so the work cannot be optimised away.
                solana_program::log::sol_log_64(acc as u64, 0, 0, 0, 0);
                Ok(())
            }
            4 => {
                use sha3::digest::{ExtendableOutput, Update, XofReader};
                let pk = data.get(..PK_LEN).ok_or(ProgramError::Custom(err::BAD_PAYLOAD))?;
                let mut h = sha3::Shake256::default();
                h.update(pk);
                let mut tr = [0u8; 64];
                h.finalize_xof().read(&mut tr);
                mark(phases, "tr");
                solana_program::log::sol_log_data(&[&tr]);
                Ok(())
            }
            _ => Err(ProgramError::Custom(err::BAD_INSTRUCTION)),
        }
    }
}

/// RejNTTPoly(rho || s || r) from FIPS 204: 256 coefficients below q from 3-byte SHAKE128 samples. Returns a checksum
/// of the coefficients.
fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> u32 {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    const Q: u32 = 8_380_417;
    let mut h = sha3::Shake128::default();
    h.update(rho);
    h.update(&[s, r]);
    let mut xof = h.finalize_xof();
    let mut block = [0u8; 168];
    let mut count = 0;
    let mut sum: u32 = 0;
    while count < 256 {
        xof.read(&mut block);
        for c in block.chunks_exact(3) {
            let v = u32::from_le_bytes([c[0], c[1], c[2] & 0x7f, 0]);
            if v < Q && count < 256 {
                sum = sum.wrapping_add(v);
                count += 1;
            }
        }
    }
    sum
}

lab_entry::lab_program!(MlDsa44Lab);
