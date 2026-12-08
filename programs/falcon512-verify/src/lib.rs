//! Falcon-512 verification in a Solana program, for measurement.
//!
//! Payload: verifying key (897 bytes) | signature (666 bytes) | message (any length; the lab uses 32 bytes).
//! The scheme is FN-DSA-512 as implemented by `fn-dsa-vrfy` 0.4.0 (raw message, empty context). FN-DSA is not a
//! published standard yet; the crate says its encodings may change when it is.
use fn_dsa_vrfy::{
    signature_size, vrfy_key_size, VerifyingKey, VerifyingKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use lab_entry::{err, mark, Verifier};
use solana_program::program_error::ProgramError;

pub const PK_LEN: usize = vrfy_key_size(FN_DSA_LOGN_512);
pub const SIG_LEN: usize = signature_size(FN_DSA_LOGN_512);

pub struct Falcon512;

impl Verifier for Falcon512 {
    fn verify(payload: &[u8], phases: bool) -> Result<(), ProgramError> {
        if payload.len() < PK_LEN + SIG_LEN {
            return Err(ProgramError::Custom(err::BAD_PAYLOAD));
        }
        let (pk, rest) = payload.split_at(PK_LEN);
        let (sig, msg) = rest.split_at(SIG_LEN);
        let vk = VerifyingKeyStandard::decode(pk).ok_or(ProgramError::Custom(err::BAD_KEY))?;
        mark(phases, "decoded key");
        let ok = vk.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, msg);
        mark(phases, "verified");
        if ok {
            Ok(())
        } else {
            Err(ProgramError::Custom(err::BAD_SIGNATURE))
        }
    }
}

lab_entry::lab_program!(Falcon512);
