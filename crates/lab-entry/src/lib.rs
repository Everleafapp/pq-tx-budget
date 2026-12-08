//! Shared entry for the pq-tx-budget verifier programs.
//!
//! Every lab program takes the same instructions, so one client can drive all of them:
//!
//! | first byte | instruction | accounts | data after the first byte |
//! |---|---|---|---|
//! | `0` | verify inline | none | the payload |
//! | `1` | verify staged | `[buffer]` | `len: u32 LE`; the payload is `buffer[HEADER..HEADER + len]` |
//! | `2` | write to buffer | `[buffer (writable), authority (signer)]` | `offset: u32 LE`, bytes |
//! | `3`.. | probes (per program) | none | see the program |
//!
//! Setting bit `0x80` on a verify instruction logs the remaining compute units between phases
//! (`sol_log_compute_units`), which costs extra compute: totals are measured without the bit, phases with it.
//!
//! A buffer is an account owned by the program, created by the client with the system program. Its first 32 bytes
//! hold the authority that may write it (set by the first write, when they are still zero).
//!
//! This is a measurement lab. The programs verify a signature and return success or an error; they hold no funds and
//! guard nothing.

use solana_program::{account_info::AccountInfo, program_error::ProgramError, pubkey::Pubkey};

/// Bytes at the start of a buffer account before the payload (the authority).
pub const HEADER: usize = 32;

pub const TAG_INLINE: u8 = 0;
pub const TAG_STAGED: u8 = 1;
pub const TAG_WRITE: u8 = 2;
pub const FLAG_PHASES: u8 = 0x80;

/// Errors the lab programs return (as `ProgramError::Custom`).
pub mod err {
    pub const BAD_INSTRUCTION: u32 = 1;
    pub const BAD_PAYLOAD: u32 = 2;
    pub const BAD_KEY: u32 = 3;
    pub const BAD_SIGNATURE: u32 = 4;
    pub const BAD_BUFFER: u32 = 5;
}

/// Logs the remaining compute units when phase logging is on.
#[inline(always)]
pub fn mark(on: bool, label: &str) {
    if on {
        solana_program::log::sol_log(label);
        solana_program::log::sol_log_compute_units();
    }
}

/// What a lab program verifies, borrowed from the instruction data or from the buffer.
pub trait Verifier {
    /// Verifies `payload`; `phases` turns phase markers on.
    fn verify(payload: &[u8], phases: bool) -> Result<(), ProgramError>;

    /// Optional extra instructions (first byte 3 and up) a program uses to measure parts of its verifier.
    fn probe(_tag: u8, _data: &[u8], _phases: bool) -> Result<(), ProgramError> {
        Err(ProgramError::Custom(err::BAD_INSTRUCTION))
    }
}

/// The shared instruction dispatcher.
pub fn process<V: Verifier>(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> Result<(), ProgramError> {
    let (&first, rest) = data.split_first().ok_or(ProgramError::Custom(err::BAD_INSTRUCTION))?;
    let phases = first & FLAG_PHASES != 0;
    match first & !FLAG_PHASES {
        TAG_INLINE => {
            mark(phases, "start");
            V::verify(rest, phases)
        }
        TAG_STAGED => {
            mark(phases, "start");
            let buffer = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
            if buffer.owner != program_id {
                return Err(ProgramError::Custom(err::BAD_BUFFER));
            }
            let len = read_u32(rest)? as usize;
            let bytes = buffer.try_borrow_data()?;
            let payload = bytes.get(HEADER..HEADER + len).ok_or(ProgramError::Custom(err::BAD_BUFFER))?;
            V::verify(payload, phases)
        }
        TAG_WRITE => write(program_id, accounts, rest),
        tag => {
            mark(phases, "start");
            V::probe(tag, rest, phases)
        }
    }
}

fn read_u32(b: &[u8]) -> Result<u32, ProgramError> {
    let a: [u8; 4] = b.get(..4).and_then(|s| s.try_into().ok()).ok_or(ProgramError::Custom(err::BAD_INSTRUCTION))?;
    Ok(u32::from_le_bytes(a))
}

fn write(program_id: &Pubkey, accounts: &[AccountInfo], rest: &[u8]) -> Result<(), ProgramError> {
    let [buffer, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if buffer.owner != program_id || !buffer.is_writable {
        return Err(ProgramError::Custom(err::BAD_BUFFER));
    }
    if !authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let offset = read_u32(rest)? as usize;
    let bytes = &rest[4..];
    let mut data = buffer.try_borrow_mut_data()?;
    if data.len() < HEADER {
        return Err(ProgramError::Custom(err::BAD_BUFFER));
    }
    if data[..HEADER].iter().all(|&b| b == 0) {
        data[..HEADER].copy_from_slice(authority.key.as_ref());
    } else if &data[..HEADER] != authority.key.as_ref() {
        return Err(ProgramError::Custom(err::BAD_BUFFER));
    }
    let start = HEADER.checked_add(offset).ok_or(ProgramError::Custom(err::BAD_BUFFER))?;
    let end = start.checked_add(bytes.len()).ok_or(ProgramError::Custom(err::BAD_BUFFER))?;
    data.get_mut(start..end).ok_or(ProgramError::Custom(err::BAD_BUFFER))?.copy_from_slice(bytes);
    Ok(())
}

/// Declares the program entrypoint for a [`Verifier`].
#[macro_export]
macro_rules! lab_program {
    ($v:ty) => {
        #[cfg(not(feature = "no-entrypoint"))]
        solana_program::entrypoint!(process_instruction);
        pub fn process_instruction(
            program_id: &solana_program::pubkey::Pubkey,
            accounts: &[solana_program::account_info::AccountInfo],
            data: &[u8],
        ) -> solana_program::entrypoint::ProgramResult {
            $crate::process::<$v>(program_id, accounts, data)
        }
    };
}
