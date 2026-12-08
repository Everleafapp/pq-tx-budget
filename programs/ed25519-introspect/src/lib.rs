//! The usual way a Solana program checks an Ed25519 signature: the transaction carries an instruction for the native
//! Ed25519 program (which verifies it before the program runs), and the program reads that instruction back through
//! the Instructions sysvar to see which key signed which message.
//!
//! Instruction data: `0` | expected public key (32) | expected message. Accounts: `[Instructions sysvar]`.
//! The Ed25519 instruction must be the one just before this one, with one signature and all its offsets pointing
//! into itself.
use lab_entry::{err, mark};
use solana_program::{
    account_info::AccountInfo,
    ed25519_program,
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::instructions::{get_instruction_relative, load_current_index_checked},
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

const SELF_IX: u16 = u16::MAX;

fn u16_at(b: &[u8], at: usize) -> Result<usize, ProgramError> {
    let a: [u8; 2] = b.get(at..at + 2).and_then(|s| s.try_into().ok()).ok_or(ProgramError::Custom(err::BAD_PAYLOAD))?;
    Ok(u16::from_le_bytes(a) as usize)
}

pub fn process_instruction(_program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (&first, rest) = data.split_first().ok_or(ProgramError::Custom(err::BAD_INSTRUCTION))?;
    let phases = first & lab_entry::FLAG_PHASES != 0;
    if first & !lab_entry::FLAG_PHASES != 0 || rest.len() < 32 {
        return Err(ProgramError::Custom(err::BAD_INSTRUCTION));
    }
    mark(phases, "start");
    let (want_key, want_msg) = rest.split_at(32);
    let sysvar = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    // Both helpers check that the account is the Instructions sysvar.
    load_current_index_checked(sysvar)?;
    let ix = get_instruction_relative(-1, sysvar)?;
    mark(phases, "loaded instruction");
    if ix.program_id != ed25519_program::ID {
        return Err(ProgramError::Custom(err::BAD_SIGNATURE));
    }
    let d = &ix.data;
    // Ed25519 instruction: count u8, padding u8, then per signature 7 x u16 offsets.
    if d.len() < 16 || d[0] != 1 {
        return Err(ProgramError::Custom(err::BAD_PAYLOAD));
    }
    let sig_ix = u16_at(d, 4)?;
    let key_off = u16_at(d, 6)?;
    let key_ix = u16_at(d, 8)?;
    let msg_off = u16_at(d, 10)?;
    let msg_len = u16_at(d, 12)?;
    let msg_ix = u16_at(d, 14)?;
    if [sig_ix, key_ix, msg_ix].iter().any(|&i| i != SELF_IX as usize) {
        return Err(ProgramError::Custom(err::BAD_PAYLOAD));
    }
    let key = d.get(key_off..key_off + 32).ok_or(ProgramError::Custom(err::BAD_PAYLOAD))?;
    let msg = d.get(msg_off..msg_off + msg_len).ok_or(ProgramError::Custom(err::BAD_PAYLOAD))?;
    let ok = key == want_key && msg == want_msg;
    mark(phases, "checked");
    if ok {
        Ok(())
    } else {
        Err(ProgramError::Custom(err::BAD_SIGNATURE))
    }
}
