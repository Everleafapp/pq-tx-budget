//! The lab programs in litesvm: valid signatures pass, tampered ones fail, inline and staged paths agree.
//! Needs `scripts/build.sh` first. Compute units here are litesvm's; the published numbers come from a local
//! validator (scripts/measure.mjs, runs/).
use lab::{falcon512, mldsa44, wots};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;

const ED25519_PROGRAM: Address = Address::from_str_const("Ed25519SigVerify111111111111111111111111111");
const INSTRUCTIONS_SYSVAR: Address = Address::from_str_const("Sysvar1nstructions1111111111111111111111111");

fn so(arch: &str, name: &str) -> String {
    format!("{}/../../target/deploy/{arch}/{name}.so", env!("CARGO_MANIFEST_DIR"))
}

struct Env {
    svm: LiteSVM,
    program: Address,
    payer: Keypair,
}

impl Env {
    fn new(arch: &str, name: &str) -> Self {
        let mut svm = LiteSVM::new();
        let program = Address::new_unique();
        svm.add_program_from_file(program, so(arch, name))
            .unwrap_or_else(|e| panic!("load {}: {e:?} (run scripts/build.sh first)", so(arch, name)));
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
        Self { svm, program, payer }
    }

    /// Sends `ixs` with the largest compute limit and heap; returns compute units or the error text.
    fn send(&mut self, ixs: &[Instruction], extra: &[&Keypair]) -> Result<(u64, Vec<String>), String> {
        let mut all = vec![
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            ComputeBudgetInstruction::request_heap_frame(256 * 1024),
        ];
        all.extend_from_slice(ixs);
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend_from_slice(extra);
        let tx =
            Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &signers, self.svm.latest_blockhash());
        let r = self.svm.send_transaction(tx);
        self.svm.expire_blockhash();
        match r {
            Ok(m) => Ok((m.compute_units_consumed, m.logs)),
            Err(e) => Err(format!("{:?} {:?}", e.err, e.meta.logs)),
        }
    }

    fn inline(&self, payload: &[u8], phases: bool) -> Instruction {
        let tag = if phases { 0x80 } else { 0 };
        Instruction { program_id: self.program, accounts: vec![], data: [&[tag][..], payload].concat() }
    }

    /// Stages `payload` into a fresh buffer with write instructions of at most `chunk` bytes, then verifies it.
    fn staged(&mut self, payload: &[u8], chunk: usize) -> Result<u64, String> {
        let buffer = Address::new_unique();
        let size = 32 + payload.len();
        self.svm
            .set_account(
                buffer,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0; size],
                    owner: self.program,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let authority = Keypair::new();
        for (i, part) in payload.chunks(chunk).enumerate() {
            let data = [&[2u8][..], &((i * chunk) as u32).to_le_bytes(), part].concat();
            let ix = Instruction {
                program_id: self.program,
                accounts: vec![AccountMeta::new(buffer, false), AccountMeta::new_readonly(authority.pubkey(), true)],
                data,
            };
            self.send(&[ix], &[&authority])?;
        }
        let verify = Instruction {
            program_id: self.program,
            accounts: vec![AccountMeta::new_readonly(buffer, false)],
            data: [&[1u8][..], &(payload.len() as u32).to_le_bytes()].concat(),
        };
        self.send(&[verify], &[]).map(|(cu, _)| cu)
    }
}

fn flip(mut v: Vec<u8>, at: usize) -> Vec<u8> {
    v[at] ^= 0x01;
    v
}

#[test]
fn falcon512_verifies_and_rejects() {
    let v = falcon512();
    assert_eq!((v.pk.len(), v.sig.len()), (897, 666));
    let mut env = Env::new("v2", "falcon512_verify");
    let (cu, _) = env.send(&[env.inline(&v.payload(), false)], &[]).expect("valid signature");
    println!("falcon512 inline: {cu} CU");
    let staged = env.staged(&v.payload(), 900).expect("staged");
    println!("falcon512 staged verify: {staged} CU");
    // A flipped signature byte, a flipped message byte and a flipped key byte all fail.
    for at in [897 + 100, 897 + 666 + 5, 50] {
        let bad = flip(v.payload(), at);
        assert!(env.send(&[env.inline(&bad, false)], &[]).is_err(), "byte {at} flipped must fail");
    }
}

/// Remaining-compute markers ("Program consumption: N units remaining") in order.
fn remaining(logs: &[String]) -> Vec<u64> {
    logs.iter()
        .filter_map(|l| l.strip_prefix("Program consumption: "))
        .map(|r| r.trim_end_matches(" units remaining").parse().unwrap())
        .collect()
}

#[test]
fn mldsa44_does_not_finish_within_the_compute_limit() {
    let v = mldsa44();
    assert_eq!((v.pk.len(), v.sig.len()), (1312, 2420));
    let mut env = Env::new("v2", "mldsa44_verify");
    // The full verification runs out of compute (1,400,000 CU, the most a transaction may ask for) before the key is
    // even decoded. If a later ml-dsa or toolchain makes it fit, this test fails on purpose: re-measure.
    let err = env.send(&[env.inline(&v.payload(), true)], &[]).expect_err("ML-DSA-44 verify did not fit before");
    assert!(err.contains("exceeded CUs meter"), "{err}");
    assert!(!err.contains("decoded key"), "{err}");
    // ExpandA alone, row by row.
    let probe = Instruction { program_id: env.program, accounts: vec![], data: [&[0x83u8][..], &v.pk[..32]].concat() };
    match env.send(&[probe], &[]) {
        Ok((cu, logs)) => println!("mldsa44 ExpandA probe: {cu} CU, remaining after start/rows {:?}", remaining(&logs)),
        Err(e) => println!("mldsa44 ExpandA probe did not finish: {e}"),
    }
    let probe = Instruction { program_id: env.program, accounts: vec![], data: [&[0x84u8][..], &v.pk[..]].concat() };
    let (cu, logs) = env.send(&[probe], &[]).expect("tr probe");
    println!("mldsa44 tr probe: {cu} CU, remaining {:?}", remaining(&logs));
}

#[test]
fn wots_verifies_and_rejects_on_both_architectures() {
    for arch in ["v3", "v2"] {
        let mut env = Env::new(arch, "wots_verify");
        for (name, digest, leaf) in [("message", lab::message(), 7), ("best", [0xff; 32], 8), ("worst", [0u8; 32], 9)] {
            let w = wots(digest, leaf);
            let (cu, _) = env.send(&[env.inline(&w.payload(), false)], &[]).expect("valid");
            println!("wots {arch} {name} ({} steps): {cu} CU", leaf_wots::verify_steps(&digest));
            let bad = flip(w.payload(), 100 + 5);
            assert!(env.send(&[env.inline(&bad, false)], &[]).is_err());
        }
        let w = wots(lab::message(), 7);
        let staged = env.staged(&w.payload(), 900).expect("staged");
        println!("wots {arch} staged verify: {staged} CU");
    }
}

fn ed25519_ix(kp: &Keypair, msg: &[u8]) -> Instruction {
    let sig = kp.sign_message(msg);
    // count, padding, then signature/key/message offsets with instruction index u16::MAX = this instruction.
    let (pk_off, sig_off, msg_off) = (16u16, 48u16, 112u16);
    let mut d = vec![1u8, 0];
    for x in [sig_off, u16::MAX, pk_off, u16::MAX, msg_off, msg.len() as u16, u16::MAX] {
        d.extend_from_slice(&x.to_le_bytes());
    }
    d.extend_from_slice(&kp.pubkey().to_bytes());
    d.extend_from_slice(sig.as_ref());
    d.extend_from_slice(msg);
    Instruction { program_id: ED25519_PROGRAM, accounts: vec![], data: d }
}

#[test]
fn ed25519_precompile_and_introspection() {
    for arch in ["v3", "v2"] {
        let mut env = Env::new(arch, "ed25519_introspect");
        let signer = Keypair::new();
        let msg = lab::message();
        let pre = ed25519_ix(&signer, &msg);
        let read = Instruction {
            program_id: env.program,
            accounts: vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false)],
            data: [&[0u8][..], &signer.pubkey().to_bytes(), &msg].concat(),
        };
        let (cu, _) = env.send(&[pre.clone(), read.clone()], &[]).expect("valid");
        println!("ed25519 {arch} precompile + introspection: {cu} CU");
        // A bad signature is refused by the precompile itself.
        let mut bad = pre.clone();
        bad.data[48 + 3] ^= 1;
        assert!(env.send(&[bad, read.clone()], &[]).is_err());
        // A valid signature by another key is refused by the program.
        let other = ed25519_ix(&Keypair::new(), &msg);
        assert!(env.send(&[other, read.clone()], &[]).is_err());
        // No precompile instruction before it: refused.
        assert!(env.send(&[read], &[]).is_err());
    }
}
