//! Test vectors for the lab programs, made from public fixed seeds. These keys are public test keys: never use them
//! for anything else.
use ml_dsa::{Keypair, MlDsa44, SigningKey};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha2::{Digest, Sha256};

pub const FALCON_PK: usize = 897;
pub const FALCON_SIG: usize = 666;
pub const MLDSA_PK: usize = 1312;
pub const MLDSA_SIG: usize = 2420;

/// 32 bytes from a public label (SHA-256 of the label).
pub fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}

/// The 32-byte message every scheme signs in the lab.
pub fn message() -> [u8; 32] {
    seed("pq-tx-budget message v1")
}

pub struct Vector {
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub msg: Vec<u8>,
}

impl Vector {
    /// pk | sig | msg, the payload the Falcon and ML-DSA programs read.
    pub fn payload(&self) -> Vec<u8> {
        [&self.pk[..], &self.sig[..], &self.msg[..]].concat()
    }
}

pub fn falcon512() -> Vector {
    use fn_dsa::{
        sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey as _,
        SigningKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
    };
    let mut rng = ChaCha20Rng::from_seed(seed("pq-tx-budget falcon-512 test key"));
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut pk);
    let mut s = SigningKeyStandard::decode(&sk).expect("signing key");
    let msg = message().to_vec();
    let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
    s.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
    Vector { pk, sig, msg }
}

pub fn mldsa44() -> Vector {
    let sk = SigningKey::<MlDsa44>::from_seed(&seed("pq-tx-budget ml-dsa-44 test key").into());
    let msg = message().to_vec();
    let sig = sk.expanded_key().sign_deterministic(&msg, &[]).expect("sign");
    Vector { pk: sk.verifying_key().encode().to_vec(), sig: sig.encode().to_vec(), msg }
}

pub struct WotsVector {
    pub root: [u8; 32],
    pub pub_seed: [u8; 32],
    pub leaf: u32,
    pub digest: [u8; 32],
    pub proof: Vec<u8>,
}

impl WotsVector {
    /// root | pub_seed | leaf u32 LE | digest | proof, the payload the WOTS+ program reads.
    pub fn payload(&self) -> Vec<u8> {
        [&self.root[..], &self.pub_seed[..], &self.leaf.to_le_bytes()[..], &self.digest[..], &self.proof[..]].concat()
    }
}

/// A WOTS+ vector. `digest` decides the verifier's work (sum of 15 - digit over the 67 digits), so the lab signs the
/// common message plus the two extremes.
pub fn wots(digest: [u8; 32], leaf: u32) -> WotsVector {
    let tree = leaf_wots::signer::TreeKey::new("pq-tx-budget", seed("pq-tx-budget wots test key"), 0, 0).build();
    WotsVector { root: tree.root(), pub_seed: tree.key.pub_seed, leaf, digest, proof: tree.prove(leaf, &digest) }
}
