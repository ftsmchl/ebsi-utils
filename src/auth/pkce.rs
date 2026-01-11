use base64::{engine::general_purpose, Engine};
use rand::distributions::{Alphanumeric, DistString};
use sha2::{Digest, Sha256};

const CODE_VERIFIER_LEN: usize = 64;
const AUTH_CODE_LEN: usize = 32;
const STATE_TRACKER_LEN: usize = 16;
const NONCE_LEN: usize = 16;

pub fn create_challenge_and_verifier() -> (String, String) {
    let mut rng = rand::thread_rng();

    let code_verifier = Alphanumeric.sample_string(&mut rng, CODE_VERIFIER_LEN);
    let code_challenge = Sha256::digest(code_verifier.as_bytes());

    (
        general_purpose::URL_SAFE_NO_PAD.encode(code_challenge),
        code_verifier,
    )
}

pub fn generate_code() -> String {
    let mut rng = rand::thread_rng();
    Alphanumeric.sample_string(&mut rng, AUTH_CODE_LEN)
}

pub fn create_state_tracker() -> String {
    let mut rng = rand::thread_rng();
    let state_tracker = Alphanumeric.sample_string(&mut rng, STATE_TRACKER_LEN);

    format!("tracker={}", state_tracker)
}

pub fn generate_nonce() -> String {
    let mut rng = rand::thread_rng();
    Alphanumeric.sample_string(&mut rng, NONCE_LEN)
}
