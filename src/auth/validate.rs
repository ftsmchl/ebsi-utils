use sha2::{Digest, Sha256};
use base64::{engine::general_purpose, Engine as _};

pub fn validate_challenge_verifier(enc_challenge: &str, enc_verifier: &str) -> bool {
    let original_challenge = Sha256::digest(enc_verifier.as_bytes());
    let original_enc_challenge = general_purpose::URL_SAFE_NO_PAD.encode(original_challenge);

    original_enc_challenge == enc_challenge
}
