use jsonwebkey::{self as jwk};
use multibase::{encode, Base};
use serde_json::Value;

use anyhow::Result;

 fn generate_did(priv_jwk: &jwk::JsonWebKey) -> Result<String> {
    let jwk_json =
        serde_json::to_string_pretty(priv_jwk).expect("Failed to serialize JWK to JSON");

    // Print the JSON string
    //println!("private JWK JSON: {}", jwk_json);

    // Parse the JSON string into a serde_json::Value object
    let mut jwk_value: Value = serde_json::from_str(&jwk_json).expect("Failed to parse JWK JSON");

    // Remove the 'alg' and 'd' fields if they exist
    if let Some(_) = jwk_value.as_object_mut() {
        jwk_value.as_object_mut().unwrap().remove("alg");
        jwk_value.as_object_mut().unwrap().remove("d");
    }

    // I want to print the public key
    println!("priv_key created = {}", priv_jwk.to_string());

    let modified_jwk_json =
        serde_json::to_string(&jwk_value).expect("Failed to serialize modified JWK to JSON");

    let jwk_bytes = modified_jwk_json.as_bytes();
    let mut new_bytes = vec![209, 214, 3];
    let cleaned_jwk_bytes = jwk_bytes.to_vec();

    new_bytes.extend(cleaned_jwk_bytes);
    let base58_encoded = encode(Base::Base58Btc, new_bytes);
    println!("did generated = did:key:{}", base58_encoded);

    //base58_encoded
    Ok(format!("did:key:{}", base58_encoded))
}

// returns did uri and the private key in the JWK
pub fn create_did_and_private_key() -> Result<(String, jwk::JsonWebKey)> {
    // create a new jwk
    let mut my_jwk = jwk::JsonWebKey::new(jwk::Key::generate_p256());
    let _ = my_jwk.set_algorithm(jwk::Algorithm::ES256);

    let did = generate_did(&my_jwk)?;

    // return did with private jwk
    Ok((did, my_jwk))
}



