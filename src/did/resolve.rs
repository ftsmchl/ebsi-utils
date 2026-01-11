
use multibase::{decode, Base};
use jsonwebkey::{self as jwk};

use std::io;

pub fn resolve_did_to_public_jwk(did: &str) -> Result<jwk::JsonWebKey, io::Error> {
    let did_parts: Vec<&str> = did.split(':').collect();

     if did_parts.len() != 3 || did_parts[0] != "did" || did_parts[1] != "key" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid DID format",
        ));
    } 


    let base58btc_encoded = did_parts[2];

    match decode(base58btc_encoded) {
        Ok((Base::Base58Btc, decoded_bytes)) => {
            // Convert to string, stripping invalid characters
            let decoded_str = String::from_utf8_lossy(&decoded_bytes).to_string();
            // Remove potential extra characters (e.g., control characters)
            let cleaned_str = decoded_str.trim_matches(|c: char| !c.is_ascii_graphic());
            println!("public jwk = {:#?}", cleaned_str);
            let public_jwk: jwk::JsonWebKey = cleaned_str.parse().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Failed to parse JWK: {}", e),
                )
            })?;
            return Ok(public_jwk);
        }
        Ok((base, _)) => {
            // Handle unexpected base encoding
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unexpected base encoding: {:?}", base),
            ));
        }
        Err(e) => {
            // Handle decoding failure
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Failed to decode base58btc: {}", e),
            ));
        }
    }

}
