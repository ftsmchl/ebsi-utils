//use jsonwebkey::{self as jwk, Key};
use jsonwebkey::{self as jwk};
use jsonwebtoken::{self as jwt, DecodingKey};
use serde::de::DeserializeOwned;

use std::io;

pub fn validate_jwt<T>(
    jwk_public: jwk::JsonWebKey,
    validation_algorithm: jsonwebtoken::Algorithm,
    token: &str,
    audience: &str,
    validate_audience: bool,
    validate_exp: bool,
) -> Result<bool, io::Error>
where
    T: DeserializeOwned,
{
    let public_key_pem = match jwk_public.key.try_to_pem() {
        Ok(pem) => pem,
        Err(e) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Pem invalid: {}", e),
            ))
        }
    };

    // Create decoding key
    let decoding_key = DecodingKey::from_ec_pem(public_key_pem.as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Invalid PEM: {}", e)))?;

    let mut validation = jwt::Validation::new(validation_algorithm);

    if validate_audience {
        validation.set_audience(&[audience]);
    } else {
        validation.validate_aud = false;
    }

    if !validate_exp {
        validation.set_required_spec_claims(&["aud"]);
        validation.validate_exp = false;
    }

    // Decode the JWT token
    let _ = jsonwebtoken::decode::<T>(token, &decoding_key, &validation).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Token validation failed: {}", e),
        )
    })?;

    Ok(true)
}
