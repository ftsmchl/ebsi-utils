pub mod jwt;
pub mod did;
pub mod auth;


#[cfg(test)]
mod tests {
    use crate::did::{create_did_and_private_key, resolve_did_to_public_jwk};

    #[test]
    fn test_resolve_did() {

        let (did, private_key) = create_did_and_private_key().unwrap();
        println!("did = {}", did);
        println!("private_key = {}", private_key);

        let public_jwk = resolve_did_to_public_jwk(&did).unwrap();
        println!("public jwk = {:#?}", public_jwk);
    }

}
