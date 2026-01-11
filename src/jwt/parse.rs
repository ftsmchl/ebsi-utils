use jsonwebtoken::{self as jwt};
use base64::{engine::general_purpose, Engine as _};

pub fn parse_jwt(token: &str) -> Result<(jwt::Header, String), String> {

    let jwt_parts: Vec<&str> = token.split('.').collect();

    // JWT header
    let header_encoded = jwt_parts[0];
    let header_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(header_encoded)
        .expect("error: ");
    let header = String::from_utf8(header_bytes).unwrap();
    let parsed_header: jwt::Header = serde_json::from_str(&header).expect("Invalid header JSON");

    let payload = {if jwt_parts.len() > 1 {
        // JWT payload
        let payload_encoded = jwt_parts[1];
        let payload_bytes = general_purpose::URL_SAFE_NO_PAD
            .decode(payload_encoded)
            .expect("error: ");
        String::from_utf8(payload_bytes).unwrap()
    }else{
        String::from("")
    }
    };

    Ok((parsed_header, payload))

} 
