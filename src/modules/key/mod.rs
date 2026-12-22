mod error;
mod models;

pub use error::JwkError;
pub use models::jwk::Jwk;

#[cfg(all(test, feature = "rs256"))]
mod tests {
    use std::fs::read_to_string;
    // use pkcs1::DecodeRsaPrivateKey;
    // use rsa::RsaPrivateKey;
    // use serde_json::json;
    // use crate::modules::key::models::jwk::Jwk;

    #[test]
    fn jwk_is_created_correctly() {
        let string = read_to_string("./test-files/es256-private.jwks.json").unwrap();
    }
}
