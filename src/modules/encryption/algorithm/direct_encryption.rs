use crate::modules::encryption::{JweKeyAgreement, JweKeyWrap};

/// Direct encryption using a shared key.
pub struct DirectEncryption {
    key: Vec<u8>,
}

impl DirectEncryption {
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }
}

impl JweKeyWrap for DirectEncryption {
    type Error = !;
    const ALG: &'static str = "dir";

    fn wrap(&self, cek: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(Vec::new())
    }
}

// impl JweKeyAgreement for DirectEncryption {
//     type Error = !;
//     const JWE_ALG: &'static str = "";
//
//     fn wrap(&self, cek: &[u8]) -> Result<Vec<u8>, Self::Error> {
//         Ok(Vec::new())
//     }
//
//     fn cek(&self, expected_size: usize) -> Result<Vec<u8>, Self::Error> {
//         Ok(self.key.iter().take(expected_size).cloned().collect())
//     }
// }