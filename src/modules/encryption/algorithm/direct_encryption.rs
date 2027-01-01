use crate::algorithm::JwAlg;
use crate::modules::encryption::JweKeyWrap;

/// Direct encryption using a shared key.
pub struct DirectEncryption {
    key: Vec<u8>,
}

impl DirectEncryption {
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }
}

impl JwAlg for DirectEncryption {
    const ALG: &'static str = "dir";
}

impl JweKeyWrap for DirectEncryption {
    type Error = !;

    fn wrap(&self, _: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(Vec::new())
    }
}
