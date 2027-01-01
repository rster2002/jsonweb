use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum JwkUse {
    #[serde(rename = "sig")]
    Signature,

    #[serde(rename = "enc")]
    Encryption,

    #[serde(untagged)]
    Unknown(String),
}

impl JwkUse {
    pub fn is_signature(&self) -> bool {
        matches!(self, JwkUse::Signature)
    }

    pub fn is_encryption(&self) -> bool {
        matches!(self, JwkUse::Encryption)
    }
}
