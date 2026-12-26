use std::collections::HashSet;
use crate::algorithm::{HandlesJwAlg, JwAlg};
use crate::modules::key::models::jwk_key_op::JwkKeyOp;
use crate::modules::key::models::jwt_use::JwkUse;
use crate::modules::key::error::JwkError;
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::Value;

#[derive(Debug, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,

    #[serde(rename = "use")]
    pub usage: Option<JwkUse>,
    pub key_ops: Option<HashSet<JwkKeyOp>>,
    pub alg: Option<String>,
    pub kid: Option<String>,
    pub x5u: Option<String>,
    pub x5c: Option<Vec<String>>,
    pub x5t: Option<String>,

    #[serde(rename = "x5t#S256")]
    pub x5t_s256: Option<String>,

    #[serde(flatten)]
    pub params: Value,
}

impl Jwk {
    pub fn new(kty: impl Into<String>) -> Self {
        Jwk {
            kty: kty.into(),
            usage: None,
            key_ops: None,
            alg: None,
            kid: None,
            x5u: None,
            x5c: None,
            x5t: None,
            x5t_s256: None,
            params: Value::Null,
        }
    }

    pub fn with_alg(mut self, alg: impl Into<String>) -> Self {
        self.alg = Some(alg.into());
        self
    }

    pub fn with_use(mut self, usage: JwkUse) -> Self {
        self.usage = Some(usage);
        self
    }

    pub fn with_key_ops(mut self, key_ops: impl Into<HashSet<JwkKeyOp>>) -> Self {
        self.key_ops = Some(key_ops.into());
        self
    }

    pub fn with_params<T>(mut self, params: T) -> Result<Self, JwkError>
    where T : Serialize,
    {
        self.params = serde_json::to_value(params)?;
        Ok(self)
    }

    pub fn into_params<T>(self) -> Result<T, JwkError>
    where T : DeserializeOwned
    {
        Ok(serde_json::from_value(self.params)?)
    }

    /// Helper function to guard that the JWK has specified its use with either `use` or `key_ops`.
    pub fn guard_specified_use(&self) -> Result<(), JwkError> {
        if self.usage.is_none() && self.key_ops.is_none() {
            return Err(JwkError::NoUseSpecified);
        }

        Ok(())
    }

    /// Helper function to guard against mismatched signing use.
    pub fn guard_sign_use(&self) -> Result<(), JwkError> {
        self.guard_specified_use()?;

        if let Some(usage) = &self.usage && !usage.is_signature() {
            return Err(JwkError::NoUseSigning);
        }

        if let Some(key_ops) = &self.key_ops && !key_ops.contains(&JwkKeyOp::Sign) {
            return Err(JwkError::NoUseSigning);
        }

        Ok(())
    }

    /// Helper function to guard against mismatched verifying use.
    pub fn guard_verify_use(&self) -> Result<(), JwkError> {
        self.guard_specified_use()?;

        if let Some(usage) = &self.usage && !usage.is_signature() {
            return Err(JwkError::NoUseVerifying);
        }

        if let Some(key_ops) = &self.key_ops && !key_ops.contains(&JwkKeyOp::Verify) {
            return Err(JwkError::NoUseVerifying);
        }

        Ok(())
    }

    /// Helper function to guard against mismatched encryption use.
    pub fn guard_encrypt_use(&self) -> Result<(), JwkError> {
        self.guard_specified_use()?;

        if let Some(usage) = &self.usage && !usage.is_encryption() {
            return Err(JwkError::NoUseEncrypting);
        }

        if let Some(key_ops) = &self.key_ops && !key_ops.contains(&JwkKeyOp::Encrypt) {
            return Err(JwkError::NoUseEncrypting);
        }

        Ok(())
    }

    /// Helper function to guard against mismatched encryption use.
    pub fn guard_decrypt_use(&self) -> Result<(), JwkError> {
        self.guard_specified_use()?;

        if let Some(usage) = &self.usage && !usage.is_encryption() {
            return Err(JwkError::NoUseDecrypting);
        }

        if let Some(key_ops) = &self.key_ops && !key_ops.contains(&JwkKeyOp::Decrypt) {
            return Err(JwkError::NoUseDecrypting);
        }

        Ok(())
    }

    /// Helper function to guard against mismatched algorithms.
    pub fn guard_alg(&self, expected_alg: &str) -> Result<(), JwkError> {
        let Some(alg) = &self.alg else {
            return Err(JwkError::MissingAlg);
        };

        if alg != expected_alg {
            return Err(JwkError::MismatchedAlgorithm(
                expected_alg.to_string(),
                alg.to_string(),
            ));
        }

        Ok(())
    }

    /// Whether this key's `use` or `key_ops` allows this key to be used for signing.
    pub fn sign_use(&self) -> bool {
        self.guard_sign_use().is_ok()
    }
}

impl TryFrom<Value> for Jwk {
    type Error = JwkError;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        Ok(serde_json::from_value(value)?)
    }
}

#[cfg(test)]
mod tests {
    use crate::modules::header::JoseHeader;
    use crate::modules::key::Jwk;
    use crate::modules::signature::rs::RS256Private;
    use crate::modules::signature::sign_compact;
    use serde_json::json;

    #[test]
    fn scratch() {
        let public_key = json!({
            "alg": "RS256",
            "e": "AQAB",
            "kid": "VIQGk4NjKt8",
            "kty": "RSA",
            "n": "48Gy0BgJlyeqtOaFTF9eJhWo-51pryRma7hGuqz3zz8_IOxWMQU2aEiIaRlUozIu3thqowByO4bBD5M0Hc9PuPGJy75hxlCc7J4JMxBw5_SK3r2-cBm2s1Jex2jUqK6-Omau22eA0F97w3Op6ISXAMN3AhqJ4ZgNJQw9Kn3rDBTdr6on62eY3NXmcsh9HseS0YECqDyDr0O_HlUfz8NpLlLZUEAhnJxbcBU6napsyM2uoBq8x4Im98o5jyYfUM3xhlaVCaNVuxHKxc7TkFH8Cnv0-JRbjPZGeWHk78rQ-56h2CcYII5j63FEN6V0evcSIfg3ICxRqf0eaxbOiqAg1Q",
            "use": "sig"
        });

        let jwk = Jwk::try_from(public_key).unwrap();
        dbg!(jwk);
    }
}
