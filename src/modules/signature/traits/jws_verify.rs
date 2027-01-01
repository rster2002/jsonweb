/// Verify a given signature against a payload using this algorithm.
pub trait JwsVerify {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Verify the given `payload` against the given `signature` using this algorithm. Should return
    /// `Err` only if the signature is malformed and return `Ok(true)` if the signature is valid and
    /// `Ok(false)` if the signature is invalid.
    fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool, Self::Error>;
}
