/// Trait for algorithms that can sign a payload.
pub trait JwsSign {
    type Error: std::error::Error;

    /// Sign the given payload and return its signature.
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, <Self as JwsSign>::Error>;
}
