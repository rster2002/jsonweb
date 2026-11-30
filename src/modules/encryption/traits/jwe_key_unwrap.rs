pub trait JweKeyUnwrap {
    type Error: std::error::Error;

    fn unwrap(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error>;
}
