pub trait JweKeyUnwrap {
    type Error: std::error::Error + Send + Sync + 'static;

    fn unwrap(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error>;
}
