pub trait JweCompression {
    type Error: std::error::Error + Send + Sync + 'static;

    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error>;
    fn decompress(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error>;
}
