use crate::algorithm::JwZip;
use crate::modules::encryption::JweCompression;

pub struct NoneCompression;

impl JwZip for NoneCompression {
    const ZIP: &'static str = "";
}

impl JweCompression for NoneCompression {
    type Error = !;

    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(data.to_vec())
    }

    fn decompress(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(data.to_vec())
    }
}
