use crate::algorithm::JwZip;
use crate::modules::encryption::JweCompression;

pub struct DeflateCompression;

impl JwZip for DeflateCompression {
    const ZIP: &'static str = "DEF";
}

impl JweCompression for DeflateCompression {
    type Error = !;

    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        todo!()
    }

    fn decompress(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        todo!()
    }
}
