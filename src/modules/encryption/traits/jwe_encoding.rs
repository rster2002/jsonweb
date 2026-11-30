use crate::modules::encryption::EncryptionResult;

pub trait JweContentEncryption {
    type Error: std::error::Error;

    const CEK_LENGTH: usize;

    fn nonce(&self) -> Result<Vec<u8>, Self::Error>;

    fn encrypt(&self, cek: &[u8], nonce: &[u8], additional: &[u8], data: &[u8]) -> Result<EncryptionResult, Self::Error>;
}