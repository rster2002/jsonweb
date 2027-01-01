use crate::modules::encryption::EncryptionResult;

pub trait JweEncoding {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Length of the Content Encryption Key (CEK) in to hint to the `alg`.
    const CEK_LENGTH: usize;

    /// Return a nonce to be used in the encryption process, or an empty nonce if none is required.
    fn nonce(&self) -> Result<Vec<u8>, Self::Error>;

    /// Encrypt the provided data using the given Content Encryption Key (CEK), nonce, and
    /// additional authenticated data.
    fn encrypt(
        &self,
        cek: &[u8],
        nonce: &[u8],
        additional: &[u8],
        data: &[u8],
    ) -> Result<EncryptionResult, Self::Error>;
}
