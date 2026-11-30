use thiserror::Error;

#[derive(Debug, Error)]
pub enum JweError {
    #[error("Invalid CEK length")]
    InvalidCekLength,

    #[error("Failed to wrap key: {0}")]
    FailedToWrap(String),

    #[error("Failed to generate nonce: {0}")]
    FailedToGenerateNonce(String),

    #[error("Failed to compress: {0}")]
    FailedToCompress(String),

    #[error("Failed to serialize header: {0}")]
    FailedToSerializeHeader(#[source] serde_json::Error),

    #[error("Failed to encrypt: {0}")]
    FailedToEncrypt(String),
}
