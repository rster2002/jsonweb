use thiserror::Error;

#[derive(Debug, Error)]
pub enum HSError {
    #[cfg(feature = "jwk")]
    #[error(transparent)]
    JwkError(#[from] crate::key::JwkError),

    #[error("Key length is invalid")]
    InvalidLength,

    #[error("Failed to base64 decode `k` parameter: {0}")]
    FailedToBase64DecodeK(#[source] base64::DecodeError),
}
