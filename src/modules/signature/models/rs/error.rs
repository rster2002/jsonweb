use crate::modules::params::rsa::RSAParamsError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RSError {
    #[cfg(feature = "jwk")]
    #[error(transparent)]
    JwkError(#[from] crate::key::JwkError),

    #[error(transparent)]
    RSAParamsError(#[from] RSAParamsError),

    #[error("Failed to sign: {0}")]
    FailedToSign(#[source] rsa::Error),

    #[error("Failed to verify: {0}")]
    FailedToVerify(#[source] rsa::Error),
}
