use thiserror::Error;

#[derive(Debug, Error)]
pub enum JwkError {
    #[error("Failed to deserialize parameters: {0}")]
    FailedToDeserializeParameters(#[from] serde_json::Error),

    #[error("Mismatched key type")]
    MismatchedKeyType,

    #[error("Missing algorithm")]
    MissingAlg,

    #[error("Unsupported algorithm")]
    UnsupportedAlg,

    #[error("Mismatched algorithm, expected '{0}' got '{1}'")]
    MismatchedAlgorithm(String, String),

    #[error("No `use` or `key_ops` specified")]
    NoUseSpecified,

    #[error("Expected JWK to be usable for signing, but isn't")]
    NoUseSigning,

    #[error("Expected JWK to be usable for verifying, but isn't")]
    NoUseVerifying,

    #[error("Expected JWK to be usable for encrypting, but isn't")]
    NoUseEncrypting,

    #[error("Expected JWK to be usable for decrypting, but isn't")]
    NoUseDecrypting,

    #[error("Expected JWK to be usable for key wrapping, but isn't")]
    NoUseWrappingKey,

    #[error("Expected JWK to be usable for key unwrapping, but isn't")]
    NoUseUnwrappingKey,

    #[error("Expected JWK to be usable for key derivation, but isn't")]
    NoUseKeyDerivation,

    #[error("Expected JWK to be usable for bit derivation, but isn't")]
    NoUseBitDerivation,

    // TODO remove
    #[error("Failed")]
    Failed,
}
