use crate::algorithm::JwAlg;
use crate::modules::signature::JwsVerify;

/// Trait for algorithms that can potentially verify a signature of the given `alg`.
pub trait PartialJwsVerify {
    type Error: std::error::Error;

    /// Returns `Some` result if the algorithm was handled by this algorithm, or `None` if it could
    /// not be processed.
    fn partial_verify(
        &self,
        alg: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Option<Result<bool, Self::Error>>;
}

impl<T, E> PartialJwsVerify for T
where
    T: JwAlg + JwsVerify<Error = E>,
    E: std::error::Error,
{
    type Error = E;

    fn partial_verify(
        &self,
        alg: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Option<Result<bool, Self::Error>> {
        if alg != T::ALG {
            return None;
        }

        Some(self.verify(payload, signature))
    }
}
