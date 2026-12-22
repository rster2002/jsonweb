use crate::algorithm::JwAlg;
use crate::header::JoseHeader;
use crate::modules::signature::JwsVerify;

/// Trait for algorithms that can potentially verify a signature of the given `alg`.
pub trait PartialJwsVerify {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns `Some` result if the signature was handled by this algorithm, or `None` if it could
    /// not be processed.
    fn partial_verify(
        &self,
        header: &JoseHeader,
        payload: &[u8],
        signature: &[u8],
    ) -> Option<Result<bool, Self::Error>>;
}

impl<T, E> PartialJwsVerify for T
where
    T: JwAlg + JwsVerify<Error = E>,
    E: std::error::Error + Send + Sync + 'static,
{
    type Error = E;

    fn partial_verify(
        &self,
        header: &JoseHeader,
        payload: &[u8],
        signature: &[u8],
    ) -> Option<Result<bool, Self::Error>> {
        if header.alg.as_ref().is_some_and(|alg| alg == T::ALG) {
            return Some(self.verify(payload, signature));
        }

        None
    }
}

impl<const U: usize, T, E> PartialJwsVerify for [T; U]
where
    T: PartialJwsVerify<Error = E>,
    E: std::error::Error + Send + Sync + 'static,
{
    type Error = E;

    fn partial_verify(
        &self,
        header: &JoseHeader,
        payload: &[u8],
        signature: &[u8],
    ) -> Option<Result<bool, Self::Error>> {
        for item in self {
            if let Some(result) = item.partial_verify(header, payload, signature) {
                return Some(result);
            }
        }

        None
    }
}

// macro_rules! partial_jws_tuple {
//     ($($x:tt)+) => {
//         pastey::paste! {
//             impl<'a, $([<T $x>]),+> PartialJwsVerify for ($([<T $x>],)+)
//             where $([<T $x>] : PartialJwsVerify,)+
//             {
//                 type Error = BoxError;
//
//                 fn partial_verify(
//                     &self,
//                     header: &JoseHeader,
//                     payload: &[u8],
//                     signature: &[u8],
//                 ) -> Option<Result<bool, Self::Error>> {
//                     $(
//                     if let Some(result) = self.$x.partial_verify(header, payload, signature) {
//                         return Some(result.map_err(BoxError::new));
//                     }
//                     )+
//
//                     None
//                 }
//             }
//         }
//     };
// }
//
// tuple_impl!(partial_jws_tuple);
