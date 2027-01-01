#[macro_export]
macro_rules! any_public_verify {
    ($p:vis $i:ident: $($j:ident),+ $(,)?) => {
        pastey::paste! {
            $p enum $i {
                $($j($j)),+
            }

            #[cfg(feature = "jwk")]
            impl TryFrom<crate::key::Jwk> for $i {
                type Error = crate::BoxError;

                fn try_from(jwk: crate::key::Jwk) -> Result<Self, Self::Error> {
                    jwk.guard_verify_use().map_err(crate::BoxError::new)?;

                    let alg = jwk.alg
                        .as_ref()
                        .ok_or(crate::BoxError::new(crate::key::JwkError::MissingAlg))?;

                    $(
                    if <$j as crate::algorithm::JwAlg>::ALG == alg {
                        return Ok(Self::$j(jwk.try_into().map_err(crate::BoxError::new)?));
                    }
                    )+

                    Err(crate::BoxError::new(crate::key::JwkError::UnsupportedAlg))
                }
            }

            impl crate::signature::PartialJwsVerify for $i {
                type Error = crate::BoxError;

                fn partial_verify(
                    &self,
                    header: &crate::header::JoseHeader,
                    payload: &[u8],
                    signature: &[u8],
                ) -> Option<Result<bool, Self::Error>> {
                    Some(match self {
                        $(
                        Self::$j(j) => j.partial_verify(header, payload, signature)?.map_err(crate::BoxError::new),
                        )+
                    })
                }
            }
        }
    };
}

#[cfg(all(test, feature = "rs256", feature = "rs384"))]
mod tests {
    use crate::signature::rs::{RS256Public, RS384Public};

    any_public_verify!(AnyPublic: RS256Public, RS384Public);

    fn test() {}
}