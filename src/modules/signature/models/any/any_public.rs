#[macro_export]
macro_rules! any_public_verify {
    ($i:ident; $($j:ident),+ $(,)?) => {
        pastey::paste! {
            enum $i {
                $($j($j)),+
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

#[cfg(test)]
mod tests {
    use crate::signature::rs::{RS256Public, RS384Public};

    any_public_verify!(AnyPublic; RS256Public, RS384Public);

    fn test() {
    }
}