use crate::BoxError;
use crate::signature::JwsVerify;

struct BoxedJwsVerify(Box<dyn JwsVerify<Error = BoxError>>);

macro_rules! a {
    ($($x:tt)+) => {
        pastey::paste! {
            impl<'a, $([<T $x>]),+> JwsVerify for ($([<T $x>],)+)
            where $([<T $x>] : JwsVerify,)+
            {
                
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::signature::es::ES256Public;
    use crate::signature::rs::RS256Public;

    type SupportedVerifiers = (ES256Public, RS256Public);
}