use crate::algorithm::JwAlg;
use crate::modules::signature::rs::{RSPrivate, RSPublic};
use crate::params::JwaKty;
use crate::params::rsa::{RSAPrivateParams, RSAPublicParams};
use crate::signature::rs::RSError;

#[cfg(feature = "jwk")]
use crate::key::{Jwk, JwkKeyOp, JwkUse};

// Private
pub type RS512Private = RSPrivate<sha2::Sha512>;

impl JwAlg for RS512Private {
    const ALG: &'static str = "RS512";
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for RS512Private {
    type Error = RSError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_sign_use()?;

        Self::try_from(key.into_params::<RSAPrivateParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for RS512Private {
    type Error = RSError;

    fn try_into(self) -> Result<Jwk, Self::Error> {
        Ok(Jwk::new(RSAPrivateParams::KTY)
            .with_alg(Self::ALG)
            .with_use(JwkUse::Signature)
            .with_key_ops([JwkKeyOp::Sign, JwkKeyOp::Verify])
            .with_params::<RSAPrivateParams>(self.try_into()?)?)
    }
}

// Public
pub type RS512Public = RSPublic<sha2::Sha512>;

impl JwAlg for RS512Public {
    const ALG: &'static str = "RS512";
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for RS512Public {
    type Error = RSError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_verify_use()?;

        Self::try_from(key.into_params::<RSAPublicParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for RS512Public {
    type Error = RSError;

    fn try_into(self) -> Result<Jwk, Self::Error> {
        Ok(Jwk::new(RSAPublicParams::KTY)
            .with_alg(Self::ALG)
            .with_use(JwkUse::Signature)
            .with_key_ops([JwkKeyOp::Verify])
            .with_params::<RSAPublicParams>(self.try_into()?)?)
    }
}
