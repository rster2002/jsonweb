use crate::algorithm::JwAlg;
use crate::modules::signature::rs::{RSPrivate, RSPublic};
use crate::params::JwaKty;
use crate::params::rsa::{RSAPrivateParams, RSAPublicParams};
use crate::signature::rs::RSError;

#[cfg(feature = "jwk")]
use crate::key::{Jwk, JwkKeyOp, JwkUse};

// Private
pub type RS384Private = RSPrivate<sha2::Sha384>;

impl JwAlg for RS384Private {
    const ALG: &'static str = "RS384";
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for RS384Private {
    type Error = RSError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_sign_use()?;

        Self::try_from(key.into_params::<RSAPrivateParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for RS384Private {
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
pub type RS384Public = RSPublic<sha2::Sha384>;

impl JwAlg for RS384Public {
    const ALG: &'static str = "RS384";
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for RS384Public {
    type Error = RSError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_verify_use()?;

        Self::try_from(key.into_params::<RSAPublicParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for RS384Public {
    type Error = RSError;

    fn try_into(self) -> Result<Jwk, Self::Error> {
        Ok(Jwk::new(RSAPublicParams::KTY)
            .with_alg(Self::ALG)
            .with_use(JwkUse::Signature)
            .with_key_ops([JwkKeyOp::Verify])
            .with_params::<RSAPublicParams>(self.try_into()?)?)
    }
}
