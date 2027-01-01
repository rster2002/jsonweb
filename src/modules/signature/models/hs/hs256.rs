use crate::algorithm::JwAlg;
use crate::modules::signature::hs::HSPrivate;
use crate::params::JwaKty;
use crate::params::oct::OctPrivateParams;
use crate::signature::hs::error::HSError;
use sha2::Sha256;

#[cfg(feature = "jwk")]
use crate::key::{Jwk, JwkKeyOp, JwkUse};

pub type HS256Private = HSPrivate<Sha256>;

impl JwAlg for HS256Private {
    const ALG: &'static str = "HS256";
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for HS256Private {
    type Error = HSError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_sign_use()?;

        Self::try_from(key.into_params::<OctPrivateParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for HS256Private {
    type Error = HSError;

    fn try_into(self) -> Result<Jwk, Self::Error> {
        let Ok(params) = self.try_into();

        Ok(Jwk::new(OctPrivateParams::KTY)
            .with_alg(Self::ALG)
            .with_use(JwkUse::Signature)
            .with_key_ops([JwkKeyOp::Sign, JwkKeyOp::Verify])
            .with_params::<OctPrivateParams>(params)?)
    }
}
