use crate::algorithm::JwAlg;
use crate::modules::params::ec::{ECPrivateParams, ECPublicParams};
use crate::modules::params::{JwaPrivateParams, JwaPublicParams};
use crate::modules::signature::es::{ESError, ESPrivate, ESPublic};

#[cfg(feature = "jwk")]
use crate::key::{Jwk, JwkKeyOp, JwkUse};
use crate::params::JwaKty;

// Private
pub type ES256Private = ESPrivate<p256::NistP256>;

impl JwAlg for ES256Private {
    const ALG: &'static str = "ES256";
}

impl TryFrom<ECPrivateParams> for ES256Private {
    type Error = ESError;

    fn try_from(params: ECPrivateParams) -> Result<Self, Self::Error> {
        if params.crv != "P-256" {
            return Err(ESError::MismatchedCurve(params.crv, "P-256".to_string()));
        }

        Ok(ESPrivate::from(params.secret_key()?))
    }
}

impl TryInto<ECPrivateParams> for ES256Private {
    type Error = ESError;

    fn try_into(self) -> Result<ECPrivateParams, Self::Error> {
        Ok(ECPrivateParams::from_secret_key(
            &self.signing_key.into(),
            "P-256",
        )?)
    }
}

impl TryInto<ECPublicParams> for ES256Private {
    type Error = ESError;

    fn try_into(self) -> Result<ECPublicParams, Self::Error> {
        Ok(ECPublicParams::from_public_key(
            &self.signing_key.verifying_key().into(),
            "P-256",
        )?)
    }
}

impl JwaPrivateParams for ES256Private {
    type PrivateParams = ECPrivateParams;
}

impl JwaPublicParams for ES256Private {
    type PublicParams = ECPublicParams;
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for ES256Private {
    type Error = ESError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_sign_use()?;

        Self::try_from(key.into_params::<ECPrivateParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for ES256Private {
    type Error = ESError;

    fn try_into(self) -> Result<Jwk, Self::Error> {
        Ok(Jwk::new(ECPrivateParams::KTY)
            .with_alg(Self::ALG)
            .with_use(JwkUse::Signature)
            .with_key_ops([JwkKeyOp::Sign, JwkKeyOp::Verify])
            .with_params::<ECPrivateParams>(self.try_into()?)?)
    }
}

// Public
pub type ES256Public = ESPublic<p256::NistP256>;

impl JwAlg for ES256Public {
    const ALG: &'static str = "ES256";
}

impl TryFrom<ECPublicParams> for ES256Public {
    type Error = ESError;

    fn try_from(params: ECPublicParams) -> Result<Self, Self::Error> {
        if params.crv != "P-256" {
            return Err(ESError::MismatchedCurve(params.crv, "P-256".to_string()));
        }

        Ok(ESPublic::from(params.public_key()?))
    }
}

impl TryInto<ECPublicParams> for ES256Public {
    type Error = ESError;

    fn try_into(self) -> Result<ECPublicParams, Self::Error> {
        Ok(ECPublicParams::from_public_key(
            &self.verifying_key.into(),
            "P-256",
        )?)
    }
}

impl JwaPublicParams for ES256Public {
    type PublicParams = ECPublicParams;
}

#[cfg(feature = "jwk")]
impl TryFrom<Jwk> for ES256Public {
    type Error = ESError;

    fn try_from(key: Jwk) -> Result<Self, Self::Error> {
        key.guard_alg(Self::ALG)?;
        key.guard_verify_use()?;

        Self::try_from(key.into_params::<ECPublicParams>()?)
    }
}

#[cfg(feature = "jwk")]
impl TryInto<Jwk> for ES256Public {
    type Error = ESError;

    fn try_into(self) -> Result<Jwk, Self::Error> {
        Ok(Jwk::new(ECPublicParams::KTY)
            .with_alg(Self::ALG)
            .with_use(JwkUse::Signature)
            .with_key_ops([JwkKeyOp::Verify])
            .with_params::<ECPublicParams>(self.try_into()?)?)
    }
}
