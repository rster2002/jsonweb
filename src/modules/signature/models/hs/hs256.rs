use crate::algorithm::JwAlg;
use crate::modules::signature::hs::HSPrivate;
use sha2::Sha256;

pub type HS256Private = HSPrivate<Sha256>;

impl JwAlg for HS256Private {
    const ALG: &'static str = "HS256";
}
