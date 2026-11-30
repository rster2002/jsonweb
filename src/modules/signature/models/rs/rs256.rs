use crate::algorithm::JwAlg;
use crate::modules::signature::rs::{RSPrivate, RSPublic};

// Private
pub type RS256Private = RSPrivate<sha2::Sha256>;

impl JwAlg for RS256Private {
    const ALG: &'static str = "RS256";
}

// Public
pub type RS256Public = RSPublic<sha2::Sha256>;

impl JwAlg for RS256Public {
    const ALG: &'static str = "RS256";
}
