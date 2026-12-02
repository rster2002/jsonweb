use crate::algorithm::JwAlg;
use crate::modules::signature::rs::{RSPrivate, RSPublic};

// Private
pub type RS512Private = RSPrivate<sha2::Sha512>;

impl JwAlg for RS512Private {
    const ALG: &'static str = "RS512";
}

// Public
pub type RS512Public = RSPublic<sha2::Sha512>;

impl JwAlg for RS512Public {
    const ALG: &'static str = "RS512";
}
