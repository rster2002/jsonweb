use crate::algorithm::JwAlg;
use crate::modules::signature::rs::{RSPrivate, RSPublic};

// Private
pub type RS384Private = RSPrivate<sha2::Sha384>;

impl JwAlg for RS384Private {
    const ALG: &'static str = "RS384";
}

// Public
pub type RS384Public = RSPublic<sha2::Sha384>;

impl JwAlg for RS384Public {
    const ALG: &'static str = "RS384";
}
