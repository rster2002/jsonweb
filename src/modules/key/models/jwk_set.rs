use crate::algorithm::HandlesJwAlg;
use crate::modules::key::error::JwkError;
use crate::modules::key::models::jwk::Jwk;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}
