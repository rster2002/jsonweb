use serde::{Deserialize, Serialize};
use crate::params::JwaKty;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OctPrivateParams {
    pub k: String,
}

impl JwaKty for OctPrivateParams {
    const KTY: &'static str = "oct";
}
