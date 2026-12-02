use crate::algorithm::traits::handles_jw_alg::HandlesJwAlg;

pub trait JwAlg: HandlesJwAlg {
    const ALG: &'static str;
}
