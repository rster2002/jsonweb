use serde::Serialize;
use serde::de::DeserializeOwned;

/// Implement for algorithms that have private parameters.
pub trait JwaPrivateParams {
    type PrivateParams: Serialize + DeserializeOwned;
}
