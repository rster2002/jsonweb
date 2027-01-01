use serde::Serialize;
use serde::de::DeserializeOwned;

/// Implement for algorithms that have public parameters. Symmetric algorithms MUST NOT implement
/// this trait.
pub trait JwaPublicParams {
    type PublicParams: Serialize + DeserializeOwned;
}
