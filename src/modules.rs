mod shared;
pub mod algorithm;
pub mod params;
pub mod header;

#[cfg(feature = "jwk")]
pub mod key;

#[cfg(feature = "jws")]
pub mod signature;

#[cfg(feature = "jwt")]
pub mod token;

// #[cfg(feature = "jwe")]
// pub mod encryption;

pub use shared::BoxError;