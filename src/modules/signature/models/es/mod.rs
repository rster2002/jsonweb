mod error;
mod es_private;
mod es_public;

pub use error::ESError;
pub use es_private::ESPrivate;
pub use es_public::ESPublic;

#[cfg(feature = "es256")]
mod es256;

#[cfg(feature = "es256")]
pub use es256::*;

// TODO optional
#[cfg(feature = "es384")]
pub mod es384;

// TODO optional
#[cfg(feature = "es384")]
pub use es384::*;
