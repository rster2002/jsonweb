mod error;
mod rs_private;
mod rs_public;

pub use rs_private::RSPrivate;
pub use rs_public::RSPublic;

pub use error::RSError;

#[cfg(feature = "rs256")]
mod rs256;

#[cfg(feature = "rs256")]
pub use rs256::*;

// TODO optional
#[cfg(feature = "rs384")]
mod rs384;

// TODO optional
#[cfg(feature = "rs384")]
pub use rs384::*;

// TODO optional
#[cfg(feature = "rs512")]
pub mod rs512;

// TODO optional
#[cfg(feature = "rs512")]
pub use rs512::*;
