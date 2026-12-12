#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

mod error;
mod factory;
mod server;
mod state;
mod utils;

pub use error::AuthConfigError;
pub use factory::{AuthServer, AuthServerBuilder};
/// Re-exported for the types needed to build and modify [`TokenClaims`] (e.g. `Audience`, `IssuerUrl`) and `url::Url`.
pub use openidconnect;
pub use state::{ExtraClaims, TokenClaims};
