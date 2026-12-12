#![doc = include_str!("../README.md")]

mod error;
mod factory;
mod server;
mod state;
mod utils;

// public api
pub use error::AuthConfigError;
pub use factory::{AuthServer, AuthServerBuilder};
pub use openidconnect; // AccessToken, Nonce, ClientId, Url appear in public signatures
pub use state::{ExtraClaims, TokenClaims};
