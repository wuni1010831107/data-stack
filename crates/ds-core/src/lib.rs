//! Core domain model for the data-stack platform.
//!
//! This crate is deliberately dependency-light (serde only) so that every other
//! crate in the workspace can share the same vocabulary.

pub mod auth;
pub mod error;
pub mod model;
pub mod policy;
pub mod types;

pub use auth::{
    AuthConfig, AuthMethod, IdpPreset, Principal, Role, Scope,
};
pub use error::{DsError, ErrorBody, Result};
pub use model::*;
pub use policy::*;
pub use types::*;
