//! Business orchestration for the data-stack platform.
//!
//! Everything the REST API and the MCP server can do is implemented here so
//! both transports stay thin and behave identically.

pub mod access;
pub mod classify;
pub mod instance;
pub mod semantic;
pub mod sync;
pub mod workspace;

use ds_store::Store;

/// Shared service handle. Cheap to clone (the store is behind an `Arc`).
#[derive(Clone)]
pub struct DataStack {
    pub store: Store,
}

impl DataStack {
    pub fn new(store: Store) -> Self {
        DataStack { store }
    }

    pub fn in_memory() -> ds_core::Result<Self> {
        Ok(DataStack {
            store: Store::open_in_memory()?,
        })
    }

    pub fn open(path: impl AsRef<std::path::Path>) -> ds_core::Result<Self> {
        Ok(DataStack {
            store: Store::open(path)?,
        })
    }
}
