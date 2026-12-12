use super::invalid_params;
use thiserror::Error;

/// Errors related to Grid names.
#[derive(Debug, Error)]
pub enum NamesError {
    /// The relay has no names service configured.
    #[error("unsupported capability: names")]
    UnsupportedCapability,
    /// The name does not have the shape the registry accepts.
    #[error("invalid name: {0}")]
    InvalidName(String),
    /// The name is already registered.
    #[error("name taken: {0}")]
    NameTaken(String),
    /// The gateway is open: register directly, no permit needed.
    #[error("registration is open; no permit needed")]
    Registrable,
}

impl From<NamesError> for jsonrpsee::types::error::ErrorObject<'static> {
    fn from(err: NamesError) -> Self {
        match err {
            NamesError::UnsupportedCapability
            | NamesError::InvalidName(_)
            | NamesError::NameTaken(_)
            | NamesError::Registrable => invalid_params(err.to_string()),
        }
    }
}
