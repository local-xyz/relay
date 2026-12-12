use thiserror::Error;

/// JSON-RPC error code for a rate-limited request (server-error range).
const RATE_LIMITED_CODE: i32 = -32005;

/// Errors related to Grid names.
#[derive(Debug, Error)]
pub enum NamesError {
    /// The relay has no names service configured (or the gateway is
    /// unreachable on this chain).
    #[error("unsupported capability: names")]
    UnsupportedCapability,
    /// The name does not have the shape the registry accepts.
    #[error("invalid name: {0}")]
    InvalidName(String),
    /// The name is already registered.
    #[error("name taken: {0}")]
    NameTaken(String),
    /// The name is on the relay's reserved list.
    #[error("name reserved: {0}")]
    ReservedName(String),
    /// The address already has a name (one name per address); carries the
    /// current name.
    #[error("address already has a name: {0}")]
    HasName(String),
    /// Permit issuance for this address is rate limited.
    #[error("rate limited; retry later")]
    RateLimited,
    /// The gateway is open: register directly, no permit needed.
    #[error("registration is open; no permit needed")]
    Registrable,
}

impl NamesError {
    /// Machine-readable cause, carried as the error's `data.cause`.
    fn cause(&self) -> &'static str {
        match self {
            Self::UnsupportedCapability => "unsupportedCapability",
            Self::InvalidName(_) => "invalidName",
            Self::NameTaken(_) => "nameTaken",
            Self::ReservedName(_) => "reservedName",
            Self::HasName(_) => "hasName",
            Self::RateLimited => "rateLimited",
            Self::Registrable => "registrable",
        }
    }

    /// The name the error is about (the *current* name, for `HasName`).
    fn name(&self) -> Option<&str> {
        match self {
            Self::InvalidName(name)
            | Self::NameTaken(name)
            | Self::ReservedName(name)
            | Self::HasName(name) => Some(name),
            Self::UnsupportedCapability | Self::RateLimited | Self::Registrable => None,
        }
    }
}

impl From<NamesError> for jsonrpsee::types::error::ErrorObject<'static> {
    fn from(err: NamesError) -> Self {
        let code = match err {
            NamesError::RateLimited => RATE_LIMITED_CODE,
            _ => jsonrpsee::types::error::INVALID_PARAMS_CODE,
        };
        jsonrpsee::types::error::ErrorObject::owned(
            code,
            err.to_string(),
            Some(serde_json::json!({ "cause": err.cause(), "name": err.name() })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_carry_structured_causes() {
        let err: jsonrpsee::types::error::ErrorObject<'static> =
            NamesError::NameTaken("alice".into()).into();
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
        assert!(err.message().contains("taken"));
        let data: serde_json::Value = serde_json::from_str(err.data().unwrap().get()).unwrap();
        assert_eq!(data["cause"], "nameTaken");
        assert_eq!(data["name"], "alice");

        let err: jsonrpsee::types::error::ErrorObject<'static> =
            NamesError::HasName("bob".into()).into();
        let data: serde_json::Value = serde_json::from_str(err.data().unwrap().get()).unwrap();
        assert_eq!(data["cause"], "hasName");
        assert_eq!(data["name"], "bob");

        let err: jsonrpsee::types::error::ErrorObject<'static> = NamesError::RateLimited.into();
        assert_eq!(err.code(), -32005);
        let data: serde_json::Value = serde_json::from_str(err.data().unwrap().get()).unwrap();
        assert_eq!(data["cause"], "rateLimited");
        assert_eq!(data["name"], serde_json::Value::Null);

        let err: jsonrpsee::types::error::ErrorObject<'static> = NamesError::Registrable.into();
        assert_eq!(err.code(), jsonrpsee::types::error::INVALID_PARAMS_CODE);
        assert_eq!(err.message(), "registration is open; no permit needed");
        let data: serde_json::Value = serde_json::from_str(err.data().unwrap().get()).unwrap();
        assert_eq!(data["cause"], "registrable");
    }
}
