//! Provider error types.

use crate::protocol::{ErrorCode, JsonRpcError};
use thiserror::Error;

/// Errors that can occur in provider implementations.
#[derive(Debug, Error)]
pub enum ProviderError {
    /// Not authenticated.
    #[error("Not authenticated")]
    NotAuthenticated,

    /// Authentication failed.
    #[error("Authentication failed: {reason}")]
    AuthenticationFailed { reason: String },

    /// Invalid scope.
    #[error("Invalid scope: {reason}")]
    InvalidScope { reason: String },

    /// Rate limited.
    #[error("Rate limited, retry after {retry_after_secs} seconds")]
    RateLimited { retry_after_secs: u64 },

    /// Network error.
    #[error("Network error: {reason}")]
    NetworkError { reason: String },

    /// Permission denied.
    #[error("Permission denied: {reason}")]
    PermissionDenied { reason: String },

    /// Secret not found.
    #[error("Secret not found: {key}")]
    SecretNotFound { key: String },

    /// Operation not supported.
    #[error("Operation not supported: {operation}")]
    UnsupportedOperation { operation: String },

    /// Internal error.
    #[error("Internal error: {reason}")]
    Internal { reason: String },

    /// Configuration error.
    #[error("Configuration error: {reason}")]
    Configuration { reason: String },
}

impl ProviderError {
    /// Creates a not authenticated error.
    pub fn not_authenticated() -> Self {
        Self::NotAuthenticated
    }

    /// Creates an authentication failed error.
    pub fn auth_failed(reason: impl Into<String>) -> Self {
        Self::AuthenticationFailed {
            reason: reason.into(),
        }
    }

    /// Creates an invalid scope error.
    pub fn invalid_scope(reason: impl Into<String>) -> Self {
        Self::InvalidScope {
            reason: reason.into(),
        }
    }

    /// Creates a rate limited error.
    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self::RateLimited { retry_after_secs }
    }

    /// Creates a network error.
    pub fn network(reason: impl Into<String>) -> Self {
        Self::NetworkError {
            reason: reason.into(),
        }
    }

    /// Creates a permission denied error.
    pub fn permission_denied(reason: impl Into<String>) -> Self {
        Self::PermissionDenied {
            reason: reason.into(),
        }
    }

    /// Creates a secret not found error.
    pub fn secret_not_found(key: impl Into<String>) -> Self {
        Self::SecretNotFound { key: key.into() }
    }

    /// Creates an unsupported operation error.
    pub fn unsupported(operation: impl Into<String>) -> Self {
        Self::UnsupportedOperation {
            operation: operation.into(),
        }
    }

    /// Creates an internal error.
    pub fn internal(reason: impl Into<String>) -> Self {
        Self::Internal {
            reason: reason.into(),
        }
    }

    /// Creates a configuration error.
    pub fn config(reason: impl Into<String>) -> Self {
        Self::Configuration {
            reason: reason.into(),
        }
    }

    /// Returns the error code for this error.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            ProviderError::NotAuthenticated => ErrorCode::NotAuthenticated,
            ProviderError::AuthenticationFailed { .. } => ErrorCode::AuthenticationFailed,
            ProviderError::InvalidScope { .. } => ErrorCode::InvalidScope,
            ProviderError::RateLimited { .. } => ErrorCode::RateLimited,
            ProviderError::NetworkError { .. } => ErrorCode::NetworkError,
            ProviderError::PermissionDenied { .. } => ErrorCode::PermissionDenied,
            ProviderError::SecretNotFound { .. } => ErrorCode::SecretNotFound,
            ProviderError::UnsupportedOperation { .. } => ErrorCode::UnsupportedOperation,
            ProviderError::Internal { .. } => ErrorCode::InternalError,
            ProviderError::Configuration { .. } => ErrorCode::InternalError,
        }
    }
}

impl From<ProviderError> for JsonRpcError {
    fn from(e: ProviderError) -> Self {
        let code = e.error_code() as i32;
        let message = e.to_string();

        let data = match &e {
            ProviderError::RateLimited { retry_after_secs } => {
                Some(serde_json::json!({ "retry_after_secs": retry_after_secs }))
            }
            _ => None,
        };

        JsonRpcError {
            code,
            message,
            data,
        }
    }
}

impl From<std::io::Error> for ProviderError {
    fn from(e: std::io::Error) -> Self {
        ProviderError::Internal {
            reason: e.to_string(),
        }
    }
}

impl From<serde_json::Error> for ProviderError {
    fn from(e: serde_json::Error) -> Self {
        ProviderError::Internal {
            reason: format!("JSON error: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_code_mapping() {
        assert_eq!(
            ProviderError::not_authenticated().error_code(),
            ErrorCode::NotAuthenticated
        );
        assert_eq!(
            ProviderError::rate_limited(60).error_code(),
            ErrorCode::RateLimited
        );
    }

    #[test]
    fn test_error_to_json_rpc() {
        let error: JsonRpcError = ProviderError::auth_failed("Invalid token").into();
        assert_eq!(error.code, ErrorCode::AuthenticationFailed as i32);
        assert!(error.message.contains("Invalid token"));
    }
}
