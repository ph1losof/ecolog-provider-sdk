//! # Ecolog Provider SDK
//!
//! SDK for building external providers for ecolog.
//!
//! External providers are out-of-process binaries that communicate with the
//! ecolog LSP server via JSON-RPC 2.0 over stdio. This SDK provides the
//! infrastructure for building these providers in Rust.
//!
//! ## Quick Start
//!
//! ```no_run
//! use ecolog_provider_sdk::{Provider, ProviderInfo, ProviderError, run};
//! use ecolog_provider_sdk::protocol::*;
//! use async_trait::async_trait;
//!
//! struct MyProvider { /* ... */ }
//!
//! #[async_trait]
//! impl Provider for MyProvider {
//!     fn info(&self) -> ProviderInfo {
//!         ProviderInfo {
//!             id: "my-provider".into(),
//!             name: "My Provider".into(),
//!             version: env!("CARGO_PKG_VERSION").into(),
//!             short_name: Some("MP".into()),
//!             description: Some("My custom secrets provider".into()),
//!             docs_url: None,
//!         }
//!     }
//!
//!     fn capabilities(&self) -> ProviderCapabilities {
//!         ProviderCapabilities {
//!             secrets: SecretsCapability {
//!                 read: true,
//!                 write: false,
//!                 watch: false,
//!             },
//!             authentication: AuthenticationCapability {
//!                 methods: vec!["token".into()],
//!             },
//!         }
//!     }
//!
//!     // Implement other required methods...
//!     # async fn auth_status(&self) -> AuthStatus { AuthStatus::NotAuthenticated }
//!     # fn auth_fields(&self) -> Vec<AuthField> { vec![] }
//!     # async fn authenticate(&self, _: &AuthenticateParams) -> Result<AuthStatus, ProviderError> { Ok(AuthStatus::NotAuthenticated) }
//!     # fn scope_levels(&self) -> Vec<ScopeLevel> { vec![] }
//!     # async fn list_scope_options(&self, _: &ScopeOptionsParams) -> Result<Vec<ScopeOption>, ProviderError> { Ok(vec![]) }
//!     # async fn fetch_secrets(&self, _: &SecretsFetchParams) -> Result<SecretsFetchResult, ProviderError> { Ok(SecretsFetchResult { secrets: vec![], version: None, scope_path: None }) }
//! }
//!
//! fn main() {
//!     run(MyProvider { /* ... */ });
//! }
//! ```
//!
//! ## Protocol
//!
//! The SDK handles all JSON-RPC 2.0 protocol details:
//!
//! - Message framing with Content-Length headers
//! - Request/response correlation
//! - Notification handling
//! - Error code translation
//!
//! Providers just need to implement the `Provider` trait.
//!
//! ## Lifecycle
//!
//! 1. LSP spawns provider binary
//! 2. LSP sends `initialize` with capabilities
//! 3. Provider responds with its capabilities
//! 4. LSP sends `initialized` notification
//! 5. Provider handles requests (auth, scope, secrets)
//! 6. LSP sends `shutdown` request
//! 7. Provider completes pending requests
//! 8. LSP sends `exit` notification
//! 9. Provider terminates
//!
//! ## Logging
//!
//! Providers should log to stderr (not stdout, which is used for JSON-RPC).
//! The SDK sets up tracing to stderr automatically.

mod error;
mod server;
mod traits;

// Re-export protocol types from abundantis
pub mod protocol {
    pub use abundantis::source::remote::protocol::{
        AuthField, AuthStatus, AuthenticateParams, AuthenticateResult, AuthFieldsResult,
        AuthStatusResult, ClientCapabilities, ClientInfo, ErrorCode, InitializeParams,
        InitializeResult, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcNotification,
        JsonRpcRequest, JsonRpcResponse, LogLevel, LogParams, PingParams, PingResult,
        ProviderCapabilities, ProviderInfo, ScopeLevel, ScopeLevelsResult, ScopeOption,
        ScopeOptionsParams, ScopeOptionsResult, ScopeSelection, Secret, SecretsChangedParams,
        SecretsDeleteParams, SecretsDeleteResult, SecretsFetchParams, SecretsFetchResult,
        SecretsGetParams, SecretsGetResult, SecretsSetParams, SecretsSetResult,
        SecretsCapability, AuthenticationCapability, NotificationCapabilities,
        PROTOCOL_VERSION, methods,
    };
}

pub use error::ProviderError;
pub use server::{run, run_with_runtime, Server};
pub use traits::Provider;

// Re-export commonly used types at the crate root
pub use protocol::{
    AuthField, AuthStatus, AuthenticateParams, ProviderCapabilities, ProviderInfo,
    ScopeLevel, ScopeOption, ScopeOptionsParams, ScopeSelection, Secret,
    SecretsFetchParams, SecretsFetchResult, SecretsCapability, AuthenticationCapability,
};
