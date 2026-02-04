//! Provider trait definition.

use crate::error::ProviderError;
use crate::protocol::{
    AuthField, AuthStatus, AuthenticateParams, ProviderCapabilities, ProviderInfo,
    ScopeLevel, ScopeOption, ScopeOptionsParams, SecretsFetchParams, SecretsFetchResult,
    SecretsGetParams, SecretsGetResult, SecretsSetParams, SecretsDeleteParams,
};
use async_trait::async_trait;

/// Core trait that all external providers must implement.
///
/// This trait defines the contract between the ecolog LSP and external
/// provider binaries. Providers implement this trait to handle authentication,
/// scope navigation, and secret operations.
///
/// ## Required Methods
///
/// - `info()`: Return provider metadata
/// - `capabilities()`: Declare what operations are supported
/// - `auth_status()`: Return current authentication state
/// - `auth_fields()`: Describe required authentication fields
/// - `authenticate()`: Handle authentication with credentials
/// - `scope_levels()`: Define the scope hierarchy (e.g., project -> config)
/// - `list_scope_options()`: List available options at each scope level
/// - `fetch_secrets()`: Fetch all secrets for a given scope
///
/// ## Optional Methods
///
/// - `on_initialize()`: Called after successful initialization (default: no-op)
/// - `get_secret()`: Get a single secret by key (default: unsupported)
/// - `set_secret()`: Set a secret value (default: unsupported)
/// - `delete_secret()`: Delete a secret (default: unsupported)
/// - `revoke_auth()`: Revoke authentication (default: no-op)
///
/// ## Example
///
/// ```ignore
/// use ecolog_provider_sdk::{Provider, ProviderInfo, ProviderCapabilities};
/// use async_trait::async_trait;
///
/// struct MyProvider {
///     token: Option<String>,
/// }
///
/// #[async_trait]
/// impl Provider for MyProvider {
///     fn info(&self) -> ProviderInfo {
///         ProviderInfo {
///             id: "my-provider".into(),
///             name: "My Provider".into(),
///             version: "1.0.0".into(),
///             short_name: Some("MP".into()),
///             description: None,
///             docs_url: None,
///         }
///     }
///
///     // ... implement other methods
/// }
/// ```
#[async_trait]
pub trait Provider: Send + Sync + 'static {
    /// Returns information about this provider.
    ///
    /// This is called once during initialization and cached by the LSP.
    fn info(&self) -> ProviderInfo;

    /// Returns the capabilities of this provider.
    ///
    /// Capabilities indicate what operations the provider supports:
    /// - `secrets.read`: Can read secrets
    /// - `secrets.write`: Can write secrets
    /// - `secrets.watch`: Supports push notifications for changes
    /// - `authentication.methods`: Supported auth methods (e.g., "token", "oauth")
    fn capabilities(&self) -> ProviderCapabilities;

    /// Called after successful initialization.
    ///
    /// Override this to perform any setup after the provider has been
    /// initialized and capabilities exchanged.
    async fn on_initialize(
        &self,
        _config: &std::collections::HashMap<String, serde_json::Value>,
    ) -> Result<(), ProviderError> {
        Ok(())
    }

    /// Returns the current authentication status.
    ///
    /// The LSP calls this after initialization and periodically to check
    /// if the provider is still authenticated.
    async fn auth_status(&self) -> AuthStatus;

    /// Returns the authentication fields required by this provider.
    ///
    /// These fields describe what credentials the user needs to provide:
    /// - `name`: Field key (e.g., "token")
    /// - `label`: Display label (e.g., "API Token")
    /// - `required`: Whether the field is required
    /// - `secret`: Whether the field should be masked (passwords, tokens)
    /// - `env_var`: Environment variable that can provide the value
    fn auth_fields(&self) -> Vec<AuthField>;

    /// Authenticates with the given credentials.
    ///
    /// Returns the new authentication status after attempting authentication.
    async fn authenticate(&self, params: &AuthenticateParams) -> Result<AuthStatus, ProviderError>;

    /// Revokes the current authentication.
    ///
    /// Override this if your provider supports explicit logout.
    async fn revoke_auth(&self) -> Result<(), ProviderError> {
        Ok(())
    }

    /// Returns the scope levels for this provider's hierarchy.
    ///
    /// Most providers have a hierarchical scope structure. For example:
    /// - Doppler: project -> config
    /// - AWS: region -> secret-name
    /// - Vault: path components
    ///
    /// The levels define how users navigate to select a specific scope
    /// from which to fetch secrets.
    fn scope_levels(&self) -> Vec<ScopeLevel>;

    /// Lists available options at a given scope level.
    ///
    /// This is called when the user navigates the scope hierarchy.
    /// The `params.level` indicates which level to list, and `params.parent`
    /// contains the selections made at previous levels.
    async fn list_scope_options(
        &self,
        params: &ScopeOptionsParams,
    ) -> Result<Vec<ScopeOption>, ProviderError>;

    /// Fetches all secrets for the given scope.
    ///
    /// This is the main method for retrieving secrets. The `params.scope`
    /// contains the user's scope selections (e.g., project and config).
    async fn fetch_secrets(
        &self,
        params: &SecretsFetchParams,
    ) -> Result<SecretsFetchResult, ProviderError>;

    /// Gets a single secret by key.
    ///
    /// Override this if your provider can efficiently fetch a single secret.
    /// The default implementation returns an error indicating the operation
    /// is not supported.
    async fn get_secret(&self, _params: &SecretsGetParams) -> Result<SecretsGetResult, ProviderError> {
        Err(ProviderError::unsupported("get_secret"))
    }

    /// Sets a secret value.
    ///
    /// Override this if your provider supports writing secrets.
    /// The default implementation returns an error.
    async fn set_secret(&self, _params: &SecretsSetParams) -> Result<(), ProviderError> {
        Err(ProviderError::unsupported("set_secret"))
    }

    /// Deletes a secret.
    ///
    /// Override this if your provider supports deleting secrets.
    /// The default implementation returns an error.
    async fn delete_secret(&self, _params: &SecretsDeleteParams) -> Result<(), ProviderError> {
        Err(ProviderError::unsupported("delete_secret"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AuthenticationCapability, SecretsCapability};

    struct TestProvider;

    #[async_trait]
    impl Provider for TestProvider {
        fn info(&self) -> ProviderInfo {
            ProviderInfo {
                id: "test".into(),
                name: "Test Provider".into(),
                version: "1.0.0".into(),
                short_name: None,
                description: None,
                docs_url: None,
            }
        }

        fn capabilities(&self) -> ProviderCapabilities {
            ProviderCapabilities {
                secrets: SecretsCapability {
                    read: true,
                    write: false,
                    watch: false,
                },
                authentication: AuthenticationCapability {
                    methods: vec!["token".into()],
                },
            }
        }

        async fn auth_status(&self) -> AuthStatus {
            AuthStatus::NotAuthenticated
        }

        fn auth_fields(&self) -> Vec<AuthField> {
            vec![]
        }

        async fn authenticate(
            &self,
            _params: &AuthenticateParams,
        ) -> Result<AuthStatus, ProviderError> {
            Ok(AuthStatus::Authenticated {
                identity: None,
                expires_at: None,
            })
        }

        fn scope_levels(&self) -> Vec<ScopeLevel> {
            vec![]
        }

        async fn list_scope_options(
            &self,
            _params: &ScopeOptionsParams,
        ) -> Result<Vec<ScopeOption>, ProviderError> {
            Ok(vec![])
        }

        async fn fetch_secrets(
            &self,
            _params: &SecretsFetchParams,
        ) -> Result<SecretsFetchResult, ProviderError> {
            Ok(SecretsFetchResult {
                secrets: vec![],
                version: None,
                scope_path: None,
            })
        }
    }

    #[test]
    fn test_provider_info() {
        let provider = TestProvider;
        let info = provider.info();
        assert_eq!(info.id, "test");
    }

    #[tokio::test]
    async fn test_default_methods() {
        let provider = TestProvider;

        // Default methods should return UnsupportedOperation
        let result = provider
            .get_secret(&SecretsGetParams {
                scope: crate::protocol::ScopeSelection::default(),
                key: "test".into(),
            })
            .await;
        assert!(matches!(result, Err(ProviderError::UnsupportedOperation { .. })));
    }
}
