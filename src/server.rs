//! Server implementation for handling JSON-RPC communication.

use crate::error::ProviderError;
use crate::protocol::{
    methods, AuthFieldsResult, AuthStatusResult, AuthenticateParams, AuthenticateResult,
    InitializeParams, InitializeResult, JsonRpcError, JsonRpcMessage,
    JsonRpcNotification, JsonRpcRequest, JsonRpcResponse, PingResult, ScopeLevelsResult,
    ScopeOptionsParams, ScopeOptionsResult, SecretsFetchParams, SecretsGetParams,
    SecretsSetParams, SecretsDeleteParams, PROTOCOL_VERSION,
};
use crate::traits::Provider;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Arc;

/// JSON-RPC server that handles communication with the LSP.
pub struct Server<P: Provider> {
    provider: Arc<P>,
    initialized: bool,
}

impl<P: Provider> Server<P> {
    /// Creates a new server with the given provider.
    pub fn new(provider: P) -> Self {
        Self {
            provider: Arc::new(provider),
            initialized: false,
        }
    }

    /// Runs the server, processing messages from stdin until shutdown.
    pub async fn run(&mut self) -> Result<(), ProviderError> {
        // Set up logging to stderr
        init_logging();

        let stdin = std::io::stdin();
        let mut stdout = std::io::stdout();
        let mut reader = BufReader::new(stdin.lock());

        tracing::info!("Provider starting: {}", self.provider.info().id);

        loop {
            // Read message
            let message = match read_message(&mut reader) {
                Ok(Some(msg)) => msg,
                Ok(None) => {
                    tracing::info!("EOF received, shutting down");
                    break;
                }
                Err(e) => {
                    tracing::error!("Failed to read message: {}", e);
                    continue;
                }
            };

            // Handle message
            match message {
                JsonRpcMessage::Request(request) => {
                    let response = self.handle_request(request).await;
                    if let Err(e) = write_message(&mut stdout, &response) {
                        tracing::error!("Failed to write response: {}", e);
                    }
                }
                JsonRpcMessage::Notification(notification) => {
                    if notification.method == methods::EXIT {
                        tracing::info!("Exit notification received");
                        break;
                    }
                    self.handle_notification(notification).await;
                }
                JsonRpcMessage::Response(_) => {
                    // Providers don't expect responses
                    tracing::warn!("Unexpected response received");
                }
            }
        }

        tracing::info!("Provider shutting down");
        Ok(())
    }

    /// Handles a JSON-RPC request.
    async fn handle_request(&mut self, request: JsonRpcRequest) -> JsonRpcResponse {
        tracing::debug!("Handling request: {}", request.method);

        let result = match request.method.as_str() {
            methods::INITIALIZE => self.handle_initialize(request.params).await,
            methods::SHUTDOWN => self.handle_shutdown().await,
            methods::PING => self.handle_ping().await,
            methods::AUTH_STATUS => self.handle_auth_status().await,
            methods::AUTH_FIELDS => self.handle_auth_fields().await,
            methods::AUTH_AUTHENTICATE => self.handle_authenticate(request.params).await,
            methods::AUTH_REVOKE => self.handle_auth_revoke().await,
            methods::SCOPE_LEVELS => self.handle_scope_levels().await,
            methods::SCOPE_OPTIONS => self.handle_scope_options(request.params).await,
            methods::SECRETS_FETCH => self.handle_secrets_fetch(request.params).await,
            methods::SECRETS_GET => self.handle_secrets_get(request.params).await,
            methods::SECRETS_SET => self.handle_secrets_set(request.params).await,
            methods::SECRETS_DELETE => self.handle_secrets_delete(request.params).await,
            _ => Err(JsonRpcError::method_not_found(&request.method)),
        };

        match result {
            Ok(value) => JsonRpcResponse::success(request.id, value),
            Err(error) => JsonRpcResponse::error(request.id, error),
        }
    }

    /// Handles a JSON-RPC notification.
    async fn handle_notification(&mut self, notification: JsonRpcNotification) {
        tracing::debug!("Handling notification: {}", notification.method);

        match notification.method.as_str() {
            methods::INITIALIZED => {
                self.initialized = true;
                tracing::info!("Provider initialized");
            }
            _ => {
                tracing::debug!("Unknown notification: {}", notification.method);
            }
        }
    }

    // Request handlers

    async fn handle_initialize(
        &mut self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: InitializeParams = parse_params(params)?;

        tracing::info!(
            "Initialize from {} v{}",
            params.client_info.name,
            params.client_info.version
        );

        // Call provider's on_initialize
        self.provider
            .on_initialize(&params.config)
            .await
            .map_err(|e| JsonRpcError::from(e))?;

        let result = InitializeResult {
            protocol_version: PROTOCOL_VERSION.to_string(),
            provider_info: self.provider.info(),
            capabilities: self.provider.capabilities(),
        };

        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_shutdown(&self) -> Result<serde_json::Value, JsonRpcError> {
        tracing::info!("Shutdown requested");
        Ok(serde_json::json!({}))
    }

    async fn handle_ping(&self) -> Result<serde_json::Value, JsonRpcError> {
        let result = PingResult {
            status: Some("ok".to_string()),
        };
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_auth_status(&self) -> Result<serde_json::Value, JsonRpcError> {
        let status = self.provider.auth_status().await;
        let result = AuthStatusResult { status };
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_auth_fields(&self) -> Result<serde_json::Value, JsonRpcError> {
        let fields = self.provider.auth_fields();
        let result = AuthFieldsResult { fields };
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_authenticate(
        &self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: AuthenticateParams = parse_params(params)?;
        let status = self
            .provider
            .authenticate(&params)
            .await
            .map_err(JsonRpcError::from)?;
        let result = AuthenticateResult { status };
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_auth_revoke(&self) -> Result<serde_json::Value, JsonRpcError> {
        self.provider
            .revoke_auth()
            .await
            .map_err(JsonRpcError::from)?;
        Ok(serde_json::json!({}))
    }

    async fn handle_scope_levels(&self) -> Result<serde_json::Value, JsonRpcError> {
        let levels = self.provider.scope_levels();
        let result = ScopeLevelsResult { levels };
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_scope_options(
        &self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: ScopeOptionsParams = parse_params(params)?;
        let options = self
            .provider
            .list_scope_options(&params)
            .await
            .map_err(JsonRpcError::from)?;
        let result = ScopeOptionsResult { options };
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_secrets_fetch(
        &self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: SecretsFetchParams = parse_params(params)?;
        let result = self
            .provider
            .fetch_secrets(&params)
            .await
            .map_err(JsonRpcError::from)?;
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_secrets_get(
        &self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: SecretsGetParams = parse_params(params)?;
        let result = self
            .provider
            .get_secret(&params)
            .await
            .map_err(JsonRpcError::from)?;
        serde_json::to_value(result).map_err(|e| JsonRpcError::internal(e.to_string()))
    }

    async fn handle_secrets_set(
        &self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: SecretsSetParams = parse_params(params)?;
        self.provider
            .set_secret(&params)
            .await
            .map_err(JsonRpcError::from)?;
        Ok(serde_json::json!({}))
    }

    async fn handle_secrets_delete(
        &self,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, JsonRpcError> {
        let params: SecretsDeleteParams = parse_params(params)?;
        self.provider
            .delete_secret(&params)
            .await
            .map_err(JsonRpcError::from)?;
        Ok(serde_json::json!({}))
    }
}

/// Runs a provider with the default tokio runtime.
///
/// This is the main entry point for provider binaries.
///
/// # Example
///
/// ```ignore
/// fn main() {
///     ecolog_provider_sdk::run(MyProvider::new());
/// }
/// ```
pub fn run<P: Provider>(provider: P) {
    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
    rt.block_on(async {
        let mut server = Server::new(provider);
        if let Err(e) = server.run().await {
            tracing::error!("Provider error: {}", e);
            std::process::exit(1);
        }
    });
}

/// Runs a provider with a custom runtime.
pub fn run_with_runtime<P: Provider>(provider: P, rt: tokio::runtime::Runtime) {
    rt.block_on(async {
        let mut server = Server::new(provider);
        if let Err(e) = server.run().await {
            tracing::error!("Provider error: {}", e);
            std::process::exit(1);
        }
    });
}

// Helper functions

fn init_logging() {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};

    // Log to stderr so stdout is free for JSON-RPC
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(fmt::layer().with_writer(std::io::stderr))
        .with(filter)
        .init();
}

fn parse_params<T: serde::de::DeserializeOwned>(
    params: Option<serde_json::Value>,
) -> Result<T, JsonRpcError> {
    match params {
        Some(value) => {
            serde_json::from_value(value).map_err(|e| JsonRpcError::invalid_params(e.to_string()))
        }
        None => serde_json::from_value(serde_json::json!({}))
            .map_err(|e| JsonRpcError::invalid_params(e.to_string())),
    }
}

fn read_message(
    reader: &mut BufReader<std::io::StdinLock<'_>>,
) -> Result<Option<JsonRpcMessage>, std::io::Error> {
    // Read headers
    let mut content_length: Option<usize> = None;

    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            return Ok(None); // EOF
        }

        let line = line.trim_end();
        if line.is_empty() {
            break; // End of headers
        }

        if let Some(len_str) = line.strip_prefix("Content-Length:") {
            content_length = len_str.trim().parse().ok();
        }
    }

    let content_length = content_length.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Missing Content-Length header",
        )
    })?;

    // Read content
    let mut content = vec![0u8; content_length];
    reader.read_exact(&mut content)?;

    let content_str = String::from_utf8(content)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let message: JsonRpcMessage = serde_json::from_str(&content_str)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    Ok(Some(message))
}

fn write_message(
    writer: &mut std::io::Stdout,
    response: &JsonRpcResponse,
) -> Result<(), std::io::Error> {
    let json = serde_json::to_string(response)?;
    let message = format!("Content-Length: {}\r\n\r\n{}", json.len(), json);
    writer.write_all(message.as_bytes())?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AuthenticationCapability, SecretsCapability};

    struct TestProvider;

    #[async_trait::async_trait]
    impl crate::traits::Provider for TestProvider {
        fn info(&self) -> crate::protocol::ProviderInfo {
            crate::protocol::ProviderInfo {
                id: "test".into(),
                name: "Test".into(),
                version: "1.0.0".into(),
                short_name: None,
                description: None,
                docs_url: None,
            }
        }

        fn capabilities(&self) -> crate::protocol::ProviderCapabilities {
            crate::protocol::ProviderCapabilities {
                secrets: SecretsCapability {
                    read: true,
                    write: false,
                    watch: false,
                },
                authentication: AuthenticationCapability {
                    methods: vec![],
                },
            }
        }

        async fn auth_status(&self) -> crate::protocol::AuthStatus {
            crate::protocol::AuthStatus::NotAuthenticated
        }

        fn auth_fields(&self) -> Vec<crate::protocol::AuthField> {
            vec![]
        }

        async fn authenticate(
            &self,
            _: &AuthenticateParams,
        ) -> Result<crate::protocol::AuthStatus, ProviderError> {
            Ok(crate::protocol::AuthStatus::Authenticated {
                identity: None,
                expires_at: None,
            })
        }

        fn scope_levels(&self) -> Vec<crate::protocol::ScopeLevel> {
            vec![]
        }

        async fn list_scope_options(
            &self,
            _: &crate::protocol::ScopeOptionsParams,
        ) -> Result<Vec<crate::protocol::ScopeOption>, ProviderError> {
            Ok(vec![])
        }

        async fn fetch_secrets(
            &self,
            _: &SecretsFetchParams,
        ) -> Result<crate::protocol::SecretsFetchResult, ProviderError> {
            Ok(crate::protocol::SecretsFetchResult {
                secrets: vec![],
                version: None,
                scope_path: None,
            })
        }
    }

    #[test]
    fn test_server_creation() {
        let _ = Server::new(TestProvider);
    }
}
