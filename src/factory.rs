use openidconnect::{Audience, ClientId, ClientSecret, RedirectUrl, core::CoreGrantType, url::Url};
use std::net::SocketAddr;
use tokio::{net::TcpListener, task::JoinHandle};
use tracing::warn;

use axum::{
    Router,
    http::header::{CACHE_CONTROL, PRAGMA},
    middleware::map_response,
    response::Response,
    routing::{get, post},
};

use crate::{
    AuthConfigError,
    server::{authorize, jwks, oidc_discovery, token},
    state::{AuthClient, AuthServerState, TokenClaims},
};

pub(crate) const PATH_OPENID_CONFIG: &str = "/.well-known/openid-configuration";
pub(crate) const PATH_JWKS: &str = "/jwks";
pub(crate) const PATH_TOKEN: &str = "/token";
pub(crate) const PATH_AUTHORIZE: &str = "/authorize";

/// Configures an [`AuthServer`], created via [`AuthServer::builder`].
#[must_use]
#[derive(Debug)]
pub struct AuthServerBuilder {
    audience: Option<String>,
    subject: Option<String>,
    client: Option<AuthClient>,
}

impl AuthServerBuilder {
    /// Create an empty builder, same as [`AuthServer::builder`].
    pub fn new() -> Self {
        Self {
            audience: None,
            subject: None,
            client: None,
        }
    }

    /// Configure the AS to issue tokens for this audience.
    /// The value set is the value of the `aud` claim.
    pub fn audience(self, value: impl Into<String>) -> Self {
        Self {
            audience: Some(value.into()),
            ..self
        }
    }

    /// Configure the AS to issue tokens for this subject.
    /// The value set is the value of the `sub` claim.
    pub fn subject(self, value: impl Into<String>) -> Self {
        Self {
            subject: Some(value.into()),
            ..self
        }
    }

    /// Register a new client with the AS with allowed grant.
    fn register_client(self, client: AuthClient) -> Self {
        Self {
            client: Some(client),
            ..self
        }
    }

    /// Register a client using the authorization code grant (acts on behalf of a user, requires [`subject`](Self::subject)).
    ///
    /// Only one client is supported; the last `register_*` call wins.
    pub fn register_authorization_code(
        self,
        id: impl Into<String>,
        secret: impl Into<String>,
        redirect: Url,
    ) -> Self {
        let client = AuthClient {
            id: ClientId::new(id.into()),
            secret: ClientSecret::new(secret.into()),
            grant: CoreGrantType::AuthorizationCode,
            redirect_uri: Some(RedirectUrl::from_url(redirect)),
        };
        self.register_client(client)
    }

    /// Register a client using the client credentials grant (machine-to-machine, `sub` is the client id).
    ///
    /// Only one client is supported; the last `register_*` call wins.
    pub fn register_client_credentials(
        self,
        id: impl Into<String>,
        secret: impl Into<String>,
    ) -> Self {
        let client = AuthClient {
            id: ClientId::new(id.into()),
            secret: ClientSecret::new(secret.into()),
            grant: CoreGrantType::ClientCredentials,
            redirect_uri: None,
        };
        self.register_client(client)
    }

    /// Start the AS on a random local port.
    ///
    /// # Errors
    ///
    /// [`AuthConfigError::Missing`] if no client or audience is set, or no subject for the
    /// authorization code grant; [`AuthConfigError::Io`] if the port can't be bound.
    pub async fn build(self) -> Result<AuthServer, AuthConfigError> {
        // config checks first (fail fast)
        let client = self.client.ok_or(AuthConfigError::Missing(
            "client must be registered".to_string(),
        ))?;

        let audience = Audience::new(
            self.audience
                .ok_or(AuthConfigError::Missing("audience must be set".to_string()))?,
        );

        if client.grant == CoreGrantType::AuthorizationCode && self.subject.is_none() {
            return Err(AuthConfigError::Missing(
                "subject must be set for authorization code grant".to_string(),
            ));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let issuer_url =
            Url::parse(&format!("http://{addr}")).expect("socket address is a valid url host");

        let state = AuthServerState::builder(issuer_url, audience, client)
            .subject(self.subject)
            .build();
        let router = Router::new()
            .route(PATH_OPENID_CONFIG, get(oidc_discovery))
            .route(PATH_JWKS, get(jwks))
            .route(PATH_AUTHORIZE, get(authorize))
            // RFC 6749 §5.1: token responses must not be cached
            .route(
                PATH_TOKEN,
                post(token).layer(map_response(|res: Response| async move {
                    ([(CACHE_CONTROL, "no-store"), (PRAGMA, "no-cache")], res)
                })),
            )
            .with_state(state.clone());

        // spawn server
        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router).await {
                warn!("auth server stopped: {err}");
            }
        });
        Ok(AuthServer { state, task })
    }
}

impl Default for AuthServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// A running mock AS. The server shuts down when this value is dropped,
/// so bind it for the duration of the test (`let server = ...`, not `let _ = ...`).
#[must_use = "the server shuts down when dropped; bind it, e.g. `let server = ...`"]
pub struct AuthServer {
    state: AuthServerState,
    task: JoinHandle<()>,
}

impl AuthServer {
    /// Configure a new AS.
    pub fn builder() -> AuthServerBuilder {
        AuthServerBuilder::new()
    }

    /// AS base url (pass it to your app)
    pub fn base_url(&self) -> &Url {
        self.state.issuer_url.url()
    }

    /// Valid access token claims for this AS, to modify and [`sign`](Self::sign)
    /// (e.g. expired, wrong `aud` or `iss`)
    pub fn access_token_claims(&self) -> TokenClaims {
        self.state.access_token_claims()
    }

    /// Valid id token claims for this AS, to modify and [`sign`](Self::sign).
    /// `aud` is the registered client, `at_hash` binds `access_token`.
    ///
    /// # Panics
    ///
    /// If the registered client uses the client credentials grant (no end-user, so no id_token).
    pub fn id_token_claims(&self, access_token: &str, nonce: Option<&str>) -> TokenClaims {
        self.state.id_token_claims(access_token, nonce)
    }

    /// Sign claims with this AS's private key into a JWT
    pub fn sign(&self, claims: TokenClaims) -> String {
        self.state.sign(claims)
    }

    /// Generate a valid access_token for this AS
    pub fn access_token(&self) -> String {
        self.state.access_token()
    }

    /// Generate a valid id_token for this AS, bound to `access_token`
    ///
    /// # Panics
    ///
    /// If the registered client uses the client credentials grant (no end-user, so no id_token).
    pub fn id_token(&self, access_token: &str, nonce: Option<&str>) -> String {
        self.state.id_token(access_token, nonce)
    }
}

impl std::fmt::Debug for AuthServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthServer")
            .field("base_url", &self.base_url().as_str())
            .finish_non_exhaustive()
    }
}

impl Drop for AuthServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
