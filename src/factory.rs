use anyhow::{Error, anyhow};
use openidconnect::{Audience, ClientId, ClientSecret, core::CoreGrantType, url::Url};
use std::{collections::HashMap, net::SocketAddr};
use tokio::net::TcpListener;

use axum::{
    Router,
    routing::{get, post},
};

use crate::{
    error::AuthError,
    server::{authorize, jwks, oidc_discovery, token},
    state::{AuthClient, AuthServerState},
};

pub(crate) const PATH_OPENID_CONFIG: &str = "/.well-known/openid-configuration";
pub(crate) const PATH_JWKS: &str = "/jwks";
pub(crate) const PATH_TOKEN: &str = "/token";
pub(crate) const PATH_AUTHORIZE: &str = "/authorize";

pub struct AuthServerBuilder {
    audience: Option<String>,
    subject: Option<String>,
    clients: HashMap<ClientId, AuthClient>,
}

impl AuthServerBuilder {
    /// Build a new Authorization Server (AS).
    pub fn new() -> Self {
        Self {
            audience: None,
            subject: None,
            clients: HashMap::new(),
        }
    }

    /// Configure the AS to issue tokens for this audience.
    /// The value set is the value of the `aud` claim.
    pub fn audience(self, value: String) -> Self {
        Self {
            audience: Some(value),
            ..self
        }
    }

    /// Configure the AS to issue tokens for this subject.
    /// The value set is the value of the `sub` claim.
    pub fn subject(self, value: String) -> Self {
        Self {
            subject: Some(value),
            ..self
        }
    }

    /// Register a new client with the AS with allowed grant.
    fn register_client(self, id: String, secret: String, grant: CoreGrantType) -> Self {
        let client_id = ClientId::new(id);
        let client_secret = ClientSecret::new(secret);
        let client = AuthClient {
            client_secret,
            grant,
        };
        let mut clients = self.clients;
        clients.insert(client_id, client);
        Self { clients, ..self }
    }

    /// Register a new client with the AS that performs authorization on behalf of a user
    pub fn register_authorization_code(self, id: String, secret: String) -> Self {
        self.register_client(id, secret, CoreGrantType::AuthorizationCode)
    }

    /// Register a new client the AS that authenticates itself and acts on its own behalf (machine-to-machine)
    pub fn register_client_credentials(self, id: String, secret: String) -> Self {
        self.register_client(id, secret, CoreGrantType::ClientCredentials)
    }

    pub fn sabotage_at_hash(self) -> Self {
        todo!(
            "let the mock return a different access_token than the one it put into the id-tokens at_hash"
        )
    }

    pub fn sabotage_id_token(self) -> Self {
        todo!("let the mock return invalid id tokens: wrong iss, aud, bad signature, missing")
    }

    pub async fn build(self) -> Result<AuthServer, Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let issuer_url = Url::parse(&format!("http://{addr}"))?;
        let audience = Audience::new(self.audience.ok_or(anyhow!("audience must be set"))?);
        let subject = self.subject.ok_or(anyhow!("sub must be set"))?;
        let state =
            AuthServerState::builder(issuer_url, audience, subject, self.clients).build()?;
        let router = Router::new()
            .route(PATH_OPENID_CONFIG, get(oidc_discovery))
            .route(PATH_JWKS, get(jwks))
            .route(PATH_AUTHORIZE, get(authorize))
            .route(PATH_TOKEN, post(token))
            .with_state(state.clone());

        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Ok(AuthServer { state })
    }
}

impl Default for AuthServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct AuthServer {
    state: AuthServerState,
}

impl AuthServer {
    pub fn builder() -> AuthServerBuilder {
        AuthServerBuilder::new()
    }

    /// AS base url (pass it to your app)
    pub fn base_url(&self) -> &Url {
        self.state.issuer_url.url()
    }

    /// Generate a valid access_token for this AS
    pub fn access_token(&self, client_id: String) -> Result<String, AuthError> {
        self.state.access_token(&ClientId::new(client_id))
    }
}
