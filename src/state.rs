use anyhow::{Error, anyhow};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use chrono::{Duration, Utc};
use openidconnect::{
    AccessToken, Audience, AuthUrl, ClientId, ClientSecret, EmptyAdditionalClaims, IssuerUrl,
    JsonWebKeyId, JsonWebKeySet, JsonWebKeySetUrl, Nonce, PrivateSigningKey, RedirectUrl,
    StandardClaims, SubjectIdentifier, TokenUrl,
    core::{
        CoreGrantType, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKey, CoreJsonWebKeySet,
        CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey,
    },
    url::Url,
};
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey};

use crate::{
    error::AuthError,
    factory::{PATH_AUTHORIZE, PATH_JWKS, PATH_TOKEN},
};

// --- Helpers ---

/// Generate a new random private key in PEM-format
fn generate_pem() -> String {
    let private_key =
        RsaPrivateKey::new(&mut rand::thread_rng(), 2048).expect("Failed to generate RSA key");
    private_key
        .to_pkcs1_pem(Default::default())
        .expect("Failed to encode private key")
        .to_string()
}

/// Convert to RSA signing key (the AS's secret to mint tokens)
fn generate_signing_key(pem: &str) -> CoreRsaPrivateSigningKey {
    let kid = JsonWebKeyId::new("key1".to_string());
    CoreRsaPrivateSigningKey::from_pem(pem, Some(kid)).expect("Invalid PEM")
}

/// Generate public JWKs for private signing key (hosted via jwks_uri)
fn generate_jwks(signing_key: CoreRsaPrivateSigningKey) -> JsonWebKeySet<CoreJsonWebKey> {
    CoreJsonWebKeySet::new(vec![signing_key.as_verification_key()])
}

pub(crate) struct AuthServerStateBuilder {
    issuer_url: Url,
    audience: Audience,
    subject: String,
    clients: HashMap<ClientId, AuthClient>,
}

impl AuthServerStateBuilder {
    pub fn new(
        issuer_url: Url,
        audience: Audience,
        subject: String,
        clients: HashMap<ClientId, AuthClient>,
    ) -> Self {
        Self {
            issuer_url,
            audience,
            subject,
            clients,
        }
    }

    pub fn build(self) -> Result<AuthServerState, Error> {
        let pem = generate_pem();
        let signing_key = generate_signing_key(&pem);
        let jwks = generate_jwks(generate_signing_key(&pem));
        if self.clients.is_empty() {
            return Err(anyhow!("at least one client must be registered!"));
        }
        Ok(AuthServerState {
            signing_key: Arc::new(signing_key),
            jwks,
            audiences: vec![self.audience],
            auth_url: AuthUrl::from_url(self.issuer_url.join(PATH_AUTHORIZE)?),
            jwks_url: JsonWebKeySetUrl::from_url(self.issuer_url.join(PATH_JWKS)?),
            token_url: TokenUrl::from_url(self.issuer_url.join(PATH_TOKEN)?),
            issuer_url: IssuerUrl::from_url(self.issuer_url),
            sub: self.subject,
            clients: self.clients,
            grants: Arc::default(),
        })
    }
}

/// todo: exists there an openidconenct/oauth2 type we can re-use?
#[derive(Clone)]
pub(crate) struct AuthClient {
    pub client_secret: ClientSecret,
    pub grant: CoreGrantType,
}

pub(crate) struct AuthGrant {
    pub challenge: String,
    pub nonce: Nonce,
    pub client_id: ClientId,
    pub redirect_uri: RedirectUrl,
}

#[derive(Clone)]
pub(crate) struct AuthServerState {
    pub signing_key: Arc<CoreRsaPrivateSigningKey>,
    pub jwks: JsonWebKeySet<CoreJsonWebKey>,
    pub issuer_url: IssuerUrl,
    pub audiences: Vec<Audience>,
    pub auth_url: AuthUrl,
    pub jwks_url: JsonWebKeySetUrl,
    pub token_url: TokenUrl,
    pub sub: String,
    pub clients: HashMap<ClientId, AuthClient>,

    pub grants: Arc<RwLock<HashMap<String, AuthGrant>>>,
}

impl AuthServerState {
    pub fn builder(
        issuer_url: Url,
        audience: Audience,
        subject: String,
        clients: HashMap<ClientId, AuthClient>,
    ) -> AuthServerStateBuilder {
        AuthServerStateBuilder::new(issuer_url, audience, subject, clients)
    }

    /// Generate valid token claims for this AS x client combination
    pub fn token_claims(&self, client_id: &ClientId) -> Result<CoreIdTokenClaims, AuthError> {
        let Some(client) = self.clients.get(client_id) else {
            return Err(AuthError::Any("unknown client id".to_string()));
        };

        // TODO: The claims depend on which flow is running, not on how the client was registered.
        // So the grant should rather be an input param to token_claims().
        // For now, we only allow clients with exactly one grant type. So selecting the client also selects the flow.
        let claims = match client.grant {
            CoreGrantType::AuthorizationCode => CoreIdTokenClaims::new(
                self.issuer_url.clone(),
                self.audiences.clone(),
                Utc::now() + Duration::minutes(5),
                Utc::now(),
                StandardClaims::new(SubjectIdentifier::new(self.sub.clone())),
                EmptyAdditionalClaims {},
            ),
            CoreGrantType::ClientCredentials => CoreIdTokenClaims::new(
                self.issuer_url.clone(),
                self.audiences.clone(),
                Utc::now() + Duration::minutes(5),
                Utc::now(),
                StandardClaims::new(SubjectIdentifier::new(client_id.to_string())),
                EmptyAdditionalClaims {},
            ),
            _ => return Err(AuthError::Any("invalid grant".to_string())),
        };

        Ok(claims)
    }

    /// Sign token claims with the AS private key
    pub fn sign_token(
        &self,
        claims: CoreIdTokenClaims,
        access_token: Option<&AccessToken>,
    ) -> Result<CoreIdToken, AuthError> {
        let id_token = CoreIdToken::new(
            claims,
            self.signing_key.as_ref(),
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            access_token,
            None,
        )
        .map_err(|err| AuthError::Any(err.to_string()))?;
        Ok(id_token)
    }

    /// Encode as JWT String
    pub fn encode_token(
        &self,
        claims: CoreIdTokenClaims,
        access_token: Option<&AccessToken>,
    ) -> Result<String, AuthError> {
        Ok(self.sign_token(claims, access_token)?.to_string())
    }

    /// Generate a valid access_token for this AS
    pub fn access_token(&self, client: &ClientId) -> Result<String, AuthError> {
        self.encode_token(self.token_claims(client)?, None)
    }
}
