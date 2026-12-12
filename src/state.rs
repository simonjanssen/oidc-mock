use core::panic;
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use chrono::{Duration, Utc};
use openidconnect::{
    AccessToken, AdditionalClaims, Audience, AuthUrl, ClientId, ClientSecret, IdToken,
    IdTokenClaims, IssuerUrl, JsonWebKeyId, JsonWebKeySet, JsonWebKeySetUrl, Nonce,
    PrivateSigningKey, RedirectUrl, StandardClaims, SubjectIdentifier, TokenUrl,
    core::{
        CoreGenderClaim, CoreGrantType, CoreJsonWebKey, CoreJsonWebKeySet,
        CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey,
    },
    url::Url,
};
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey};
use serde::{Deserialize, Serialize};

use crate::{
    AuthConfigError,
    factory::{PATH_AUTHORIZE, PATH_JWKS, PATH_TOKEN},
    utils::generate_code,
};

/// Non-standard OIDC claims added to every token
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtraClaims {
    /// RFC 9068 §2.2: required in JWT access tokens
    pub client_id: ClientId,
    /// RFC 7519 §4.1.7: unique token id, required by RFC 9068 §2.2
    pub jti: String,
}
impl AdditionalClaims for ExtraClaims {}

pub type TokenClaims = IdTokenClaims<ExtraClaims, CoreGenderClaim>;
pub(crate) type Token = IdToken<
    ExtraClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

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
    client: AuthClient,
    subject: Option<String>,
}

impl AuthServerStateBuilder {
    pub fn new(issuer_url: Url, audience: Audience, client: AuthClient) -> Self {
        Self {
            issuer_url,
            audience,
            client,
            subject: None,
        }
    }

    pub fn subject(self, value: String) -> Self {
        Self {
            subject: Some(value),
            ..self
        }
    }

    pub fn build(self) -> Result<AuthServerState, AuthConfigError> {
        let pem = generate_pem();
        let signing_key = generate_signing_key(&pem);
        let jwks = generate_jwks(generate_signing_key(&pem));

        if self.client.grant == CoreGrantType::AuthorizationCode && self.subject.is_none() {
            return Err(AuthConfigError::Missing(
                "subject must be set for authorization code grant".to_string(),
            ));
        }

        let endpoint = |path| {
            self.issuer_url
                .join(path)
                .expect("constant path joins onto a valid base url")
        };

        Ok(AuthServerState {
            signing_key: Arc::new(signing_key),
            jwks,
            audiences: vec![self.audience],
            auth_url: AuthUrl::from_url(endpoint(PATH_AUTHORIZE)),
            jwks_url: JsonWebKeySetUrl::from_url(endpoint(PATH_JWKS)),
            token_url: TokenUrl::from_url(endpoint(PATH_TOKEN)),
            issuer_url: IssuerUrl::from_url(self.issuer_url),
            subject: self.subject,
            client: self.client,
            grants: Arc::default(),
        })
    }
}

/// todo: exists there an openidconenct/oauth2 type we can re-use?
#[derive(Clone)]
pub(crate) struct AuthClient {
    pub id: ClientId,
    pub secret: ClientSecret,
    pub grant: CoreGrantType,
    pub redirect_uri: Option<RedirectUrl>,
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
    pub subject: Option<String>,
    pub client: AuthClient,

    pub grants: Arc<RwLock<HashMap<String, AuthGrant>>>,
}

impl AuthServerState {
    pub fn builder(
        issuer_url: Url,
        audience: Audience,
        client: AuthClient,
    ) -> AuthServerStateBuilder {
        AuthServerStateBuilder::new(issuer_url, audience, client)
    }

    /// Generate valid token claims for this AS x client combination
    pub fn token_claims(&self) -> TokenClaims {
        // Technically, the claims depend on which flow is running, not on how the client was registered.
        // For now, we only allow exactly one client registered with exactly one grant type.
        // So setting the client at AS build time also sets the flow for token requests.
        let extra = ExtraClaims {
            client_id: self.client.id.clone(),
            jti: generate_code(),
        };
        match self.client.grant {
            CoreGrantType::AuthorizationCode => {
                let subject = self.subject.clone().expect("subject should be set");
                TokenClaims::new(
                    self.issuer_url.clone(),
                    self.audiences.clone(),
                    Utc::now() + Duration::minutes(5),
                    Utc::now(),
                    StandardClaims::new(SubjectIdentifier::new(subject)),
                    extra,
                )
                .set_authorized_party(Some(self.client.id.clone()))
            }
            CoreGrantType::ClientCredentials => TokenClaims::new(
                self.issuer_url.clone(),
                self.audiences.clone(),
                Utc::now() + Duration::minutes(5),
                Utc::now(),
                StandardClaims::new(SubjectIdentifier::new(self.client.id.to_string())),
                extra,
            )
            .set_authorized_party(Some(self.client.id.clone())),
            _ => unreachable!(),
        }
    }

    /// Sign token claims with the AS private key
    pub fn sign_token(&self, claims: TokenClaims, access_token: Option<&AccessToken>) -> Token {
        Token::new(
            claims,
            self.signing_key.as_ref(),
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            access_token,
            None,
        )
        .expect("signing with an in-memory key can't realistically fail")
    }

    /// Encode as JWT String
    pub fn encode_token(&self, claims: TokenClaims, access_token: Option<&AccessToken>) -> String {
        self.sign_token(claims, access_token).to_string()
    }

    /// Generate a valid access_token for this AS
    pub fn access_token(&self) -> String {
        self.encode_token(self.token_claims(), None)
    }

    /// Generate a valid id_token for this AS. Panics if used on client with missing grant.
    pub fn id_token(
        &self,
        access_token: &AccessToken,
        client_id: Option<ClientId>,
        nonce: Option<Nonce>,
    ) -> String {
        if self.client.grant == CoreGrantType::ClientCredentials {
            panic!("cannot produce id token: client has only client credentials grant")
        }
        let claims = self.token_claims().set_nonce(nonce);
        let claims = if let Some(client_id) = client_id {
            claims.set_audiences(vec![Audience::new(client_id.into())])
        } else {
            claims
        };
        self.encode_token(claims, Some(access_token))
    }
}
