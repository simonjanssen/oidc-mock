use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use chrono::{Duration, Utc};
use openidconnect::{
    AccessToken, AccessTokenHash, AdditionalClaims, Audience, AuthUrl, ClientId, ClientSecret,
    IdToken, IdTokenClaims, IssuerUrl, JsonWebKeyId, JsonWebKeySet, JsonWebKeySetUrl, Nonce,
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

/// Claims of access and id tokens, see [`AuthServer::access_token_claims`](crate::AuthServer::access_token_claims)
/// and [`AuthServer::id_token_claims`](crate::AuthServer::id_token_claims).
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

    pub fn subject(self, subject: Option<String>) -> Self {
        Self { subject, ..self }
    }

    pub fn build(self) -> AuthServerState {
        let endpoint = |path| {
            self.issuer_url
                .join(path)
                .expect("constant path joins onto a valid base url")
        };

        let pem = generate_pem();
        let signing_key = generate_signing_key(&pem);
        let jwks = generate_jwks(generate_signing_key(&pem));

        AuthServerState {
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
        }
    }
}

/// todo: exists there an openidconenct/oauth2 type we can re-use?
#[derive(Clone, Debug)]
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

    /// Valid access token claims for this AS x client combination
    pub fn access_token_claims(&self) -> TokenClaims {
        // Technically, the claims depend on which flow is running, not on how the client was registered.
        // For now, we only allow exactly one client registered with exactly one grant type.
        // So setting the client at AS build time also sets the flow for token requests.
        let subject = match self.client.grant {
            CoreGrantType::AuthorizationCode => {
                self.subject.clone().expect("subject should be set")
            }
            CoreGrantType::ClientCredentials => self.client.id.to_string(),
            _ => unreachable!(),
        };
        let extra = ExtraClaims {
            client_id: self.client.id.clone(),
            jti: generate_code(),
        };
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

    /// Valid id token claims: audience is the client, `at_hash` binds the access token
    pub fn id_token_claims(&self, access_token: &str, nonce: Option<&str>) -> TokenClaims {
        if self.client.grant == CoreGrantType::ClientCredentials {
            panic!("cannot produce id token: client has only client credentials grant")
        }
        let at_hash = AccessTokenHash::from_token(
            &AccessToken::new(access_token.to_string()),
            &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            &self.signing_key.as_verification_key(),
        )
        .expect("RS256 is a supported hash algorithm");
        self.access_token_claims()
            .set_audiences(vec![Audience::new(self.client.id.to_string())])
            .set_nonce(nonce.map(|n| Nonce::new(n.to_string())))
            .set_access_token_hash(Some(at_hash))
    }

    /// Sign claims with the AS private key
    pub fn sign_token(&self, claims: TokenClaims) -> Token {
        Token::new(
            claims,
            self.signing_key.as_ref(),
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            None,
            None,
        )
        .expect("signing with an in-memory key can't realistically fail")
    }

    /// Sign claims with the AS private key into a JWT
    pub fn sign(&self, claims: TokenClaims) -> String {
        self.sign_token(claims).to_string()
    }

    pub fn access_token(&self) -> String {
        self.sign(self.access_token_claims())
    }

    pub fn id_token(&self, access_token: &str, nonce: Option<&str>) -> String {
        self.sign(self.id_token_claims(access_token, nonce))
    }
}
