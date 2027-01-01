//! Tokens minted directly via `AuthServer` (no HTTP flow)

mod common;

use std::time::Duration;

use common::auth_code_server;
use jiff::Timestamp;
use oauth2_reqwest::ReqwestClient;
use openidconnect::{
    AccessToken, AccessTokenHash, ClientId, IssuerUrl, Nonce,
    core::{CoreIdToken, CoreProviderMetadata},
};
use serde_json::Value;

/// A relying party accepts the id_token: signature, iss, aud = client id, nonce, at_hash
#[tokio::test(flavor = "multi_thread")]
async fn id_token_verifies_like_a_relying_party() {
    let server = auth_code_server().await;
    let access_token = server.access_token();
    let id_token: CoreIdToken = server
        .id_token(&access_token, Some("n-0S6"))
        .parse()
        .unwrap();

    let http = ReqwestClient::from(reqwest::Client::new());
    let issuer = IssuerUrl::from_url(server.base_url().clone());
    let metadata = CoreProviderMetadata::discover_async(issuer.clone(), &http)
        .await
        .unwrap();
    let verifier = openidconnect::core::CoreIdTokenVerifier::new_public_client(
        ClientId::new("id".into()),
        issuer,
        metadata.jwks().clone(),
    );

    let claims = id_token
        .claims(&verifier, &Nonce::new("n-0S6".into()))
        .unwrap();
    let expected_hash = AccessTokenHash::from_token(
        &AccessToken::new(access_token),
        id_token.signing_alg().unwrap(),
        id_token.signing_key(&verifier).unwrap(),
    )
    .unwrap();
    assert_eq!(claims.access_token_hash(), Some(&expected_hash));
}

/// Custom claims are signed as given, e.g. to test expired tokens
#[tokio::test(flavor = "multi_thread")]
async fn sign_custom_claims() {
    let server = auth_code_server().await;
    let exp = Timestamp::now() - Duration::from_mins(5);
    let jwt = server.sign(server.access_token_claims().set_expiration(exp));

    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(&jwt).unwrap();
    assert_eq!(claims["exp"], exp.as_second(), "{claims}");
    assert_eq!(claims["aud"], serde_json::json!(["api"]), "{claims}");
}
