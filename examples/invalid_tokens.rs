use std::time::Duration;

use anyhow::Error;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use jiff::Timestamp;
use oidc_mock::{
    AuthServer,
    openidconnect::{Audience, IssuerUrl},
};
use tower::ServiceExt;

mod common;

use common::app::simple_axum_app;

use crate::common::config::{TEST_AUDIENCE, TEST_CLIENT_ID, TEST_CLIENT_SECRET};

/// Tamper with the claims, sign them, and assert that your app rejects the token
#[tokio::main]
async fn main() -> Result<(), Error> {
    let auth_server = AuthServer::builder()
        .audience(TEST_AUDIENCE)
        .register_client_credentials(TEST_CLIENT_ID, TEST_CLIENT_SECRET)
        .build()
        .await?;
    // another AS with its own signing key, unknown to the app
    let other_server = AuthServer::builder()
        .audience(TEST_AUDIENCE)
        .register_client_credentials(TEST_CLIENT_ID, TEST_CLIENT_SECRET)
        .build()
        .await?;

    let app = simple_axum_app(auth_server.base_url().clone()).await;

    let expired = auth_server.sign(
        auth_server
            .access_token_claims()
            .set_expiration(Timestamp::now() - Duration::from_secs(600)),
    );
    let wrong_audience = auth_server.sign(
        auth_server
            .access_token_claims()
            .set_audiences(vec![Audience::new("other-api".into())]),
    );
    let wrong_issuer = auth_server.sign(
        auth_server
            .access_token_claims()
            .set_issuer(IssuerUrl::new("http://evil.example".into())?),
    );
    // same claims as `auth_server` would issue, but signed by `other_server`
    let wrong_key = other_server.sign(auth_server.access_token_claims());

    for token in [expired, wrong_audience, wrong_issuer, wrong_key] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/user/me")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    Ok(())
}
