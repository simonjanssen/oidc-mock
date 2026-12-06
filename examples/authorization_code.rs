use anyhow::Error;
use oidc_mock::AuthServer;
use url::Url;

/// Construct an authorization server with a client registered
/// that supports the authorization code grant.
#[tokio::main]
async fn main() -> Result<(), Error> {
    let client_id = "client-id".to_string();
    let client_secret = "client-secret".to_string();
    let redirect = Url::parse("http://127.0.0.1:8000/api/oidc/callback")?;
    let audience = "api-abc".to_string();
    let subject = "user123".to_string();

    let auth_server = AuthServer::builder()
        .register_authorization_code(client_id, client_secret, redirect)
        .audience(audience)
        .subject(subject)
        .build()
        .await?;

    // delegated user123 access token
    let _access_token = auth_server.access_token()?;

    Ok(())
}
