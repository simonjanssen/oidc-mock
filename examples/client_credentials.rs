use anyhow::Error;
use oidc_mock::AuthServer;

/// Construct an authorization server with a client registered
/// that supports the client credentials grant.
#[tokio::main]
async fn main() -> Result<(), Error> {
    let client_id = "client-id".to_string();
    let client_secret = "client-secret".to_string();
    let audience = "api-abc".to_string();

    let auth_server = AuthServer::builder()
        .register_client_credentials(client_id, client_secret)
        .audience(audience)
        .build()
        .await?;

    // client / machine token
    let _access_token = auth_server.access_token()?;

    Ok(())
}
