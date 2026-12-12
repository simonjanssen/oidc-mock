use oidc_mock::AuthServer;

/// AS with a single client_credentials client `id:secret`
pub async fn server() -> AuthServer {
    AuthServer::builder()
        .audience("api")
        .subject("user")
        .register_client_credentials("id", "secret")
        .build()
        .await
        .unwrap()
}
