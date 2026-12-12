use oidc_mock::AuthServer;

/// AS with a single client_credentials client `id:secret`
#[allow(dead_code)] // not every test binary uses every helper
pub async fn server() -> AuthServer {
    AuthServer::builder()
        .audience("api")
        .subject("user")
        .register_client_credentials("id", "secret")
        .build()
        .await
        .unwrap()
}

/// AS with a single authorization_code client `id:secret` for subject `user`
#[allow(dead_code)] // not every test binary uses every helper
pub async fn auth_code_server() -> AuthServer {
    AuthServer::builder()
        .audience("api")
        .subject("user")
        .register_authorization_code("id", "secret", "http://localhost/callback".parse().unwrap())
        .build()
        .await
        .unwrap()
}
