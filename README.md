# oidc-mock

> Mock an upstream authorization server to `cargo test` your application's OIDC / OAuth 2.0 flows.

In the [OAuth 2.0 authorization framework](https://www.rfc-editor.org/rfc/rfc6749), this crate (added as a dev-dependency) acts as the **authorization server** (AS, also known as identity provider, IdP, or OpenID Provider, OP). The code under test acts as the **client** (OIDC: relying party) and/or **resource server** (a "backend" or "API").

This is _not_ a full-fledged authorization server to run standalone; it is meant to be embedded in your tests.

## Usage

```rust
use oidc_mock::AuthServer;
use url::Url;

// In your tests, use #[tokio::test] instead
#[tokio::main]
async fn protected_route_accepts_valid_token() -> anyhow::Result<()> {
    // 1. Start the mock AS (binds to a random local port)
    let auth_server = AuthServer::builder()
        .register_authorization_code(
            "client-id".to_string(), 
            "client-secret".to_string(),  
            Url::parse("http://localhost:8000/callback")?,
        )
        .audience("api-abc".to_string())
        .subject("user123".to_string())
        .build()
        .await?;

    // 2. Point your app at it as its issuer (it fetches discovery + JWKS from here)
    // let app = my_app::build(auth_server.base_url().clone()).await?;

    // 3. Mint a valid token
    let token = auth_server.access_token()?;

    // 4. Send a request with `Authorization: Bearer {token}` ...

    Ok(())
}
```

Check the [examples](./examples/) for more builder patterns & end-to-end test flows.


## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
