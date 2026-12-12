# oidc-mock

This crate mocks an upstream authorization server so you can `cargo test` your application's OIDC / OAuth 2.0 flows and token validation.

In the [OAuth 2.0 authorization framework](https://www.rfc-editor.org/rfc/rfc6749), this crate (added as a dev-dependency) acts as the **authorization server** (AS, also known as identity provider, IdP).

The code under test acts as the **client** (OIDC: relying party) and/or **resource server** (a "backend" or "API").

This is _not_ a full-fledged authorization server to run standalone; it is meant to be embedded in your tests.

## Usage

```rust
use oidc_mock::AuthServer;
use url::Url;

// In your tests, use #[tokio::test] instead
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. Start the mock AS (binds to a random local port)
    let auth_server = AuthServer::builder()
        .register_authorization_code(
            "client-id",
            "client-secret",
            Url::parse("http://localhost:8000/callback")?,
        )
        .audience("api-abc")
        .subject("user123")
        .build()
        .await?;

    // 2. Point your app at it as its issuer (it fetches discovery + JWKS from here)
    // let app = my_app::build(auth_server.base_url().clone()).await?;

    // 3. Mint a valid token
    let token = auth_server.access_token();

    // 4. Send a request with `Authorization: Bearer {token}` ...

    Ok(())
}
```

Check the [examples](https://github.com/simonjanssen/oidc-mock/tree/main/examples) for more builder patterns & end-to-end test flows.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/simonjanssen/oidc-mock/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/simonjanssen/oidc-mock/blob/main/LICENSE-MIT) at your option.
