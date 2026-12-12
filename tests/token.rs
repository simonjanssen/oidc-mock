use oidc_mock::AuthServer;
use openidconnect::core::CoreTokenResponse;
use reqwest::Response;
use serde_json::Value;

/// AS with a single client_credentials client `id:secret`
async fn server() -> AuthServer {
    AuthServer::builder()
        .audience("api".into())
        .subject("user".into())
        .register_client_credentials("id".into(), "secret".into())
        .build()
        .await
        .unwrap()
}

/// POST a client_credentials token request
async fn token_request(server: &AuthServer, credentials: Option<(&str, &str)>) -> Response {
    let mut request = reqwest::Client::new()
        .post(server.base_url().join("/token").unwrap())
        .form(&[("grant_type", "client_credentials")]);
    if let Some((id, secret)) = credentials {
        request = request.basic_auth(id, Some(secret));
    }
    request.send().await.unwrap()
}

/// RFC 6749 §5.1: token responses must not be cached
fn assert_no_store(response: &Response) {
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["pragma"], "no-cache");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_credentials_success() {
    let response = token_request(&server().await, Some(("id", "secret"))).await;

    assert_eq!(response.status(), 200);
    assert_no_store(&response);
    assert!(response.headers().get("www-authenticate").is_none());

    let body: Value = response.json().await.unwrap();
    assert!(body.get("access_token").is_some());
    assert!(
        body.get("id_token").is_none(),
        "unexpected id_token: {body}"
    );
    // RFC 9068 §2.2: access token carries client_id and jti
    let jwt = body["access_token"].as_str().unwrap();
    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(jwt).unwrap();
    assert_eq!(claims["client_id"], "id", "{claims}");
    assert_eq!(claims["jti"].as_str().map(str::len), Some(64), "{claims}");
    // openidconnect clients must still be able to parse it
    serde_json::from_value::<CoreTokenResponse>(body).unwrap();
}

/// RFC 6749 §5.2: 401 invalid_client must carry a WWW-Authenticate challenge
#[tokio::test(flavor = "multi_thread")]
async fn invalid_client_challenges_basic() {
    let server = server().await;
    for credentials in [None, Some(("unknown", "secret")), Some(("id", "wrong"))] {
        let response = token_request(&server, credentials).await;

        assert_eq!(response.status(), 401, "{credentials:?}");
        assert_no_store(&response);
        assert_eq!(
            response.headers()["www-authenticate"],
            r#"Basic realm="oidc-mock""#
        );
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "invalid_client");
    }
}
