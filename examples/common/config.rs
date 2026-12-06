// Shared config between your axum app and the AS mock

pub const TEST_USER: &str = "test-user";
pub const TEST_AUDIENCE: &str = "axum-app";
pub const TEST_CLIENT_ID: &str = "client-id";
pub const TEST_CLIENT_SECRET: &str = "client-secret";
pub const TEST_REDIRECT_URL: &str = "http://127.0.0.1:8000/api/oidc/callback";
