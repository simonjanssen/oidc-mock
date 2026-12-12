use axum::{
    Json,
    http::{StatusCode, header::WWW_AUTHENTICATE},
    response::{IntoResponse, Response},
};
use openidconnect::core::{CoreAuthErrorResponseType, CoreErrorResponseType};
use serde::Serialize;

/// Any error raised by the AS in its capacity as HTTP server when clients call it
#[derive(Debug)]
pub enum AuthServerError {
    Internal,
    InvalidGrant,
    InvalidClient,
    UnsupportedGrantType,
    UnauthorizedClient,
    InvalidRequest,
    InvalidScope,
    UnsupportedResponseType,
}

#[derive(Serialize)]
struct AuthServerErrorResponse {
    error: String,
}

impl IntoResponse for AuthServerError {
    fn into_response(self) -> Response {
        match self {
            AuthServerError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuthServerErrorResponse {
                    error: "internal server error".to_string(),
                }),
            ),
            AuthServerError::InvalidGrant => (
                StatusCode::BAD_REQUEST,
                Json(AuthServerErrorResponse {
                    error: CoreErrorResponseType::InvalidGrant.to_string(),
                }),
            ),
            // RFC 6749 §5.2: 401 must challenge the client's auth scheme (Basic is the only one we support)
            AuthServerError::InvalidClient => {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(WWW_AUTHENTICATE, r#"Basic realm="oidc-mock""#)],
                    Json(AuthServerErrorResponse {
                        error: CoreErrorResponseType::InvalidClient.to_string(),
                    }),
                )
                    .into_response();
            }
            AuthServerError::UnsupportedGrantType => (
                StatusCode::BAD_REQUEST,
                Json(AuthServerErrorResponse {
                    error: CoreErrorResponseType::UnsupportedGrantType.to_string(),
                }),
            ),
            AuthServerError::UnauthorizedClient => (
                StatusCode::BAD_REQUEST,
                Json(AuthServerErrorResponse {
                    error: CoreErrorResponseType::UnauthorizedClient.to_string(),
                }),
            ),
            AuthServerError::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                Json(AuthServerErrorResponse {
                    error: CoreErrorResponseType::InvalidRequest.to_string(),
                }),
            ),
            AuthServerError::InvalidScope => (
                StatusCode::BAD_REQUEST,
                Json(AuthServerErrorResponse {
                    error: CoreErrorResponseType::InvalidScope.to_string(),
                }),
            ),
            AuthServerError::UnsupportedResponseType => (
                StatusCode::BAD_REQUEST,
                Json(AuthServerErrorResponse {
                    error: CoreAuthErrorResponseType::UnsupportedResponseType
                        .as_ref()
                        .to_string(),
                }),
            ),
        }
        .into_response()
    }
}

/// Any error raised while building the AS
#[derive(Debug)]
#[non_exhaustive]
pub enum AuthConfigError {
    Missing(String),
    Parse(openidconnect::url::ParseError),
    Io(std::io::Error),
}

impl std::fmt::Display for AuthConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(msg) => write!(f, "{msg}"),
            Self::Parse(msg) => write!(f, "{msg}"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl From<openidconnect::url::ParseError> for AuthConfigError {
    fn from(value: openidconnect::url::ParseError) -> Self {
        Self::Parse(value)
    }
}

impl From<std::io::Error> for AuthConfigError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl std::error::Error for AuthConfigError {}
