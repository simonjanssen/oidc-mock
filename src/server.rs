use axum::{
    Form, Json,
    extract::State,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::{
    TypedHeader,
    headers::{Authorization, authorization::Basic},
};
use openidconnect::{
    AccessToken, Audience, ClientId, ClientSecret, EmptyAdditionalProviderMetadata,
    EmptyExtraTokenFields, IdTokenFields, JsonWebKeySet, Nonce, PkceCodeChallenge,
    PkceCodeChallengeMethod, PkceCodeVerifier, RedirectUrl, ResponseTypes, Scope,
    StandardTokenResponse,
    core::{
        CoreGrantType, CoreJsonWebKey, CoreJwsSigningAlgorithm, CoreProviderMetadata,
        CoreResponseType, CoreSubjectIdentifierType, CoreTokenType,
    },
    url::Url,
};
use rand::Rng;
use serde::Deserialize;
use tracing::warn;

use crate::{
    error::AuthServerError,
    state::{AuthGrant, AuthServerState},
};

/// Generate a random 32-byte hex string
pub(crate) fn generate_code() -> String {
    let bytes: [u8; 32] = rand::thread_rng().r#gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a single form-urlencoded component (`+` → space, `%XX` → byte)
fn form_decode(s: &str) -> String {
    openidconnect::url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, _)| k)
        .collect()
}

/// OIDC discovery endpoint
pub(crate) async fn oidc_discovery(
    State(state): State<AuthServerState>,
) -> Result<Json<CoreProviderMetadata>, AuthServerError> {
    let metadata = CoreProviderMetadata::new(
        state.issuer_url,
        state.auth_url,
        state.jwks_url,
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        vec![CoreSubjectIdentifierType::Pairwise],
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
        EmptyAdditionalProviderMetadata {},
    )
    .set_token_endpoint(Some(state.token_url))
    .set_grant_types_supported(Some(vec![state.client.grant.clone()]))
    .set_scopes_supported(Some(vec![
        Scope::new("openid".to_string()),
        Scope::new("email".to_string()),
        Scope::new("profile".to_string()),
    ]));

    Ok(Json(metadata))
}

/// JWKs endpoint returning the AS's public keys
pub(crate) async fn jwks(
    State(state): State<AuthServerState>,
) -> Result<Json<JsonWebKeySet<CoreJsonWebKey>>, AuthServerError> {
    Ok(Json(state.jwks))
}

/// Token endpoint requests
#[derive(Deserialize)]
pub(crate) struct AuthorizationRequest {
    response_type: String,
    client_id: ClientId,
    state: String,
    code_challenge: String,
    code_challenge_method: PkceCodeChallengeMethod,
    redirect_uri: RedirectUrl,
    scope: Scope,
    audience: Audience,
    nonce: Nonce,
}

/// Authorization endpoint
/// SECURITY: calling this and being logged in without providing credentials is of course totally insecure.
pub(crate) async fn authorize(
    State(state): State<AuthServerState>,
    Form(request): Form<AuthorizationRequest>,
) -> Result<Redirect, AuthServerError> {
    if state.client.id != request.client_id {
        // client isn't registered with the AS at all
        return Err(AuthServerError::InvalidRequest);
    }

    if state.client.grant != CoreGrantType::AuthorizationCode {
        // client is registered but doesn't have the authorization_code grant it is requesting
        return Err(AuthServerError::UnauthorizedClient);
    }

    if request.response_type != "code" {
        return Err(AuthServerError::UnsupportedResponseType);
    }

    if *request.code_challenge_method != "S256" {
        return Err(AuthServerError::InvalidRequest);
    }

    if state.client.redirect_uri.as_ref() != Some(&request.redirect_uri) {
        return Err(AuthServerError::InvalidRequest);
    }

    if !state.audiences.contains(&request.audience) {
        return Err(AuthServerError::InvalidRequest);
    }

    if !request.scope.split_whitespace().any(|s| s == "openid") {
        return Err(AuthServerError::InvalidScope);
    }

    let code = generate_code();
    let Ok(mut redirect_uri) = Url::parse(&request.redirect_uri) else {
        return Err(AuthServerError::InvalidRequest);
    };
    redirect_uri
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &request.state);

    let grant = AuthGrant {
        challenge: request.code_challenge,
        nonce: request.nonce,
        client_id: request.client_id,
        redirect_uri: request.redirect_uri,
    };

    {
        let Ok(mut guard) = state.grants.write() else {
            return Err(AuthServerError::Internal);
        };
        guard.insert(code, grant);
    }

    Ok(Redirect::to(redirect_uri.as_str()))
}

/// Token endpoint requests
#[derive(Deserialize)]
pub(crate) struct TokenRequest {
    grant_type: CoreGrantType,
    code: Option<String>,
    code_verifier: Option<PkceCodeVerifier>,
    redirect_uri: Option<RedirectUrl>,
}

/// Token endpoint
pub(crate) async fn token(
    State(state): State<AuthServerState>,
    auth: Option<TypedHeader<Authorization<Basic>>>,
    Form(request): Form<TokenRequest>,
) -> Result<Response, AuthServerError> {
    // oauth2's default is basic auth
    let Some(TypedHeader(Authorization(basic))) = auth else {
        return Err(AuthServerError::InvalidClient);
    };
    // RFC 6749 §2.3.1: id and secret are form-urlencoded before base64
    let client_id = ClientId::new(form_decode(basic.username()));
    let client_secret = ClientSecret::new(form_decode(basic.password()));

    if state.client.id != client_id {
        // client isn't registered with the AS at all
        return Err(AuthServerError::InvalidClient);
    }

    if state.client.secret.secret() != client_secret.secret() {
        // client is registered but the secret is wrong
        return Err(AuthServerError::InvalidClient);
    }

    if ![
        CoreGrantType::AuthorizationCode,
        CoreGrantType::ClientCredentials,
    ]
    .contains(&request.grant_type)
    {
        // grant type requested not supported by the AS
        return Err(AuthServerError::UnsupportedGrantType);
    }

    if state.client.grant != request.grant_type {
        // client requested a grant it isn't registered for
        return Err(AuthServerError::UnauthorizedClient);
    }

    let TokenRequest {
        grant_type,
        code,
        code_verifier,
        redirect_uri,
    } = request;

    match grant_type {
        // Client Credentials Grant (Machine-to-Machine)
        // https://datatracker.ietf.org/doc/html/rfc6749#section-4.4
        CoreGrantType::ClientCredentials => {
            let access_token = match state.access_token() {
                Ok(token) => AccessToken::new(token),
                Err(err) => {
                    warn!("failed to generate access token: {}", err);
                    return Err(AuthServerError::Internal);
                }
            };
            // plain OAuth2 response: no id_token field at all (CoreTokenResponse would emit `"id_token": null`)
            Ok(Json(StandardTokenResponse::<_, CoreTokenType>::new(
                access_token,
                CoreTokenType::Bearer,
                EmptyExtraTokenFields {},
            ))
            .into_response())
        }

        // Authorization Code Grant
        // https://datatracker.ietf.org/doc/html/rfc6749#section-4.1
        CoreGrantType::AuthorizationCode => {
            let (Some(code), Some(code_verifier), Some(redirect_uri)) =
                (code, code_verifier, redirect_uri)
            else {
                return Err(AuthServerError::InvalidRequest);
            };

            if let Some(client_redirect_uri) = &state.client.redirect_uri {
                if *client_redirect_uri != redirect_uri {
                    return Err(AuthServerError::InvalidGrant);
                }
            } else {
                warn!("a client was registered that doesn't have a redirect_uri");
                return Err(AuthServerError::Internal);
            }

            let grant = {
                let Ok(mut guard) = state.grants.write() else {
                    return Err(AuthServerError::Internal);
                };
                guard.remove(&code)
            };

            let Some(grant) = grant else {
                return Err(AuthServerError::InvalidGrant);
            };

            // we check against the grant not the state (was this code issued to this client?)
            if grant.client_id != client_id {
                return Err(AuthServerError::InvalidGrant);
            }

            if grant.redirect_uri != redirect_uri {
                return Err(AuthServerError::InvalidGrant);
            }

            // PkceCodeChallenge::from_code_verifier_sha256() panics if not 43..128 characters long
            if !(43..=128).contains(&code_verifier.secret().len()) {
                return Err(AuthServerError::InvalidGrant);
            }
            let request_challenge = PkceCodeChallenge::from_code_verifier_sha256(&code_verifier);
            if grant.challenge != request_challenge.as_str() {
                return Err(AuthServerError::InvalidGrant);
            }

            let access_token = match state.access_token() {
                Ok(token) => AccessToken::new(token),
                Err(err) => {
                    warn!("failed to generate access token: {}", err);
                    return Err(AuthServerError::Internal);
                }
            };

            let id_token_claims = state
                .token_claims()
                .set_nonce(Some(grant.nonce))
                // the grant's client id is the audience for id-tokens
                .set_audiences(vec![Audience::new(grant.client_id.into())]);
            let id_token = match state.sign_token(id_token_claims, Some(&access_token)) {
                Ok(token) => token,
                Err(err) => {
                    warn!("failed to generate id token: {}", err);
                    return Err(AuthServerError::Internal);
                }
            };

            Ok(Json(StandardTokenResponse::<_, CoreTokenType>::new(
                access_token,
                CoreTokenType::Bearer,
                IdTokenFields::new(Some(id_token), EmptyExtraTokenFields {}),
            ))
            .into_response())
        }
        _ => unreachable!(),
    }
}
