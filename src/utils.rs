use chrono::{DateTime, Utc};
use rand::Rng;

/// Generate a random 32-byte hex string
pub(crate) fn generate_code() -> String {
    let bytes: [u8; 32] = rand::thread_rng().r#gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a single form-urlencoded component (`+` → space, `%XX` → byte)
pub(crate) fn form_decode(s: &str) -> String {
    openidconnect::url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, _)| k)
        .collect()
}

/// Calculate expires_in based on issue time and expiration time
pub(crate) fn calc_expires_in(
    iat: DateTime<Utc>,
    exp: DateTime<Utc>,
) -> Option<std::time::Duration> {
    if exp >= iat {
        let expires_in = (exp - iat).to_std().expect("exp is greater than iat");
        Some(expires_in)
    } else {
        None
    }
}
