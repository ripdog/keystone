//! The session's request token.
//!
//! The session token itself lives in an HttpOnly cookie that scripts cannot
//! read. The page keeps only the request token that must accompany the cookie,
//! which is useless without it.

const TOKEN_KEY: &str = "keystone_request_token";
/// Where earlier versions kept the session token itself.
const LEGACY_TOKEN_KEY: &str = "keystone_auth_token";

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok()?
}

/// Get the stored request token. A session token left by an earlier version
/// is deleted rather than returned, so it no longer sits where scripts can
/// read it; that browser simply signs in again.
pub fn get_stored_token() -> Option<String> {
    let storage = storage()?;
    let _ = storage.remove_item(LEGACY_TOKEN_KEY);
    storage.get_item(TOKEN_KEY).ok()?
}

/// Store the request token
pub fn set_stored_token(token: &str) {
    if let Some(storage) = storage() {
        let _ = storage.set_item(TOKEN_KEY, token);
    }
}

/// Clear the stored request token
pub fn clear_stored_token() {
    if let Some(storage) = storage() {
        let _ = storage.remove_item(TOKEN_KEY);
    }
}
