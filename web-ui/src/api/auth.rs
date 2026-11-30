//! Authentication API functions

use keystone_core::api::Login;
use keystone_core::{LoginRequest, LoginResponse};

use super::client::call_public;

/// Log in. The daemon keeps the session in an HttpOnly cookie and answers
/// with the request token that later calls send alongside it.
pub async fn login(username: &str, password: &str) -> Result<LoginResponse, String> {
    let request = LoginRequest {
        username: username.to_string(),
        password: password.to_string(),
        use_cookie: true,
    };

    call_public::<Login>(&request).await
}

/// Remove the session cookie. Signing out goes ahead locally even if this
/// fails: without the request token the cookie is useless to the page.
pub async fn logout() {
    let _ = gloo_net::http::Request::post("/api/logout").send().await;
}
