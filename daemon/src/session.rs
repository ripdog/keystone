//! Logging in and authenticating requests.
//!
//! Failed logins are throttled per client and per account on that client, so a
//! guesser on one machine cannot lock the administrator out of every other
//! machine. The client is the address the web UI proxy reports in
//! [`CLIENT_IP_HEADER`]; IPv6 clients are grouped by their /64, because a host
//! can pick new addresses inside its prefix at will.
//!
//! keystonectl and scripts present a bearer token. The web UI instead logs in
//! with `use_cookie`: its session token lives in an HttpOnly, SameSite=Strict
//! cookie that page scripts cannot read, and the page holds only a request
//! token that must accompany the cookie. Script injected into the page can act
//! while the page is open but cannot carry the session away, and another site
//! can make the browser send the cookie but not the request token.

use crate::auth::{AuthManager, TOKEN_LIFETIME_SECS};
use crate::{Actor, AppError, AppState};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::Next,
    response::Response,
};
use keystone_core::api::{CLIENT_IP_HEADER, Login, REQUEST_TOKEN_HEADER, Req, Res, SESSION_COOKIE};
use keystone_core::{Claims, LoginResponse};
use rand::distr::{Alphanumeric, SampleString};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{Instrument, info, warn};

/// How long failed attempts count against a client or account.
const WINDOW: Duration = Duration::from_secs(60);
/// Failed attempts one client may make on one account per window.
const MAX_FAILURES_PER_ACCOUNT: u32 = 10;
/// Failed attempts one client may make across all accounts per window.
const MAX_FAILURES_PER_CLIENT: u32 = 30;
/// Clients or accounts tracked at once, bounding memory under random-name
/// floods.
const MAX_TRACKED: usize = 1024;
/// Simultaneous Argon2 verifications.
pub(crate) const LOGIN_SLOTS: usize = 3;

/// Where a login came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Client {
    /// No proxy address: a local caller on the daemon socket, such as
    /// keystonectl.
    Local,
    /// An IPv4 address, or the /64 of an IPv6 address.
    Network(IpAddr),
}

impl Client {
    pub(crate) fn from_headers(headers: &HeaderMap) -> Self {
        headers
            .get(CLIENT_IP_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<IpAddr>().ok())
            .map_or(Client::Local, |ip| Client::Network(network_of(ip)))
    }
}

impl fmt::Display for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Client::Local => f.write_str("local socket"),
            Client::Network(IpAddr::V6(prefix)) => write!(f, "{prefix}/64"),
            Client::Network(ip) => write!(f, "{ip}"),
        }
    }
}

/// The unit a client is throttled by: the address itself for IPv4 (including
/// IPv4-mapped IPv6), the /64 for IPv6.
fn network_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        },
    }
}

/// Why a login was refused before its password was checked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    TooManyAttempts,
    Capacity,
}

impl Refusal {
    fn message(&self) -> &'static str {
        match self {
            Refusal::TooManyAttempts => "Too many attempts. Try again later.",
            Refusal::Capacity => "Login capacity exceeded. Try again shortly.",
        }
    }
}

#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    failures: u32,
}

impl Window {
    fn failures_at(&self, now: Instant) -> u32 {
        if now.duration_since(self.start) < WINDOW {
            self.failures
        } else {
            0
        }
    }
}

/// Failure counts keyed by client or by (client, account).
struct Failures<K> {
    windows: HashMap<K, Window>,
}

impl<K: Eq + Hash> Failures<K> {
    fn new() -> Self {
        Self {
            windows: HashMap::new(),
        }
    }

    fn count(&self, key: &K, now: Instant) -> u32 {
        self.windows.get(key).map_or(0, |w| w.failures_at(now))
    }

    /// Whether `key` can be tracked, dropping expired windows when full.
    fn has_room_for(&mut self, key: &K, now: Instant) -> bool {
        if self.windows.len() < MAX_TRACKED || self.windows.contains_key(key) {
            return true;
        }
        self.windows.retain(|_, window| window.failures_at(now) > 0);
        self.windows.len() < MAX_TRACKED
    }

    fn record(&mut self, key: K, now: Instant) {
        let window = self.windows.entry(key).or_insert(Window {
            start: now,
            failures: 0,
        });
        if window.failures_at(now) == 0 {
            *window = Window {
                start: now,
                failures: 0,
            };
        }
        window.failures += 1;
    }

    fn forget(&mut self, key: &K) {
        self.windows.remove(key);
    }
}

/// Throttles failed logins per client and per account on each client.
pub(crate) struct LoginLimiter {
    accounts: Failures<(Client, String)>,
    clients: Failures<Client>,
}

impl LoginLimiter {
    pub(crate) fn new() -> Self {
        Self {
            accounts: Failures::new(),
            clients: Failures::new(),
        }
    }

    /// Whether `client` may try to log in as `username` now.
    pub(crate) fn check(
        &mut self,
        client: Client,
        username: &str,
        now: Instant,
    ) -> Result<(), Refusal> {
        let account = (client, username.to_owned());
        if self.accounts.count(&account, now) >= MAX_FAILURES_PER_ACCOUNT
            || self.clients.count(&client, now) >= MAX_FAILURES_PER_CLIENT
        {
            return Err(Refusal::TooManyAttempts);
        }
        if !self.accounts.has_room_for(&account, now) || !self.clients.has_room_for(&client, now) {
            return Err(Refusal::Capacity);
        }
        Ok(())
    }

    pub(crate) fn record_failure(&mut self, client: Client, username: &str, now: Instant) {
        self.accounts.record((client, username.to_owned()), now);
        self.clients.record(client, now);
    }

    /// A correct password clears the account's failures on that client. The
    /// client's own count stands, so one known password does not reset the
    /// guessing budget for every other account.
    pub(crate) fn record_success(&mut self, client: Client, username: &str) {
        self.accounts.forget(&(client, username.to_owned()));
    }
}

fn refused(message: &str) -> (HeaderMap, Json<LoginResponse>) {
    (
        HeaderMap::new(),
        Json(LoginResponse {
            success: false,
            token: None,
            message: message.to_string(),
        }),
    )
}

/// A fresh request token for a cookie session.
fn new_request_token() -> String {
    Alphanumeric.sample_string(&mut rand::rng(), 32)
}

/// Whether the browser reached the web UI over HTTPS (through Caddy), so the
/// cookie can be marked Secure. A client that forges this only stops its own
/// browser from sending the cookie over plain HTTP.
fn over_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .is_some_and(|proto| proto.as_bytes().eq_ignore_ascii_case(b"https"))
}

/// `Set-Cookie` for the session cookie. The web UI serves the API under
/// `/api`, so the cookie goes only there. An empty token with no lifetime
/// removes it.
fn session_cookie(token: &str, max_age: u64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={token}; Path=/api; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    ))
    .expect("session tokens are cookie-safe")
}

/// POST /login - Authenticate and receive JWT token
pub(crate) async fn login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<Req<Login>>,
) -> Result<(HeaderMap, Json<Res<Login>>), AppError> {
    let client = Client::from_headers(&headers);
    let username = request.username;
    info!("Login attempt for user {username:?} from {client}");

    // Bound simultaneous expensive Argon2 verification.
    let _slot = state
        .login_slots
        .acquire()
        .await
        .map_err(|_| anyhow::anyhow!("Login verification unavailable"))?;
    if let Err(refusal) = state
        .login_limiter
        .lock()
        .await
        .check(client, &username, Instant::now())
    {
        warn!("Refused login for user {username:?} from {client}: {refusal:?}");
        return Ok(refused(refusal.message()));
    }

    let user = state.db.get_user_by_username(&username).await?;
    let auth = Arc::clone(&state.auth);
    let password = request.password;
    let request_token = request.use_cookie.then(new_request_token);
    let bound_to = request_token.clone();
    // An unknown user costs the same Argon2 work and gets the same answer as
    // a wrong password, so neither reveals which usernames exist.
    let session = tokio::task::spawn_blocking(move || match user {
        Some(user) => auth.verify_and_login(
            &user.username,
            user.id,
            user.auth_version,
            &password,
            &user.password_hash,
            bound_to,
        ),
        None => {
            AuthManager::verify_unknown_user(&password);
            Ok(None)
        }
    })
    .await
    .map_err(|error| anyhow::anyhow!("Login verification failed: {error}"))??;

    let mut limiter = state.login_limiter.lock().await;
    let Some(session) = session else {
        limiter.record_failure(client, &username, Instant::now());
        warn!("Login failed for user {username:?} from {client}");
        return Ok(refused("Invalid username or password"));
    };
    limiter.record_success(client, &username);
    info!("Login successful for user {username:?} from {client}");

    let mut response_headers = HeaderMap::new();
    let token = match request_token {
        Some(request_token) => {
            response_headers.insert(
                header::SET_COOKIE,
                session_cookie(&session, TOKEN_LIFETIME_SECS, over_https(&headers)),
            );
            request_token
        }
        None => session,
    };
    Ok((
        response_headers,
        Json(LoginResponse {
            success: true,
            token: Some(token),
            message: "Login successful".to_string(),
        }),
    ))
}

/// POST /logout - Remove the session cookie. Bearer sessions have nothing to
/// remove; their token simply expires.
pub(crate) async fn logout(headers: HeaderMap) -> (StatusCode, HeaderMap) {
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::SET_COOKIE,
        session_cookie("", 0, over_https(&headers)),
    );
    (StatusCode::NO_CONTENT, response_headers)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn cookie_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == SESSION_COOKIE && !value.is_empty())
        .map(|(_, value)| value)
}

/// Compare secrets without stopping at the first difference.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// The claims of the session a request presents: a bearer token, or the
/// session cookie together with its request token. A token issued for a cookie
/// is refused without its request token however it arrives, and a bearer
/// token is not accepted as a cookie, so a cross-site request, which can only
/// make the browser send the cookie, never authenticates.
fn session_claims(auth: &AuthManager, headers: &HeaderMap) -> Option<Claims> {
    let (token, from_cookie) = match bearer_token(headers) {
        Some(token) => (token, false),
        None => (cookie_token(headers)?, true),
    };
    let claims = auth.decode_claims(token)?;
    let accepted = match claims.request_token.as_deref() {
        Some(expected) => headers
            .get(REQUEST_TOKEN_HEADER)
            .is_some_and(|presented| same_secret(presented.as_bytes(), expected.as_bytes())),
        None => !from_cookie,
    };
    accepted.then_some(claims)
}

/// Endpoints refused until the setup wizard has finished.
pub(crate) fn is_blocked_before_setup(path: &str) -> bool {
    let firewall_recovery_endpoint = matches!(
        path,
        "/firewall/confirm"
            | "/firewall/rollback"
            | "/firewall/status"
            | "/networkd/confirm"
            | "/networkd/rollback"
            | "/networkd/status"
    );

    path == "/dashboard"
        || path == "/clients"
        || path == "/apply-networkd"
        || path == "/apply-all"
        || path == "/config-preview"
        || (path.starts_with("/interfaces/")
            && (path.ends_with("/renew")
                || path.ends_with("/reconfigure")
                || path.ends_with("/rename")
                || path.ends_with("/convert-to-bridge")
                || path.ends_with("/reset-dhcp")))
        || (path.starts_with("/firewall/") && !firewall_recovery_endpoint)
        || path.starts_with("/dnsmasq/")
        || path.starts_with("/caddy/")
        || path.starts_with("/systemd/")
}

/// Authentication middleware: admits requests that present a current session
/// (see [`session_claims`]).
pub(crate) async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let path = request.uri().path();

    // Allow configuring the system before setup is complete, but block
    // operational/read-heavy endpoints until /complete-setup succeeds.
    //
    // - Allowed pre-setup: wizard endpoints, user management (password change),
    //   and all other config save endpoints.
    // - Blocked pre-setup: dashboard/state reads and any endpoints that apply
    //   configuration live.
    let settings = state
        .db
        .get_global_settings()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if !settings.setup_complete && is_blocked_before_setup(path) {
        warn!("Rejected request before setup complete: {}", path);
        // Use a status code that indicates "setup required".
        return Err(StatusCode::PRECONDITION_REQUIRED);
    }
    if let Some(user) = current_user(&state, request.headers()).await? {
        // Every line the handler logs names the caller.
        let span = tracing::info_span!("user", name = %user);
        request.extensions_mut().insert(Actor(user));
        return Ok(next.run(request).instrument(span).await);
    }

    warn!("Unauthorized request - invalid or missing token");
    Err(StatusCode::UNAUTHORIZED)
}

/// The user whose current session `headers` present (see
/// [`session_claims`]), or `None` when they present none, or one that was
/// revoked by a logout elsewhere, a password change or the user's deletion.
pub(crate) async fn current_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<String>, StatusCode> {
    let Some(claims) = session_claims(&state.auth, headers) else {
        return Ok(None);
    };
    let revision = state
        .db
        .get_auth_revision(claims.uid)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(match revision {
        Some((username, version)) if username == claims.sub && version == claims.version => {
            Some(claims.sub)
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn at(ip: &str) -> Client {
        Client::Network(network_of(ip.parse().unwrap()))
    }

    #[test]
    fn the_client_comes_from_the_proxy_header_or_is_local() {
        let mut headers = HeaderMap::new();
        assert_eq!(Client::from_headers(&headers), Client::Local);
        headers.insert(CLIENT_IP_HEADER, HeaderValue::from_static("not an address"));
        assert_eq!(Client::from_headers(&headers), Client::Local);
        headers.insert(CLIENT_IP_HEADER, HeaderValue::from_static("192.168.1.20"));
        assert_eq!(Client::from_headers(&headers), at("192.168.1.20"));
    }

    #[test]
    fn ipv6_clients_are_grouped_by_their_64() {
        assert_eq!(
            at("2001:db8:1:2::1"),
            at("2001:db8:1:2:aaaa:bbbb:cccc:dddd")
        );
        assert_ne!(at("2001:db8:1:2::1"), at("2001:db8:1:3::1"));
        assert_eq!(at("::ffff:10.0.0.5"), at("10.0.0.5"));
        assert_ne!(at("10.0.0.5"), at("10.0.0.6"));
    }

    #[test]
    fn one_clients_failures_do_not_lock_the_account_elsewhere() {
        let mut limiter = LoginLimiter::new();
        let now = Instant::now();
        let guesser = at("192.168.1.66");
        while limiter.check(guesser, "admin", now).is_ok() {
            limiter.record_failure(guesser, "admin", now);
        }
        assert_eq!(
            limiter.check(guesser, "admin", now),
            Err(Refusal::TooManyAttempts)
        );
        assert_eq!(limiter.check(at("192.168.1.10"), "admin", now), Ok(()));
        assert_eq!(limiter.check(Client::Local, "admin", now), Ok(()));
    }

    #[test]
    fn a_client_is_limited_across_usernames() {
        let mut limiter = LoginLimiter::new();
        let now = Instant::now();
        let guesser = at("2001:db8::1");
        let mut name = 0;
        while limiter.check(guesser, &name.to_string(), now).is_ok() {
            limiter.record_failure(guesser, &name.to_string(), now);
            name += 1;
        }
        // Moving to another address in the same /64 does not help.
        assert_eq!(
            limiter.check(at("2001:db8::2"), "fresh", now),
            Err(Refusal::TooManyAttempts)
        );
        assert!(name > MAX_FAILURES_PER_ACCOUNT as usize);
    }

    #[test]
    fn failures_expire_after_the_window() {
        let mut limiter = LoginLimiter::new();
        let start = Instant::now();
        let client = at("10.0.0.2");
        while limiter.check(client, "admin", start).is_ok() {
            limiter.record_failure(client, "admin", start);
        }
        assert_eq!(limiter.check(client, "admin", start + WINDOW), Ok(()));
    }

    #[test]
    fn success_clears_the_account_but_not_the_client() {
        let mut limiter = LoginLimiter::new();
        let now = Instant::now();
        let client = at("10.0.0.3");
        for _ in 0..MAX_FAILURES_PER_ACCOUNT {
            limiter.record_failure(client, "admin", now);
        }
        limiter.record_success(client, "admin");
        assert_eq!(limiter.check(client, "admin", now), Ok(()));
        assert_eq!(
            limiter.clients.count(&client, now),
            MAX_FAILURES_PER_ACCOUNT
        );
    }

    #[test]
    fn tracking_is_bounded_and_expired_entries_make_room() {
        let mut limiter = LoginLimiter::new();
        let start = Instant::now();
        for n in 0..MAX_TRACKED {
            let client = Client::Network(IpAddr::from([10, 1, (n >> 8) as u8, n as u8]));
            limiter.record_failure(client, "admin", start);
        }
        let newcomer = at("10.2.0.1");
        assert_eq!(
            limiter.check(newcomer, "admin", start),
            Err(Refusal::Capacity)
        );
        assert_eq!(limiter.check(newcomer, "admin", start + WINDOW), Ok(()));
    }

    async fn state_with_admin(password: &str) -> Arc<AppState> {
        let db = crate::db::Database::new_in_memory().await.unwrap();
        let hash = AuthManager::hash_password(password).unwrap();
        db.create_user("admin", None, &hash).await.unwrap();
        AppState::for_tests(db).await
    }

    async fn try_login(state: &Arc<AppState>, username: &str, password: &str) -> LoginResponse {
        let request = keystone_core::LoginRequest {
            username: username.to_string(),
            password: password.to_string(),
            use_cookie: false,
        };
        let (_, Json(response)) = login(State(Arc::clone(state)), HeaderMap::new(), Json(request))
            .await
            .unwrap_or_else(|_| panic!("login failed internally"));
        response
    }

    #[tokio::test]
    async fn unknown_users_and_wrong_passwords_get_the_same_answer() {
        let state = state_with_admin("correct horse").await;
        let wrong_password = try_login(&state, "admin", "battery staple").await;
        let unknown_user = try_login(&state, "root", "battery staple").await;
        assert!(!wrong_password.success && wrong_password.token.is_none());
        assert_eq!(
            serde_json::to_value(&wrong_password).unwrap(),
            serde_json::to_value(&unknown_user).unwrap()
        );

        let correct = try_login(&state, "admin", "correct horse").await;
        assert!(correct.success);
        assert!(state.auth.decode_claims(&correct.token.unwrap()).is_some());
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    axum::http::HeaderName::from_static(name),
                    HeaderValue::from_str(value).unwrap(),
                )
            })
            .collect()
    }

    fn issue(auth: &AuthManager, request_token: Option<&str>) -> String {
        let hash = AuthManager::hash_password("pw").unwrap();
        auth.verify_and_login("admin", 1, 0, "pw", &hash, request_token.map(str::to_owned))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn a_cookie_session_needs_its_request_token() {
        let auth = AuthManager::new(&[1; 32]).unwrap();
        let token = issue(&auth, Some("page-secret"));
        let cookie = format!("theme=dark; {SESSION_COOKIE}={token}");

        // What another site can make the browser send: the cookie alone.
        assert!(session_claims(&auth, &headers(&[("cookie", &cookie)])).is_none());
        let wrong = headers(&[("cookie", &cookie), (REQUEST_TOKEN_HEADER, "guess")]);
        assert!(session_claims(&auth, &wrong).is_none());
        let page = headers(&[("cookie", &cookie), (REQUEST_TOKEN_HEADER, "page-secret")]);
        assert_eq!(session_claims(&auth, &page).unwrap().sub, "admin");

        // The same token as a bearer is still bound to the request token.
        let bearer = format!("Bearer {token}");
        assert!(session_claims(&auth, &headers(&[("authorization", &bearer)])).is_none());
    }

    #[test]
    fn a_bearer_session_is_accepted_only_as_a_bearer() {
        let auth = AuthManager::new(&[1; 32]).unwrap();
        let token = issue(&auth, None);
        let bearer = format!("Bearer {token}");
        assert!(session_claims(&auth, &headers(&[("authorization", &bearer)])).is_some());
        let cookie = format!("{SESSION_COOKIE}={token}");
        assert!(session_claims(&auth, &headers(&[("cookie", &cookie)])).is_none());
    }

    #[tokio::test]
    async fn a_cookie_login_sets_an_httponly_cookie_and_returns_the_request_token() {
        let state = state_with_admin("correct horse").await;
        let request = keystone_core::LoginRequest {
            username: "admin".to_string(),
            password: "correct horse".to_string(),
            use_cookie: true,
        };
        let (response_headers, Json(response)) =
            login(State(Arc::clone(&state)), HeaderMap::new(), Json(request))
                .await
                .unwrap_or_else(|_| panic!("login failed internally"));
        let request_token = response.token.unwrap();
        let cookie = response_headers[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("Secure"));
        let session = cookie
            .strip_prefix(&format!("{SESSION_COOKIE}="))
            .and_then(|rest| rest.split(';').next())
            .unwrap();
        assert_ne!(session, request_token);
        let page = headers(&[
            ("cookie", &format!("{SESSION_COOKIE}={session}")),
            (REQUEST_TOKEN_HEADER, &request_token),
        ]);
        assert!(session_claims(&state.auth, &page).is_some());
    }

    #[tokio::test]
    async fn logout_removes_the_cookie() {
        let (status, response_headers) = logout(headers(&[("x-forwarded-proto", "https")])).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let cookie = response_headers[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.starts_with(&format!("{SESSION_COOKIE}=;")));
        assert!(cookie.contains("Max-Age=0") && cookie.contains("Secure"));
    }

    #[test]
    fn pre_setup_allows_firewall_recovery_but_not_mutation() {
        assert!(!is_blocked_before_setup("/firewall/confirm"));
        assert!(!is_blocked_before_setup("/firewall/rollback"));
        assert!(!is_blocked_before_setup("/firewall/status"));
        assert!(is_blocked_before_setup("/firewall/apply"));
        assert!(is_blocked_before_setup("/firewall/zones"));
    }

    #[test]
    fn pre_setup_allows_wizard_and_completion_endpoints() {
        assert!(!is_blocked_before_setup("/wizard/interfaces"));
        assert!(!is_blocked_before_setup("/complete-setup"));
        assert!(!is_blocked_before_setup("/state"));
        assert!(is_blocked_before_setup("/dashboard"));
        assert!(is_blocked_before_setup("/clients"));
        assert!(is_blocked_before_setup("/apply-all"));
        assert!(is_blocked_before_setup("/interfaces/enp3s0/renew"));
        assert!(is_blocked_before_setup("/interfaces/enp3s0/reconfigure"));
    }
}
