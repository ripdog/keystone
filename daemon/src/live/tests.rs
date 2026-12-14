//! The live socket end to end: a real WebSocket client against the route,
//! with feeds served by small stand-in routes.

use super::*;
use crate::auth::AuthManager;
use crate::db::Database;
use axum::{Json, extract::Path};
use futures_util::{SinkExt, StreamExt};
use keystone_core::api::SESSION_COOKIE;
use keystone_core::live::{DashboardFeed, DiagnosticFeed, Feed};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

const REQUEST_TOKEN: &str = "page-secret";

/// The daemon state with one user, and that user's session cookie.
async fn state_with_session() -> (Arc<AppState>, String) {
    let db = Database::new_in_memory().await.unwrap();
    let hash = AuthManager::hash_password("pw").unwrap();
    let uid = db.create_user("admin", None, &hash).await.unwrap();
    let (_, version) = db.get_auth_revision(uid).await.unwrap().unwrap();
    let state = AppState::for_tests(db).await;
    let token = state
        .auth
        .verify_and_login(
            "admin",
            uid,
            version,
            "pw",
            &hash,
            Some(REQUEST_TOKEN.into()),
        )
        .unwrap()
        .unwrap();
    (state, format!("{SESSION_COOKIE}={token}"))
}

/// Serve the socket route over `feeds` on a loopback port.
async fn serve_live(state: Arc<AppState>, feeds: Router) -> std::net::SocketAddr {
    let app = routes(LiveState::new(state, feeds));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

async fn connect(address: std::net::SocketAddr, cookie: &str) -> Client {
    let mut request = format!("ws://{address}{LIVE_PATH}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

async fn send_message(client: &mut Client, message: &ClientMessage) {
    let text = serde_json::to_string(message).unwrap();
    client
        .send(tungstenite::Message::Text(text.into()))
        .await
        .unwrap();
}

/// The next server message as JSON, or `None` once the socket closes.
async fn next_message(client: &mut Client) -> Option<Value> {
    let wait = time::timeout(Duration::from_secs(5), async {
        while let Some(message) = client.next().await {
            match message {
                Ok(tungstenite::Message::Text(text)) => {
                    return Some(serde_json::from_str(&text).unwrap());
                }
                Ok(tungstenite::Message::Close(_)) | Err(_) => return None,
                Ok(_) => continue,
            }
        }
        None
    });
    wait.await.expect("the daemon answered in time")
}

/// Connect and authenticate, expecting the daemon to accept.
async fn ready_client(address: std::net::SocketAddr, cookie: &str) -> Client {
    let mut client = connect(address, cookie).await;
    send_message(
        &mut client,
        &ClientMessage::Auth {
            request_token: REQUEST_TOKEN.into(),
        },
    )
    .await;
    assert_eq!(next_message(&mut client).await, Some(json!("ready")));
    client
}

fn subscribe<F: Feed>(id: u32, params: &F::Params) -> ClientMessage {
    ClientMessage::Subscribe {
        id,
        feed: F::NAME.to_string(),
        params: serde_json::to_value(params).unwrap(),
    }
}

/// A dashboard route whose answer changes only when `version` does.
fn dashboard_route(version: Arc<AtomicU64>) -> Router {
    Router::new().route(
        "/dashboard",
        get(move || {
            let version = version.load(Ordering::SeqCst);
            async move { Json(json!({ "version": version })) }
        }),
    )
}

#[tokio::test]
async fn the_cookie_alone_gets_nothing() {
    let (state, cookie) = state_with_session().await;
    let address = serve_live(state, Router::new()).await;

    let mut client = connect(address, &cookie).await;
    send_message(
        &mut client,
        &ClientMessage::Auth {
            request_token: "guess".into(),
        },
    )
    .await;
    assert_eq!(next_message(&mut client).await, Some(json!("unauthorized")));
    assert_eq!(next_message(&mut client).await, None);

    // A subscription in place of the token is refused the same way.
    let mut client = connect(address, &cookie).await;
    send_message(
        &mut client,
        &subscribe::<DashboardFeed>(1, &Default::default()),
    )
    .await;
    assert_eq!(next_message(&mut client).await, Some(json!("unauthorized")));
}

#[tokio::test]
async fn a_snapshot_is_sent_when_it_changes_and_on_refresh_only_if_changed() {
    let (state, cookie) = state_with_session().await;
    let version = Arc::new(AtomicU64::new(1));
    let address = serve_live(state, dashboard_route(Arc::clone(&version))).await;
    let mut client = ready_client(address, &cookie).await;

    send_message(
        &mut client,
        &subscribe::<DashboardFeed>(4, &Default::default()),
    )
    .await;
    assert_eq!(
        next_message(&mut client).await,
        Some(json!({ "update": { "id": 4, "data": { "version": 1 } } }))
    );

    // An unchanged value is not sent again, so a refresh after a change is
    // the next thing to arrive.
    send_message(&mut client, &ClientMessage::Refresh { id: 4 }).await;
    version.store(2, Ordering::SeqCst);
    send_message(&mut client, &ClientMessage::Refresh { id: 4 }).await;
    assert_eq!(
        next_message(&mut client).await,
        Some(json!({ "update": { "id": 4, "data": { "version": 2 } } }))
    );
}

#[tokio::test]
async fn unknown_feeds_and_bad_parameters_are_errors_of_that_subscription() {
    let (state, cookie) = state_with_session().await;
    let address = serve_live(state, Router::new()).await;
    let mut client = ready_client(address, &cookie).await;

    send_message(
        &mut client,
        &ClientMessage::Subscribe {
            id: 1,
            feed: "secrets".into(),
            params: json!({}),
        },
    )
    .await;
    let reply = next_message(&mut client).await.unwrap();
    assert_eq!(reply["error"]["id"], 1);

    send_message(
        &mut client,
        &ClientMessage::Subscribe {
            id: 2,
            feed: DiagnosticFeed::NAME.into(),
            params: json!({ "id": 5 }),
        },
    )
    .await;
    let reply = next_message(&mut client).await.unwrap();
    assert_eq!(reply["error"]["id"], 2);
}

#[tokio::test]
async fn a_following_feed_sends_new_output_and_then_ends() {
    let (state, cookie) = state_with_session().await;
    let feeds = Router::new().route(
        "/diagnostics/jobs/{id}",
        get(
            |Path(id): Path<String>,
             axum::extract::Query(query): axum::extract::Query<HashMap<String, u64>>| async move {
                assert_eq!(id, "run/1");
                let after = query["after"];
                let progress = if after < 5 {
                    json!({ "command": "ping", "output": "hello", "next": 5, "outcome": null })
                } else {
                    json!({ "command": "ping", "output": "", "next": 5,
                            "outcome": keystone_core::diagnostics::DiagnosticOutcome::default() })
                };
                Json(progress)
            },
        ),
    );
    let address = serve_live(state, feeds).await;
    let mut client = ready_client(address, &cookie).await;

    let params = keystone_core::live::DiagnosticParams {
        id: "run/1".into(),
        after: 0,
    };
    send_message(&mut client, &subscribe::<DiagnosticFeed>(9, &params)).await;
    let first = next_message(&mut client).await.unwrap();
    assert_eq!(first["update"]["data"]["output"], "hello");
    let last = next_message(&mut client).await.unwrap();
    assert_eq!(last["update"]["data"]["output"], "");
    assert!(last["update"]["data"]["outcome"].is_object());
    assert_eq!(
        next_message(&mut client).await,
        Some(json!({ "ended": { "id": 9 } }))
    );
}

#[tokio::test]
async fn a_revoked_session_closes_the_socket() {
    let (state, cookie) = state_with_session().await;
    let feeds = Router::new().route("/dashboard", get(|| async { StatusCode::UNAUTHORIZED }));
    let address = serve_live(state, feeds).await;
    let mut client = ready_client(address, &cookie).await;

    send_message(
        &mut client,
        &subscribe::<DashboardFeed>(1, &Default::default()),
    )
    .await;
    assert_eq!(next_message(&mut client).await, Some(json!("unauthorized")));
    assert_eq!(next_message(&mut client).await, None);
}

#[tokio::test]
async fn one_client_cannot_take_every_socket() {
    let (state, _) = state_with_session().await;
    let live = LiveState::new(state, Router::new());
    let held: Vec<_> = (0..MAX_CONNECTIONS_PER_CLIENT)
        .map(|_| live.admit("10.0.0.2".into()).unwrap())
        .collect();
    assert!(live.admit("10.0.0.2".into()).is_none());
    assert!(live.admit("10.0.0.3".into()).is_some());
    drop(held);
    assert!(live.admit("10.0.0.2".into()).is_some());
}

#[test]
fn encoded_values_cannot_leave_their_parameter_or_segment() {
    assert_eq!(feeds::encode("a-b_c.d~e9"), "a-b_c.d~e9");
    assert_eq!(feeds::encode("x&y=z/../?#;"), "x%26y%3Dz%2F..%2F%3F%23%3B");
    assert_eq!(feeds::encode("ü"), "%C3%BC");
}

#[tokio::test]
async fn every_feed_has_a_producer() {
    let (outgoing, _queue) = mpsc::channel(1);
    for name in keystone_core::live::ALL_FEEDS {
        let sink = Sink::new(
            1,
            1,
            outgoing.clone(),
            Arc::default(),
            FeedClient::new(Router::new(), HeaderMap::new()),
        );
        match feeds::start(name, json!({}), sink) {
            Ok(task) => task.abort(),
            Err(message) => assert!(
                message.starts_with("Invalid parameters"),
                "{name}: {message}"
            ),
        }
    }
}
