//! `GET /live`: the WebSocket that keeps the web UI's pages current.
//!
//! See [`keystone_core::live`] for the protocol. The upgrade request brings
//! the session cookie but is not trusted on its own: another site can make a
//! browser open the socket with the cookie. The first message must carry the
//! session's request token, which only the Keystone page knows, and nothing is
//! sent until it is checked.
//!
//! Each subscription runs a producer task (see [`feeds`]) that reads its value
//! through the same routes the page would otherwise poll, in process and with
//! the socket's own credentials. Every read therefore passes the
//! authentication middleware again: a logout, password change or deleted user
//! ends the socket at the next read, and handlers validate parameters exactly
//! as they validate a query string.

mod feeds;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use keystone_core::api::{CLIENT_IP_HEADER, REQUEST_TOKEN_HEADER};
use keystone_core::live::{
    ClientMessage, LIVE_PATH, MAX_CLIENT_MESSAGE_BYTES, MAX_SUBSCRIPTIONS, ServerMessage,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};
use tracing::{debug, info, warn};

use crate::AppState;
use crate::session::current_user;
use feeds::{FeedClient, Sink};

/// Sockets open at once, across all clients.
const MAX_CONNECTIONS: usize = 64;
/// Sockets one client address may hold, so one machine cannot take them all.
const MAX_CONNECTIONS_PER_CLIENT: usize = 8;
/// How long a new socket has to send its request token.
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the daemon pings. Browsers answer pings by themselves.
const PING_INTERVAL: Duration = Duration::from_secs(20);
/// A socket that has sent nothing, not even a pong, for this long is gone.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Messages waiting to be written before producers have to wait.
const OUTGOING_QUEUE: usize = 64;

/// What the socket route needs.
pub(crate) struct LiveState {
    app: Arc<AppState>,
    /// The authenticated routes, with their authentication layer but without
    /// request tracing: a feed reads them every second or so, and the journal
    /// feed would otherwise read its own trace lines.
    feeds: Router,
    slots: Arc<Semaphore>,
    clients: Arc<Mutex<HashMap<String, usize>>>,
}

impl LiveState {
    pub(crate) fn new(app: Arc<AppState>, feeds: Router) -> Arc<Self> {
        Arc::new(LiveState {
            app,
            feeds,
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            clients: Arc::default(),
        })
    }

    /// A place for one more socket from `client`, if there is one.
    fn admit(&self, client: String) -> Option<Slot> {
        let permit = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        let mut clients = self.clients.lock().expect("live client counts");
        let count = clients.entry(client.clone()).or_default();
        if *count >= MAX_CONNECTIONS_PER_CLIENT {
            return None;
        }
        *count += 1;
        Some(Slot {
            clients: Arc::clone(&self.clients),
            client,
            _permit: permit,
        })
    }
}

/// One admitted socket. Dropping it frees the place.
struct Slot {
    clients: Arc<Mutex<HashMap<String, usize>>>,
    client: String,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut clients = self.clients.lock().expect("live client counts");
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

pub(crate) fn routes(state: Arc<LiveState>) -> Router {
    Router::new()
        .route(LIVE_PATH, get(open_socket))
        .with_state(state)
}

async fn open_socket(
    State(live): State<Arc<LiveState>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let client = headers
        .get(CLIENT_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("local")
        .to_string();
    let Some(slot) = live.admit(client.clone()) else {
        warn!("Refused a live updates socket from {client}: too many open");
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let credentials = credentials_of(&headers);
    upgrade
        .max_message_size(MAX_CLIENT_MESSAGE_BYTES)
        .max_frame_size(MAX_CLIENT_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            serve(live, credentials, socket).await;
        })
}

/// The headers of the upgrade request that identify its session and client.
/// Feed reads carry these, plus the request token once the page sends it.
fn credentials_of(headers: &HeaderMap) -> HeaderMap {
    let mut credentials = HeaderMap::new();
    for name in [header::COOKIE, header::AUTHORIZATION] {
        for value in headers.get_all(&name) {
            credentials.append(name.clone(), value.clone());
        }
    }
    if let Some(value) = headers.get(CLIENT_IP_HEADER) {
        credentials.insert(CLIENT_IP_HEADER, value.clone());
    }
    credentials
}

/// Something a producer wants written to the socket. Each carries the serial
/// of the subscription that produced it, so output of a subscription that was
/// replaced or cancelled meanwhile is dropped.
pub(super) enum Outgoing {
    Message { serial: u64, id: u32, text: String },
    Ended { serial: u64, id: u32 },
    Unauthorized,
}

/// A running subscription. Dropping it stops its producer.
struct Subscription {
    serial: u64,
    wake: Arc<Notify>,
    task: JoinHandle<()>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn encode(message: &ServerMessage) -> String {
    serde_json::to_string(message).expect("server messages always encode")
}

async fn send(socket: &mut WebSocket, message: &ServerMessage) -> bool {
    socket
        .send(Message::Text(encode(message).into()))
        .await
        .is_ok()
}

/// The first text message, if one comes.
async fn first_text(socket: &mut WebSocket) -> Option<String> {
    while let Some(Ok(message)) = socket.recv().await {
        match message {
            Message::Text(text) => return Some(text.to_string()),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Binary(_) | Message::Close(_) => return None,
        }
    }
    None
}

/// Check the request token, then serve subscriptions until the page leaves,
/// stops answering, or its session ends.
async fn serve(live: Arc<LiveState>, mut credentials: HeaderMap, mut socket: WebSocket) {
    let Ok(Some(first)) = time::timeout(AUTH_TIMEOUT, first_text(&mut socket)).await else {
        debug!("Live updates socket closed before authenticating");
        return;
    };
    if let Ok(ClientMessage::Auth { request_token }) = serde_json::from_str(&first)
        && let Ok(value) = HeaderValue::from_str(&request_token)
    {
        credentials.insert(REQUEST_TOKEN_HEADER, value);
    }
    let user = match current_user(&live.app, &credentials).await {
        Ok(Some(user)) => user,
        _ => {
            warn!("Live updates socket presented no valid session");
            send(&mut socket, &ServerMessage::Unauthorized).await;
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
    };
    if !send(&mut socket, &ServerMessage::Ready).await {
        return;
    }
    info!("Live updates socket opened for {user}");

    let client = FeedClient::new(live.feeds.clone(), credentials);
    let (outgoing, mut queue) = mpsc::channel::<Outgoing>(OUTGOING_QUEUE);
    let mut subscriptions = HashMap::<u32, Subscription>::new();
    let mut serials = 0_u64;
    let mut ping = time::interval(PING_INTERVAL);
    ping.tick().await;
    let mut heard = Instant::now();

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                let Some(Ok(message)) = incoming else { break };
                heard = Instant::now();
                let text = match message {
                    Message::Text(text) => text,
                    Message::Ping(_) | Message::Pong(_) => continue,
                    Message::Binary(_) | Message::Close(_) => break,
                };
                let Ok(message) = serde_json::from_str::<ClientMessage>(&text) else {
                    debug!("Closing a live updates socket that sent an unreadable message");
                    break;
                };
                match message {
                    ClientMessage::Auth { .. } => {}
                    ClientMessage::Subscribe { id, feed, params } => {
                        if subscriptions.len() >= MAX_SUBSCRIPTIONS && !subscriptions.contains_key(&id) {
                            let message = ServerMessage::Error {
                                id,
                                message: "Too many live subscriptions on this page".to_string(),
                            };
                            if !send(&mut socket, &message).await {
                                break;
                            }
                            continue;
                        }
                        // The old producer stops before the new one starts.
                        subscriptions.remove(&id);
                        serials += 1;
                        let wake = Arc::new(Notify::new());
                        let sink = Sink::new(id, serials, outgoing.clone(), Arc::clone(&wake), client.clone());
                        match feeds::start(&feed, params, sink) {
                            Ok(task) => {
                                subscriptions.insert(id, Subscription { serial: serials, wake, task });
                            }
                            Err(message) => {
                                if !send(&mut socket, &ServerMessage::Error { id, message }).await {
                                    break;
                                }
                            }
                        }
                    }
                    ClientMessage::Unsubscribe { id } => {
                        subscriptions.remove(&id);
                    }
                    ClientMessage::Refresh { id } => {
                        if let Some(subscription) = subscriptions.get(&id) {
                            subscription.wake.notify_one();
                        }
                    }
                }
            }
            Some(next) = queue.recv() => {
                let current = |serial: u64, id: u32| {
                    subscriptions.get(&id).is_some_and(|s| s.serial == serial)
                };
                match next {
                    Outgoing::Message { serial, id, text } => {
                        if current(serial, id) && socket.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Outgoing::Ended { serial, id } => {
                        if current(serial, id) {
                            subscriptions.remove(&id);
                            if !send(&mut socket, &ServerMessage::Ended { id }).await {
                                break;
                            }
                        }
                    }
                    Outgoing::Unauthorized => {
                        info!("Live updates session of {user} ended");
                        send(&mut socket, &ServerMessage::Unauthorized).await;
                        break;
                    }
                }
            }
            _ = ping.tick() => {
                if heard.elapsed() > IDLE_TIMEOUT {
                    debug!("Closing a live updates socket that stopped answering");
                    break;
                }
                if socket.send(Message::Ping(Default::default())).await.is_err() {
                    break;
                }
            }
        }
    }
    drop(subscriptions);
    let _ = socket.send(Message::Close(None)).await;
    debug!("Live updates socket of {user} closed");
}

#[cfg(test)]
mod tests;
