//! Sending notifications to ntfy on loopback.
//!
//! A single task sends them in order, so a sampler or request never waits on
//! ntfy and an outage alert cannot arrive after the recovery that followed it.

use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use keystone_core::notifications::{NOTIFICATIONS_PORT, NOTIFICATIONS_TOPIC};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use super::db::{load_config, load_or_create_credentials};
use crate::db::Database;

const NTFY_ADDRESS: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), NOTIFICATIONS_PORT);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// ntfy may be restarting. After these the notification is dropped and logged.
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(15),
];
/// Notifications are rare. A backlog this long means ntfy is not coming back.
const QUEUE_LENGTH: usize = 32;

/// ntfy's priority levels that Keystone uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    Default = 3,
    High = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub message: String,
    pub priority: Priority,
    /// ntfy shows known tag names as emoji.
    pub tag: &'static str,
}

/// Hands notifications to the sending task.
#[derive(Clone)]
pub struct Notifier {
    sender: mpsc::Sender<Notification>,
}

impl Notifier {
    /// Start the sending task. It must be called from within the runtime.
    pub fn start(db: Database) -> Self {
        let (sender, mut receiver) = mpsc::channel::<Notification>(QUEUE_LENGTH);
        tokio::spawn(async move {
            while let Some(notification) = receiver.recv().await {
                deliver(&db, &notification).await;
            }
        });
        Self { sender }
    }

    /// Queue a notification. It never waits: a full queue drops it.
    pub fn send(&self, notification: Notification) {
        if let Err(error) = self.sender.try_send(notification) {
            warn!("Dropping a notification: {error}");
        }
    }
}

/// Send one notification, retrying for as long as notifications stay enabled.
async fn deliver(db: &Database, notification: &Notification) {
    let mut delays = RETRY_DELAYS.iter();
    loop {
        match load_config(db.pool()).await {
            Ok(config) if config.enabled => {}
            Ok(_) => {
                debug!(
                    "Notifications are off; not sending {:?}",
                    notification.title
                );
                return;
            }
            Err(error) => warn!("Cannot read the notification settings: {error:#}"),
        }
        let Err(error) = publish(db, notification).await else {
            return;
        };
        let Some(delay) = delays.next() else {
            warn!("Giving up on {:?}: {error:#}", notification.title);
            return;
        };
        debug!("Retrying {:?}: {error:#}", notification.title);
        tokio::time::sleep(*delay).await;
    }
}

/// Send one notification now. The test button uses this to report the outcome.
pub async fn publish(db: &Database, notification: &Notification) -> Result<()> {
    let credentials = load_or_create_credentials(db.pool()).await?;
    send_to(NTFY_ADDRESS, &credentials.publish_token, notification).await
}

fn request_body(notification: &Notification) -> String {
    serde_json::json!({
        "topic": NOTIFICATIONS_TOPIC,
        "title": notification.title,
        "message": notification.message,
        "priority": notification.priority as u8,
        "tags": [notification.tag],
    })
    .to_string()
}

async fn send_to(address: SocketAddr, token: &str, notification: &Notification) -> Result<()> {
    match tokio::time::timeout(REQUEST_TIMEOUT, post(address, token, notification)).await {
        Ok(result) => result,
        Err(_) => bail!("ntfy did not answer within {}s", REQUEST_TIMEOUT.as_secs()),
    }
}

async fn post(address: SocketAddr, token: &str, notification: &Notification) -> Result<()> {
    let stream = TcpStream::connect(address)
        .await
        .context("could not connect to ntfy")?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        // The connection ends when the response has been read; errors after
        // that do not matter.
        let _ = connection.await;
    });

    // ntfy takes a JSON message when it is posted to its root.
    let request = Request::builder()
        .method("POST")
        .uri("/")
        .header("Host", "127.0.0.1")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(request_body(notification))))?;
    let response = sender.send_request(request).await?;
    let status = response.status();
    // Read the body so that the connection finishes cleanly.
    let body = response.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        bail!(
            "ntfy answered {status}: {}",
            String::from_utf8_lossy(&body).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::HeaderMap, http::StatusCode, routing::post as axum_post};
    use std::sync::{Arc, Mutex};

    fn notification() -> Notification {
        Notification {
            title: "Internet down on wan0".to_string(),
            message: "IPv4 stopped responding.".to_string(),
            priority: Priority::High,
            tag: "warning",
        }
    }

    /// A stand-in for ntfy that answers `status` and records what it was sent.
    async fn fake_ntfy(status: StatusCode) -> (SocketAddr, Arc<Mutex<Vec<(String, String)>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let router = Router::new().route(
            "/",
            axum_post(move |headers: HeaderMap, body: String| async move {
                let auth = headers["authorization"].to_str().unwrap().to_string();
                recorded.lock().unwrap().push((auth, body));
                status
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        (address, seen)
    }

    #[tokio::test]
    async fn it_posts_the_message_with_the_token() {
        let (address, seen) = fake_ntfy(StatusCode::OK).await;
        send_to(address, "tk_token", &notification()).await.unwrap();

        let seen = seen.lock().unwrap();
        let (auth, body) = &seen[0];
        assert_eq!(auth, "Bearer tk_token");
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["topic"], NOTIFICATIONS_TOPIC);
        assert_eq!(body["title"], "Internet down on wan0");
        assert_eq!(body["message"], "IPv4 stopped responding.");
        assert_eq!(body["priority"], 4);
        assert_eq!(body["tags"][0], "warning");
    }

    #[tokio::test]
    async fn a_refusal_is_an_error() {
        let (address, _) = fake_ntfy(StatusCode::FORBIDDEN).await;
        let error = send_to(address, "tk_wrong", &notification())
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("403"));
    }

    #[tokio::test]
    async fn a_stopped_server_is_an_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        assert!(send_to(address, "tk_token", &notification()).await.is_err());
    }
}
