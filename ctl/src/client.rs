use anyhow::{Context, Result};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use keystone_core::api::Endpoint;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::UnixStream;

/// HTTP client for Unix socket communication
pub struct DaemonClient {
    socket_path: String,
}

pub struct AuthedDaemonClient<'a> {
    client: &'a DaemonClient,
    token: String,
}

/// Message from a daemon error body: a JSON `error`/`message` field, else the
/// raw (plain-text) body.
fn error_text(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|json| {
            ["error", "message"]
                .into_iter()
                .find_map(|key| json.get(key).and_then(|v| v.as_str()).map(str::to_string))
        })
        .unwrap_or_else(|| text.trim().to_string())
}

/// Explain the likely fix for a failed socket connection.
fn connect_error(socket: &str, e: std::io::Error) -> anyhow::Error {
    let hint = match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            "\nThe socket is restricted; run with sudo or as a user with access to it."
        }
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound => {
            "\nIs the daemon running? Try: systemctl status keystone-daemon"
        }
        _ => "",
    };
    anyhow::anyhow!("Failed to connect to daemon at {socket}: {e}{hint}")
}

/// A next step for statuses the user can act on.
fn status_hint(status: hyper::StatusCode) -> &'static str {
    match status {
        hyper::StatusCode::UNAUTHORIZED => {
            "\nYour session is missing or has expired; run 'keystonectl login'."
        }
        // The daemon refuses configuration endpoints until setup is complete.
        hyper::StatusCode::PRECONDITION_REQUIRED => {
            "\nSetup is not complete yet; run 'keystonectl setup', or 'keystonectl complete-setup-now' after configuring by script."
        }
        _ => "",
    }
}

impl DaemonClient {
    pub fn new(socket_path: String) -> Self {
        Self { socket_path }
    }

    pub fn authed(&self, token: String) -> AuthedDaemonClient<'_> {
        AuthedDaemonClient {
            client: self,
            token,
        }
    }

    async fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&impl Serialize>,
        token: Option<&str>,
    ) -> Result<T> {
        let body_bytes = match body {
            Some(b) => serde_json::to_vec(b).context("Failed to serialize request body")?,
            None => Vec::new(),
        };
        let response = self
            .send(method, path, body_bytes, "application/json", token)
            .await?;
        serde_json::from_slice(&response).context("Failed to parse response JSON")
    }

    /// Send one request and return the response body. Non-success statuses
    /// become errors carrying the daemon's message.
    async fn send(
        &self,
        method: &str,
        path: &str,
        body_bytes: Vec<u8>,
        content_type: &str,
        token: Option<&str>,
    ) -> Result<Vec<u8>> {
        // Connect to Unix socket
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| connect_error(&self.socket_path, e))?;

        let io = TokioIo::new(stream);

        // Create HTTP/1 connection
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .context("Failed to establish HTTP connection")?;

        // Spawn connection handler
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                eprintln!("Connection error: {}", e);
            }
        });

        let mut req_builder = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("Content-Type", content_type);

        if let Some(t) = token {
            req_builder = req_builder.header("Authorization", format!("Bearer {}", t));
        }

        let req = req_builder
            .body(Full::new(Bytes::from(body_bytes)))
            .context("Failed to build request")?;

        // Send request
        let response = sender
            .send_request(req)
            .await
            .context("Failed to send request to daemon")?;

        let status = response.status();
        let body_bytes = response
            .into_body()
            .collect()
            .await
            .context("Failed to read response body")?
            .to_bytes();

        if !status.is_success() {
            let error_msg = error_text(&body_bytes);
            anyhow::bail!(
                "Request failed with status {}: {}{}",
                status,
                error_msg,
                status_hint(status)
            );
        }

        Ok(body_bytes.to_vec())
    }

    /// GET a non-JSON body, such as a snapshot file.
    pub async fn get_raw(&self, path: &str, token: Option<&str>) -> Result<Vec<u8>> {
        self.send("GET", path, Vec::new(), "application/json", token)
            .await
    }

    /// POST a non-JSON body and parse the JSON response.
    pub async fn post_raw<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Vec<u8>,
        content_type: &str,
        token: Option<&str>,
    ) -> Result<T> {
        let response = self.send("POST", path, body, content_type, token).await?;
        serde_json::from_slice(&response).context("Failed to parse response JSON")
    }

    /// Call a typed endpoint; path, method and body/response types come from `E`.
    pub async fn call<E: Endpoint>(
        &self,
        req: &E::Request,
        token: Option<&str>,
    ) -> Result<E::Response> {
        self.request(E::METHOD.as_str(), E::PATH, Some(req), token)
            .await
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str, token: Option<&str>) -> Result<T> {
        self.request::<T>("GET", path, None::<&()>, token).await
    }

    pub async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
        token: Option<&str>,
    ) -> Result<T> {
        self.request("POST", path, Some(body), token).await
    }

    pub async fn delete<T: DeserializeOwned>(&self, path: &str, token: Option<&str>) -> Result<T> {
        self.request::<T>("DELETE", path, None::<&()>, token).await
    }
}

impl<'a> AuthedDaemonClient<'a> {
    pub async fn call<E: Endpoint>(&self, req: &E::Request) -> Result<E::Response> {
        self.client.call::<E>(req, Some(&self.token)).await
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.client.get(path, Some(&self.token)).await
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        self.client.post(path, body, Some(&self.token)).await
    }

    pub async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.client.delete(path, Some(&self.token)).await
    }

    pub async fn get_raw(&self, path: &str) -> Result<Vec<u8>> {
        self.client.get_raw(path, Some(&self.token)).await
    }

    pub async fn post_raw<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<T> {
        self.client
            .post_raw(path, body, content_type, Some(&self.token))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text_prefers_json_message() {
        assert_eq!(error_text(br#"{"error":"bad zone"}"#), "bad zone");
        assert_eq!(error_text(br#"{"message":"nope"}"#), "nope");
        assert_eq!(
            error_text(b"missing field `config`\n"),
            "missing field `config`"
        );
    }

    #[test]
    fn authed_client_retains_token() {
        let client = DaemonClient::new("/nope".to_string());
        let authed = client.authed("abc123".to_string());
        assert_eq!(authed.token, "abc123");
    }

    #[test]
    fn connect_errors_point_at_the_fix() {
        let denied = connect_error("/s", std::io::ErrorKind::PermissionDenied.into());
        assert!(denied.to_string().contains("sudo"));
        let refused = connect_error("/s", std::io::ErrorKind::ConnectionRefused.into());
        assert!(refused.to_string().contains("systemctl status"));
    }

    #[test]
    fn unauthorized_suggests_login() {
        assert!(status_hint(hyper::StatusCode::UNAUTHORIZED).contains("login"));
        assert!(status_hint(hyper::StatusCode::BAD_REQUEST).is_empty());
    }

    #[test]
    fn setup_required_points_at_setup() {
        assert!(
            status_hint(hyper::StatusCode::PRECONDITION_REQUIRED).contains("keystonectl setup")
        );
    }
}
