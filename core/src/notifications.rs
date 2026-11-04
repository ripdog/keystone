//! LAN notifications, delivered by ntfy so that they work while the WAN is down.
//!
//! Keystone generates `/etc/keystone-ntfy/server.yml` and controls
//! `keystone-ntfy.service`. ntfy listens on loopback only. The web service
//! forwards this port from the LAN addresses it binds, so the server is never
//! reachable from the WAN. Devices subscribe without credentials; only the
//! daemon can publish.

use serde::{Deserialize, Serialize};

/// The TCP port devices subscribe on.
pub const NOTIFICATIONS_PORT: u16 = 2586;
/// The one topic the daemon publishes to and devices subscribe to.
pub const NOTIFICATIONS_TOPIC: &str = "keystone";

/// The saved settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationsConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveNotificationsConfigRequest {
    pub config: NotificationsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveNotificationsConfigResponse {
    pub success: bool,
    pub message: String,
}

/// `GET /notifications`: the settings, the live service state and how to subscribe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationsStateResponse {
    pub config: NotificationsConfig,
    /// Whether the ntfy binary exists.
    pub installed: bool,
    pub binary_message: String,
    /// `keystone-ntfy.service` is active.
    pub service_active: bool,
    pub topic: String,
    /// Server addresses a device can subscribe to, best first.
    pub subscribe_urls: Vec<String>,
}

/// `POST /notifications/test`: whether ntfy accepted a test notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationsTestResponse {
    pub success: bool,
    pub message: String,
}
