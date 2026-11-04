//! LAN notification API functions

use keystone_core::api::SaveNotificationsConfig;
use keystone_core::notifications::{
    NotificationsConfig, NotificationsStateResponse, NotificationsTestResponse,
    SaveNotificationsConfigRequest,
};

use super::client::{call, get, post_empty};

/// Fetch the saved settings, the service state and how to subscribe
pub async fn fetch_notifications_state(token: &str) -> Result<NotificationsStateResponse, String> {
    get("/api/notifications", token).await
}

/// Save the settings. Nothing is applied until configuration is applied.
pub async fn save_notifications_config(
    token: &str,
    config: NotificationsConfig,
) -> Result<(), String> {
    let response =
        call::<SaveNotificationsConfig>(token, &SaveNotificationsConfigRequest { config }).await?;
    if response.success {
        Ok(())
    } else {
        Err(response.message)
    }
}

/// Ask the daemon to send a test notification
pub async fn send_test_notification(token: &str) -> Result<NotificationsTestResponse, String> {
    post_empty("/api/notifications/test", token).await
}
