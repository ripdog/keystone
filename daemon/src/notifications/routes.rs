//! Notification API routes:
//! - `GET /notifications`: settings, service state and how to subscribe
//! - `PUT /notifications/config`: save the settings (nothing is applied)
//! - `POST /notifications/test`: send a test notification

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post, put},
};
use keystone_core::api::{Endpoint, Req, Res, SaveNotificationsConfig};
use keystone_core::notifications::{
    NOTIFICATIONS_PORT, NOTIFICATIONS_TOPIC, NotificationsStateResponse, NotificationsTestResponse,
    SaveNotificationsConfigResponse,
};
use tracing::info;

use super::apply::{binary_installed, binary_message, service_active};
use super::db::{load_config, save_config};
use super::publish::{Notification, Priority, publish};
use crate::db::Database;
use crate::{AppError, mdns};

const CHANGES_DISABLED_SAVE: &str =
    "Configuration changes are disabled. Unlock in Settings to change the configuration.";

/// State shared with the notification routes.
#[derive(Clone)]
pub struct NotificationsState {
    pub db: Database,
}

pub fn notifications_routes(state: NotificationsState) -> Router<Arc<crate::AppState>> {
    Router::new()
        .route("/notifications", get(get_notifications))
        .route(
            SaveNotificationsConfig::PATH,
            put(save_notifications_config),
        )
        .route("/notifications/test", post(test_notification))
        .with_state(state)
}

/// Addresses a device can use, the name first because it survives address
/// changes. It only resolves where multicast DNS is on.
fn subscribe_urls(hostname: &str, mdns_enabled: bool, addresses: &[String]) -> Vec<String> {
    let name = (mdns_enabled && !hostname.is_empty()).then(|| format!("{hostname}.local"));
    let numeric = addresses.iter().filter_map(|address| {
        let ip: std::net::IpAddr = address.parse().ok()?;
        Some(if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        })
    });
    name.into_iter()
        .chain(numeric)
        .map(|host| format!("http://{host}:{NOTIFICATIONS_PORT}"))
        .collect()
}

/// GET /notifications
async fn get_notifications(
    State(state): State<NotificationsState>,
) -> Result<Json<NotificationsStateResponse>, AppError> {
    let installed = binary_installed();
    let configs = state.db.get_interface_configs().await?;
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let addresses = crate::lan_addresses(&state.db).await?;
    Ok(Json(NotificationsStateResponse {
        config: load_config(state.db.pool()).await?,
        installed,
        binary_message: binary_message(installed).to_string(),
        service_active: service_active().await,
        topic: NOTIFICATIONS_TOPIC.to_string(),
        subscribe_urls: subscribe_urls(
            hostname.trim(),
            !mdns::mdns_interfaces(&configs).is_empty(),
            &addresses,
        ),
    }))
}

/// PUT /notifications/config
async fn save_notifications_config(
    State(state): State<NotificationsState>,
    Json(request): Json<Req<SaveNotificationsConfig>>,
) -> Result<Json<Res<SaveNotificationsConfig>>, AppError> {
    info!("Saving notification settings");
    if state
        .db
        .get_global_settings()
        .await?
        .config_changes_disabled
    {
        return Ok(Json(SaveNotificationsConfigResponse {
            success: false,
            message: CHANGES_DISABLED_SAVE.to_string(),
        }));
    }
    save_config(state.db.pool(), &request.config).await?;
    Ok(Json(SaveNotificationsConfigResponse {
        success: true,
        message: "Configuration saved".to_string(),
    }))
}

/// POST /notifications/test
async fn test_notification(
    State(state): State<NotificationsState>,
) -> Result<Json<NotificationsTestResponse>, AppError> {
    let notification = Notification {
        title: "Keystone test".to_string(),
        message: "Notifications from your router are working.".to_string(),
        priority: Priority::Default,
        tag: "tada",
    };
    Ok(Json(match publish(&state.db, &notification).await {
        Ok(()) => NotificationsTestResponse {
            success: true,
            message: "Test notification sent".to_string(),
        },
        Err(error) => NotificationsTestResponse {
            success: false,
            message: format!("Failed to send: {error:#}"),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_comes_first_and_only_with_multicast_dns() {
        let addresses = vec!["192.168.1.1".to_string()];
        assert_eq!(
            subscribe_urls("router", true, &addresses),
            [
                format!("http://router.local:{NOTIFICATIONS_PORT}"),
                format!("http://192.168.1.1:{NOTIFICATIONS_PORT}"),
            ]
        );
        assert_eq!(
            subscribe_urls("router", false, &addresses),
            [format!("http://192.168.1.1:{NOTIFICATIONS_PORT}")]
        );
    }

    #[test]
    fn ipv6_addresses_are_bracketed() {
        assert_eq!(
            subscribe_urls("", false, &["fd00::1".to_string()]),
            [format!("http://[fd00::1]:{NOTIFICATIONS_PORT}")]
        );
    }
}
