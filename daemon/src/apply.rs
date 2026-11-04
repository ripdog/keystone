//! Unified configuration apply module
//!
//! This module provides a single function to apply all configuration changes
//! to the router at once, ensuring consistency across all services.

use std::sync::Arc;

use anyhow::{Context, Result};
use keystone_core::changes::Component;
use keystone_core::{ApplyComponentResults, ComponentResult};
use tracing::{error, info, warn};

use crate::blocky;
use crate::caddy;
use crate::db::Database;
use crate::dnsmasq;
use crate::firewall::DEFAULT_CONFIRM_TIMEOUT_SECS;
use crate::firewall::FirewallApplyManager;
use crate::networkd::NetworkdApplyManager;
use crate::notifications;
use crate::snapshots;
use crate::sqm;
use crate::upnp;
use crate::wireless;

/// Re-export the result type for use by main.rs
pub use keystone_core::ApplyAllResponse as ApplyAllResult;

/// Refusal given by every apply while an applied change awaits confirmation.
pub(crate) const AWAITING_CONFIRMATION_MESSAGE: &str = "A configuration change is awaiting confirmation. Confirm or roll back the previous change first.";

/// The first apply that awaits confirmation, if any. Every apply route calls
/// this before it touches the system: while a confirmation is pending, applying
/// more would run part of the configuration on top of an unconfirmed one.
pub(crate) async fn pending_confirmation(
    firewall: &FirewallApplyManager,
) -> Option<crate::networkd::PendingInfo> {
    firewall.awaiting_confirmation().await.into_iter().next()
}

// Helper functions for creating ComponentResult values
fn component_success(message: impl Into<String>) -> ComponentResult {
    ComponentResult {
        success: true,
        message: message.into(),
        skipped: false,
    }
}

fn component_failure(message: impl Into<String>) -> ComponentResult {
    ComponentResult {
        success: false,
        message: message.into(),
        skipped: false,
    }
}

fn component_skipped(message: impl Into<String>) -> ComponentResult {
    ComponentResult {
        success: true,
        message: message.into(),
        skipped: true,
    }
}

/// Apply all configuration to the router
///
/// This function applies configuration in a specific order:
/// 1. First check if config changes are disabled
/// 2. Apply networkd configuration (interfaces, VLANs, bridges)
/// 3. Apply firewall configuration (with rollback protection)
/// 4. Apply traffic shaping (SQM / CAKE)
/// 5. Apply UPnP / NAT-PMP (miniupnpd)
/// 6. Apply DNS filtering and encrypted upstream DNS (Blocky), before dnsmasq
///    so that dnsmasq never forwards to a Blocky that is not running
/// 7. Apply dnsmasq configuration (DNS/DHCP)
/// 8. Apply Caddy configuration (web server)
/// 9. Apply LAN notifications (ntfy)
///
/// If any component fails, subsequent components are still attempted to avoid
/// leaving the system in an inconsistent state. A configuration snapshot is
/// recorded only when every component succeeded.
pub async fn apply_all(
    db: &Database,
    firewall_manager: &Arc<FirewallApplyManager>,
    firewall_timeout_secs: Option<u64>,
    actor: Option<&str>,
) -> Result<ApplyAllResult> {
    info!("Starting unified configuration apply");

    // Check if configuration changes are disabled
    let global_settings = db.get_global_settings().await?;
    if global_settings.config_changes_disabled {
        return Ok(ApplyAllResult {
            success: false,
            message: "Configuration changes are disabled. Unlock in Settings to apply changes."
                .to_string(),
            components: ApplyComponentResults::default(),
            firewall_pending_confirmation: false,
            firewall_confirm_deadline: None,
            firewall_session_id: None,
            networkd_pending_confirmation: false,
        });
    }

    // Refuse before touching anything. A confirmation already pending means the
    // system runs an unconfirmed configuration; applying the rest now would
    // leave some components on the new state and the firewall on the old one.
    if let Some(session) = pending_confirmation(firewall_manager).await {
        return Ok(ApplyAllResult {
            success: false,
            message: AWAITING_CONFIRMATION_MESSAGE.to_string(),
            components: ApplyComponentResults::default(),
            firewall_pending_confirmation: true,
            firewall_confirm_deadline: Some(session.deadline),
            firewall_session_id: Some(session.session_id.clone()),
            networkd_pending_confirmation: firewall_manager
                .networkd()
                .pending_info()
                .await
                .is_some(),
        });
    }

    let mut components = ApplyComponentResults::default();
    let mut all_success = true;

    // 1. Apply networkd configuration
    info!("Applying networkd configuration...");
    let networkd_manager = firewall_manager.networkd();
    let mut networkd_pending = false;
    components.networkd = match apply_networkd_config(db, networkd_manager).await {
        Ok((msg, pending)) => {
            info!("Networkd: {}", msg);
            networkd_pending = pending;
            component_success(msg)
        }
        Err(e) => {
            error!("Networkd failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // 2. Apply firewall configuration
    info!("Applying firewall configuration...");
    let firewall_result = firewall_manager.apply(firewall_timeout_secs).await;
    let (firewall_pending, firewall_deadline, firewall_session) = match &firewall_result {
        Ok(resp) if resp.success => {
            info!("Firewall: {}", resp.message);
            components.firewall = component_success(&resp.message);
            (
                resp.pending_confirmation,
                resp.confirm_deadline,
                resp.session_id.clone(),
            )
        }
        Ok(resp) => {
            // Apply returned success=false (e.g., another apply pending)
            warn!("Firewall: {}", resp.message);
            if resp.pending_confirmation {
                // There's already a pending apply, not a failure
                components.firewall = component_skipped(&resp.message);
            } else {
                all_success = false;
                components.firewall = component_failure(&resp.message);
            }
            (
                resp.pending_confirmation,
                resp.confirm_deadline,
                resp.session_id.clone(),
            )
        }
        Err(e) => {
            error!("Firewall failed: {e:#}");
            all_success = false;
            components.firewall = component_failure(format!("{e:#}"));
            (false, None, None)
        }
    };

    // Share the firewall's confirmation session so one confirm covers both.
    // If only networkd is pending, report its session in the same fields.
    let mut firewall_pending = firewall_pending;
    let mut firewall_deadline = firewall_deadline;
    let mut firewall_session = firewall_session;
    if networkd_pending {
        match (&firewall_session, firewall_deadline) {
            (Some(session), Some(deadline)) if firewall_pending => {
                networkd_manager.adopt(session, deadline).await;
            }
            _ => {
                if let Some(info) = networkd_manager.pending_info().await {
                    firewall_pending = true;
                    firewall_deadline = Some(info.deadline);
                    firewall_session = Some(info.session_id);
                }
            }
        }
    }

    // 4. Apply traffic shaping (tc qdiscs on the WAN and its IFB device)
    info!("Applying SQM configuration...");
    components.sqm = match sqm::apply_saved(db).await {
        Ok(()) => {
            info!("SQM: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("SQM failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // Apply UPnP (miniupnpd configuration, its nftables table and service)
    info!("Applying UPnP configuration...");
    components.upnp = match upnp::apply_saved(db).await {
        Ok(()) => {
            info!("UPnP: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("UPnP failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // Apply DNS filtering (Blocky), which dnsmasq may forward queries to
    info!("Applying Blocky configuration...");
    components.blocky = match blocky::apply_saved(db).await {
        Ok(()) => {
            info!("Blocky: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("Blocky failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // Apply the Wi-Fi access point. networkd has already created its bridge.
    info!("Applying wireless configuration...");
    components.wireless = match wireless::apply_saved(db).await {
        Ok(()) => {
            info!("Wireless: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("Wireless failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // 5. Apply dnsmasq configuration
    info!("Applying dnsmasq configuration...");
    components.dnsmasq = match dnsmasq::apply_dnsmasq_config(db.pool()).await {
        Ok(()) => {
            info!("Dnsmasq: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("Dnsmasq failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // 6. Apply Caddy configuration
    info!("Applying Caddy configuration...");
    components.caddy = match caddy::apply_caddy_config(db.pool()).await {
        Ok(()) => {
            info!("Caddy: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("Caddy failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // 7. Apply LAN notifications (ntfy)
    info!("Applying notification configuration...");
    components.notifications = match notifications::apply_saved(db).await {
        Ok(()) => {
            info!("Notifications: applied successfully");
            component_success("Applied successfully")
        }
        Err(e) => {
            error!("Notifications failed: {e:#}");
            all_success = false;
            component_failure(format!("{e:#}"))
        }
    };

    // Build summary message
    let message = if all_success {
        if firewall_pending {
            "Configuration applied. Changes require confirmation or they will be rolled back."
                .to_string()
        } else {
            "All configuration applied successfully.".to_string()
        }
    } else {
        format_failed_components(&components)
    };

    info!("Unified apply complete: {}", message);

    if all_success {
        let pending_session = if firewall_pending {
            firewall_session.as_deref()
        } else {
            None
        };
        // A firewall skipped because another apply still awaits confirmation
        // did not take this configuration, so it is not part of this baseline.
        let mut applied = vec![
            Component::Networkd,
            Component::Sqm,
            Component::Upnp,
            Component::Blocky,
            Component::Wireless,
            Component::Dnsmasq,
            Component::Caddy,
            Component::Notifications,
        ];
        if !components.firewall.skipped {
            applied.push(Component::Firewall);
        }
        snapshots::record_applied(db, actor, pending_session, &applied, "unified apply").await;
    }

    Ok(ApplyAllResult {
        success: all_success,
        message,
        components,
        firewall_pending_confirmation: firewall_pending,
        firewall_confirm_deadline: firewall_deadline,
        firewall_session_id: firewall_session,
        networkd_pending_confirmation: networkd_pending,
    })
}

/// Format the component-specific errors instead of discarding their diagnostics.
/// The CLI setup wizard displays this summary verbatim on activation failure.
fn format_failed_components(components: &ApplyComponentResults) -> String {
    let failures = [
        ("networkd", &components.networkd),
        ("firewall", &components.firewall),
        ("sqm", &components.sqm),
        ("upnp", &components.upnp),
        ("blocky", &components.blocky),
        ("wireless", &components.wireless),
        ("dnsmasq", &components.dnsmasq),
        ("caddy", &components.caddy),
        ("notifications", &components.notifications),
    ]
    .into_iter()
    .filter(|(_, result)| !result.success && !result.skipped)
    .collect::<Vec<_>>();

    let names = failures.iter().map(|(name, _)| *name).collect::<Vec<_>>();
    let details = failures
        .iter()
        .map(|(name, result)| format!("  {name}: {}", result.message))
        .collect::<Vec<_>>();

    format!(
        "Some components failed: {}\n{}",
        names.join(", "),
        details.join("\n")
    )
}

/// Apply networkd configuration (interfaces, VLANs, bridges). The flag reports
/// whether the change now awaits confirmation.
async fn apply_networkd_config(
    db: &Database,
    manager: &NetworkdApplyManager,
) -> Result<(String, bool)> {
    let configs = db.get_interface_configs().await?;
    let vlans = db.get_all_vlans().await?;
    let bridges = db.get_all_bridges().await?;
    let applied = manager
        .apply(&configs, &vlans, &bridges, DEFAULT_CONFIRM_TIMEOUT_SECS)
        .await?;
    let summary = applied.summary;

    // mDNS is an interface setting, so it is applied with the interfaces.
    crate::mdns::apply(&configs)
        .await
        .context("failed to apply mDNS")?;

    Ok((
        format!(
            "Applied {} interfaces, {} VLANs, {} bridges",
            summary.interfaces, summary.vlans, summary.bridges
        ),
        applied.pending.is_some(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pending_confirmation_reports_only_a_live_apply() {
        let db = crate::db::Database::new_in_memory().await.unwrap();
        let networkd = Arc::new(NetworkdApplyManager::system());
        let firewall = FirewallApplyManager::new(Arc::new(db), networkd);
        assert!(pending_confirmation(&firewall).await.is_none());

        firewall.seed_pending_for_test("live", u64::MAX / 2).await;
        let pending = pending_confirmation(&firewall)
            .await
            .expect("the seeded apply is live");
        assert_eq!(pending.session_id, "live");
        assert_eq!(pending.deadline, u64::MAX / 2);
    }

    #[test]
    fn apply_error_summary_includes_component_diagnostics() {
        let components = ApplyComponentResults {
            networkd: component_failure("systemctl reload failed"),
            firewall: component_success("applied"),
            sqm: component_success("applied"),
            upnp: component_success("applied"),
            blocky: component_success("applied"),
            wireless: component_success("applied"),
            dnsmasq: component_failure("address already in use"),
            caddy: component_skipped("not configured"),
            notifications: component_success("applied"),
        };
        assert_eq!(
            format_failed_components(&components),
            "Some components failed: networkd, dnsmasq\n  networkd: systemctl reload failed\n  dnsmasq: address already in use"
        );
    }
}
