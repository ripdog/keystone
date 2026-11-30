//! Undoing the configuration of an apply that was rolled back.
//!
//! A network rollback restores the generated files, but the saved
//! configuration stays as it was edited. That leaves the system and the
//! database disagreeing: the files describe the old setup while the
//! configuration (and everything that reads it, such as the LAN monitoring and
//! the address the web service binds) describes the new one. A rolled back
//! apply is therefore undone completely: the components it covered return to
//! their last applied configuration, and the services that apply without a
//! rollback timer (including mDNS, which the network apply configures) are
//! applied again from it.
//!
//! An interface rename is undone too, before anything else, because the
//! rolled back configuration names the interface by its old name.
//!
//! The configuration that is replaced is kept as a `pre_restore` snapshot, so
//! the rejected edits can still be brought back from the history page.

use anyhow::Result;
use keystone_core::changes::Component;
use tracing::{error, info, warn};

use crate::db::Database;
use crate::snapshots::{self, SnapshotStatus};
use crate::{blocky, caddy, dnsmasq, mdns, notifications, sqm, upnp, wireless};

/// Settle the snapshot of a rolled back apply session and undo its
/// configuration. Failures are logged: the rollback itself already happened.
pub async fn settle_rolled_back(db: &Database, session_id: &str) {
    // A rename changed the live device, which no rolled back file restores.
    // Undo it first, so the restored configuration finds its interface.
    crate::interface_rename::undo_unconfirmed_rename(db).await;
    let components = claim_rolled_back(db, session_id).await;
    if components.is_empty() {
        return;
    }
    match revert_configuration(db, &components).await {
        Ok(()) => reapply_services(db, &components).await,
        Err(error) => error!("Reverting the configuration after a rollback failed: {error:#}"),
    }
}

/// Mark a rolled back session's pending snapshots rolled back and return the
/// components they covered. The networkd and firewall rollbacks of one apply
/// both report the session, often at the same moment. Marking is a single
/// conditional update, so only one caller finds the snapshots still pending
/// and gets the components; the other gets none, and the configuration is
/// reverted once.
async fn claim_rolled_back(db: &Database, session_id: &str) -> Vec<Component> {
    let components = match snapshots::session_components(db, session_id).await {
        Ok(components) => components,
        Err(error) => {
            warn!("Could not read the components of rolled back session {session_id}: {error:#}");
            return Vec::new();
        }
    };
    match snapshots::resolve_session(db, session_id, SnapshotStatus::RolledBack).await {
        Ok(0) => Vec::new(),
        Ok(_) => components,
        Err(error) => {
            // The rollback happened either way, so its configuration is
            // still reverted.
            warn!("Failed to mark the snapshot of session {session_id} as rolled back: {error:#}");
            components
        }
    }
}

/// Return `components` to their last applied configuration in the database.
async fn revert_configuration(db: &Database, components: &[Component]) -> Result<()> {
    let mut plan: std::collections::BTreeMap<i64, Vec<Component>> = Default::default();
    // A component that was never applied returns to a fresh installation's.
    let mut unapplied = Vec::new();
    for &component in components {
        match snapshots::baseline_for(db, component, &[]).await? {
            Some(baseline) => plan.entry(baseline.id).or_default().push(component),
            None => unapplied.push(component),
        }
    }
    let plan: Vec<_> = plan.into_iter().collect();
    snapshots::restore_plan(db, &plan, &unapplied, None).await?;
    info!("Returned {components:?} to the last applied configuration after a rollback");
    Ok(())
}

/// Apply again the services whose files a network rollback does not restore:
/// they were written by the rolled back apply and still describe it.
async fn reapply_services(db: &Database, components: &[Component]) {
    let wanted = |component| components.contains(&component);
    macro_rules! reapply {
        ($component:expr, $name:literal, $call:expr) => {
            if wanted($component) {
                match $call.await {
                    Ok(()) => info!("{}: applied again after a rollback", $name),
                    Err(error) => warn!("{} could not be applied again: {error:#}", $name),
                }
            }
        };
    }
    // mDNS is part of the network apply, but its avahi configuration is not
    // among the files a network rollback restores.
    reapply!(Component::Networkd, "mDNS", async {
        mdns::apply(&db.get_interface_configs().await?).await
    });
    reapply!(Component::Sqm, "SQM", sqm::apply_saved(db));
    reapply!(Component::Upnp, "UPnP", upnp::apply_saved(db));
    reapply!(Component::Blocky, "Blocky", blocky::apply_saved(db));
    reapply!(Component::Wireless, "Wireless", wireless::apply_saved(db));
    reapply!(
        Component::Dnsmasq,
        "dnsmasq",
        dnsmasq::apply_dnsmasq_config(db.pool())
    );
    reapply!(
        Component::Caddy,
        "Caddy",
        caddy::apply_caddy_config(db.pool())
    );
    reapply!(
        Component::Notifications,
        "Notifications",
        notifications::apply_saved(db)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshots::SnapshotKind;
    use crate::snapshots::tests::{Scratch, open};
    use keystone_core::wireless::WirelessConfig;

    async fn dnsmasq_cache_size(db: &Database) -> i64 {
        sqlx::query_scalar("SELECT cache_size FROM dnsmasq_config WHERE id = 1")
            .fetch_one(db.pool())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_rolled_back_apply_returns_its_components_to_the_applied_configuration() {
        let scratch = Scratch::new();
        let db = open(&scratch).await;

        // Applied: wireless is not part of the first baseline, as on a router
        // that was upgraded to a version with Wi-Fi support.
        let applied: Vec<Component> = Component::ALL
            .into_iter()
            .filter(|c| *c != Component::Wireless)
            .collect();
        snapshots::record_applied(&db, None, None, &applied, "baseline").await;
        let before = dnsmasq_cache_size(&db).await;

        // The rejected apply: edits to dnsmasq and a new access point.
        sqlx::query("UPDATE dnsmasq_config SET cache_size = ? WHERE id = 1")
            .bind(before + 7)
            .execute(db.pool())
            .await
            .unwrap();
        wireless::db::save_wireless_config(
            db.pool(),
            &WirelessConfig {
                enabled: false,
                interface: "wlan0".to_string(),
                ..WirelessConfig::default()
            },
        )
        .await
        .unwrap();
        snapshots::record_applied(
            &db,
            None,
            Some("s1"),
            &[Component::Dnsmasq, Component::Wireless],
            "rejected",
        )
        .await;

        let components = snapshots::session_components(&db, "s1").await.unwrap();
        assert_eq!(components, vec![Component::Wireless, Component::Dnsmasq]);
        snapshots::settle_session(&db, "s1", SnapshotStatus::RolledBack).await;
        revert_configuration(&db, &components).await.unwrap();

        assert_eq!(dnsmasq_cache_size(&db).await, before);
        assert_eq!(
            wireless::load_wireless_config(db.pool()).await.unwrap(),
            WirelessConfig::default()
        );
        // The rejected configuration is kept in history.
        let kept = snapshots::list_snapshots(&db).await.unwrap();
        assert!(kept.iter().any(|s| s.kind == SnapshotKind::PreRestore));
    }

    #[tokio::test]
    async fn an_apply_rolled_back_while_the_daemon_was_down_is_reverted_at_startup() {
        let scratch = Scratch::new();
        let db = open(&scratch).await;
        snapshots::record_applied(&db, None, None, &Component::ALL, "baseline").await;
        let before = dnsmasq_cache_size(&db).await;
        sqlx::query("UPDATE dnsmasq_config SET cache_size = ? WHERE id = 1")
            .bind(before + 7)
            .execute(db.pool())
            .await
            .unwrap();
        snapshots::record_applied(&db, None, Some("s1"), &[Component::Dnsmasq], "rejected").await;

        // Its rollback timer expired while the daemon was down, so no session
        // is live at startup.
        let rolled_back = snapshots::reconcile_on_startup(&db, &[]).await.unwrap();
        assert_eq!(rolled_back, vec!["s1".to_string()]);
        let components = claim_rolled_back(&db, "s1").await;
        assert_eq!(components, vec![Component::Dnsmasq]);
        revert_configuration(&db, &components).await.unwrap();

        assert_eq!(dnsmasq_cache_size(&db).await, before);
        assert!(
            snapshots::reconcile_on_startup(&db, &[])
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_session_rolled_back_twice_is_claimed_once() {
        let scratch = Scratch::new();
        let db = open(&scratch).await;
        snapshots::record_applied(&db, None, None, &Component::ALL, "baseline").await;
        snapshots::record_applied(
            &db,
            None,
            Some("s1"),
            &[Component::Networkd, Component::Firewall],
            "rejected",
        )
        .await;

        // The networkd and firewall timers of one apply both report it.
        let (first, second) =
            tokio::join!(claim_rolled_back(&db, "s1"), claim_rolled_back(&db, "s1"));
        let mut claims = [first, second];
        claims.sort();
        assert_eq!(
            claims,
            [Vec::new(), vec![Component::Networkd, Component::Firewall]]
        );
        assert!(claim_rolled_back(&db, "s1").await.is_empty());
        assert!(claim_rolled_back(&db, "unknown").await.is_empty());
    }
}
