//! Renaming a physical interface to a persistent custom name such as `wan0`.
//!
//! The configuration is the source of truth, so a rename first changes it and
//! the `.link` file that makes the name survive a reboot (both undoable), then
//! renames the live device, and finally runs the regular unified apply so every
//! service picks up the new name through its own, confirm-or-revert path.
//!
//! A networkd rollback restores the generated `.network` files but not the
//! device name or the `.link` file, and a rolled back configuration refers to
//! the old name again. Left alone, that would leave the interface unconfigured
//! under its new name. So while the apply awaits confirmation, a record of how
//! to undo the rename is kept in the database, and a rollback renames the
//! device back ([`undo_unconfirmed_rename`]). The record is written before the
//! live rename, so a daemon that stops half way undoes it at the next start.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use keystone_core::{BridgeConfig, InterfaceConfig, RenameInterfaceResponse, VlanConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{error, info, warn};

use crate::apply;
use crate::db::Database;
use crate::dhcp_session;
use crate::firewall::FirewallApplyManager;
use crate::networkd::{self, link};
use crate::sqm;
use crate::status;

const SYS_CLASS_NET: &str = "/sys/class/net";

/// Whether `name` is an enabled interface that runs a DHCPv4 client.
fn has_dhcpv4_client(configs: &[InterfaceConfig], name: &str) -> bool {
    configs
        .iter()
        .any(|config| config.name == name && config.enabled && dhcp_session::uses_dhcpv4(config))
}

/// Everything that decides whether a rename is allowed, gathered up front.
pub struct RenameContext<'a> {
    /// Physical interfaces present on the system.
    pub physical: &'a [String],
    /// Every device name present on the system, physical or not.
    pub system_names: &'a [String],
    pub configs: &'a [InterfaceConfig],
    pub vlans: &'a [VlanConfig],
    pub bridges: &'a [BridgeConfig],
}

/// Why `old` cannot be renamed to `new`, if it cannot.
pub fn check_rename(old: &str, new: &str, ctx: &RenameContext<'_>) -> Result<(), String> {
    keystone_core::validation::interface_name(old)?;
    keystone_core::validation::custom_interface_name(new)?;
    if old == new {
        return Err("The new name is the same as the current one".to_string());
    }
    if !ctx.physical.iter().any(|name| name == old) {
        return Err(format!(
            "{old} is not a physical network interface on this system"
        ));
    }
    if let Some(vlan) = ctx.vlans.iter().find(|v| v.parent_interface == old) {
        return Err(format!(
            "{old} is the parent of VLAN {}; remove the VLAN before renaming its parent",
            vlan.name
        ));
    }

    let mut taken: HashSet<&str> = ctx.system_names.iter().map(String::as_str).collect();
    taken.extend(ctx.configs.iter().map(|c| c.name.as_str()));
    taken.extend(ctx.vlans.iter().map(|v| v.name.as_str()));
    taken.extend(ctx.bridges.iter().map(|b| b.name.as_str()));
    taken.extend(
        ctx.bridges
            .iter()
            .flat_map(|b| b.members.iter().map(String::as_str)),
    );
    if taken.contains(new) {
        return Err(format!("The name {new} is already in use"));
    }
    Ok(())
}

/// The permanent hardware address in `ip -d -j link show` output. `ip` prints
/// `permaddr` only when it differs from the current address.
pub fn permanent_mac_from_ip_json(json: &str, name: &str) -> Result<String> {
    let links: Vec<Value> = serde_json::from_str(json).context("Unreadable `ip` output")?;
    let link = links
        .iter()
        .find(|link| link.get("ifname").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| anyhow!("{name} was not reported by `ip link`"))?;
    let mac = ["permaddr", "address"]
        .iter()
        .find_map(|key| link.get(*key).and_then(Value::as_str))
        .ok_or_else(|| anyhow!("{name} has no hardware address"))?;
    if !link::is_mac_address(mac) || mac == "00:00:00:00:00:00" {
        bail!("{name} has no usable hardware address ({mac:?}), so its name cannot be pinned");
    }
    Ok(mac.to_string())
}

pub(crate) async fn run_ip(args: &[&str]) -> Result<String> {
    let output = tokio::process::Command::new("ip")
        .args(args)
        .output()
        .await
        .context("Failed to start `ip`")?;
    if !output.status.success() {
        bail!(
            "`ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn permanent_mac(name: &str) -> Result<String> {
    let json = run_ip(&["-d", "-j", "link", "show", "dev", name]).await?;
    permanent_mac_from_ip_json(&json, name)
}

/// Whether the kernel reports the interface administratively up (IFF_UP).
fn is_admin_up(name: &str) -> bool {
    std::fs::read_to_string(Path::new(SYS_CLASS_NET).join(name).join("flags"))
        .ok()
        .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| flags & 0x1 != 0)
}

/// Rename the live device. A device must be down to change its name, so it is
/// taken down and, if it was up, brought back up under the new name.
async fn rename_live(old: &str, new: &str, hold: Duration) -> Result<()> {
    let was_up = is_admin_up(old);
    run_ip(&["link", "set", "dev", old, "down"]).await?;
    if let Err(error) = run_ip(&["link", "set", "dev", old, "name", new]).await {
        if was_up && let Err(up) = run_ip(&["link", "set", "dev", old, "up"]).await {
            warn!("Could not bring {old} back up after a failed rename: {up:#}");
        }
        return Err(error);
    }
    // After a DHCP release, the ISP needs a few quiet seconds to forget the
    // session before the interface asks for a new lease.
    if !hold.is_zero() {
        tokio::time::sleep(hold).await;
    }
    if was_up {
        run_ip(&["link", "set", "dev", new, "up"]).await?;
    }
    Ok(())
}

pub(crate) fn system_interface_names() -> Vec<String> {
    std::fs::read_dir(SYS_CLASS_NET)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// How to undo a rename whose apply awaits confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRename {
    pub old: String,
    pub new: String,
    pub link_change: link::LinkFileChange,
    /// Whether the interface runs a DHCPv4 client, whose lease is released and
    /// whose link stays down for a while before it asks for a new one.
    pub dhcp: bool,
    /// The lease before the rename, for when the current one cannot be read.
    pub lease: Option<dhcp_session::LeaseInfo>,
}

async fn save_pending(db: &Database, record: &PendingRename) -> Result<()> {
    let json = serde_json::to_string(record).context("Failed to encode the pending rename")?;
    db.save_pending_rename(&json).await
}

async fn load_pending(db: &Database) -> Result<Option<PendingRename>> {
    db.get_pending_rename()
        .await?
        .map(|json| serde_json::from_str(&json).context("Unreadable pending rename record"))
        .transpose()
}

/// Forget the undo record because its apply was confirmed or never became
/// pending. Failures are logged: the rename itself stands either way.
pub async fn forget_pending_rename(db: &Database) {
    if let Err(error) = db.clear_pending_rename().await {
        warn!("Could not clear the pending interface rename: {error:#}");
    }
}

/// What undoing a rename has to do to the live device.
#[derive(Debug, PartialEq, Eq)]
enum KernelUndo {
    /// The device still has the new name.
    RenameBack,
    /// The device already has the old name: the live rename never happened,
    /// or it was undone already.
    AlreadyOld,
    /// Neither name is present, for example because the NIC was removed.
    Missing,
}

fn kernel_undo(present: &[String], old: &str, new: &str) -> KernelUndo {
    let has = |name: &str| present.iter().any(|present| present == name);
    if has(old) {
        KernelUndo::AlreadyOld
    } else if has(new) {
        KernelUndo::RenameBack
    } else {
        KernelUndo::Missing
    }
}

/// Serialises undos: the networkd and firewall rollbacks of one apply can both
/// ask for one at the same moment.
static UNDO_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Undo the rename whose apply was rolled back, if there is one. Called for
/// every rollback; without a record it does nothing, so repeating it is
/// harmless. Failures are logged, and the record is cleared either way so a
/// later, unrelated rollback does not act on it.
pub async fn undo_unconfirmed_rename(db: &Database) {
    let _guard = UNDO_LOCK.lock().await;
    let record = match load_pending(db).await {
        Ok(Some(record)) => record,
        Ok(None) => return,
        Err(error) => {
            error!("Could not read the pending interface rename: {error:#}");
            forget_pending_rename(db).await;
            return;
        }
    };
    let (old, new) = (&record.old, &record.new);
    warn!("The rename of {old} to {new} was not confirmed, renaming it back");
    match undo(db, &record).await {
        Ok(()) => info!("Renamed {new} back to {old} after the rollback"),
        Err(error) => error!(
            "Renaming {new} back to {old} after the rollback failed: {error:#}. Check the interface from the console"
        ),
    }
    forget_pending_rename(db).await;
}

async fn undo(db: &Database, record: &PendingRename) -> Result<()> {
    let (old, new) = (record.old.as_str(), record.new.as_str());
    keystone_core::validation::interface_name(old).map_err(anyhow::Error::msg)?;
    keystone_core::validation::interface_name(new).map_err(anyhow::Error::msg)?;
    record.link_change.check_within(link::system_dir())?;

    // The persistent name first, so the NIC keeps its old name at the next
    // boot even if the rest fails.
    record.link_change.clone().revert()?;

    match kernel_undo(&system_interface_names(), old, new) {
        KernelUndo::RenameBack => rename_back(db, record).await?,
        KernelUndo::AlreadyOld => info!("{old} already has its old name"),
        KernelUndo::Missing => {
            warn!("Neither {old} nor {new} is present; only the configuration is restored")
        }
    }

    // The configuration may already be back at its baseline, in which case
    // nothing refers to the new name and this changes nothing.
    db.rename_interface_references(new, old).await?;

    // networkd picks the restored `.network` file up for the renamed device.
    // A reload reconfigures only links whose files changed.
    tokio::task::spawn_blocking(networkd::reload_networkd)
        .await
        .context("The networkd reload task failed")??;
    Ok(())
}

/// Rename the live device back, releasing its DHCP lease first as the rename
/// did.
async fn rename_back(db: &Database, record: &PendingRename) -> Result<()> {
    let (old, new) = (record.old.as_str(), record.new.as_str());
    match sqm::load_sqm_config(db.pool()).await {
        Ok(config) if config.interface == new || config.interface == old => {
            if let Err(error) = sqm::release_interface(db, new).await {
                warn!("Could not remove the shaper from {new}: {error:#}");
            }
        }
        Ok(_) => {}
        Err(error) => warn!("Could not read the SQM configuration: {error:#}"),
    }
    if !record.dhcp {
        return rename_live(new, old, Duration::ZERO).await;
    }

    // Wait for, rather than refuse on, a reset in progress: the rename must
    // be undone, and it must not overlap another link bounce.
    let _reset_guard = dhcp_session::lock_reset().await;
    let lease = match dhcp_session::read_lease(new).await {
        Ok(Some(lease)) => Some(lease),
        Ok(None) => record.lease.clone(),
        Err(error) => {
            warn!("Could not read the DHCP lease on {new}: {error:#}");
            record.lease.clone()
        }
    };
    if let Err(error) = dhcp_session::schedule_failsafes(&[new, old]).await {
        warn!("Could not schedule the link-up failsafe: {error:#}");
    }
    if let Some(lease) = &lease
        && let Err(error) = dhcp_session::release_lease(new, lease)
    {
        warn!("Could not release the DHCP lease on {new}: {error:#}");
    }
    let renamed = rename_live(new, old, dhcp_session::RESET_DOWN_TIME).await;
    dhcp_session::cancel_failsafes(&[new, old]).await;
    renamed
}

/// After a restart with nothing awaiting confirmation, settle a rename whose
/// apply was resolved while the daemon was down. A confirmed apply leaves the
/// `.network` file for the new name in place; a rolled back one restored the
/// old files, and a rename interrupted before its apply wrote none.
pub async fn settle_after_restart(db: &Database) {
    let record = match load_pending(db).await {
        Ok(Some(record)) => record,
        Ok(None) => return,
        Err(error) => {
            error!("Could not read the pending interface rename: {error:#}");
            forget_pending_rename(db).await;
            return;
        }
    };
    if networkd::get_network_filepath(&record.new).exists() {
        info!(
            "The rename of {} to {} was confirmed while the daemon was down",
            record.old, record.new
        );
        forget_pending_rename(db).await;
    } else {
        undo_unconfirmed_rename(db).await;
    }
}

fn refusal(message: impl Into<String>) -> RenameInterfaceResponse {
    RenameInterfaceResponse {
        success: false,
        message: message.into(),
        apply: None,
    }
}

/// Rename `old` to `new` and apply the configuration. Refusals and rolled-back
/// failures come back as an unsuccessful response; `Err` is for unexpected
/// failures after which nothing was left changed.
pub async fn rename_interface(
    db: &Database,
    firewall_manager: &Arc<FirewallApplyManager>,
    actor: Option<&str>,
    old: &str,
    new: &str,
) -> Result<RenameInterfaceResponse> {
    if db.get_global_settings().await?.config_changes_disabled {
        return Ok(refusal(
            "Configuration changes are disabled. Unlock in Settings to rename interfaces.",
        ));
    }
    if apply::pending_confirmation(firewall_manager)
        .await
        .is_some()
    {
        return Ok(refusal(apply::AWAITING_CONFIRMATION_MESSAGE));
    }

    let configs = db.get_interface_configs().await?;
    let vlans = db.get_all_vlans().await?;
    let bridges = db.get_all_bridges().await?;
    let physical = status::get_physical_interfaces();
    let system_names = system_interface_names();
    let context = RenameContext {
        physical: &physical,
        system_names: &system_names,
        configs: &configs,
        vlans: &vlans,
        bridges: &bridges,
    };
    if let Err(reason) = check_rename(old, new, &context) {
        return Ok(refusal(reason));
    }

    // An interface with a DHCPv4 lease would restart its client from a
    // DISCOVER while the ISP still holds the old lease, which some BNGs answer
    // by not routing. So the lease is released first and the link stays down
    // for a few seconds, as in `dhcp_session::start_reset`.
    let dhcp = has_dhcpv4_client(&configs, old);
    let _reset_guard = if dhcp {
        match dhcp_session::try_lock_reset() {
            Ok(guard) => Some(guard),
            Err(error) => return Ok(refusal(format!("{error:#}"))),
        }
    } else {
        None
    };
    let lease = if dhcp {
        dhcp_session::read_lease(old).await?
    } else {
        None
    };

    let mac = permanent_mac(old).await?;

    // Persistent name and configuration first: both can be undone, and the
    // pair is already consistent if the daemon stops before the live rename.
    let link_change = link::install(&mac, new).context("Failed to write the .link file")?;
    let record = PendingRename {
        old: old.to_string(),
        new: new.to_string(),
        link_change: link_change.clone(),
        dhcp,
        lease: lease.clone(),
    };
    // The undo record goes in before anything else changes, so no rename is
    // ever left that a rollback could not undo.
    let prepared = async {
        save_pending(db, &record).await?;
        db.rename_interface_references(old, new).await
    }
    .await;
    if let Err(error) = prepared {
        if let Err(revert) = link_change.revert() {
            warn!("Could not remove the .link file after a failed rename: {revert:#}");
        }
        forget_pending_rename(db).await;
        return Err(error);
    }

    // Shaping on the old name cannot follow a rename; it is set up again by
    // the apply below.
    let shaped = sqm::load_sqm_config(db.pool()).await?.interface == new;
    let live = async {
        if shaped {
            sqm::release_interface(db, old).await?;
        }
        let hold = match &lease {
            Some(lease) => {
                // The link is down under one name or the other until it is up.
                dhcp_session::schedule_failsafes(&[old, new]).await?;
                dhcp_session::release_lease(old, lease)?;
                dhcp_session::RESET_DOWN_TIME
            }
            None => Duration::ZERO,
        };
        rename_live(old, new, hold).await
    }
    .await;
    if let Err(error) = live {
        warn!("Renaming {old} to {new} failed, restoring the configuration: {error:#}");
        let restored = db.rename_interface_references(new, old).await;
        let unlinked = link_change.revert();
        forget_pending_rename(db).await;
        return Ok(refusal(match (restored, unlinked) {
            (Ok(()), Ok(())) => format!("Could not rename {old}: {error:#}"),
            (restored, unlinked) => format!(
                "Could not rename {old}: {error:#}. Restoring the previous configuration also failed ({}); check the interface settings",
                [restored.err(), unlinked.err()]
                    .into_iter()
                    .flatten()
                    .map(|e| format!("{e:#}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }));
    }
    info!("Renamed interface {old} to {new}");
    if lease.is_some() {
        dhcp_session::cancel_failsafes(&[old, new]).await;
    }

    let applied = apply::apply_all(db, firewall_manager, None, actor).await;
    // Only an apply that awaits confirmation can be rolled back; otherwise
    // the rename stands, as the configuration now does.
    if apply::pending_confirmation(firewall_manager)
        .await
        .is_none()
    {
        forget_pending_rename(db).await;
    }
    let applied = applied?;
    let released = if lease.is_some() {
        " Its DHCP lease was released first."
    } else {
        ""
    };
    let message = if applied.success {
        format!("Renamed {old} to {new}.{released} {}", applied.message)
    } else {
        format!(
            "Renamed {old} to {new}, but applying the configuration failed. {}",
            applied.message
        )
    };
    Ok(RenameInterfaceResponse {
        success: applied.success,
        message,
        apply: Some(applied),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn check(
        old: &str,
        new: &str,
        configs: &[InterfaceConfig],
        vlans: &[VlanConfig],
        bridges: &[BridgeConfig],
    ) -> Result<(), String> {
        let physical = strings(&["enp1s0", "enp2s0"]);
        let system = strings(&["lo", "enp1s0", "enp2s0", "br0"]);
        check_rename(
            old,
            new,
            &RenameContext {
                physical: &physical,
                system_names: &system,
                configs,
                vlans,
                bridges,
            },
        )
    }

    #[test]
    fn only_enabled_dhcpv4_interfaces_release_a_lease_on_rename() {
        let config =
            |name: &str, enabled: bool, dhcp_mode: keystone_core::DhcpMode| InterfaceConfig {
                name: name.into(),
                enabled,
                dhcp_mode,
                ..Default::default()
            };
        let configs = [
            config("wan", true, keystone_core::DhcpMode::Yes),
            config("v4", true, keystone_core::DhcpMode::Ipv4),
            config("off", false, keystone_core::DhcpMode::Yes),
            config("v6", true, keystone_core::DhcpMode::Ipv6),
            config("lan", true, keystone_core::DhcpMode::No),
        ];
        assert!(has_dhcpv4_client(&configs, "wan"));
        assert!(has_dhcpv4_client(&configs, "v4"));
        for name in ["off", "v6", "lan", "missing"] {
            assert!(!has_dhcpv4_client(&configs, name), "{name}");
        }
    }

    #[test]
    fn undoing_renames_the_device_back_only_while_it_has_the_new_name() {
        let present = strings(&["lo", "eth0", "lan1"]);
        assert_eq!(
            kernel_undo(&present, "eth1", "lan1"),
            KernelUndo::RenameBack
        );
        assert_eq!(
            kernel_undo(&present, "eth0", "wan0"),
            KernelUndo::AlreadyOld
        );
        assert_eq!(kernel_undo(&present, "eth2", "lan2"), KernelUndo::Missing);
    }

    #[tokio::test]
    async fn the_undo_record_survives_the_database() {
        let db = Database::new_in_memory().await.unwrap();
        let dir = std::env::temp_dir().join(format!("keystone-rename-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let record = PendingRename {
            old: "eth0".into(),
            new: "wan0".into(),
            link_change: link::install_in(&dir, "2c:f0:5d:3b:62:1a", "wan0").unwrap(),
            dhcp: true,
            lease: Some(dhcp_session::LeaseInfo {
                address: "100.64.1.2".parse().unwrap(),
                server: "100.64.0.1".parse().unwrap(),
                client_id: vec![1, 0x2c, 0xf0],
            }),
        };
        save_pending(&db, &record).await.unwrap();
        assert_eq!(load_pending(&db).await.unwrap(), Some(record));
        forget_pending_rename(&db).await;
        assert_eq!(load_pending(&db).await.unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_unreadable_record_is_dropped_without_touching_anything() {
        let db = Database::new_in_memory().await.unwrap();
        db.save_pending_rename("not a record").await.unwrap();
        undo_unconfirmed_rename(&db).await;
        assert_eq!(db.get_pending_rename().await.unwrap(), None);
    }

    #[tokio::test]
    async fn undoing_without_a_record_does_nothing() {
        let db = Database::new_in_memory().await.unwrap();
        undo_unconfirmed_rename(&db).await;
        settle_after_restart(&db).await;
        assert_eq!(db.get_pending_rename().await.unwrap(), None);
    }

    #[test]
    fn a_free_name_on_a_physical_interface_is_accepted() {
        assert_eq!(check("enp1s0", "wan0", &[], &[], &[]), Ok(()));
    }

    #[test]
    fn refuses_bad_or_unchanged_names() {
        assert!(check("enp1s0", "eth0", &[], &[], &[]).is_err());
        assert!(check("enp1s0", "wan 0", &[], &[], &[]).is_err());
        assert!(check("enp1s0", "enp1s0", &[], &[], &[]).is_err());
    }

    #[test]
    fn refuses_interfaces_that_are_not_physical() {
        assert!(check("br0", "lan0", &[], &[], &[]).is_err());
        assert!(check("enp9s0", "lan0", &[], &[], &[]).is_err());
    }

    #[test]
    fn refuses_names_already_in_use() {
        let config = InterfaceConfig {
            name: "wan0".into(),
            ..Default::default()
        };
        assert!(check("enp1s0", "wan0", &[config], &[], &[]).is_err());
        let vlan = VlanConfig {
            name: "wan0".into(),
            parent_interface: "enp2s0".into(),
            ..Default::default()
        };
        assert!(check("enp1s0", "wan0", &[], &[vlan], &[]).is_err());
        let bridge = BridgeConfig {
            name: "lan0".into(),
            members: strings(&["wan0"]),
            ..Default::default()
        };
        assert!(check("enp1s0", "wan0", &[], &[], std::slice::from_ref(&bridge)).is_err());
        assert!(check("enp1s0", "lan0", &[], &[], &[bridge]).is_err());
    }

    #[test]
    fn refuses_the_parent_of_a_vlan() {
        let vlan = VlanConfig {
            name: "vlan10".into(),
            parent_interface: "enp1s0".into(),
            ..Default::default()
        };
        let error = check("enp1s0", "wan0", &[], &[vlan], &[]).unwrap_err();
        assert!(error.contains("vlan10"), "{error}");
    }

    #[test]
    fn a_bridge_member_can_be_renamed() {
        let bridge = BridgeConfig {
            name: "br0".into(),
            members: strings(&["enp1s0"]),
            ..Default::default()
        };
        assert_eq!(check("enp1s0", "lan0", &[], &[], &[bridge]), Ok(()));
    }

    #[test]
    fn permanent_address_prefers_permaddr() {
        let json = r#"[
            {"ifname":"enp1s0","address":"2c:f0:5d:3b:62:1a"},
            {"ifname":"wlo1","address":"76:76:6b:d8:1a:5d","permaddr":"e4:5e:37:cb:c5:e6"},
            {"ifname":"lo","address":"00:00:00:00:00:00"}
        ]"#;
        assert_eq!(
            permanent_mac_from_ip_json(json, "enp1s0").unwrap(),
            "2c:f0:5d:3b:62:1a"
        );
        assert_eq!(
            permanent_mac_from_ip_json(json, "wlo1").unwrap(),
            "e4:5e:37:cb:c5:e6"
        );
        assert!(permanent_mac_from_ip_json(json, "lo").is_err());
        assert!(permanent_mac_from_ip_json(json, "missing").is_err());
        assert!(permanent_mac_from_ip_json("not json", "enp1s0").is_err());
    }
}
