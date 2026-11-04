//! Applying notifications: `server.yml` and `keystone-ntfy.service`.
//!
//! When enabled the configuration is written and the service is enabled and
//! restarted. When disabled the service is stopped and disabled and the
//! configuration is removed. The caller records the snapshot.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use keystone_core::SystemdActiveState;
use tracing::{info, warn};

use super::config::{NTFY_BINARY_PATH, NTFY_CONFIG_DIR, NTFY_CONFIG_PATH, render_config};
use super::db::{load_config, load_or_create_credentials};
use crate::db::Database;
use crate::systemd;

/// The unit Keystone owns. It is shipped with Keystone, not with ntfysh.
const SERVICE: &str = "keystone-ntfy.service";
/// ntfy exits at once on a configuration it cannot load. systemd reports a
/// restart as done before that happens, so the service is checked again after
/// this delay.
const STARTUP_CHECK_DELAY: Duration = Duration::from_secs(2);

pub const BINARY_MISSING_MESSAGE: &str =
    "ntfy is not installed. Install ntfysh from the AUR to use LAN notifications.";

/// Whether `/usr/bin/ntfy` exists.
pub fn binary_installed() -> bool {
    Path::new(NTFY_BINARY_PATH).is_file()
}

pub fn binary_message(installed: bool) -> &'static str {
    if installed {
        "ntfy is installed."
    } else {
        BINARY_MISSING_MESSAGE
    }
}

/// Bring the system to the saved configuration. The caller records the snapshot.
pub async fn apply_saved(db: &Database) -> Result<()> {
    let config = load_config(db.pool()).await?;
    if config.enabled {
        apply_enabled(db).await?;
    } else {
        disable().await?;
    }
    info!("Notifications applied: enabled={}", config.enabled);
    Ok(())
}

async fn apply_enabled(db: &Database) -> Result<()> {
    if !binary_installed() {
        bail!("{BINARY_MISSING_MESSAGE}");
    }
    let credentials = load_or_create_credentials(db.pool()).await?;
    write_config(&render_config(&credentials))?;

    systemd::enable_unit(SERVICE)
        .await
        .context("failed to enable keystone-ntfy.service")?;
    systemd::restart_unit(SERVICE)
        .await
        .context("failed to restart keystone-ntfy.service")?;

    tokio::time::sleep(STARTUP_CHECK_DELAY).await;
    if !service_active().await {
        bail!(
            "keystone-ntfy.service is not running after the restart; see journalctl -u keystone-ntfy"
        );
    }
    Ok(())
}

/// Stop ntfy and remove what Keystone wrote for it. An ntfy that was never
/// installed or enabled is not an error.
async fn disable() -> Result<()> {
    if service_active().await
        && let Err(error) = systemd::stop_unit(SERVICE).await
    {
        warn!("Stopping keystone-ntfy failed: {error:#}");
    }
    if let Err(error) = systemd::disable_unit(SERVICE).await {
        info!("keystone-ntfy not disabled: {error:#}");
    }
    match fs::remove_file(NTFY_CONFIG_PATH) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to remove {NTFY_CONFIG_PATH}")),
    }
}

/// Write `server.yml` through a temporary file in the same directory, so the
/// service never reads a partial file. ntfy runs as a dynamic user, so the file
/// is world-readable. The token in it can only publish to the Keystone topic.
fn write_config(content: &str) -> Result<()> {
    fs::create_dir_all(NTFY_CONFIG_DIR)
        .with_context(|| format!("failed to create {NTFY_CONFIG_DIR}"))?;
    let temporary = Path::new(NTFY_CONFIG_DIR).join(".server.yml.tmp");
    fs::write(&temporary, content)
        .with_context(|| format!("failed to write {}", temporary.display()))?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("failed to set permissions on {}", temporary.display()))?;
    fs::rename(&temporary, NTFY_CONFIG_PATH)
        .with_context(|| format!("failed to install {NTFY_CONFIG_PATH}"))?;
    Ok(())
}

/// The `server.yml` text that apply would write, or empty while disabled. Used
/// by the pending-changes diff, so it matches apply.
pub async fn preview_config(db: &Database) -> Result<String> {
    if !load_config(db.pool()).await?.enabled {
        return Ok(String::new());
    }
    let credentials = load_or_create_credentials(db.pool()).await?;
    Ok(render_config(&credentials))
}

/// Whether `keystone-ntfy.service` is active, read from systemd over D-Bus.
pub async fn service_active() -> bool {
    match systemd::get_unit_detail(SERVICE).await {
        Ok(Some(detail)) => detail.unit.active_state == SystemdActiveState::Active,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_binary_message_names_the_package() {
        assert!(binary_message(false).contains("ntfysh"));
        assert!(!binary_message(true).contains("not installed"));
    }

    /// The daemon's sandbox must let it write the configuration: the directory
    /// has to exist before the sandbox is built and be writable inside it.
    #[test]
    fn the_daemon_unit_can_write_the_configuration() {
        let unit = include_str!("../../../packaging/arch/keystone-daemon.service");
        let directory = NTFY_CONFIG_DIR.trim_start_matches("/etc/");
        assert!(unit.lines().any(|line| {
            line.strip_prefix("ConfigurationDirectory=")
                .is_some_and(|dirs| dirs.split_whitespace().any(|dir| dir == directory))
        }));
        assert!(unit.lines().any(|line| {
            line.strip_prefix("ReadWritePaths=")
                .is_some_and(|paths| paths.split_whitespace().any(|path| path == NTFY_CONFIG_DIR))
        }));
    }

    /// ntfy needs its state directory, and must be unable to reach anything
    /// but loopback whatever its configuration says.
    #[test]
    fn the_service_unit_confines_ntfy_to_loopback() {
        let unit = include_str!("../../../packaging/arch/keystone-ntfy.service");
        for line in [
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "DynamicUser=yes",
            "StateDirectory=keystone-ntfy",
        ] {
            assert!(unit.lines().any(|candidate| candidate == line), "{line}");
        }
        assert!(unit.contains(NTFY_CONFIG_PATH));
        assert!(unit.contains(NTFY_BINARY_PATH));
    }
}
