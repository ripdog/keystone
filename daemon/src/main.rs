//! Keystone Daemon
//!
//! The privileged backend service that runs as root and performs system mutations.
//! Listens only on a Unix Domain Socket for security.

mod apply;
mod auth;
mod blackhole;
mod blocky;
mod bridge_convert;
mod caddy;
mod capture;
mod changes;
mod client_traffic;
mod clients;
mod config;
mod config_validation;
mod consistency;
mod dashboard;
mod db;
mod dhcp_session;
mod diagnostics;
mod dnsmasq;
mod firewall;
mod gateway;
mod interface_rename;
mod interfaces;
mod live;
mod log_level;
mod logs;
mod mdns;
mod networkd;
mod notifications;
mod rollback;
mod session;
mod snapshot_validation;
mod snapshots;
mod soho;
mod sqm;
mod ssh;
mod status;
mod sysinfo;
mod systemd;
mod traffic;
mod upnp;
mod users;
mod wireless;
mod wizard;

use auth::AuthManager;
use axum::{
    Json, Router,
    extract::{Extension, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use config::Config;
use db::Database;
use keystone_core::api::{ConfirmNetworkd, Endpoint, Login, Req, Res, SaveGlobalSettings};
use keystone_core::{
    ApplyConfigResponse, CheckCategory, CheckSeverity, CompleteSetupResponse,
    GlobalSettingsResponse, SaveGlobalSettingsResponse, SystemCheck, SystemStatusResponse,
};
use session::{auth_middleware, login, logout};
use std::path::Path;
use std::sync::Arc;
use tokio::net::UnixListener;
use tower::ServiceExt;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, info, warn};

const DEV_HTTP_ADDR: &str = "127.0.0.1:3000";

/// Username of the authenticated caller, set by the auth middleware and used
/// to attribute configuration snapshots.
#[derive(Clone)]
pub struct Actor(pub String);

#[derive(Clone)]
struct AppState {
    auth: Arc<AuthManager>,
    db: Database,
    firewall_manager: Arc<firewall::FirewallApplyManager>,
    gateways: gateway::GatewaySnapshot,
    traffic: traffic::TrafficSnapshot,
    client_traffic: client_traffic::ClientTrafficSnapshot,
    login_slots: Arc<tokio::sync::Semaphore>,
    login_limiter: Arc<tokio::sync::Mutex<session::LoginLimiter>>,
}

impl AppState {
    fn new(
        auth: Arc<AuthManager>,
        db: Database,
        firewall_manager: Arc<firewall::FirewallApplyManager>,
    ) -> Self {
        Self {
            auth,
            gateways: gateway::start(db.clone(), notifications::Notifier::start(db.clone())),
            traffic: traffic::start(),
            client_traffic: client_traffic::start(db.clone()),
            db,
            firewall_manager,
            login_slots: Arc::new(tokio::sync::Semaphore::new(session::LOGIN_SLOTS)),
            login_limiter: Arc::new(tokio::sync::Mutex::new(session::LoginLimiter::new())),
        }
    }
}

#[cfg(test)]
impl AppState {
    /// State over `db` with a fixed signing key and no system access beyond
    /// what the background samplers read.
    pub(crate) async fn for_tests(db: Database) -> Arc<Self> {
        let networkd = Arc::new(networkd::NetworkdApplyManager::system());
        let firewall = Arc::new(firewall::FirewallApplyManager::new(
            Arc::new(db.clone()),
            networkd,
        ));
        Arc::new(AppState::new(
            Arc::new(AuthManager::new(&[7; 32]).unwrap()),
            db,
            firewall,
        ))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    log_level::init();

    info!("Starting Keystone Daemon");

    // Check if running as root
    if !nix::unistd::Uid::effective().is_root() {
        error!("Daemon must run as root");
        anyhow::bail!("This daemon requires root privileges");
    }

    // Initialize database
    let db = Database::new().await?;
    info!("Database initialized");

    // The level chosen in the web UI replaces the startup default.
    match db.get_global_settings().await {
        Ok(settings) => log_level::apply(settings.log_level),
        Err(error) => warn!("Failed to load log level, keeping the default: {error:#}"),
    }

    // Get or create JWT key from database
    let jwt_key = db.get_or_create_jwt_key().await?;

    // Initialize authentication manager with persistent key
    let auth_manager = Arc::new(AuthManager::new(&jwt_key)?);
    info!("Authentication system initialized");

    let config = Config::load().unwrap_or_else(|err| {
        warn!("Failed to load config file, using defaults: {}", err);
        Config::default()
    });

    // No network-accessible bootstrap account. The first administrator must be
    // created locally using: sudo keystonectl bootstrap-admin
    if db.get_users().await?.is_empty() {
        warn!("No administrator configured. Run 'sudo keystonectl bootstrap-admin' locally.");
    }

    let socket_path = config.daemon.socket_path.clone();
    if let Some(parent) = Path::new(&socket_path).parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        warn!(
            "Failed to ensure runtime directory {}: {}",
            parent.display(),
            err
        );
    }

    // Never allow the unprivileged web account to replace the socket itself.
    if let Some(parent) = Path::new(&socket_path).parent() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))?;
    }

    // Remove old socket if it exists
    if Path::new(&socket_path).exists() {
        warn!("Removing existing socket at {}", socket_path);
        std::fs::remove_file(&socket_path)?;
    }

    // Networkd rollbacks performed by its timer also settle the matching
    // configuration snapshot.
    let snapshot_db = db.clone();
    let networkd_apply_manager = Arc::new(
        networkd::NetworkdApplyManager::system().with_rollback_listener(Arc::new(
            move |session: &str| {
                let db = snapshot_db.clone();
                let session = session.to_owned();
                tokio::spawn(async move {
                    rollback::settle_rolled_back(&db, &session).await;
                });
            },
        )),
    );

    // Create the firewall apply manager
    let firewall_apply_manager = Arc::new(firewall::FirewallApplyManager::new(
        Arc::new(db.clone()),
        networkd_apply_manager.clone(),
    ));

    // Restore or re-arm any unconfirmed networkd change from a previous run.
    networkd_apply_manager.init().await?;
    info!("Networkd apply manager initialized");

    // Initialize firewall manager (check for pending rollbacks from previous run)
    firewall_apply_manager.init().await?;
    info!("Firewall apply manager initialized");

    // An interface rename whose apply was resolved, or never made, while the
    // daemon was down: undo it unless it was confirmed. A rename still
    // awaiting confirmation is undone by its rollback, if it comes to that.
    if apply::pending_confirmation(&firewall_apply_manager)
        .await
        .is_none()
    {
        interface_rename::settle_after_restart(&db).await;
    }

    // Reconcile configuration snapshots with the apply sessions restored above.
    // Snapshot bookkeeping must never stop the daemon from starting.
    let mut live_sessions = Vec::new();
    if let Some(info) = networkd_apply_manager.pending_info().await {
        live_sessions.push(info.session_id);
    }
    let firewall_status = firewall_apply_manager.status().await;
    if firewall_status.pending_confirmation
        && let Some(session) = firewall_status.session_id
        && !live_sessions.contains(&session)
    {
        live_sessions.push(session);
    }
    match snapshots::reconcile_on_startup(&db, &live_sessions).await {
        // Startup restored their files and ruleset; return the configuration
        // to match, as a rollback while running does.
        Ok(rolled_back) => {
            for session in rolled_back {
                warn!("Apply session {session} was rolled back while the daemon was down");
                rollback::settle_rolled_back(&db, &session).await;
            }
        }
        Err(error) => warn!("Failed to reconcile configuration snapshots: {error:#}"),
    }
    ssh::start_reconciler(db.clone());
    caddy::start_reconciler(db.pool().clone());
    sqm::start_reconciler(db.clone());
    upnp::start_reconciler(db.clone());

    let state = Arc::new(AppState::new(
        auth_manager,
        db.clone(),
        firewall_apply_manager.clone(),
    ));

    // Pending-change and snapshot routes share the firewall's pending state
    // so they can refuse to run while an apply awaits confirmation.
    let changes_state = changes::ChangesState {
        db: db.clone(),
        firewall: firewall_apply_manager.clone(),
    };

    // Every per-component apply checks the firewall's pending confirmation.
    let applies_firewall = firewall_apply_manager.clone();

    // Create firewall state for firewall routes
    let firewall_state = firewall::routes::FirewallState {
        db: db.clone(),
        apply_manager: firewall_apply_manager,
    };

    // Create dnsmasq state for dnsmasq routes
    let dnsmasq_state = dnsmasq::routes::DnsmasqState {
        db: db.clone(),
        firewall: applies_firewall.clone(),
    };

    // Create Caddy state for Caddy routes
    let caddy_state = caddy::routes::CaddyState {
        db: db.clone(),
        firewall: applies_firewall.clone(),
    };

    // Create SQM state for traffic-shaping routes
    let sqm_state = sqm::routes::SqmState {
        db: db.clone(),
        firewall: applies_firewall.clone(),
    };

    // Create UPnP state for port-mapping routes
    let upnp_state = upnp::routes::UpnpState {
        db: db.clone(),
        firewall: applies_firewall.clone(),
    };

    // Create wireless state for the Wi-Fi access point routes
    let wireless_state = wireless::routes::WirelessState {
        db: db.clone(),
        firewall: applies_firewall.clone(),
    };

    // Create notification state for the LAN notification routes
    let notifications_state = notifications::routes::NotificationsState { db: db.clone() };

    // Create Blocky state for DNS filtering routes
    let blocky_state = blocky::routes::BlockyState {
        db: db.clone(),
        firewall: applies_firewall,
    };

    // Build the router with protected routes
    let protected = Router::new()
        .merge(dashboard::routes())
        .merge(interfaces::routes())
        .merge(users::routes())
        .route("/apply-networkd", post(apply_networkd))
        .route("/apply-all", post(apply_all))
        .route(ConfirmNetworkd::PATH, post(confirm_networkd))
        .route("/networkd/rollback", post(rollback_networkd))
        .route("/networkd/status", get(networkd_status))
        .route("/settings", get(get_global_settings))
        .route(SaveGlobalSettings::PATH, post(save_global_settings))
        .route("/complete-setup", post(complete_setup))
        // Merge firewall routes
        .merge(firewall::routes::firewall_routes(firewall_state))
        // Merge dnsmasq routes
        .merge(dnsmasq::routes::dnsmasq_routes(dnsmasq_state))
        // Unified LAN client inventory
        .merge(clients::clients_routes(db.clone()))
        // Merge Caddy routes
        .merge(caddy::routes::caddy_routes(caddy_state))
        // Merge traffic shaping (SQM) routes
        .merge(sqm::routes::sqm_routes(sqm_state))
        // Merge UPnP / NAT-PMP routes
        .merge(upnp::routes::upnp_routes(upnp_state))
        // Merge LAN notification routes
        .merge(notifications::routes::notifications_routes(
            notifications_state,
        ))
        // Merge Wi-Fi access point routes
        .merge(wireless::routes::wireless_routes(wireless_state))
        // Merge DNS filtering (Blocky) routes
        .merge(blocky::routes::blocky_routes(blocky_state))
        // Merge packet capture routes
        .merge(capture::routes::capture_routes(
            capture::CaptureManager::new(capture::CaptureEnv::system()),
        ))
        // Merge pending-change and snapshot routes
        .merge(changes::changes_routes(changes_state))
        // Merge systemd routes
        .merge(systemd::routes::systemd_routes())
        .merge(ssh::routes())
        // Merge network diagnostics routes
        .merge(diagnostics::routes())
        // Merge wizard routes
        .merge(wizard::wizard_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // The log viewer polls the journal this daemon writes to. Tracing its own
    // requests would add new lines to every poll's answer, so it sits outside
    // the TraceLayer below, behind the same authentication.
    let logs_app = logs::logs_routes()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state.clone());

    // Live update feeds read the authenticated routes in process, through the
    // same authentication but without request tracing.
    let feeds = protected
        .clone()
        .with_state(state.clone())
        .merge(logs_app.clone());
    let live_app = live::routes(live::LiveState::new(state.clone(), feeds));

    let app = Router::new()
        .route("/health", get(health_check))
        .route(Login::PATH, post(login))
        .route("/logout", post(logout))
        .route("/system-status", get(get_system_status))
        .route("/lan-bind-addresses", get(lan_bind_addresses))
        .merge(protected)
        // State must be applied before TraceLayer so middleware/handlers can
        // reliably extract State<Arc<AppState>>.
        .with_state(state)
        .layer(TraceLayer::new_for_http())
        .merge(logs_app)
        .merge(live_app);

    // Check for development mode (HTTP listener instead of Unix socket)
    let dev_mode = std::env::var("KEYSTONE_DEV").is_ok();

    if dev_mode {
        // Development mode: Listen on HTTP for easy proxying from Trunk
        warn!("⚠️  Running in DEVELOPMENT mode - HTTP listener enabled!");
        warn!("⚠️  Do NOT use this in production!");

        let listener = tokio::net::TcpListener::bind(DEV_HTTP_ADDR).await?;
        info!("Daemon listening on http://{}", DEV_HTTP_ADDR);

        axum::serve(listener, app).await?;
    } else {
        // Production mode: Unix socket only
        info!("Binding to Unix socket: {}", socket_path);
        let listener = UnixListener::bind(&socket_path)?;

        // Set socket permissions (0660 - owner and group can read/write)
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            &socket_path,
            fs::Permissions::from_mode(config.daemon.socket_mode & 0o660),
        )?;

        // Set socket group so non-root users can access it; the owner is
        // left unchanged.
        match nix::unistd::Group::from_name(&config.daemon.socket_group) {
            Ok(Some(group)) => {
                match std::os::unix::fs::chown(&socket_path, None, Some(group.gid.as_raw())) {
                    Ok(()) => info!("Socket group set to {}", config.daemon.socket_group),
                    Err(error) => warn!(
                        "Failed to set socket group to {}: {error}",
                        config.daemon.socket_group
                    ),
                }
            }
            _ => {
                warn!(
                    "Could not find '{}' group, socket will be root:root only",
                    config.daemon.socket_group
                );
            }
        }

        info!("Daemon listening on {}", socket_path);

        // Serve the application using tower
        loop {
            let (socket, _addr) = listener.accept().await?;
            let app = app.clone();

            tokio::spawn(async move {
                let socket = hyper_util::rt::TokioIo::new(socket);

                let hyper_service =
                    hyper::service::service_fn(move |request| app.clone().oneshot(request));

                if let Err(err) = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                // Upgrades carry the live updates WebSocket.
                .serve_connection_with_upgrades(socket, hyper_service)
                .await
                {
                    error!("Error serving connection: {:?}", err);
                }
            });
        }
    }

    Ok(())
}

/// GET /health - Health check endpoint
async fn health_check() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "service": "keystone-daemon"
    }))
}

/// Interfaces whose addresses the web service may bind: the enabled LAN
/// interfaces, plus the members of a LAN bridge.
///
/// The configuration can run ahead of the system: while a network change that
/// moved the LAN onto a bridge awaits confirmation, and after it is rolled back,
/// the address may still (or again) sit on the member port. Including the
/// members keeps the web service reachable then. A member of a working bridge
/// carries no address, so this exposes nothing extra.
fn lan_bind_interface_names(
    configs: &[keystone_core::InterfaceConfig],
    bridges: &[keystone_core::BridgeConfig],
) -> std::collections::HashSet<String> {
    use keystone_core::InterfaceRole;
    let mut names: std::collections::HashSet<String> = configs
        .iter()
        .filter(|interface| interface.enabled && interface.role == InterfaceRole::LAN)
        .map(|interface| interface.name.clone())
        .collect();
    let members: Vec<String> = bridges
        .iter()
        .filter(|bridge| names.contains(&bridge.name))
        .flat_map(|bridge| bridge.members.iter().cloned())
        .collect();
    names.extend(members);
    names
}

/// Addresses eligible for the unprivileged HTTP listener.
/// LAN roles come exclusively from the daemon database, not from user-supplied
/// HTTP headers, the default gateway, or the web service's environment.
async fn lan_bind_addresses(
    State(state): State<Arc<AppState>>,
) -> Result<Json<keystone_core::LanBindAddressesResponse>, AppError> {
    Ok(Json(keystone_core::LanBindAddressesResponse {
        addresses: lan_addresses(&state.db).await?,
        notifications_enabled: notifications::load_config(state.db.pool()).await?.enabled,
    }))
}

/// The routable addresses currently assigned to enabled LAN interfaces.
pub(crate) async fn lan_addresses(db: &Database) -> anyhow::Result<Vec<String>> {
    use std::collections::HashSet;

    let bridges = db.get_all_bridges().await?;
    let lan_names = lan_bind_interface_names(&db.get_interface_configs().await?, &bridges);

    if lan_names.is_empty() {
        return Ok(Vec::new());
    }

    let output = tokio::process::Command::new("ip")
        .args(["-j", "address", "show"])
        .output()
        .await?;
    if !output.status.success() {
        anyhow::bail!(
            "Cannot enumerate LAN addresses: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let interfaces: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
    let mut addresses = HashSet::new();
    for interface in interfaces {
        if !interface
            .get("ifname")
            .and_then(|v| v.as_str())
            .is_some_and(|name| lan_names.contains(name))
        {
            continue;
        }
        if let Some(info) = interface.get("addr_info").and_then(|v| v.as_array()) {
            for address in info {
                // Ignore link-local IPv6: without an interface scope, it
                // cannot be bound as a normal SocketAddr and isn't LAN-routable.
                if address.get("scope").and_then(|v| v.as_str()) != Some("global") {
                    continue;
                }
                if let Some(ip) = address.get("local").and_then(|v| v.as_str())
                    && let Ok(parsed) = ip.parse::<std::net::IpAddr>()
                {
                    addresses.insert(parsed.to_string());
                }
            }
        }
    }
    let mut addresses: Vec<_> = addresses.into_iter().collect();
    addresses.sort();
    Ok(addresses)
}

/// GET /system-status - Get system status checks (public endpoint)
async fn get_system_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<SystemStatusResponse>, AppError> {
    debug!("Performing system status checks");

    let settings = state.db.get_global_settings().await?;
    let mut response = status::perform_all_checks(settings.setup_complete);

    // Database probe check: verify DB is usable at runtime
    let db_check = match state.db.get_global_settings().await {
        Ok(_) => SystemCheck {
            id: "db_probe".to_string(),
            name: "Database".to_string(),
            category: CheckCategory::Configuration,
            severity: CheckSeverity::Pass,
            message: "Database is accessible".to_string(),
            fix_advice: None,
        },
        Err(e) => SystemCheck {
            id: "db_probe".to_string(),
            name: "Database".to_string(),
            category: CheckCategory::Configuration,
            severity: CheckSeverity::Error,
            message: format!("Database error: {}", e),
            fix_advice: Some("Check /var/lib/keystone permissions and disk space".to_string()),
        },
    };

    if db_check.severity == CheckSeverity::Error {
        response.error_count += 1;
        response.all_checks_pass = false;
    }

    response.checks.push(db_check);

    // Configuration consistency (warnings about settings that make no sense)
    if settings.setup_complete {
        for check in consistency::config_checks(&state.db).await {
            match check.severity {
                CheckSeverity::Error => {
                    response.error_count += 1;
                    response.all_checks_pass = false;
                }
                CheckSeverity::Warning => response.warning_count += 1,
                CheckSeverity::Pass => {}
            }
            response.checks.push(check);
        }
    }

    Ok(Json(response))
}

// ============================================================================
// Interface Configuration Endpoints
// ============================================================================

// ============================================================================
// VLAN Configuration Endpoints
// ============================================================================

// ============================================================================
// Bridge Configuration Handlers
// ============================================================================

/// Every file the networkd apply writes for the current database state, in
/// write order. Later entries replace earlier ones with the same name, as they
/// do on disk.
pub(crate) async fn networkd_preview_files(
    db: &Database,
) -> anyhow::Result<Vec<keystone_core::NetworkdFilePreview>> {
    // Get all interface configs from database
    let configs = db.get_interface_configs().await?;

    // Get all VLAN configs from database
    let vlans = db.get_all_vlans().await?;

    // Get all bridge configs from database
    let bridges = db.get_all_bridges().await?;

    // Forwarding settings are written before the link files.
    let mut files: Vec<keystone_core::NetworkdFilePreview> = Vec::new();
    if let Some(content) = networkd::generate_networkd_global_config(&configs) {
        files.push(keystone_core::NetworkdFilePreview {
            filename: format!(
                "{}/{}",
                networkd::NETWORKD_CONFIG_DIR,
                networkd::NETWORKD_ROUTER_CONFIG
            ),
            content,
        });
    }
    files.push(keystone_core::NetworkdFilePreview {
        filename: networkd::ROUTER_SYSCTL_CONFIG.to_string(),
        content: networkd::generate_router_sysctl_config(&configs),
    });

    // The mDNS responder's configuration, shown with the interfaces it follows.
    let mdns_conf = mdns::preview_conf(&configs)?;
    if !mdns_conf.is_empty() {
        files.push(keystone_core::NetworkdFilePreview {
            filename: mdns::AVAHI_CONF_PATH.to_string(),
            content: mdns_conf,
        });
    }

    // Generate preview for all enabled interface configs
    files.extend(
        configs
            .iter()
            .filter(|config| config.enabled)
            .map(|config| keystone_core::NetworkdFilePreview {
                filename: networkd::get_network_filename(&config.name),
                content: networkd::generate_network_file(config),
            }),
    );

    // Add VLAN .netdev files
    for vlan in &vlans {
        files.push(keystone_core::NetworkdFilePreview {
            filename: networkd::get_vlan_netdev_filename(&vlan.name),
            content: networkd::generate_vlan_netdev_file(vlan),
        });
    }

    // Add bridge .netdev files
    for bridge in &bridges {
        files.push(keystone_core::NetworkdFilePreview {
            filename: networkd::get_bridge_netdev_filename(&bridge.name),
            content: networkd::generate_bridge_netdev_file(bridge),
        });
        // Also add bridge member .network files
        for member in &bridge.members {
            files.push(keystone_core::NetworkdFilePreview {
                filename: format!("50-keystone-{}.network", member),
                content: networkd::generate_bridge_member_network_file(
                    member,
                    &bridge.name,
                    &vlans,
                ),
            });
        }
    }

    // Minimal .network files for VLAN parents with no interface config
    for (filename, content) in networkd::vlan_parent_network_files(&configs, &vlans, &bridges) {
        files.push(keystone_core::NetworkdFilePreview { filename, content });
    }

    Ok(files)
}

/// POST /apply-networkd - Write interface configs to networkd and reload
async fn apply_networkd(
    State(state): State<Arc<AppState>>,
    actor: Option<Extension<Actor>>,
) -> Result<Json<ApplyConfigResponse>, AppError> {
    info!("Applying networkd configuration");

    // Check if configuration changes are disabled
    let global_settings = state.db.get_global_settings().await?;
    if global_settings.config_changes_disabled {
        return Ok(Json(ApplyConfigResponse {
            success: false,
            message: "Configuration changes are disabled. Unlock in Settings to apply changes."
                .to_string(),
            errors: Vec::new(),
            pending_confirmation: false,
            confirm_deadline: None,
            session_id: None,
        }));
    }
    if apply::pending_confirmation(&state.firewall_manager)
        .await
        .is_some()
    {
        return Ok(Json(ApplyConfigResponse {
            success: false,
            message: apply::AWAITING_CONFIRMATION_MESSAGE.to_string(),
            errors: Vec::new(),
            pending_confirmation: true,
            confirm_deadline: None,
            session_id: None,
        }));
    }

    let configs = state.db.get_interface_configs().await?;
    let vlans = state.db.get_all_vlans().await?;
    let bridges = state.db.get_all_bridges().await?;

    let result = state
        .firewall_manager
        .networkd()
        .apply(
            &configs,
            &vlans,
            &bridges,
            firewall::DEFAULT_CONFIRM_TIMEOUT_SECS,
        )
        .await;
    match result {
        Ok(applied) => {
            let summary = applied.summary;
            let mut message = format!(
                "Applied networkd config for {} interfaces, {} VLANs, and {} bridges",
                summary.interfaces, summary.vlans, summary.bridges
            );
            let actor = actor.as_ref().map(|Extension(actor)| actor.0.as_str());
            if let Some(pending) = &applied.pending {
                message.push_str(&format!(
                    ". Confirm within {} seconds or the change will be rolled back.",
                    firewall::DEFAULT_CONFIRM_TIMEOUT_SECS
                ));
                snapshots::record_applied(
                    &state.db,
                    actor,
                    Some(&pending.session_id),
                    &[snapshots::Component::Networkd],
                    "networkd apply",
                )
                .await;
                return Ok(Json(ApplyConfigResponse {
                    success: true,
                    message,
                    errors: Vec::new(),
                    pending_confirmation: true,
                    confirm_deadline: Some(pending.deadline),
                    session_id: Some(pending.session_id.clone()),
                }));
            }
            snapshots::record_applied(
                &state.db,
                actor,
                None,
                &[snapshots::Component::Networkd],
                "networkd apply",
            )
            .await;
            Ok(Json(ApplyConfigResponse {
                success: true,
                message,
                errors: Vec::new(),
                pending_confirmation: false,
                confirm_deadline: None,
                session_id: None,
            }))
        }
        Err(error) => Ok(Json(ApplyConfigResponse {
            success: false,
            message: error.to_string(),
            errors: vec![error.to_string()],
            pending_confirmation: false,
            confirm_deadline: None,
            session_id: None,
        })),
    }
}

/// POST /networkd/confirm - Confirm a pending networkd change (or a shared
/// firewall + networkd session).
async fn confirm_networkd(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<ConfirmNetworkd>>,
) -> Result<Json<Res<ConfirmNetworkd>>, AppError> {
    Ok(Json(
        state.firewall_manager.confirm(&request.session_id).await?,
    ))
}

/// POST /networkd/rollback - Roll back pending changes immediately.
async fn rollback_networkd(
    State(state): State<Arc<AppState>>,
) -> Result<Json<keystone_core::NetworkdRollbackResponse>, AppError> {
    Ok(Json(state.firewall_manager.rollback().await?))
}

/// GET /networkd/status - Pending-confirmation status.
async fn networkd_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<keystone_core::NetworkdStatusResponse>, AppError> {
    Ok(Json(state.firewall_manager.status().await))
}

/// POST /apply-all - Apply all configuration (networkd, firewall, sqm, upnp, blocky, wireless, dnsmasq, caddy, notifications)
async fn apply_all(
    State(state): State<Arc<AppState>>,
    actor: Option<Extension<Actor>>,
) -> Result<Json<apply::ApplyAllResult>, AppError> {
    info!("Applying all configuration");

    let actor = actor.as_ref().map(|Extension(actor)| actor.0.as_str());
    let result = apply::apply_all(&state.db, &state.firewall_manager, None, actor).await?;

    Ok(Json(result))
}

// ============================================================================
// Global Settings Endpoints
// ============================================================================

/// GET /settings - Get global application settings
async fn get_global_settings(
    State(state): State<Arc<AppState>>,
) -> Result<Json<GlobalSettingsResponse>, AppError> {
    debug!("Retrieving global settings");

    let settings = state.db.get_global_settings().await?;

    Ok(Json(GlobalSettingsResponse { settings }))
}

/// POST /settings - Save global application settings
async fn save_global_settings(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SaveGlobalSettings>>,
) -> Result<Json<Res<SaveGlobalSettings>>, AppError> {
    info!(
        "Saving global settings: config_changes_disabled={}",
        request.settings.config_changes_disabled
    );

    state.db.save_global_settings(&request.settings).await?;
    log_level::apply(request.settings.log_level);

    Ok(Json(SaveGlobalSettingsResponse {
        success: true,
        message: if request.settings.config_changes_disabled {
            "Configuration lock enabled".to_string()
        } else {
            "Configuration lock disabled".to_string()
        },
    }))
}

/// POST /complete-setup - Mark initial setup as complete
async fn complete_setup(
    State(state): State<Arc<AppState>>,
) -> Result<Json<CompleteSetupResponse>, AppError> {
    info!("Completing initial setup");

    // Perform status checks to ensure all required checks pass
    let settings = state.db.get_global_settings().await?;
    let status = status::perform_all_checks(settings.setup_complete);

    if !status.all_checks_pass {
        return Ok(Json(CompleteSetupResponse {
            success: false,
            message: format!(
                "Cannot complete setup: {} error(s) must be resolved first",
                status.error_count
            ),
        }));
    }

    // Mark setup as complete
    state.db.mark_setup_complete().await?;

    Ok(Json(CompleteSetupResponse {
        success: true,
        message: "Setup completed successfully".to_string(),
    }))
}

/// Error wrapper for Axum handlers
struct AppError(anyhow::Error);

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        error!("Request error: {:?}", self.0);

        let body = Json(serde_json::json!({ "error": self.0.to_string() }));

        (StatusCode::INTERNAL_SERVER_ERROR, body).into_response()
    }
}

impl<E> From<E> for AppError
where
    E: Into<anyhow::Error>,
{
    fn from(err: E) -> Self {
        Self(err.into())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lan_bind_names_follow_a_lan_bridge_to_its_members() {
        use keystone_core::{BridgeConfig, InterfaceConfig, InterfaceRole};
        let config = |name: &str, role, enabled| InterfaceConfig {
            name: name.to_string(),
            role,
            enabled,
            ..Default::default()
        };
        let configs = [
            config("br-lan", InterfaceRole::LAN, true),
            config("wan0", InterfaceRole::WAN, true),
            config("br-off", InterfaceRole::LAN, false),
        ];
        let bridge = |name: &str, member: &str| BridgeConfig {
            name: name.to_string(),
            members: vec![member.to_string()],
            ..Default::default()
        };
        let bridges = [
            bridge("br-lan", "lan0"),
            bridge("br-off", "lan1"),
            bridge("br-wan", "wan1"),
        ];
        let names = lan_bind_interface_names(&configs, &bridges);
        // The LAN bridge and its port, but nothing from a disabled or WAN side.
        assert!(names.contains("br-lan") && names.contains("lan0"));
        assert!(!names.contains("wan0") && !names.contains("wan1"));
        assert!(!names.contains("br-off") && !names.contains("lan1"));
    }

    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use keystone_core::api::{
        SaveCaddyConfig, SaveDnsmasqConfig, SaveFirewallZone, SaveInputRule, StartDiagnostic,
    };
    use keystone_core::{
        CaddyConfig, DnsmasqConfig, FirewallZone, InputRule, SaveCaddyConfigRequest,
        SaveDnsmasqConfigRequest, SaveFirewallZoneRequest, SaveInputRuleRequest,
    };

    /// Router built from the same sub-routers as production, on an in-memory
    /// database, without the auth layer or any system access.
    async fn test_router() -> Router {
        let db = Database::new_in_memory().await.unwrap();
        let networkd = Arc::new(networkd::NetworkdApplyManager::system());
        let manager = Arc::new(firewall::FirewallApplyManager::new(
            Arc::new(db.clone()),
            networkd,
        ));
        let state = Arc::new(AppState::new(
            Arc::new(AuthManager::new(&[7; 32]).unwrap()),
            db.clone(),
            manager.clone(),
        ));
        Router::new()
            .merge(firewall::routes::firewall_routes(
                firewall::routes::FirewallState {
                    db: db.clone(),
                    apply_manager: manager.clone(),
                },
            ))
            .merge(dnsmasq::routes::dnsmasq_routes(
                dnsmasq::routes::DnsmasqState {
                    db: db.clone(),
                    firewall: manager.clone(),
                },
            ))
            .merge(diagnostics::routes())
            .merge(caddy::routes::caddy_routes(caddy::routes::CaddyState {
                db,
                firewall: manager,
            }))
            .with_state(state)
    }

    /// Send a typed request to the endpoint and assert it reached the handler
    /// (not unrouted, wrong method, or a body-shape rejection).
    async fn assert_routed<E: Endpoint>(app: &Router, body: &E::Request) {
        let request = Request::builder()
            .method(E::METHOD.as_str())
            .uri(E::PATH)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        let status = app.clone().oneshot(request).await.unwrap().status();
        assert!(
            ![
                StatusCode::NOT_FOUND,
                StatusCode::METHOD_NOT_ALLOWED,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                StatusCode::UNPROCESSABLE_ENTITY,
                StatusCode::BAD_REQUEST,
            ]
            .contains(&status),
            "{} {} was not routed to its handler: {status}",
            E::METHOD.as_str(),
            E::PATH
        );
    }

    #[tokio::test]
    async fn typed_endpoints_are_routed_with_their_request_bodies() {
        let app = test_router().await;
        assert_routed::<SaveDnsmasqConfig>(
            &app,
            &SaveDnsmasqConfigRequest {
                config: DnsmasqConfig::default(),
            },
        )
        .await;
        assert_routed::<SaveCaddyConfig>(
            &app,
            &SaveCaddyConfigRequest {
                config: CaddyConfig::default(),
            },
        )
        .await;
        assert_routed::<SaveFirewallZone>(
            &app,
            &SaveFirewallZoneRequest {
                zone: FirewallZone {
                    name: "lan".into(),
                    ..Default::default()
                },
            },
        )
        .await;
        assert_routed::<StartDiagnostic>(
            &app,
            &keystone_core::diagnostics::DiagnosticRequest::TcpConnect {
                host: "127.0.0.1".into(),
                port: 1,
            },
        )
        .await;
        assert_routed::<SaveInputRule>(
            &app,
            &SaveInputRuleRequest {
                rule: InputRule {
                    name: "ssh".into(),
                    ..Default::default()
                },
            },
        )
        .await;
    }

    #[tokio::test]
    async fn app_error_body_is_json_with_error_message() {
        use axum::response::IntoResponse;
        let response = AppError(anyhow::anyhow!("zone name is invalid")).into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"], "zone name is invalid");
    }

    #[tokio::test]
    async fn bare_body_without_wrapper_is_rejected() {
        let app = test_router().await;
        let request = Request::builder()
            .method("PUT")
            .uri(SaveDnsmasqConfig::PATH)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&DnsmasqConfig::default()).unwrap(),
            ))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
