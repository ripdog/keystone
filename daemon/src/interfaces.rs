//! Interface, VLAN and bridge configuration routes, and the live link actions
//! (renew, rename, convert to a bridge, DHCP reset, reconfigure).

use crate::{
    Actor, AppError, AppState, bridge_convert, caddy, config_validation, dhcp_session, dnsmasq,
    interface_rename, networkd,
};
use axum::{
    Json, Router,
    extract::{Extension, State},
    routing::{delete, get, post},
};
use keystone_core::api::{
    ConvertToBridge, Endpoint, RenameInterface, Req, Res, ResetDhcpSession, SaveBridge,
    SaveInterfaceConfig, SaveManagedInterfaces, SaveVlan,
};
use keystone_core::{
    DeleteVlanResponse, InterfaceConfigResponse, InterfaceConfigsResponse,
    ManagedInterfacesResponse, RenewInterfaceResponse, SaveInterfaceConfigResponse,
    SaveManagedInterfacesResponse, SaveVlanConfigResponse, VlanConfigResponse, VlanConfigsResponse,
};
use std::path::Path;
use std::sync::Arc;
use tracing::{debug, info, warn};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/managed-interfaces", get(get_managed_interfaces))
        .route(SaveManagedInterfaces::PATH, post(save_managed_interfaces))
        .route("/interface-config", get(get_interface_configs))
        .route("/interface-config/{name}", get(get_interface_config))
        .route(SaveInterfaceConfig::PATH, post(save_interface_config))
        .route("/interface-config/{name}", delete(delete_interface_config))
        .route("/interfaces/{name}/renew", post(renew_interface))
        .route(RenameInterface::PATH, post(rename_interface))
        .route(ConvertToBridge::PATH, post(convert_to_bridge))
        .route(ResetDhcpSession::PATH, post(reset_dhcp_session))
        .route(
            "/interfaces/{name}/reconfigure",
            post(reconfigure_interface),
        )
        .route("/vlans", get(get_vlans))
        .route("/vlans/{id}", get(get_vlan))
        .route(SaveVlan::PATH, post(save_vlan))
        .route("/vlans/{id}", delete(delete_vlan))
        .route("/bridges", get(get_bridges))
        .route("/bridges/{id}", get(get_bridge))
        .route(SaveBridge::PATH, post(save_bridge))
        .route("/bridges/{id}", delete(delete_bridge))
}

/// GET /managed-interfaces - Get all managed interfaces
async fn get_managed_interfaces(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ManagedInterfacesResponse>, AppError> {
    debug!("Retrieving managed interfaces");

    let interfaces = state.db.get_managed_interfaces().await?;

    Ok(Json(ManagedInterfacesResponse { interfaces }))
}

/// POST /managed-interfaces - Save managed interfaces configuration
async fn save_managed_interfaces(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SaveManagedInterfaces>>,
) -> Result<Json<Res<SaveManagedInterfaces>>, AppError> {
    info!("Saving {} managed interfaces", request.interfaces.len());

    state
        .db
        .save_managed_interfaces(&request.interfaces)
        .await?;

    Ok(Json(SaveManagedInterfacesResponse {
        success: true,
        message: format!("Saved {} managed interfaces", request.interfaces.len()),
    }))
}

/// GET /interface-config - Get all interface configurations
async fn get_interface_configs(
    State(state): State<Arc<AppState>>,
) -> Result<Json<InterfaceConfigsResponse>, AppError> {
    debug!("Retrieving interface configurations");

    let configs = state.db.get_interface_configs().await?;

    Ok(Json(InterfaceConfigsResponse { configs }))
}

/// GET /interface-config/:name - Get a single interface configuration
async fn get_interface_config(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<Json<InterfaceConfigResponse>, AppError> {
    debug!("Retrieving interface config for: {}", name);

    let config = state.db.get_interface_config(&name).await?;

    Ok(Json(InterfaceConfigResponse { config }))
}

/// POST /interface-config - Save an interface configuration
async fn save_interface_config(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SaveInterfaceConfig>>,
) -> Result<Json<Res<SaveInterfaceConfig>>, AppError> {
    info!("Saving interface config for: {}", request.config.name);

    // Validate interface name
    if request.config.name.is_empty() {
        return Ok(Json(SaveInterfaceConfigResponse {
            success: false,
            message: "Interface name is required".to_string(),
            config_id: None,
        }));
    }

    // Reject addresses, gateways, routes, DNS servers, MTU and PD uplinks that make no sense
    let errors = config_validation::validate_interface_config(&request.config);
    if !errors.is_empty() {
        return Ok(Json(SaveInterfaceConfigResponse {
            success: false,
            message: errors.join("; "),
            config_id: None,
        }));
    }

    // A bridge member's .network file replaces its own interface config
    if request.config.enabled {
        let bridges = state.db.get_all_bridges().await?;
        if let Some(bridge) = bridges
            .iter()
            .find(|b| b.members.contains(&request.config.name))
        {
            return Ok(Json(SaveInterfaceConfigResponse {
                success: false,
                message: format!(
                    "{} is a member of bridge {}; remove it from the bridge before enabling its own interface configuration",
                    request.config.name, bridge.name
                ),
                config_id: None,
            }));
        }
    }

    let config_id = state.db.save_interface_config(&request.config).await?;

    Ok(Json(SaveInterfaceConfigResponse {
        success: true,
        message: "Interface configuration saved".to_string(),
        config_id: Some(config_id),
    }))
}

/// DELETE /interface-config/:name - Delete an interface configuration
async fn delete_interface_config(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<Json<SaveInterfaceConfigResponse>, AppError> {
    info!("Deleting interface config for: {}", name);

    // Refuse while other configuration still depends on this interface
    let configs = state.db.get_interface_configs().await?;
    let zones = state.db.get_firewall_zones().await?;
    let ranges = dnsmasq::load_dhcp_ranges(state.db.pool()).await?;
    let caddy_config = caddy::load_caddy_config(state.db.pool()).await?;
    let vlans = state.db.get_all_vlans().await?;
    let bridges = state.db.get_all_bridges().await?;
    let refs = config_validation::interface_references(
        &name,
        &configs,
        &zones,
        &ranges,
        &caddy_config,
        &vlans,
        &bridges,
    );
    if !refs.is_empty() {
        return Ok(Json(SaveInterfaceConfigResponse {
            success: false,
            message: format!(
                "Cannot delete '{}': it is still referenced by {}. Remove those references first.",
                name,
                refs.join(", ")
            ),
            config_id: None,
        }));
    }

    state.db.delete_interface_config(&name).await?;

    // Also remove the networkd file if it exists
    if let Err(e) = networkd::remove_network_file(&name) {
        warn!("Failed to remove network file for {}: {}", name, e);
    }

    Ok(Json(SaveInterfaceConfigResponse {
        success: true,
        message: format!("Interface configuration '{}' deleted", name),
        config_id: None,
    }))
}

/// POST /interfaces/:name/renew - Ask networkd to renew dynamic settings.
async fn renew_interface(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<Json<RenewInterfaceResponse>, AppError> {
    managed_link_config(&state, &name).await?;
    run_networkctl(&name, "renew").await?;
    Ok(Json(RenewInterfaceResponse {
        success: true,
        message: format!("Renewal requested for {name}"),
    }))
}

/// POST /interfaces/:name/rename - Give a physical interface a persistent
/// custom name, then apply the configuration under it.
async fn rename_interface(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    actor: Option<Extension<Actor>>,
    Json(request): Json<Req<RenameInterface>>,
) -> Result<Json<Res<RenameInterface>>, AppError> {
    info!("Renaming interface {} to {}", name, request.new_name);
    let actor = actor.as_ref().map(|Extension(actor)| actor.0.as_str());
    let response = interface_rename::rename_interface(
        &state.db,
        &state.firewall_manager,
        actor,
        &name,
        &request.new_name,
    )
    .await?;
    Ok(Json(response))
}

/// POST /interfaces/:name/convert-to-bridge - Move a LAN interface's
/// configuration onto a new bridge that has the interface as its member. The
/// change is staged; applying it is a separate step.
async fn convert_to_bridge(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(request): Json<Req<ConvertToBridge>>,
) -> Result<Json<Res<ConvertToBridge>>, AppError> {
    info!("Converting {} to bridge {}", name, request.bridge_name);
    if state
        .db
        .get_global_settings()
        .await?
        .config_changes_disabled
    {
        return Ok(Json(keystone_core::ConvertToBridgeResponse {
            success: false,
            message:
                "Configuration changes are disabled. Unlock in Settings to change the configuration."
                    .to_string(),
            bridge_id: None,
        }));
    }
    let response =
        bridge_convert::convert_to_bridge(&state.db, &name, &request.bridge_name).await?;
    Ok(Json(response))
}

/// POST /interfaces/:name/reset-dhcp - Release the DHCPv4 lease, restart the
/// link briefly and let the interface obtain a fresh lease.
async fn reset_dhcp_session(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(_request): Json<Req<ResetDhcpSession>>,
) -> Result<Json<Res<ResetDhcpSession>>, AppError> {
    let config = managed_link_config(&state, &name).await?;
    if !dhcp_session::uses_dhcpv4(&config) {
        return Ok(Json(keystone_core::ResetDhcpSessionResponse {
            success: false,
            message: format!("{name} does not use DHCPv4, so there is no lease to reset"),
        }));
    }
    info!("Resetting the DHCPv4 session of {name}");
    let message = dhcp_session::start_reset(&name).await?;
    Ok(Json(keystone_core::ResetDhcpSessionResponse {
        success: true,
        message,
    }))
}

/// POST /interfaces/:name/reconfigure - Re-apply the link's `.network` file.
async fn reconfigure_interface(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<Json<RenewInterfaceResponse>, AppError> {
    let config = managed_link_config(&state, &name).await?;
    if dhcp_session::uses_dhcpv4(&config) {
        // `networkctl reconfigure` restarts the DHCP client from a DISCOVER,
        // which breaks routing at some ISPs; a link bounce re-requests the
        // old lease instead.
        dhcp_session::bounce_link(&name).await?;
        return Ok(Json(RenewInterfaceResponse {
            success: true,
            message: format!(
                "Restarted the link of {name}; its DHCP client re-requests its current lease"
            ),
        }));
    }
    run_networkctl(&name, "reconfigure").await?;
    Ok(Json(RenewInterfaceResponse {
        success: true,
        message: format!("Reconfiguration requested for {name}"),
    }))
}

/// The configuration of a real, enabled, Keystone-managed link.
async fn managed_link_config(
    state: &AppState,
    name: &str,
) -> Result<keystone_core::InterfaceConfig, AppError> {
    keystone_core::validation::interface_name(name)
        .map_err(|err| AppError(anyhow::anyhow!(err)))?;
    let Some(config) = state
        .db
        .get_interface_config(name)
        .await?
        .filter(|config| config.enabled)
    else {
        return Err(AppError(anyhow::anyhow!(
            "Interface is not managed or is disabled"
        )));
    };
    if !Path::new("/sys/class/net").join(name).exists() {
        return Err(AppError(anyhow::anyhow!(
            "Interface does not exist on this system"
        )));
    }
    Ok(config)
}

/// Run `networkctl <action> <name>` for a link already checked by
/// [`managed_link_config`]. Execute fixed arguments directly, never through a shell.
async fn run_networkctl(name: &str, action: &'static str) -> Result<(), AppError> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::process::Command::new("/usr/bin/networkctl")
            .arg(action)
            .arg(name)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("networkctl {action} timed out"))??;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(AppError(anyhow::anyhow!(
            "networkctl {action} failed: {}",
            error.trim()
        )));
    }
    Ok(())
}

/// GET /vlans - Get all VLAN configurations
async fn get_vlans(
    State(state): State<Arc<AppState>>,
) -> Result<Json<VlanConfigsResponse>, AppError> {
    debug!("Retrieving VLAN configurations");

    let configs = state.db.get_all_vlans().await?;

    Ok(Json(VlanConfigsResponse { configs }))
}

/// GET /vlans/:id - Get a single VLAN configuration
async fn get_vlan(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Json<VlanConfigResponse>, AppError> {
    debug!("Retrieving VLAN config for id: {}", id);

    let config = state.db.get_vlan(id).await?;

    Ok(Json(VlanConfigResponse { config }))
}

/// POST /vlans - Save a VLAN configuration
async fn save_vlan(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SaveVlan>>,
) -> Result<Json<Res<SaveVlan>>, AppError> {
    info!("Saving VLAN config: {}", request.config.name);

    let fields = networkd::validate_vlan_fields(&request.config);
    if !fields.is_empty() {
        return Ok(Json(SaveVlanConfigResponse {
            success: false,
            message: fields.join("; "),
            vlan_id: None,
        }));
    }

    // Validate against the other VLANs
    let mut vlans = state.db.get_all_vlans().await?;
    vlans.retain(|v| {
        !(request.config.id.is_some() && v.id == request.config.id) && v.name != request.config.name
    });
    vlans.push(request.config.clone());
    let errors = networkd::validate_vlans(&vlans);
    if !errors.is_empty() {
        return Ok(Json(SaveVlanConfigResponse {
            success: false,
            message: errors.join("; "),
            vlan_id: None,
        }));
    }

    let vlan_id = state.db.save_vlan(&request.config).await?;

    Ok(Json(SaveVlanConfigResponse {
        success: true,
        message: "VLAN configuration saved".to_string(),
        vlan_id: Some(vlan_id),
    }))
}

/// DELETE /vlans/:id - Delete a VLAN configuration
async fn delete_vlan(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Json<DeleteVlanResponse>, AppError> {
    info!("Deleting VLAN config id: {}", id);

    // Get the VLAN first to know its name for file cleanup
    let vlan = state.db.get_vlan(id).await?;

    let deleted = state.db.delete_vlan(id).await?;

    if deleted {
        // Also remove the netdev file if it exists
        if let Some(vlan) = vlan
            && let Err(e) = networkd::remove_vlan_netdev_file(&vlan.name)
        {
            warn!("Failed to remove VLAN netdev file for {}: {}", vlan.name, e);
        }
    }

    Ok(Json(DeleteVlanResponse {
        success: deleted,
        message: if deleted {
            "VLAN configuration deleted".to_string()
        } else {
            "VLAN configuration not found".to_string()
        },
    }))
}

/// GET /bridges - Get all bridge configurations
async fn get_bridges(
    State(state): State<Arc<AppState>>,
) -> Result<Json<keystone_core::BridgeConfigsResponse>, AppError> {
    debug!("Getting all bridge configs");
    let configs = state.db.get_all_bridges().await?;
    Ok(Json(keystone_core::BridgeConfigsResponse { configs }))
}

/// GET /bridges/:id - Get a single bridge configuration
async fn get_bridge(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Json<keystone_core::BridgeConfigResponse>, AppError> {
    debug!("Getting bridge config id: {}", id);
    let config = state.db.get_bridge(id).await?;
    Ok(Json(keystone_core::BridgeConfigResponse { config }))
}

/// POST /bridges - Save a bridge configuration
async fn save_bridge(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SaveBridge>>,
) -> Result<Json<Res<SaveBridge>>, AppError> {
    info!("Saving bridge config: {:?}", request.config.name);

    let fields = networkd::validate_bridge_fields(&request.config);
    if !fields.is_empty() {
        return Ok(Json(keystone_core::SaveBridgeConfigResponse {
            success: false,
            message: fields.join("; "),
            bridge_id: None,
        }));
    }

    // Validate membership against interface configs and other bridges
    let configs = state.db.get_interface_configs().await?;
    let mut bridges = state.db.get_all_bridges().await?;
    bridges.retain(|b| {
        !(request.config.id.is_some() && b.id == request.config.id) && b.name != request.config.name
    });
    bridges.push(request.config.clone());
    let errors: Vec<String> = networkd::validate_topology(&configs, &[], &bridges);
    if !errors.is_empty() {
        return Ok(Json(keystone_core::SaveBridgeConfigResponse {
            success: false,
            message: errors.join("; "),
            bridge_id: None,
        }));
    }

    let bridge_id = state.db.save_bridge(&request.config).await?;

    Ok(Json(keystone_core::SaveBridgeConfigResponse {
        success: true,
        message: "Bridge configuration saved".to_string(),
        bridge_id: Some(bridge_id),
    }))
}

/// DELETE /bridges/:id - Delete a bridge configuration
async fn delete_bridge(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Json<keystone_core::DeleteBridgeResponse>, AppError> {
    info!("Deleting bridge config id: {}", id);

    // Get the bridge first to know its name for file cleanup
    let bridge = state.db.get_bridge(id).await?;

    let deleted = state.db.delete_bridge(id).await?;

    if deleted {
        // Also remove the netdev file if it exists
        if let Some(bridge) = bridge
            && let Err(e) = networkd::remove_bridge_netdev_file(&bridge.name)
        {
            warn!(
                "Failed to remove bridge netdev file for {}: {}",
                bridge.name, e
            );
        }
    }

    Ok(Json(keystone_core::DeleteBridgeResponse {
        success: deleted,
        message: if deleted {
            "Bridge configuration deleted".to_string()
        } else {
            "Bridge configuration not found".to_string()
        },
    }))
}
