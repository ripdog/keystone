//! System state and the dashboard: interfaces, addresses, counters, gateway
//! and traffic samples, and host information.

use crate::{AppError, AppState, status, sysinfo};
use axum::{Json, Router, extract::State, routing::get};
use keystone_core::{DashboardResponse, InterfaceCounters, SystemState};
use serde::Deserialize;
use std::sync::Arc;
use tracing::debug;

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/state", get(get_state))
        .route("/dashboard", get(get_dashboard))
        .route("/system/info", get(get_system_info))
}

/// GET /state - Retrieve current system state
async fn get_state(State(state): State<Arc<AppState>>) -> Result<Json<SystemState>, AppError> {
    debug!("Retrieving system state");

    let configs = state.db.get_interface_configs().await?;
    Ok(Json(read_system_state(&configs).unwrap_or_default()))
}

/// GET /dashboard - Dashboard payload (state + interface counters)
async fn get_dashboard(
    State(state): State<Arc<AppState>>,
) -> Result<Json<DashboardResponse>, AppError> {
    debug!("Retrieving dashboard");

    let configs = state.db.get_interface_configs().await?;
    let gateways = state.gateways.read().await.clone();
    let traffic = state.traffic.read().await.clone();
    Ok(Json(
        read_dashboard(&configs, gateways, traffic).unwrap_or_default(),
    ))
}

/// GET /system/info - Host CPU, memory, disk and uptime for the dashboard
async fn get_system_info() -> Result<Json<keystone_core::SystemInfo>, AppError> {
    let info = tokio::task::spawn_blocking(sysinfo::collect)
        .await
        .map_err(|e| anyhow::anyhow!("system info task failed: {e}"))?;
    Ok(Json(info))
}

fn read_dashboard(
    configs: &[keystone_core::InterfaceConfig],
    gateways: Vec<keystone_core::GatewayStatus>,
    traffic: Vec<keystone_core::InterfaceTraffic>,
) -> anyhow::Result<DashboardResponse> {
    let mut state = read_system_state(configs).unwrap_or_default();
    let mut interface_counters = read_interface_counters()?;
    let mut traffic = traffic;
    restrict_dashboard_to_managed(configs, &mut state, &mut interface_counters, &mut traffic);

    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    Ok(DashboardResponse {
        state,
        interface_counters,
        gateways,
        traffic,
        timestamp_ms,
    })
}

/// The system discovery endpoint deliberately includes unmanaged hardware so it
/// can be configured. Dashboard visibility, unlike discovery, must follow only
/// the enabled, persisted networkd configurations (not inferred fallback roles).
fn restrict_dashboard_to_managed(
    configs: &[keystone_core::InterfaceConfig],
    state: &mut SystemState,
    counters: &mut Vec<InterfaceCounters>,
    traffic: &mut Vec<keystone_core::InterfaceTraffic>,
) {
    use std::collections::HashMap;

    let roles: HashMap<&str, keystone_core::InterfaceRole> = configs
        .iter()
        .filter(|config| config.enabled)
        .map(|config| (config.name.as_str(), config.role))
        .collect();

    state
        .interfaces
        .retain(|iface| roles.contains_key(iface.name.as_str()));
    for iface in &mut state.interfaces {
        iface.role = roles[iface.name.as_str()];
    }
    counters.retain(|counter| roles.contains_key(counter.name.as_str()));
    traffic.retain(|entry| roles.contains_key(entry.name.as_str()));
    for entry in traffic {
        entry.role = roles.get(entry.name.as_str()).copied();
    }
}

pub(crate) fn read_interface_counters() -> anyhow::Result<Vec<InterfaceCounters>> {
    use std::fs;

    let mut counters = Vec::new();
    let entries = fs::read_dir("/sys/class/net")?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let base = entry.path().join("statistics");

        let read_u64 = |p: &std::path::Path| -> u64 {
            fs::read_to_string(p)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };

        counters.push(InterfaceCounters {
            name,
            rx_bytes: read_u64(&base.join("rx_bytes")),
            tx_bytes: read_u64(&base.join("tx_bytes")),
            rx_packets: read_u64(&base.join("rx_packets")),
            tx_packets: read_u64(&base.join("tx_packets")),
        });
    }

    counters.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(counters)
}

fn read_system_state(configs: &[keystone_core::InterfaceConfig]) -> anyhow::Result<SystemState> {
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::process::Command;

    #[derive(Debug, Deserialize)]
    struct IpAddrEntry {
        ifname: String,
        #[serde(default)]
        addr_info: Vec<AddrInfo>,
    }

    #[derive(Debug, Deserialize)]
    struct AddrInfo {
        #[serde(default)]
        family: String,
        local: Option<String>,
        prefixlen: Option<u8>,
    }

    #[derive(Debug, Deserialize)]
    struct RouteEntry {
        dev: Option<String>,
    }

    let default_route_ifaces: HashSet<String> = ["-4", "-6"]
        .iter()
        .flat_map(|family| {
            Command::new("ip")
                .args(["-j", family, "route", "show", "default"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| serde_json::from_slice::<Vec<RouteEntry>>(&o.stdout).ok())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| r.dev)
                .collect::<Vec<_>>()
        })
        .collect();

    let configured_roles: HashMap<&str, keystone_core::InterfaceRole> = configs
        .iter()
        .filter(|config| config.enabled)
        .map(|config| (config.name.as_str(), config.role))
        .collect();

    let addr_map: HashMap<String, (Vec<String>, Vec<String>)> = Command::new("ip")
        .args(["-j", "addr", "show"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                serde_json::from_slice::<Vec<IpAddrEntry>>(&o.stdout).ok()
            } else {
                None
            }
        })
        .map(|entries| {
            entries
                .into_iter()
                .map(|e| {
                    let mut ipv4 = Vec::new();
                    let mut ipv6 = Vec::new();
                    for addr in e.addr_info {
                        if let (Some(local), Some(prefix)) = (addr.local, addr.prefixlen) {
                            let cidr = format!("{local}/{prefix}");
                            match addr.family.as_str() {
                                "inet" => ipv4.push(cidr),
                                "inet6" => ipv6.push(cidr),
                                _ => {}
                            }
                        }
                    }
                    (e.ifname, (ipv4, ipv6))
                })
                .collect()
        })
        .unwrap_or_default();

    let physical_interfaces = status::get_physical_interfaces()
        .into_iter()
        .collect::<HashSet<_>>();
    let mut interfaces = Vec::new();
    for entry in fs::read_dir("/sys/class/net")?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !physical_interfaces.contains(&name) {
            continue;
        }

        let operstate = fs::read_to_string(entry.path().join("operstate"))
            .unwrap_or_else(|_| "unknown".to_string());
        let enabled = operstate.trim() == "up";

        let role = configured_roles
            .get(name.as_str())
            .copied()
            .unwrap_or_else(|| {
                if default_route_ifaces.contains(&name) {
                    keystone_core::InterfaceRole::WAN
                } else {
                    keystone_core::InterfaceRole::LAN
                }
            });
        let (ipv4_addresses, ipv6_addresses) = addr_map.get(&name).cloned().unwrap_or_default();
        let address = ipv4_addresses
            .iter()
            .find(|ip| !ip.starts_with("169.254."))
            .or_else(|| ipv4_addresses.first())
            .cloned();
        interfaces.push(keystone_core::Interface {
            name: name.clone(),
            address,
            ipv4_addresses,
            ipv6_addresses,
            dhcp_enabled: configs.iter().any(|c| {
                c.enabled
                    && c.name == name
                    && matches!(
                        c.dhcp_mode,
                        keystone_core::DhcpMode::Yes | keystone_core::DhcpMode::Ipv4
                    )
            }),
            role,
            enabled,
        });
    }
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(SystemState { interfaces })
}

#[cfg(test)]
mod tests {
    #[test]
    fn dashboard_excludes_unmanaged_and_disabled_interfaces() {
        use super::restrict_dashboard_to_managed;
        use keystone_core::{
            Interface, InterfaceConfig, InterfaceCounters, InterfaceRole, InterfaceTraffic,
            SystemState,
        };

        let configs = [
            InterfaceConfig {
                name: "enp2s0".into(),
                role: InterfaceRole::LAN,
                enabled: true,
                ..Default::default()
            },
            InterfaceConfig {
                name: "enp3s0".into(),
                role: InterfaceRole::WAN,
                enabled: true,
                ..Default::default()
            },
            InterfaceConfig {
                name: "enp4s0".into(),
                role: InterfaceRole::LAN,
                enabled: false,
                ..Default::default()
            },
        ];
        let names = ["wlp4s0bl", "enp2s0", "enp3s0", "enp4s0"];
        let mut state = SystemState {
            interfaces: names
                .iter()
                .map(|name| Interface {
                    name: (*name).into(),
                    address: None,
                    ipv4_addresses: vec![],
                    ipv6_addresses: vec![],
                    dhcp_enabled: false,
                    role: InterfaceRole::LAN,
                    enabled: true,
                })
                .collect(),
        };
        let mut counters = names
            .iter()
            .map(|name| InterfaceCounters {
                name: (*name).into(),
                ..Default::default()
            })
            .collect();
        let mut traffic = names
            .iter()
            .map(|name| InterfaceTraffic {
                name: (*name).into(),
                role: None,
                samples: vec![],
            })
            .collect();

        restrict_dashboard_to_managed(&configs, &mut state, &mut counters, &mut traffic);

        let expected = ["enp2s0", "enp3s0"];
        assert_eq!(
            state
                .interfaces
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            counters.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            traffic.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(state.interfaces[1].role, InterfaceRole::WAN);
        assert_eq!(traffic[0].role, Some(InterfaceRole::LAN));
        assert_eq!(traffic[1].role, Some(InterfaceRole::WAN));
    }
}
