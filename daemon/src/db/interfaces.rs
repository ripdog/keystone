//! Interface configuration database operations

use anyhow::{Context, Result};
use keystone_core::{
    ActivationPolicy, AddressScope, DhcpMode, DhcpPrefixDelegationConfig, Dhcpv4ClientConfig,
    Dhcpv6ClientConfig, InterfaceConfig, InterfaceRole, IpForwardMode, IpMasqueradeMode,
    Ipv6AcceptRaConfig, LinkLocalMode, ManagedInterface, RouteType, StaticAddress, StaticRoute,
};
use sqlx::SqlitePool;
use tracing::info;

/// Interface-related database operations
pub struct InterfacesDb<'a> {
    pool: &'a SqlitePool,
}

impl<'a> InterfacesDb<'a> {
    pub fn new(pool: &'a SqlitePool) -> Self {
        Self { pool }
    }

    // ========================================================================
    // Managed Interfaces (projection of authoritative networkd configurations)
    // ========================================================================

    /// The wizard and networkd use interface_config; never read the old
    /// managed_interfaces table here, or the UI disagrees with applied settings.
    pub async fn get_managed_interfaces(&self) -> Result<Vec<ManagedInterface>> {
        Ok(self
            .get_interface_configs()
            .await?
            .into_iter()
            .filter(|config| config.enabled)
            .map(|config| ManagedInterface {
                name: config.name,
                role: config.role,
                static_ip: config.addresses.iter().find_map(|addr| {
                    addr.address.parse::<ipnet::IpNet>().ok().and_then(|ip| {
                        if ip.addr().is_ipv4() {
                            Some(addr.address.clone())
                        } else {
                            None
                        }
                    })
                }),
                enabled: true,
            })
            .collect())
    }

    /// Enable/disable managed interfaces and update roles without clobbering
    /// their existing DHCP, IPv6-PD, address or forwarding configuration.
    pub async fn save_managed_interfaces(&self, interfaces: &[ManagedInterface]) -> Result<()> {
        keystone_core::validation::single_line_fields(&interfaces).map_err(anyhow::Error::msg)?;
        let mut names = std::collections::HashSet::new();
        for interface in interfaces {
            keystone_core::validation::interface_name(&interface.name)
                .map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                names.insert(&interface.name),
                "Duplicate managed interface: {}",
                interface.name
            );
        }

        let mut tx = self.pool.begin().await?;
        // Keep disabled configs (and their settings) for later re-enabling.
        sqlx::query("UPDATE interface_config SET enabled = 0 WHERE enabled = 1")
            .execute(&mut *tx)
            .await?;

        for iface in interfaces.iter().filter(|i| i.enabled) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as i64;
            sqlx::query(
                "INSERT INTO interface_config (interface_name, role, enabled, dhcp_mode, created_at, updated_at)
                 VALUES (?, ?, 1, ?, ?, ?)
                 ON CONFLICT(interface_name) DO UPDATE SET role = excluded.role, enabled = 1, updated_at = excluded.updated_at",
            )
            .bind(&iface.name)
            .bind(iface.role.to_string())
            .bind(if iface.static_ip.is_some() { "no" } else if iface.role == InterfaceRole::WAN { "ipv4" } else { "no" })
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit()
            .await
            .context("Failed to save managed interfaces")?;
        info!("Updated management for {} interfaces", interfaces.len());
        Ok(())
    }

    // ========================================================================
    // Interface Configuration
    // ========================================================================

    /// Get all interface configurations
    pub async fn get_interface_configs(&self) -> Result<Vec<InterfaceConfig>> {
        let rows = sqlx::query_as::<
            _,
            (
                i64,
                String,
                String,
                bool,
                Option<String>,
                String,
                Option<String>,
                bool,
                bool,
                String,
                String,
                String,
                bool,
                String,
                Option<i64>,
                bool,
            ),
        >(
            r#"SELECT id, interface_name, role, enabled, description, dhcp_mode, gateway,
                      ipv6_accept_ra, ipv6_send_ra, ip_forward, ip_masquerade,
                      link_local, required_for_online, activation_policy, mtu, mdns
               FROM interface_config ORDER BY interface_name"#,
        )
        .fetch_all(self.pool)
        .await
        .context("Failed to fetch interface configs")?;

        let mut configs = Vec::new();
        for (
            id,
            name,
            role,
            enabled,
            description,
            dhcp_mode,
            gateway,
            ipv6_accept_ra,
            ipv6_send_ra,
            ip_forward,
            ip_masquerade,
            link_local,
            required_for_online,
            activation_policy,
            mtu,
            mdns,
        ) in rows
        {
            let addresses = self.get_interface_addresses(id).await?;
            let routes = self.get_interface_routes(id).await?;
            let dns_servers = self.get_interface_dns(id).await?;
            let search_domains = self.get_interface_domains(id).await?;
            let dhcpv4_client = self.get_dhcpv4_client_config(id).await?;
            let dhcpv6_client = self.get_dhcpv6_client_config(id).await?;
            let ipv6_accept_ra_config = self.get_ipv6_accept_ra_config(id).await?;
            let dhcp_prefix_delegation = self.get_dhcp_prefix_delegation_config(id).await?;
            let vlans = self.get_vlan_names_for_interface(&name).await?;
            let auto_reset_dhcp = self.get_auto_reset_dhcp(id).await?;

            configs.push(InterfaceConfig {
                id: Some(id),
                name,
                role: role.parse().unwrap_or(InterfaceRole::LAN),
                enabled,
                description,
                dhcp_mode: dhcp_mode.parse().unwrap_or(DhcpMode::No),
                addresses,
                routes,
                dns_servers,
                search_domains,
                gateway,
                link_local: link_local.parse().unwrap_or(LinkLocalMode::default()),
                required_for_online,
                activation_policy: activation_policy
                    .parse()
                    .unwrap_or(ActivationPolicy::default()),
                dhcpv4_client,
                dhcpv6_client,
                ipv6_accept_ra,
                ipv6_accept_ra_config,
                ipv6_send_ra,
                dhcp_prefix_delegation,
                mdns,
                auto_reset_dhcp,
                ip_forward: ip_forward.parse().unwrap_or(IpForwardMode::No),
                ip_masquerade: ip_masquerade.parse().unwrap_or(IpMasqueradeMode::No),
                mtu: mtu.map(|v| v as u32),
                vlans,
            });
        }

        Ok(configs)
    }

    /// Get a single interface configuration by name
    pub async fn get_interface_config(&self, name: &str) -> Result<Option<InterfaceConfig>> {
        let row = sqlx::query_as::<
            _,
            (
                i64,
                String,
                String,
                bool,
                Option<String>,
                String,
                Option<String>,
                bool,
                bool,
                String,
                String,
                String,
                bool,
                String,
                Option<i64>,
                bool,
            ),
        >(
            r#"SELECT id, interface_name, role, enabled, description, dhcp_mode, gateway,
                      ipv6_accept_ra, ipv6_send_ra, ip_forward, ip_masquerade,
                      link_local, required_for_online, activation_policy, mtu, mdns
               FROM interface_config WHERE interface_name = ?"#,
        )
        .bind(name)
        .fetch_optional(self.pool)
        .await
        .context("Failed to fetch interface config")?;

        match row {
            Some((
                id,
                name,
                role,
                enabled,
                description,
                dhcp_mode,
                gateway,
                ipv6_accept_ra,
                ipv6_send_ra,
                ip_forward,
                ip_masquerade,
                link_local,
                required_for_online,
                activation_policy,
                mtu,
                mdns,
            )) => {
                let addresses = self.get_interface_addresses(id).await?;
                let routes = self.get_interface_routes(id).await?;
                let dns_servers = self.get_interface_dns(id).await?;
                let search_domains = self.get_interface_domains(id).await?;
                let dhcpv4_client = self.get_dhcpv4_client_config(id).await?;
                let dhcpv6_client = self.get_dhcpv6_client_config(id).await?;
                let ipv6_accept_ra_config = self.get_ipv6_accept_ra_config(id).await?;
                let dhcp_prefix_delegation = self.get_dhcp_prefix_delegation_config(id).await?;
                let vlans = self.get_vlan_names_for_interface(&name).await?;
                let auto_reset_dhcp = self.get_auto_reset_dhcp(id).await?;

                Ok(Some(InterfaceConfig {
                    id: Some(id),
                    name,
                    role: role.parse().unwrap_or(InterfaceRole::LAN),
                    enabled,
                    description,
                    dhcp_mode: dhcp_mode.parse().unwrap_or(DhcpMode::No),
                    addresses,
                    routes,
                    dns_servers,
                    search_domains,
                    gateway,
                    link_local: link_local.parse().unwrap_or(LinkLocalMode::default()),
                    required_for_online,
                    activation_policy: activation_policy
                        .parse()
                        .unwrap_or(ActivationPolicy::default()),
                    dhcpv4_client,
                    dhcpv6_client,
                    ipv6_accept_ra,
                    ipv6_accept_ra_config,
                    ipv6_send_ra,
                    dhcp_prefix_delegation,
                    mdns,
                    auto_reset_dhcp,
                    ip_forward: ip_forward.parse().unwrap_or(IpForwardMode::No),
                    ip_masquerade: ip_masquerade.parse().unwrap_or(IpMasqueradeMode::No),
                    mtu: mtu.map(|v| v as u32),
                    vlans,
                }))
            }
            None => Ok(None),
        }
    }

    /// Save an interface configuration (insert or update)
    pub async fn save_interface_config(&self, config: &InterfaceConfig) -> Result<i64> {
        keystone_core::validation::single_line_fields(config).map_err(anyhow::Error::msg)?;
        keystone_core::validation::interface_name(&config.name).map_err(anyhow::Error::msg)?;
        for name in &config.vlans {
            keystone_core::validation::interface_name(name).map_err(anyhow::Error::msg)?;
        }
        if let Some(token) = config
            .dhcp_prefix_delegation
            .as_ref()
            .and_then(|pd| pd.ipv6_token.as_deref())
        {
            anyhow::ensure!(
                token.parse::<std::net::Ipv6Addr>().is_ok(),
                "DHCP prefix delegation IPv6 token must be a valid IPv6 address (for example ::1)"
            );
        }
        if let Some(dhcpv6) = &config.dhcpv6_client {
            anyhow::ensure!(
                matches!(
                    dhcpv6.without_ra.as_str(),
                    "no" | "solicit" | "information-request"
                ),
                "Unsupported DHCPv6 WithoutRA mode"
            );
        }
        let mut tx = self.pool.begin().await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let prefix_delegation = config.dhcp_prefix_delegation.as_ref();

        let config_id: i64 = if let Some(id) = config.id {
            // Update existing
            sqlx::query(
                r#"UPDATE interface_config SET
                   role = ?, enabled = ?, description = ?, dhcp_mode = ?, gateway = ?,
                   ipv6_accept_ra = ?, ipv6_send_ra = ?,
                   dhcp_prefix_delegation_enabled = ?, dhcp_prefix_delegation_uplink = ?,
                   dhcp_prefix_delegation_subnet_id = ?, dhcp_prefix_delegation_token = ?,
                   dhcp_prefix_delegation_announce = ?,
                   ip_forward = ?, ip_masquerade = ?, link_local = ?, required_for_online = ?,
                   activation_policy = ?, mtu = ?, mdns = ?, auto_reset_dhcp = ?, updated_at = ?
                   WHERE id = ?"#,
            )
            .bind(config.role.to_string())
            .bind(config.enabled)
            .bind(&config.description)
            .bind(config.dhcp_mode.to_string())
            .bind(&config.gateway)
            .bind(config.ipv6_accept_ra)
            .bind(config.ipv6_send_ra)
            .bind(prefix_delegation.is_some())
            .bind(prefix_delegation.and_then(|pd| pd.uplink_interface.as_ref()))
            .bind(
                prefix_delegation
                    .and_then(|pd| pd.subnet_id)
                    .map(|id| id as i64),
            )
            .bind(prefix_delegation.and_then(|pd| pd.ipv6_token.as_deref()))
            .bind(prefix_delegation.is_some_and(|pd| pd.announce))
            .bind(config.ip_forward.to_string())
            .bind(config.ip_masquerade.to_string())
            .bind(config.link_local.to_string())
            .bind(config.required_for_online)
            .bind(config.activation_policy.to_string())
            .bind(config.mtu.map(|v| v as i64))
            .bind(config.mdns)
            .bind(config.auto_reset_dhcp)
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await
            .context("Failed to update interface config")?;
            id
        } else {
            // Insert new (or replace existing by interface_name)
            //
            // The wizard and other callers may send configs without `id` even if
            // a row already exists. Since `interface_name` is UNIQUE, use an
            // upsert keyed on `interface_name`.
            let _result = sqlx::query(
                r#"INSERT INTO interface_config
                   (interface_name, role, enabled, description, dhcp_mode, gateway,
                    ipv6_accept_ra, ipv6_send_ra, dhcp_prefix_delegation_enabled,
                    dhcp_prefix_delegation_uplink, dhcp_prefix_delegation_subnet_id,
                    dhcp_prefix_delegation_token, dhcp_prefix_delegation_announce, ip_forward, ip_masquerade, link_local,
                    required_for_online, activation_policy, mtu, mdns, auto_reset_dhcp, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(interface_name) DO UPDATE SET
                     role = excluded.role,
                     enabled = excluded.enabled,
                     description = excluded.description,
                     dhcp_mode = excluded.dhcp_mode,
                     gateway = excluded.gateway,
                     ipv6_accept_ra = excluded.ipv6_accept_ra,
                     ipv6_send_ra = excluded.ipv6_send_ra,
                     dhcp_prefix_delegation_enabled = excluded.dhcp_prefix_delegation_enabled,
                     dhcp_prefix_delegation_uplink = excluded.dhcp_prefix_delegation_uplink,
                     dhcp_prefix_delegation_subnet_id = excluded.dhcp_prefix_delegation_subnet_id,
                     dhcp_prefix_delegation_token = excluded.dhcp_prefix_delegation_token,
                     dhcp_prefix_delegation_announce = excluded.dhcp_prefix_delegation_announce,
                     ip_forward = excluded.ip_forward,
                     ip_masquerade = excluded.ip_masquerade,
                     link_local = excluded.link_local,
                     required_for_online = excluded.required_for_online,
                     activation_policy = excluded.activation_policy,
                     mtu = excluded.mtu,
                     mdns = excluded.mdns,
                     auto_reset_dhcp = excluded.auto_reset_dhcp,
                     updated_at = excluded.updated_at"#,
            )
            .bind(&config.name)
            .bind(config.role.to_string())
            .bind(config.enabled)
            .bind(&config.description)
            .bind(config.dhcp_mode.to_string())
            .bind(&config.gateway)
            .bind(config.ipv6_accept_ra)
            .bind(config.ipv6_send_ra)
            .bind(prefix_delegation.is_some())
            .bind(prefix_delegation.and_then(|pd| pd.uplink_interface.as_ref()))
            .bind(
                prefix_delegation
                    .and_then(|pd| pd.subnet_id)
                    .map(|id| id as i64),
            )
            .bind(prefix_delegation.and_then(|pd| pd.ipv6_token.as_deref()))
            .bind(prefix_delegation.is_some_and(|pd| pd.announce))
            .bind(config.ip_forward.to_string())
            .bind(config.ip_masquerade.to_string())
            .bind(config.link_local.to_string())
            .bind(config.required_for_online)
            .bind(config.activation_policy.to_string())
            .bind(config.mtu.map(|v| v as i64))
            .bind(config.mdns)
            .bind(config.auto_reset_dhcp)
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await
            .context("Failed to upsert interface config")?;

            let id_row: Option<(i64,)> =
                sqlx::query_as("SELECT id FROM interface_config WHERE interface_name = ?")
                    .bind(&config.name)
                    .fetch_optional(&mut *tx)
                    .await?;

            id_row
                .map(|(id,)| id)
                .ok_or_else(|| anyhow::anyhow!("Upsert did not create interface config"))?
        };

        // Clear and re-insert addresses
        sqlx::query("DELETE FROM interface_addresses WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut *tx)
            .await?;
        for addr in &config.addresses {
            sqlx::query("INSERT INTO interface_addresses (interface_config_id, address, label) VALUES (?, ?, ?)")
                .bind(config_id)
                .bind(&addr.address)
                .bind(&addr.label)
                .execute(&mut *tx)
                .await?;
        }

        // Clear and re-insert routes
        sqlx::query("DELETE FROM interface_routes WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut *tx)
            .await?;
        for route in &config.routes {
            sqlx::query("INSERT INTO interface_routes (interface_config_id, destination, gateway, metric) VALUES (?, ?, ?, ?)")
                .bind(config_id)
                .bind(&route.destination)
                .bind(&route.gateway)
                .bind(route.metric.map(|m| m as i64))
                .execute(&mut *tx)
                .await?;
        }

        // Clear and re-insert DNS servers
        sqlx::query("DELETE FROM interface_dns WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut *tx)
            .await?;
        for (priority, dns) in config.dns_servers.iter().enumerate() {
            sqlx::query("INSERT INTO interface_dns (interface_config_id, server, priority) VALUES (?, ?, ?)")
                .bind(config_id)
                .bind(dns)
                .bind(priority as i64)
                .execute(&mut *tx)
                .await?;
        }

        // Clear and re-insert search domains
        sqlx::query("DELETE FROM interface_domains WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut *tx)
            .await?;
        for domain in &config.search_domains {
            sqlx::query("INSERT INTO interface_domains (interface_config_id, domain, is_routing_domain) VALUES (?, ?, 0)")
                .bind(config_id)
                .bind(domain)
                .execute(&mut *tx)
                .await?;
        }

        // Save DHCPv4 client config
        sqlx::query("DELETE FROM dhcpv4_client_config WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut *tx)
            .await?;
        if let Some(dhcp_config) = &config.dhcpv4_client {
            sqlx::query(
                r#"INSERT INTO dhcpv4_client_config 
                   (interface_config_id, send_hostname, hostname, use_dns, use_ntp, use_routes, use_gateway, use_mtu, use_domains, route_metric, client_identifier)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#
            )
            .bind(config_id)
            .bind(dhcp_config.send_hostname)
            .bind(&dhcp_config.hostname)
            .bind(dhcp_config.use_dns)
            .bind(dhcp_config.use_ntp)
            .bind(dhcp_config.use_routes)
            .bind(dhcp_config.use_gateway)
            .bind(dhcp_config.use_mtu)
            .bind(&dhcp_config.use_domains)
            .bind(dhcp_config.route_metric.map(|m| m as i64))
            .bind(dhcp_config.client_identifier.map(|id| id.to_string()))
            .execute(&mut *tx)
            .await?;
        }

        // Save DHCPv6 client config
        sqlx::query("DELETE FROM dhcpv6_client_config WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut *tx)
            .await?;
        if let Some(dhcp_config) = &config.dhcpv6_client {
            sqlx::query(
                r#"INSERT INTO dhcpv6_client_config
                   (interface_config_id, use_dns, use_ntp, use_domains, use_delegated_prefix,
                    prefix_delegation_hint, rapid_commit, without_ra)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(config_id)
            .bind(dhcp_config.use_dns)
            .bind(dhcp_config.use_ntp)
            .bind(&dhcp_config.use_domains)
            .bind(dhcp_config.use_delegated_prefix)
            .bind(&dhcp_config.prefix_delegation_hint)
            .bind(dhcp_config.rapid_commit)
            .bind(&dhcp_config.without_ra)
            .execute(&mut *tx)
            .await?;
        }

        // Save IPv6 Accept RA config
        self.save_ipv6_accept_ra_config_tx(&mut tx, config_id, &config.ipv6_accept_ra_config)
            .await?;

        tx.commit().await.context("Failed to commit transaction")?;
        info!("Saved interface config for {}", config.name);
        Ok(config_id)
    }

    /// Delete an interface configuration
    pub async fn delete_interface_config(&self, name: &str) -> Result<()> {
        sqlx::query("DELETE FROM interface_config WHERE interface_name = ?")
            .bind(name)
            .execute(self.pool)
            .await
            .context("Failed to delete interface config")?;

        info!("Deleted interface config: {}", name);
        Ok(())
    }

    // ========================================================================
    // Helper methods for fetching related data
    // ========================================================================

    async fn get_interface_addresses(&self, config_id: i64) -> Result<Vec<StaticAddress>> {
        let rows = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT address, label FROM interface_addresses WHERE interface_config_id = ? ORDER BY id",
        )
        .bind(config_id)
        .fetch_all(self.pool)
        .await
        .context("Failed to fetch interface addresses")?;

        Ok(rows
            .into_iter()
            .map(|(address, label)| StaticAddress {
                address,
                label,
                scope: AddressScope::default(),
            })
            .collect())
    }

    async fn get_interface_routes(&self, config_id: i64) -> Result<Vec<StaticRoute>> {
        let rows = sqlx::query_as::<_, (Option<String>, String, Option<i64>)>(
            "SELECT destination, gateway, metric FROM interface_routes WHERE interface_config_id = ? ORDER BY id",
        )
        .bind(config_id)
        .fetch_all(self.pool)
        .await
        .context("Failed to fetch interface routes")?;

        Ok(rows
            .into_iter()
            .map(|(destination, gateway, metric)| StaticRoute {
                destination,
                gateway,
                metric: metric.map(|m| m as u32),
                table: None,
                route_type: RouteType::default(),
            })
            .collect())
    }

    async fn get_interface_dns(&self, config_id: i64) -> Result<Vec<String>> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT server FROM interface_dns WHERE interface_config_id = ? ORDER BY priority",
        )
        .bind(config_id)
        .fetch_all(self.pool)
        .await
        .context("Failed to fetch interface DNS servers")?;

        Ok(rows.into_iter().map(|(s,)| s).collect())
    }

    async fn get_interface_domains(&self, config_id: i64) -> Result<Vec<String>> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT domain FROM interface_domains WHERE interface_config_id = ? ORDER BY id",
        )
        .bind(config_id)
        .fetch_all(self.pool)
        .await
        .context("Failed to fetch interface domains")?;

        Ok(rows.into_iter().map(|(s,)| s).collect())
    }

    /// Read separately: the main row query is already at sqlx's 16-column tuple limit.
    async fn get_auto_reset_dhcp(&self, config_id: i64) -> Result<bool> {
        sqlx::query_scalar("SELECT auto_reset_dhcp FROM interface_config WHERE id = ?")
            .bind(config_id)
            .fetch_one(self.pool)
            .await
            .context("Failed to fetch auto-reset flag")
    }

    async fn get_dhcpv4_client_config(&self, config_id: i64) -> Result<Option<Dhcpv4ClientConfig>> {
        let row = sqlx::query_as::<_, (bool, Option<String>, bool, bool, bool, bool, bool, String, Option<i64>, Option<String>)>(
            r#"SELECT send_hostname, hostname, use_dns, use_ntp, use_routes, use_gateway, use_mtu, use_domains, route_metric, client_identifier
               FROM dhcpv4_client_config WHERE interface_config_id = ?"#
        )
        .bind(config_id)
        .fetch_optional(self.pool)
        .await
        .context("Failed to fetch DHCPv4 client config")?;

        row.map(
            |(
                send_hostname,
                hostname,
                use_dns,
                use_ntp,
                use_routes,
                use_gateway,
                use_mtu,
                use_domains,
                route_metric,
                client_identifier,
            )|
             -> Result<Dhcpv4ClientConfig> {
                let client_identifier = match client_identifier.as_deref() {
                    None => None,
                    Some("mac") => Some(keystone_core::Dhcpv4ClientIdentifier::Mac),
                    Some("duid") => Some(keystone_core::Dhcpv4ClientIdentifier::Duid),
                    Some(other) => anyhow::bail!("Unknown DHCPv4 client identifier: {other}"),
                };
                Ok(Dhcpv4ClientConfig {
                    client_identifier,
                    send_hostname,
                    hostname,
                    use_dns,
                    use_ntp,
                    use_routes,
                    use_gateway,
                    use_mtu,
                    use_domains,
                    route_metric: route_metric.map(|m| m as u32),
                })
            },
        )
        .transpose()
    }

    async fn get_dhcpv6_client_config(&self, config_id: i64) -> Result<Option<Dhcpv6ClientConfig>> {
        let row = sqlx::query_as::<_, (bool, bool, String, bool, Option<String>, bool, String)>(
            r#"SELECT use_dns, use_ntp, use_domains, use_delegated_prefix,
                      prefix_delegation_hint, rapid_commit, without_ra
               FROM dhcpv6_client_config WHERE interface_config_id = ?"#,
        )
        .bind(config_id)
        .fetch_optional(self.pool)
        .await
        .context("Failed to fetch DHCPv6 client config")?;

        Ok(row.map(
            |(
                use_dns,
                use_ntp,
                use_domains,
                use_delegated_prefix,
                prefix_delegation_hint,
                rapid_commit,
                without_ra,
            )| Dhcpv6ClientConfig {
                use_dns,
                use_ntp,
                use_domains,
                use_delegated_prefix,
                prefix_delegation_hint,
                rapid_commit,
                without_ra,
            },
        ))
    }

    async fn get_ipv6_accept_ra_config(
        &self,
        config_id: i64,
    ) -> Result<Option<Ipv6AcceptRaConfig>> {
        let row = sqlx::query_as::<_, (bool, bool, bool, bool)>(
            r#"SELECT use_dns, use_gateway, use_route_prefix, use_autonomous_prefix
               FROM ipv6_accept_ra_config WHERE interface_config_id = ?"#,
        )
        .bind(config_id)
        .fetch_optional(self.pool)
        .await?;

        match row {
            Some((use_dns, use_gateway, use_route_prefix, use_autonomous_prefix)) => {
                Ok(Some(Ipv6AcceptRaConfig {
                    use_dns,
                    use_gateway,
                    use_route_prefix,
                    use_autonomous_prefix,
                }))
            }
            None => Ok(None),
        }
    }

    async fn get_dhcp_prefix_delegation_config(
        &self,
        config_id: i64,
    ) -> Result<Option<DhcpPrefixDelegationConfig>> {
        let row = sqlx::query_as::<_, (bool, Option<String>, Option<i64>, Option<String>, bool)>(
            r#"SELECT dhcp_prefix_delegation_enabled, dhcp_prefix_delegation_uplink,
                      dhcp_prefix_delegation_subnet_id, dhcp_prefix_delegation_token,
                      dhcp_prefix_delegation_announce
               FROM interface_config WHERE id = ?"#,
        )
        .bind(config_id)
        .fetch_optional(self.pool)
        .await
        .context("Failed to fetch DHCP prefix delegation config")?;

        Ok(row.and_then(
            |(enabled, uplink_interface, subnet_id, ipv6_token, announce)| {
                enabled.then_some(DhcpPrefixDelegationConfig {
                    uplink_interface,
                    subnet_id: subnet_id.map(|id| id as u64),
                    ipv6_token,
                    announce,
                })
            },
        ))
    }

    async fn save_ipv6_accept_ra_config_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        config_id: i64,
        ipv6_accept_ra_config: &Option<Ipv6AcceptRaConfig>,
    ) -> Result<()> {
        // Clear existing config
        sqlx::query("DELETE FROM ipv6_accept_ra_config WHERE interface_config_id = ?")
            .bind(config_id)
            .execute(&mut **tx)
            .await?;

        if let Some(cfg) = ipv6_accept_ra_config {
            sqlx::query(
                r#"INSERT INTO ipv6_accept_ra_config 
                   (interface_config_id, use_dns, use_gateway, use_route_prefix, use_autonomous_prefix)
                   VALUES (?, ?, ?, ?, ?)"#
            )
            .bind(config_id)
            .bind(cfg.use_dns)
            .bind(cfg.use_gateway)
            .bind(cfg.use_route_prefix)
            .bind(cfg.use_autonomous_prefix)
            .execute(&mut **tx)
            .await?;
        }

        Ok(())
    }

    /// Get VLAN names attached to an interface (for populating vlans field in InterfaceConfig)
    async fn get_vlan_names_for_interface(&self, parent_interface: &str) -> Result<Vec<String>> {
        let rows = sqlx::query_as::<_, (String,)>(
            "SELECT name FROM vlan_config WHERE parent_interface = ? ORDER BY vlan_id",
        )
        .bind(parent_interface)
        .fetch_all(self.pool)
        .await
        .context("Failed to fetch VLAN names")?;

        Ok(rows.into_iter().map(|(name,)| name).collect())
    }
}

#[cfg(test)]
mod managed_interface_tests {
    use super::*;
    use crate::db::Database;
    use keystone_core::{Dhcpv4ClientIdentifier, Dhcpv6ClientConfig};

    #[tokio::test]
    async fn mdns_flag_round_trips_through_insert_and_update() {
        let db = Database::new_in_memory().await.unwrap();
        let mut config = InterfaceConfig {
            name: "lan0".into(),
            mdns: true,
            ..Default::default()
        };
        db.save_interface_config(&config).await.unwrap();
        let saved = db.get_interface_config("lan0").await.unwrap().unwrap();
        assert!(saved.mdns);

        config.id = saved.id;
        config.mdns = false;
        db.save_interface_config(&config).await.unwrap();
        let listed = db.get_interface_configs().await.unwrap();
        assert!(!listed[0].mdns);
    }

    #[tokio::test]
    async fn auto_reset_flag_round_trips_and_defaults_off() {
        let db = Database::new_in_memory().await.unwrap();
        let mut config = InterfaceConfig {
            name: "wan0".into(),
            role: InterfaceRole::WAN,
            ..Default::default()
        };
        db.save_interface_config(&config).await.unwrap();
        let saved = db.get_interface_config("wan0").await.unwrap().unwrap();
        assert!(!saved.auto_reset_dhcp);

        config.id = saved.id;
        config.auto_reset_dhcp = true;
        db.save_interface_config(&config).await.unwrap();
        let listed = db.get_interface_configs().await.unwrap();
        assert!(listed[0].auto_reset_dhcp);
        assert!(
            db.get_interface_config("wan0")
                .await
                .unwrap()
                .unwrap()
                .auto_reset_dhcp
        );
    }

    #[tokio::test]
    async fn delegated_prefix_ipv6_token_round_trips_and_is_validated() {
        let db = Database::new_in_memory().await.unwrap();
        let config = InterfaceConfig {
            name: "lan0".into(),
            dhcp_prefix_delegation: Some(DhcpPrefixDelegationConfig {
                uplink_interface: Some("wan0".into()),
                subnet_id: Some(1),
                ipv6_token: Some("::1".into()),
                announce: true,
            }),
            ..Default::default()
        };
        db.save_interface_config(&config).await.unwrap();
        let saved = db.get_interface_config("lan0").await.unwrap().unwrap();
        assert_eq!(
            saved.dhcp_prefix_delegation.unwrap().ipv6_token.as_deref(),
            Some("::1")
        );

        let invalid = InterfaceConfig {
            name: "lan1".into(),
            dhcp_prefix_delegation: Some(DhcpPrefixDelegationConfig {
                ipv6_token: Some("not-an-ipv6-address".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(db.save_interface_config(&invalid).await.is_err());
    }

    #[tokio::test]
    async fn managed_interfaces_reflect_authoritative_configs_without_overwriting_them() {
        let db = Database::new_in_memory().await.unwrap();
        let wan = InterfaceConfig {
            name: "wan0".into(),
            role: InterfaceRole::WAN,
            dhcp_mode: DhcpMode::Yes,
            dhcpv4_client: Some(Dhcpv4ClientConfig {
                client_identifier: Some(Dhcpv4ClientIdentifier::Mac),
                ..Default::default()
            }),
            dhcpv6_client: Some(Dhcpv6ClientConfig {
                without_ra: "solicit".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        db.save_interface_config(&wan).await.unwrap();

        let managed = db.get_managed_interfaces().await.unwrap();
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].name, "wan0");
        assert_eq!(managed[0].role, InterfaceRole::WAN);
        db.save_managed_interfaces(&managed).await.unwrap();
        let saved = db.get_interface_config("wan0").await.unwrap().unwrap();
        assert_eq!(saved.dhcp_mode, DhcpMode::Yes);
        assert_eq!(
            saved.dhcpv4_client.unwrap().client_identifier,
            Some(Dhcpv4ClientIdentifier::Mac)
        );
        assert_eq!(saved.dhcpv6_client.unwrap().without_ra, "solicit");

        db.save_managed_interfaces(&[]).await.unwrap();
        assert!(db.get_managed_interfaces().await.unwrap().is_empty());
        let disabled = db.get_interface_config("wan0").await.unwrap().unwrap();
        assert!(!disabled.enabled);
        assert!(disabled.dhcpv6_client.is_some());
    }
}
