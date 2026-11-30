//! Bridge configuration database operations

use anyhow::{Context, Result};
use keystone_core::BridgeConfig;
use sqlx::SqlitePool;

/// A `SELECT` of every column [`BridgeRow`] holds, followed by `$tail`.
macro_rules! select_bridges {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, members, stp, stp_forward_delay, description, ",
            "interface_config_id, mac_address FROM bridge_config ",
            $tail
        )
    };
}

type BridgeRow = (
    i64,
    String,
    String,
    i64,
    i64,
    Option<String>,
    Option<i64>,
    Option<String>,
);

fn bridge_from_row(
    (id, name, members_json, stp, stp_forward_delay, description, interface_config_id, mac_address): BridgeRow,
) -> BridgeConfig {
    BridgeConfig {
        id: Some(id),
        name,
        members: serde_json::from_str(&members_json).unwrap_or_default(),
        stp: stp != 0,
        stp_forward_delay: stp_forward_delay as u32,
        description,
        interface_config_id,
        mac_address,
    }
}

/// Bridge-related database operations
pub struct BridgesDb<'a> {
    pool: &'a SqlitePool,
}

impl<'a> BridgesDb<'a> {
    pub fn new(pool: &'a SqlitePool) -> Self {
        Self { pool }
    }

    /// Get all bridge configurations
    pub async fn get_all_bridges(&self) -> Result<Vec<BridgeConfig>> {
        let rows = sqlx::query_as::<_, BridgeRow>(select_bridges!("ORDER BY name"))
            .fetch_all(self.pool)
            .await
            .context("Failed to fetch bridges")?;
        Ok(rows.into_iter().map(bridge_from_row).collect())
    }

    /// Get a single bridge by ID
    pub async fn get_bridge(&self, id: i64) -> Result<Option<BridgeConfig>> {
        let row = sqlx::query_as::<_, BridgeRow>(select_bridges!("WHERE id = ?"))
            .bind(id)
            .fetch_optional(self.pool)
            .await
            .context("Failed to fetch bridge")?;
        Ok(row.map(bridge_from_row))
    }

    /// Save (insert or update) a bridge configuration
    pub async fn save_bridge(&self, config: &BridgeConfig) -> Result<i64> {
        keystone_core::validation::single_line_fields(config).map_err(anyhow::Error::msg)?;
        keystone_core::validation::interface_name(&config.name).map_err(anyhow::Error::msg)?;
        for name in &config.members {
            keystone_core::validation::interface_name(name).map_err(anyhow::Error::msg)?;
        }
        if let Some(mac) = &config.mac_address
            && !crate::networkd::link::is_mac_address(mac)
        {
            anyhow::bail!("Invalid bridge MAC address: {mac:?}");
        }
        let members_json =
            serde_json::to_string(&config.members).context("Failed to serialize bridge members")?;

        let stp_int = if config.stp { 1 } else { 0 };

        if let Some(id) = config.id {
            // Update existing bridge
            sqlx::query(
                "UPDATE bridge_config 
                 SET name = ?, members = ?, stp = ?, stp_forward_delay = ?, 
                     description = ?, interface_config_id = ?, mac_address = ?,
                     updated_at = strftime('%s', 'now')
                 WHERE id = ?",
            )
            .bind(&config.name)
            .bind(&members_json)
            .bind(stp_int)
            .bind(config.stp_forward_delay as i64)
            .bind(&config.description)
            .bind(config.interface_config_id)
            .bind(&config.mac_address)
            .bind(id)
            .execute(self.pool)
            .await
            .context("Failed to update bridge")?;

            Ok(id)
        } else {
            // Insert new bridge
            let result = sqlx::query(
                "INSERT INTO bridge_config 
                 (name, members, stp, stp_forward_delay, description, interface_config_id, mac_address) 
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&config.name)
            .bind(&members_json)
            .bind(stp_int)
            .bind(config.stp_forward_delay as i64)
            .bind(&config.description)
            .bind(config.interface_config_id)
            .bind(&config.mac_address)
            .execute(self.pool)
            .await
            .context("Failed to insert bridge")?;

            Ok(result.last_insert_rowid())
        }
    }

    /// Delete a bridge configuration
    pub async fn delete_bridge(&self, id: i64) -> Result<bool> {
        let result = sqlx::query("DELETE FROM bridge_config WHERE id = ?")
            .bind(id)
            .execute(self.pool)
            .await
            .context("Failed to delete bridge")?;

        Ok(result.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use crate::db::Database;
    use keystone_core::BridgeConfig;

    fn bridge(name: &str, members: &[&str]) -> BridgeConfig {
        BridgeConfig {
            id: None,
            name: name.to_string(),
            members: members.iter().map(|m| m.to_string()).collect(),
            stp: true,
            stp_forward_delay: 4,
            description: Some("LAN switch".to_string()),
            interface_config_id: None,
            mac_address: Some("02:00:00:00:00:01".to_string()),
        }
    }

    #[tokio::test]
    async fn bridges_round_trip_and_update_in_place() {
        let db = Database::new_in_memory().await.unwrap();
        let mut config = bridge("br-lan", &["eth2", "eth1"]);
        let id = db.save_bridge(&config).await.unwrap();
        config.id = Some(id);
        assert_eq!(db.get_bridge(id).await.unwrap(), Some(config.clone()));

        config.members.push("eth3".to_string());
        config.stp = false;
        config.mac_address = None;
        assert_eq!(db.save_bridge(&config).await.unwrap(), id);
        assert_eq!(db.get_all_bridges().await.unwrap(), [config]);
    }

    #[tokio::test]
    async fn bridges_list_in_name_order() {
        let db = Database::new_in_memory().await.unwrap();
        for name in ["br2", "br0", "br1"] {
            db.save_bridge(&bridge(name, &["eth1"])).await.unwrap();
        }
        let names: Vec<String> = db
            .get_all_bridges()
            .await
            .unwrap()
            .into_iter()
            .map(|bridge| bridge.name)
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[tokio::test]
    async fn invalid_names_and_addresses_are_refused() {
        let db = Database::new_in_memory().await.unwrap();
        assert!(db.save_bridge(&bridge("br 0", &["eth1"])).await.is_err());
        assert!(
            db.save_bridge(&bridge("br0", &["eth1;reboot"]))
                .await
                .is_err()
        );
        let mut bad_mac = bridge("br0", &["eth1"]);
        bad_mac.mac_address = Some("not-a-mac".to_string());
        assert!(db.save_bridge(&bad_mac).await.is_err());
        assert!(db.get_all_bridges().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_reports_whether_a_bridge_existed() {
        let db = Database::new_in_memory().await.unwrap();
        let id = db.save_bridge(&bridge("br0", &["eth1"])).await.unwrap();
        assert!(db.delete_bridge(id).await.unwrap());
        assert!(!db.delete_bridge(id).await.unwrap());
        assert_eq!(db.get_bridge(id).await.unwrap(), None);
    }
}
