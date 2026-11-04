//! Database access for the notification settings and publish credentials.

use anyhow::{Context, Result};
use keystone_core::notifications::NotificationsConfig;
use rand::distr::{Alphanumeric, SampleString};
use sqlx::{Row, SqlitePool};

/// ntfy accepts only tokens of `tk_` followed by this many characters.
const TOKEN_RANDOM_LENGTH: usize = 29;
/// The cost ntfy itself uses, and the lowest it accepts.
const PASSWORD_HASH_COST: u32 = 10;

/// What ntfy needs to let the daemon publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub publish_token: String,
    /// ntfy's accounts must have a password. Nothing uses this one, so only
    /// its hash was ever kept.
    pub password_hash: String,
}

/// Load the settings. The migration always creates the row.
pub async fn load_config(pool: &SqlitePool) -> Result<NotificationsConfig> {
    let row = sqlx::query("SELECT enabled FROM notifications_config WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    Ok(row
        .map(|row| NotificationsConfig {
            enabled: row.get::<i64, _>("enabled") != 0,
        })
        .unwrap_or_default())
}

pub async fn save_config(pool: &SqlitePool, config: &NotificationsConfig) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO notifications_config (id, enabled, updated_at)
        VALUES (1, ?, strftime('%s', 'now'))
        ON CONFLICT (id) DO UPDATE SET
            enabled = excluded.enabled,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(i64::from(config.enabled))
    .execute(pool)
    .await?;
    Ok(())
}

/// The publish credentials, generated the first time they are needed so that
/// they stay the same across applies.
pub async fn load_or_create_credentials(pool: &SqlitePool) -> Result<Credentials> {
    if let Some(credentials) = load_credentials(pool).await? {
        return Ok(credentials);
    }
    let generated = tokio::task::spawn_blocking(generate_credentials)
        .await
        .context("generating notification credentials panicked")??;
    // Whoever loses a race keeps the winner's row, so both callers agree.
    sqlx::query(
        "INSERT OR IGNORE INTO notifications_credentials (id, publish_token, password_hash)
         VALUES (1, ?, ?)",
    )
    .bind(&generated.publish_token)
    .bind(&generated.password_hash)
    .execute(pool)
    .await?;
    load_credentials(pool)
        .await?
        .context("notification credentials were not saved")
}

async fn load_credentials(pool: &SqlitePool) -> Result<Option<Credentials>> {
    let row = sqlx::query(
        "SELECT publish_token, password_hash FROM notifications_credentials WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| Credentials {
        publish_token: row.get("publish_token"),
        password_hash: row.get("password_hash"),
    }))
}

fn generate_credentials() -> Result<Credentials> {
    let mut rng = rand::rng();
    let random = Alphanumeric.sample_string(&mut rng, TOKEN_RANDOM_LENGTH);
    let password = Alphanumeric.sample_string(&mut rng, 32);
    let hash = bcrypt::hash_with_result(password, PASSWORD_HASH_COST)
        .context("failed to hash the ntfy account password")?;
    Ok(Credentials {
        publish_token: format!("tk_{random}"),
        password_hash: hash.format_for_version(bcrypt::Version::TwoA),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    #[tokio::test]
    async fn the_saved_setting_round_trips_and_starts_off() {
        let db = Database::new_in_memory().await.unwrap();
        assert!(!load_config(db.pool()).await.unwrap().enabled);
        save_config(db.pool(), &NotificationsConfig { enabled: true })
            .await
            .unwrap();
        assert!(load_config(db.pool()).await.unwrap().enabled);
    }

    #[tokio::test]
    async fn credentials_are_generated_once() {
        let db = Database::new_in_memory().await.unwrap();
        let first = load_or_create_credentials(db.pool()).await.unwrap();
        let second = load_or_create_credentials(db.pool()).await.unwrap();
        assert_eq!(first, second);
    }

    /// The formats ntfy's `allowedTokenRegex` and `ValidPasswordHash` require:
    /// the server refuses to start on anything else.
    #[test]
    fn credentials_have_the_formats_ntfy_requires() {
        let credentials = generate_credentials().unwrap();
        let random = credentials.publish_token.strip_prefix("tk_").unwrap();
        assert_eq!(random.len(), TOKEN_RANDOM_LENGTH);
        assert!(random.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(credentials.password_hash.starts_with("$2a$10$"));
        assert_eq!(credentials.password_hash.len(), 60);
    }
}
