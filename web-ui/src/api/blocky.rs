//! DNS filtering (Blocky) API functions

use keystone_core::api::{PauseBlocky, SaveBlockyConfig};
use keystone_core::blocky::{
    BlockyActionResponse, BlockyConfig, BlockyPauseRequest, BlockyStateResponse,
    SaveBlockyConfigRequest,
};

use super::client::{call, get, post_empty};

/// Fetch the saved DNS filtering configuration and the binary check.
pub async fn fetch_blocky_state(token: &str) -> Result<BlockyStateResponse, String> {
    get("/api/blocky/config", token).await
}

/// Save the configuration. Nothing is applied until configuration is applied.
pub async fn save_blocky_config(token: &str, config: BlockyConfig) -> Result<(), String> {
    let response = call::<SaveBlockyConfig>(token, &SaveBlockyConfigRequest { config }).await?;
    if response.success {
        Ok(())
    } else {
        Err(response.message)
    }
}

/// Pause blocking for `minutes`, or resume it when `minutes` is `None`.
pub async fn set_blocking_pause(
    token: &str,
    minutes: Option<u32>,
) -> Result<BlockyActionResponse, String> {
    call::<PauseBlocky>(token, &BlockyPauseRequest { minutes }).await
}

/// Download every filter list again.
pub async fn refresh_blocky_lists(token: &str) -> Result<BlockyActionResponse, String> {
    post_empty("/api/blocky/refresh-lists", token).await
}

/// Empty Blocky's answer cache.
pub async fn flush_blocky_cache(token: &str) -> Result<BlockyActionResponse, String> {
    post_empty("/api/blocky/flush-cache", token).await
}

/// Filters of the query log. Empty fields match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryLogQuery {
    pub client: String,
    pub domain: String,
    pub blocked_only: bool,
}
