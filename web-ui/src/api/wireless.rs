//! Wi-Fi access point API functions

use keystone_core::api::SaveWirelessConfig;
use keystone_core::wireless::{SaveWirelessConfigRequest, WirelessConfig, WirelessStateResponse};

use super::client::{call, get};

/// Fetch the saved access point configuration, the interfaces and the tool checks
pub async fn fetch_wireless_state(token: &str) -> Result<WirelessStateResponse, String> {
    get("/api/wireless", token).await
}

/// Save the access point configuration. Nothing is applied until configuration is applied.
pub async fn save_wireless_config(token: &str, config: WirelessConfig) -> Result<(), String> {
    let response = call::<SaveWirelessConfig>(token, &SaveWirelessConfigRequest { config }).await?;
    if response.success {
        Ok(())
    } else {
        Err(response.message)
    }
}
