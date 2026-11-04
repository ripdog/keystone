//! LAN notifications, delivered by ntfy.
//!
//! - `config`: the generated `server.yml`.
//! - `db`: the saved settings and the publish credentials.
//! - `apply`: writing the configuration, the service and the pending preview.
//! - `publish`: sending notifications to ntfy on loopback.
//! - `outage`: turning gateway probes into WAN outage notifications.
//! - `routes`: the HTTP API.
//!
//! ntfy has no network access beyond loopback (see `keystone-ntfy.service`) and
//! the daemon does not listen on the network either. The web service forwards
//! the port from LAN addresses only; see `web-ui/src/main.rs`.

pub mod apply;
pub mod config;
pub mod db;
pub mod outage;
pub mod publish;
pub mod routes;

pub use apply::{apply_saved, preview_config};
pub use db::load_config;
pub use publish::Notifier;
