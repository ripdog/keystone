//! Live updates: one WebSocket per browser tab carries every value the web UI
//! keeps current.
//!
//! The page opens `GET /live` (the web UI proxy serves it as `/api/live`),
//! which brings the session cookie, then sends [`ClientMessage::Auth`] with
//! the session's request token. Another site can make a browser open the
//! socket with the cookie but cannot know the request token, so nothing is
//! sent before the token is checked. After [`ServerMessage::Ready`] the page
//! subscribes to feeds.
//!
//! Each feed is described once by a marker type implementing [`Feed`], the way
//! [`crate::api::Endpoint`] describes a request: its wire name, the parameters
//! a subscription carries and the type of each update. A snapshot feed sends
//! the whole value whenever it changes. A cursor feed (logs, captures,
//! diagnostics) sends only what is new; its parameters say where to start, so
//! a page that reconnects resumes where it stopped.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;

use crate::blocky::{BlockyQueryLogResponse, BlockyStatusResponse};
use crate::capture::CapturePacketsResponse;
use crate::changes::PendingChangesResponse;
use crate::diagnostics::DiagnosticProgress;
use crate::sqm::SqmStatusResponse;
use crate::upnp::UpnpStatusResponse;
use crate::wireless::WirelessStatusResponse;
use crate::{
    ClientTrafficResponse, ClientsResponse, ConnectionsResponse, DashboardResponse,
    FirewallCountersResponse, FirewallLogResponse, JournalResponse, SystemInfo,
    SystemdUnitsResponse,
};

/// Daemon-relative path of the live socket.
pub const LIVE_PATH: &str = "/live";

/// Subscriptions one socket may hold at once.
pub const MAX_SUBSCRIPTIONS: usize = 32;

/// Largest message a client may send, in bytes.
pub const MAX_CLIENT_MESSAGE_BYTES: usize = 16 * 1024;

/// A value the daemon keeps a subscriber up to date with.
pub trait Feed {
    /// Name on the wire.
    const NAME: &'static str;
    /// What a subscription asks for. Untrusted on the daemon side: it is
    /// checked like the query string of the matching request.
    type Params: Serialize + DeserializeOwned + Clone + PartialEq;
    /// One update.
    type Update: Serialize + DeserializeOwned;
}

/// Parameters of feeds that take none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoParams {}

/// `systemd_units`: the units the services card or page lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdUnitsParams {
    pub keystone_only: bool,
}

/// `client_traffic`: recent traffic samples of these devices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTrafficParams {
    /// Lowercase colon-separated MAC addresses.
    pub macs: Vec<String>,
}

/// `journal`: entries of these managed units.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalParams {
    pub units: Vec<String>,
    /// Start after this journal cursor. `None` starts with the newest page.
    pub after: Option<String>,
}

/// `firewall_log`: lines logged by firewall rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallLogParams {
    /// Start after this cursor. `None` starts with the most recent lines.
    pub cursor: Option<String>,
}

/// `capture`: lines of the running packet capture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureParams {
    /// Sequence number of the first line wanted.
    pub since: u64,
}

/// `diagnostic`: progress of one diagnostic run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticParams {
    pub id: String,
    /// Bytes of output already received.
    pub after: u64,
}

/// `dns_query_log`: queries Blocky logged that match the filters. The first
/// update holds the most recent matches; later ones hold only new queries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueryLogParams {
    /// Exact client address. Empty matches every client.
    pub client: String,
    /// Part of the queried domain. Empty matches every domain.
    pub domain: String,
    pub blocked_only: bool,
    /// Start after this cursor (a response's `next_cursor`). `None` starts
    /// with the most recent matches.
    pub after: Option<String>,
}

macro_rules! feeds {
    ($($(#[$doc:meta])* $name:ident: $wire:literal, $params:ty => $update:ty;)*) => {
        $(
            $(#[$doc])*
            pub struct $name;
            impl Feed for $name {
                const NAME: &'static str = $wire;
                type Params = $params;
                type Update = $update;
            }
        )*

        /// Wire name of every feed, for tests and tooling.
        pub const ALL_FEEDS: &[&str] = &[$($wire,)*];
    };
}

feeds! {
    /// The dashboard's interfaces, gateways and traffic.
    DashboardFeed: "dashboard", NoParams => DashboardResponse;
    /// CPU, memory, disk and uptime.
    SystemInfoFeed: "system_info", NoParams => SystemInfo;
    SystemdUnitsFeed: "systemd_units", SystemdUnitsParams => SystemdUnitsResponse;
    /// Known devices and their leases.
    ClientsFeed: "clients", NoParams => ClientsResponse;
    ClientTrafficFeed: "client_traffic", ClientTrafficParams => ClientTrafficResponse;
    UpnpStatusFeed: "upnp_status", NoParams => UpnpStatusResponse;
    WirelessStatusFeed: "wireless_status", NoParams => WirelessStatusResponse;
    /// Sent on every sample, changed or not: the page works out rates from
    /// the time between updates.
    SqmStatusFeed: "sqm_status", NoParams => SqmStatusResponse;
    /// The connection tracking table.
    ConnectionsFeed: "connections", NoParams => ConnectionsResponse;
    /// Hit counters of firewall rules.
    RuleCountersFeed: "rule_counters", NoParams => FirewallCountersResponse;
    /// Pending changes and any apply awaiting confirmation.
    PendingChangesFeed: "pending_changes", NoParams => PendingChangesResponse;
    BlockyStatusFeed: "blocky_status", NoParams => BlockyStatusResponse;
    /// New journal entries, oldest first.
    JournalFeed: "journal", JournalParams => JournalResponse;
    /// New firewall log lines, oldest first.
    FirewallLogFeed: "firewall_log", FirewallLogParams => FirewallLogResponse;
    /// New capture lines and the capture's state. Ends when the capture has
    /// stopped and its last lines were sent.
    CaptureFeed: "capture", CaptureParams => CapturePacketsResponse;
    /// New output of a diagnostic run. Ends with the run's outcome.
    DiagnosticFeed: "diagnostic", DiagnosticParams => DiagnosticProgress;
    /// New DNS queries, newest first.
    DnsQueryLogFeed: "dns_query_log", DnsQueryLogParams => BlockyQueryLogResponse;
}

/// A message from the page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientMessage {
    /// The first message: the request token of the session whose cookie
    /// opened the socket.
    Auth {
        request_token: String,
    },
    /// Start a feed. `id` is the page's own name for the subscription; a new
    /// subscription with an id in use replaces the old one.
    Subscribe {
        id: u32,
        feed: String,
        params: serde_json::Value,
    },
    Unsubscribe {
        id: u32,
    },
    /// Check the feed now instead of at its next tick, for example right
    /// after the page saved a change.
    Refresh {
        id: u32,
    },
}

/// A message from the daemon. Externally tagged, because `Update` carries the
/// feed's JSON as is and tagged enums cannot hold raw values.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMessage {
    /// The session was accepted; subscriptions may follow.
    Ready,
    /// A new value of a subscription, as its feed's `Update` type.
    Update { id: u32, data: Box<RawValue> },
    /// The feed could not be read this time. It keeps trying, and the next
    /// update replaces the error.
    Error { id: u32, message: String },
    /// The feed has nothing more to send and the subscription is gone.
    Ended { id: u32 },
    /// The session is not, or no longer, valid. The socket closes.
    Unauthorized,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_names_are_unique() {
        let mut names = ALL_FEEDS.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL_FEEDS.len());
    }

    #[test]
    fn updates_carry_the_feed_json_unchanged() {
        let data = RawValue::from_string(r#"{"a":[1,2]}"#.to_string()).unwrap();
        let text = serde_json::to_string(&ServerMessage::Update { id: 7, data }).unwrap();
        assert_eq!(text, r#"{"update":{"id":7,"data":{"a":[1,2]}}}"#);
        match serde_json::from_str::<ServerMessage>(&text).unwrap() {
            ServerMessage::Update { id, data } => {
                assert_eq!(id, 7);
                assert_eq!(data.get(), r#"{"a":[1,2]}"#);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            serde_json::to_string(&ServerMessage::Ready).unwrap(),
            r#""ready""#
        );
    }

    #[test]
    fn no_params_round_trip_as_an_empty_object() {
        let value = serde_json::to_value(NoParams {}).unwrap();
        assert_eq!(value, serde_json::json!({}));
        assert_eq!(
            serde_json::from_value::<NoParams>(value).unwrap(),
            NoParams {}
        );
    }
}
