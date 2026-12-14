//! Producers of the live feeds.
//!
//! A feed reads its value from the route the page used to poll, by sending
//! that route a GET in process. A snapshot feed sends the response whenever
//! it differs from the last one sent. A following feed keeps a cursor, asks
//! only for what is new, and sends only when something is.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode},
};
use keystone_core::capture::{CaptureInfo, CaptureState};
use keystone_core::live::*;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tower::ServiceExt;

use super::Outgoing;

/// Largest response a feed reads from a route.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Reads routes with one socket's credentials.
#[derive(Clone)]
pub(super) struct FeedClient {
    router: Router,
    credentials: HeaderMap,
}

/// Why a read failed.
#[derive(Debug, PartialEq)]
pub(super) enum Failure {
    /// The session is no longer valid.
    Unauthorized,
    /// The route refused the request as invalid. Asking again will not help.
    Refused(String),
    /// The route failed, perhaps for now.
    Failed(String),
}

impl FeedClient {
    pub(super) fn new(router: Router, credentials: HeaderMap) -> Self {
        FeedClient {
            router,
            credentials,
        }
    }

    pub(super) async fn get(&self, path: &str) -> Result<Bytes, Failure> {
        let mut request = Request::get(path)
            .body(Body::empty())
            .map_err(|error| Failure::Refused(format!("invalid feed request: {error}")))?;
        *request.headers_mut() = self.credentials.clone();
        let response = match self.router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), MAX_BODY_BYTES)
            .await
            .map_err(|error| Failure::Failed(format!("could not read the feed: {error}")))?;
        if status == StatusCode::UNAUTHORIZED {
            Err(Failure::Unauthorized)
        } else if status.is_client_error() && status != StatusCode::PRECONDITION_REQUIRED {
            Err(Failure::Refused(error_text(status, &body)))
        } else if !status.is_success() {
            Err(Failure::Failed(error_text(status, &body)))
        } else {
            Ok(body)
        }
    }
}

/// The message of a failed response: a JSON `error` or `message` field, the
/// plain text body, or the status.
fn error_text(status: StatusCode, body: &[u8]) -> String {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(text) = json.as_str() {
            return text.to_string();
        }
        if let Some(text) = ["error", "message"]
            .iter()
            .find_map(|key| json.get(key).and_then(|value| value.as_str()))
        {
            return text.to_string();
        }
    }
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    if text.is_empty() || text.starts_with('{') {
        format!("HTTP {status}")
    } else {
        text.chars().take(500).collect()
    }
}

/// Where a producer writes, and what it waits on between reads.
pub(super) struct Sink {
    id: u32,
    serial: u64,
    outgoing: mpsc::Sender<Outgoing>,
    wake: Arc<Notify>,
    client: FeedClient,
}

impl Sink {
    pub(super) fn new(
        id: u32,
        serial: u64,
        outgoing: mpsc::Sender<Outgoing>,
        wake: Arc<Notify>,
        client: FeedClient,
    ) -> Self {
        Sink {
            id,
            serial,
            outgoing,
            wake,
            client,
        }
    }

    async fn message(&self, message: ServerMessage) -> bool {
        let text = serde_json::to_string(&message).expect("server messages always encode");
        self.outgoing
            .send(Outgoing::Message {
                serial: self.serial,
                id: self.id,
                text,
            })
            .await
            .is_ok()
    }

    /// Send a route's response body as an update. False once the socket is
    /// gone.
    async fn update(&self, body: &Bytes) -> bool {
        let data = match std::str::from_utf8(body)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                RawValue::from_string(text.to_string()).map_err(|error| error.to_string())
            }) {
            Ok(data) => data,
            Err(error) => {
                return self
                    .error(format!("the feed sent invalid JSON: {error}"))
                    .await;
            }
        };
        self.message(ServerMessage::Update { id: self.id, data })
            .await
    }

    async fn error(&self, message: String) -> bool {
        self.message(ServerMessage::Error {
            id: self.id,
            message,
        })
        .await
    }

    async fn ended(&self) {
        let _ = self
            .outgoing
            .send(Outgoing::Ended {
                serial: self.serial,
                id: self.id,
            })
            .await;
    }

    async fn unauthorized(&self) {
        let _ = self.outgoing.send(Outgoing::Unauthorized).await;
    }

    /// Wait for the next tick, or less when the page asks for a refresh.
    async fn wait(&self, period: Duration) {
        tokio::select! {
            _ = tokio::time::sleep(period) => {}
            _ = self.wake.notified() => {}
        }
    }
}

fn params<F: Feed>(params: serde_json::Value) -> Result<F::Params, String> {
    serde_json::from_value(params)
        .map_err(|error| format!("Invalid parameters for the {} feed: {error}", F::NAME))
}

/// Start the producer of feed `name`.
pub(super) fn start(
    name: &str,
    raw: serde_json::Value,
    sink: Sink,
) -> Result<JoinHandle<()>, String> {
    let task = match name {
        DashboardFeed::NAME => snapshot::<DashboardFeed>(raw, sink, |_| "/dashboard".into())?,
        SystemInfoFeed::NAME => snapshot::<SystemInfoFeed>(raw, sink, |_| "/system/info".into())?,
        SystemdUnitsFeed::NAME => snapshot::<SystemdUnitsFeed>(raw, sink, |p| {
            format!("/systemd/units?keystone_only={}", p.keystone_only)
        })?,
        ClientsFeed::NAME => snapshot::<ClientsFeed>(raw, sink, |_| "/clients".into())?,
        ClientTrafficFeed::NAME => snapshot::<ClientTrafficFeed>(raw, sink, |p| {
            format!("/clients/traffic?macs={}", encode(&p.macs.join(",")))
        })?,
        UpnpStatusFeed::NAME => snapshot::<UpnpStatusFeed>(raw, sink, |_| "/upnp/status".into())?,
        WirelessStatusFeed::NAME => {
            snapshot::<WirelessStatusFeed>(raw, sink, |_| "/wireless/status".into())?
        }
        SqmStatusFeed::NAME => snapshot::<SqmStatusFeed>(raw, sink, |_| "/sqm/status".into())?,
        ConnectionsFeed::NAME => {
            snapshot::<ConnectionsFeed>(raw, sink, |_| "/firewall/connections".into())?
        }
        RuleCountersFeed::NAME => {
            snapshot::<RuleCountersFeed>(raw, sink, |_| "/firewall/counters".into())?
        }
        PendingChangesFeed::NAME => {
            snapshot::<PendingChangesFeed>(raw, sink, |_| "/changes/pending".into())?
        }
        BlockyStatusFeed::NAME => {
            snapshot::<BlockyStatusFeed>(raw, sink, |_| "/blocky/status".into())?
        }
        JournalFeed::NAME => follow::<JournalFeed>(raw, sink)?,
        FirewallLogFeed::NAME => follow::<FirewallLogFeed>(raw, sink)?,
        CaptureFeed::NAME => follow::<CaptureFeed>(raw, sink)?,
        DiagnosticFeed::NAME => follow::<DiagnosticFeed>(raw, sink)?,
        DnsQueryLogFeed::NAME => follow::<DnsQueryLogFeed>(raw, sink)?,
        _ => return Err(format!("There is no live feed called {name:?}")),
    };
    Ok(task)
}

/// How often each snapshot feed is read, and whether it is sent even when
/// unchanged.
fn snapshot_schedule(name: &str) -> (Duration, bool) {
    let ms = Duration::from_millis;
    match name {
        DashboardFeed::NAME | ClientTrafficFeed::NAME => (ms(1_000), false),
        SystemInfoFeed::NAME | PendingChangesFeed::NAME => (ms(2_000), false),
        // The page works out rates from the time between samples.
        SqmStatusFeed::NAME => (ms(2_000), true),
        SystemdUnitsFeed::NAME => (ms(3_000), false),
        _ => (ms(5_000), false),
    }
}

fn snapshot<F: Feed>(
    raw: serde_json::Value,
    sink: Sink,
    path: impl FnOnce(&F::Params) -> String,
) -> Result<JoinHandle<()>, String> {
    let path = path(&params::<F>(raw)?);
    let (period, always) = snapshot_schedule(F::NAME);
    Ok(tokio::spawn(run_snapshot(sink, path, period, always)))
}

async fn run_snapshot(sink: Sink, path: String, period: Duration, always: bool) {
    let mut sent: Option<Bytes> = None;
    let mut reported: Option<String> = None;
    loop {
        match sink.client.get(&path).await {
            Ok(body) => {
                if always || sent.as_ref() != Some(&body) {
                    if !sink.update(&body).await {
                        return;
                    }
                    sent = Some(body);
                }
                reported = None;
            }
            Err(Failure::Unauthorized) => return sink.unauthorized().await,
            Err(Failure::Refused(message) | Failure::Failed(message)) => {
                if reported.as_ref() != Some(&message) {
                    if !sink.error(message.clone()).await {
                        return;
                    }
                    reported = Some(message);
                    // The value after the error is news even if unchanged.
                    sent = None;
                }
            }
        }
        sink.wait(period).await;
    }
}

/// What reading a following feed at a cursor found.
pub(super) struct Step<C> {
    cursor: C,
    /// Something new to send.
    news: bool,
    /// Nothing more will come.
    ended: bool,
}

/// A feed that follows a growing log or output from a cursor.
pub(super) trait Follow:
    Feed<Params: Send + 'static, Update: DeserializeOwned + Send>
{
    type Cursor: Send + 'static;
    const PERIOD: Duration;
    fn start(params: &Self::Params) -> Self::Cursor;
    fn path(params: &Self::Params, cursor: &Self::Cursor) -> String;
    fn step(update: Self::Update, cursor: Self::Cursor) -> Step<Self::Cursor>;
}

fn follow<F: Follow + 'static>(
    raw: serde_json::Value,
    sink: Sink,
) -> Result<JoinHandle<()>, String> {
    let params = params::<F>(raw)?;
    Ok(tokio::spawn(run_follow::<F>(sink, params)))
}

async fn run_follow<F: Follow>(sink: Sink, params: F::Params) {
    let mut cursor = Some(F::start(&params));
    let mut first = true;
    let mut reported: Option<String> = None;
    while let Some(at) = cursor.take() {
        let path = F::path(&params, &at);
        match sink.client.get(&path).await {
            Ok(body) => match serde_json::from_slice::<F::Update>(&body) {
                Ok(update) => {
                    let step = F::step(update, at);
                    if (first || step.news || step.ended) && !sink.update(&body).await {
                        return;
                    }
                    first = false;
                    reported = None;
                    if step.ended {
                        return sink.ended().await;
                    }
                    cursor = Some(step.cursor);
                }
                Err(error) => {
                    sink.error(format!("Unreadable {} feed: {error}", F::NAME))
                        .await;
                    return sink.ended().await;
                }
            },
            Err(Failure::Unauthorized) => return sink.unauthorized().await,
            Err(Failure::Refused(message)) => {
                sink.error(message).await;
                return sink.ended().await;
            }
            Err(Failure::Failed(message)) => {
                if reported.as_ref() != Some(&message) {
                    if !sink.error(message.clone()).await {
                        return;
                    }
                    reported = Some(message);
                }
                cursor = Some(at);
            }
        }
        sink.wait(F::PERIOD).await;
    }
}

/// Percent-encode a query value or path segment: everything but unreserved
/// characters, so a value can neither end its parameter nor its segment.
pub(super) fn encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Journal entries to read at once.
const JOURNAL_PAGE: usize = 200;
/// Firewall log lines to read at once.
const FIREWALL_LOG_PAGE: usize = 200;

impl Follow for JournalFeed {
    type Cursor = Option<String>;
    const PERIOD: Duration = Duration::from_secs(1);

    fn start(params: &JournalParams) -> Option<String> {
        params.after.clone()
    }

    fn path(params: &JournalParams, cursor: &Option<String>) -> String {
        let mut path = format!(
            "/logs?units={}&limit={JOURNAL_PAGE}",
            encode(&params.units.join(","))
        );
        if let Some(cursor) = cursor {
            path.push_str(&format!("&after={}", encode(cursor)));
        }
        path
    }

    fn step(
        update: keystone_core::JournalResponse,
        cursor: Option<String>,
    ) -> Step<Option<String>> {
        Step {
            news: !update.entries.is_empty() || update.cursor_reset,
            cursor: update.entries.last().map(|e| e.cursor.clone()).or(cursor),
            ended: false,
        }
    }
}

impl Follow for FirewallLogFeed {
    type Cursor = Option<String>;
    const PERIOD: Duration = Duration::from_secs(1);

    fn start(params: &FirewallLogParams) -> Option<String> {
        params.cursor.clone()
    }

    fn path(_: &FirewallLogParams, cursor: &Option<String>) -> String {
        let mut path = format!("/firewall/log?limit={FIREWALL_LOG_PAGE}");
        if let Some(cursor) = cursor {
            path.push_str(&format!("&cursor={}", encode(cursor)));
        }
        path
    }

    fn step(
        update: keystone_core::FirewallLogResponse,
        cursor: Option<String>,
    ) -> Step<Option<String>> {
        Step {
            news: !update.entries.is_empty() || update.cursor_reset,
            cursor: update.next_cursor.or(cursor),
            ended: false,
        }
    }
}

impl Follow for CaptureFeed {
    /// The next line wanted, and the capture's state as last sent.
    type Cursor = (u64, Option<CaptureInfo>);
    const PERIOD: Duration = Duration::from_millis(500);

    fn start(params: &CaptureParams) -> Self::Cursor {
        (params.since, None)
    }

    fn path(_: &CaptureParams, (since, _): &Self::Cursor) -> String {
        format!("/capture/packets?since={since}")
    }

    fn step(
        update: keystone_core::capture::CapturePacketsResponse,
        (_, info): Self::Cursor,
    ) -> Step<Self::Cursor> {
        let quiet = update.lines.is_empty();
        let running = update
            .info
            .as_ref()
            .is_some_and(|info| info.state == CaptureState::Running);
        Step {
            news: !quiet || update.lost > 0 || update.info != info,
            ended: !running && quiet,
            cursor: (update.next, update.info),
        }
    }
}

impl Follow for DiagnosticFeed {
    type Cursor = u64;
    const PERIOD: Duration = Duration::from_millis(250);

    fn start(params: &DiagnosticParams) -> u64 {
        params.after
    }

    fn path(params: &DiagnosticParams, after: &u64) -> String {
        format!("/diagnostics/jobs/{}?after={after}", encode(&params.id))
    }

    fn step(update: keystone_core::diagnostics::DiagnosticProgress, _: u64) -> Step<u64> {
        Step {
            news: !update.output.is_empty() || update.outcome.is_some(),
            ended: update.outcome.is_some(),
            cursor: update.next,
        }
    }
}

impl Follow for DnsQueryLogFeed {
    type Cursor = Option<String>;
    const PERIOD: Duration = Duration::from_secs(1);

    fn start(params: &DnsQueryLogParams) -> Option<String> {
        params.after.clone()
    }

    fn path(params: &DnsQueryLogParams, cursor: &Option<String>) -> String {
        let mut query = Vec::new();
        if !params.client.trim().is_empty() {
            query.push(format!("client={}", encode(params.client.trim())));
        }
        if !params.domain.trim().is_empty() {
            query.push(format!("q={}", encode(params.domain.trim())));
        }
        if params.blocked_only {
            query.push("blocked=true".to_string());
        }
        if let Some(cursor) = cursor {
            query.push(format!("after={}", encode(cursor)));
        }
        if query.is_empty() {
            "/blocky/querylog".to_string()
        } else {
            format!("/blocky/querylog?{}", query.join("&"))
        }
    }

    fn step(
        update: keystone_core::blocky::BlockyQueryLogResponse,
        cursor: Option<String>,
    ) -> Step<Option<String>> {
        Step {
            news: !update.entries.is_empty(),
            cursor: update.next_cursor.or(cursor),
            ended: false,
        }
    }
}
