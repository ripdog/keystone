//! The page's end of the live updates socket.
//!
//! One WebSocket per tab carries every feed a page shows (see
//! [`keystone_core::live`]). [`provide_live`] opens it while a session
//! exists and reopens it after it drops, resubscribing everything. Components
//! subscribe with [`use_feed`] or [`use_feed_value`]; a subscription ends with
//! the component.

use std::collections::HashMap;
use std::rc::Rc;

use gloo_timers::callback::Timeout;
use keystone_core::live::{ClientMessage, Feed, LIVE_PATH, ServerMessage};
use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use web_sys::{CloseEvent, MessageEvent, WebSocket};

/// Wait before the first reconnect, doubled after each failure.
const FIRST_RETRY_MS: u32 = 500;
/// Longest wait between reconnects.
const MAX_RETRY_MS: u32 = 5_000;

/// State of the socket, for the connection notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveStatus {
    /// Opening, or waiting for the daemon to accept the session.
    Connecting,
    /// Updates are flowing.
    Open,
    /// The socket dropped; a reconnect is scheduled.
    Offline,
}

/// What a subscription receives.
pub enum FeedEvent<T> {
    Update(T),
    /// The feed could not be read this time. The next update replaces it.
    Error(String),
    /// The feed has nothing more to send.
    Ended,
}

/// One message for a subscription, before it is decoded into its feed's type.
enum Delivery<'a> {
    Update(&'a str),
    Error(String),
    Ended,
}

struct Entry {
    feed: &'static str,
    /// Read each time the subscription is sent, so after a reconnect it
    /// carries the page's current cursor. `None` holds the subscription off.
    params: Rc<dyn Fn() -> Option<serde_json::Value>>,
    deliver: Rc<dyn Fn(Delivery<'_>)>,
}

/// The socket's event handlers, kept alive as long as the socket.
struct Handlers {
    _open: Closure<dyn FnMut()>,
    _message: Closure<dyn FnMut(MessageEvent)>,
    _close: Closure<dyn FnMut(CloseEvent)>,
}

#[derive(Default)]
struct Inner {
    /// The session's request token. `None` once the session has ended.
    token: Option<String>,
    socket: Option<(WebSocket, Handlers)>,
    /// The daemon accepted the session on this socket.
    ready: bool,
    next_id: u32,
    entries: HashMap<u32, Entry>,
    failures: u32,
    retry: Option<Timeout>,
    on_unauthorized: Option<Callback<()>>,
}

/// Handle to the tab's live socket. Cheap to copy.
#[derive(Clone, Copy)]
pub struct Live {
    inner: StoredValue<Inner, LocalStorage>,
    status: RwSignal<LiveStatus>,
}

/// Open the live socket for the session in `auth_token` and share it with
/// the components below. The socket closes when the session ends or the
/// caller is dropped.
pub fn provide_live(auth_token: ReadSignal<Option<String>>, on_unauthorized: Callback<()>) -> Live {
    let live = Live {
        inner: StoredValue::new_local(Inner {
            on_unauthorized: Some(on_unauthorized),
            ..Inner::default()
        }),
        status: RwSignal::new(LiveStatus::Connecting),
    };
    provide_context(live);

    Effect::new(move |_| {
        let token = auth_token.get();
        let changed = live
            .inner
            .try_with_value(|inner| inner.token != token)
            .unwrap_or(false);
        if changed {
            live.close();
            live.inner.update_value(|inner| inner.token = token);
            live.connect();
        }
    });
    on_cleanup(move || live.close());
    live
}

impl Live {
    /// The socket's state.
    pub fn status(self) -> Signal<LiveStatus> {
        self.status.into()
    }

    fn connect(self) {
        let Some(Some(_)) = self.inner.try_with_value(|inner| inner.token.clone()) else {
            return;
        };
        let Some(url) = socket_url() else { return };
        let socket = match WebSocket::new(&url) {
            Ok(socket) => socket,
            Err(_) => return self.schedule_reconnect(),
        };

        let open = Closure::<dyn FnMut()>::new(move || self.on_open());
        let message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            if let Some(text) = event.data().as_string() {
                self.on_message(&text);
            }
        });
        let close = Closure::<dyn FnMut(CloseEvent)>::new(move |_| self.on_close());
        socket.set_onopen(Some(open.as_ref().unchecked_ref()));
        socket.set_onmessage(Some(message.as_ref().unchecked_ref()));
        socket.set_onclose(Some(close.as_ref().unchecked_ref()));

        self.status.set(LiveStatus::Connecting);
        self.inner.update_value(|inner| {
            inner.ready = false;
            inner.socket = Some((
                socket,
                Handlers {
                    _open: open,
                    _message: message,
                    _close: close,
                },
            ));
        });
    }

    /// Close the socket without reconnecting.
    fn close(self) {
        let socket = self.inner.try_update_value(|inner| {
            inner.ready = false;
            inner.retry = None;
            inner.token = None;
            inner.socket.take()
        });
        if let Some(Some((socket, _handlers))) = socket {
            socket.set_onclose(None);
            socket.set_onmessage(None);
            socket.set_onopen(None);
            let _ = socket.close();
        }
    }

    fn send(self, message: &ClientMessage) {
        let text = serde_json::to_string(message).expect("client messages always encode");
        self.inner.with_value(|inner| {
            if let Some((socket, _)) = &inner.socket {
                let _ = socket.send_with_str(&text);
            }
        });
    }

    fn on_open(self) {
        let token = self
            .inner
            .try_with_value(|inner| inner.token.clone())
            .flatten();
        if let Some(request_token) = token {
            self.send(&ClientMessage::Auth { request_token });
        }
    }

    fn on_message(self, text: &str) {
        let Ok(message) = serde_json::from_str::<ServerMessage>(text) else {
            return;
        };
        match message {
            ServerMessage::Ready => {
                self.inner.update_value(|inner| {
                    inner.ready = true;
                    inner.failures = 0;
                });
                self.status.set(LiveStatus::Open);
                let ids: Vec<u32> = self
                    .inner
                    .with_value(|inner| inner.entries.keys().copied().collect());
                for id in ids {
                    self.send_subscribe(id);
                }
            }
            ServerMessage::Update { id, data } => self.deliver(id, Delivery::Update(data.get())),
            ServerMessage::Error { id, message } => self.deliver(id, Delivery::Error(message)),
            ServerMessage::Ended { id } => {
                let entry = self
                    .inner
                    .try_update_value(|inner| inner.entries.remove(&id))
                    .flatten();
                if let Some(entry) = entry {
                    (entry.deliver)(Delivery::Ended);
                }
            }
            ServerMessage::Unauthorized => {
                let on_unauthorized = self
                    .inner
                    .try_update_value(|inner| {
                        inner.token = None;
                        inner.on_unauthorized
                    })
                    .flatten();
                self.close();
                if let Some(callback) = on_unauthorized {
                    callback.run(());
                }
            }
        }
    }

    /// Hand a message to its subscription. The handler runs outside the
    /// stored state, so it may subscribe or unsubscribe.
    fn deliver(self, id: u32, delivery: Delivery<'_>) {
        let deliver = self
            .inner
            .try_with_value(|inner| {
                inner
                    .entries
                    .get(&id)
                    .map(|entry| Rc::clone(&entry.deliver))
            })
            .flatten();
        if let Some(deliver) = deliver {
            deliver(delivery);
        }
    }

    fn on_close(self) {
        let reconnect = self
            .inner
            .try_update_value(|inner| {
                inner.ready = false;
                inner.socket = None;
                inner.token.is_some()
            })
            .unwrap_or(false);
        if reconnect {
            self.status.set(LiveStatus::Offline);
            self.schedule_reconnect();
        }
    }

    fn schedule_reconnect(self) {
        let Some(failures) = self.inner.try_update_value(|inner| {
            inner.failures = inner.failures.saturating_add(1);
            inner.failures
        }) else {
            return;
        };
        let delay = retry_delay(failures);
        let timer = Timeout::new(delay, move || {
            if self
                .inner
                .try_update_value(|inner| inner.retry = None)
                .is_some()
            {
                self.connect();
            }
        });
        self.inner.update_value(|inner| inner.retry = Some(timer));
    }

    fn send_subscribe(self, id: u32) {
        let request = self.inner.with_value(|inner| {
            inner
                .entries
                .get(&id)
                .map(|entry| (entry.feed, Rc::clone(&entry.params)))
        });
        let Some((feed, params)) = request else {
            return;
        };
        if let Some(params) = untrack(|| params()) {
            self.send(&ClientMessage::Subscribe {
                id,
                feed: feed.to_string(),
                params,
            });
        }
    }

    fn subscribe(
        self,
        feed: &'static str,
        params: Rc<dyn Fn() -> Option<serde_json::Value>>,
        deliver: Rc<dyn Fn(Delivery<'_>)>,
    ) -> u32 {
        let (id, ready) = self.inner.update_value_returning(|inner| {
            inner.next_id = inner.next_id.wrapping_add(1);
            let id = inner.next_id;
            inner.entries.insert(
                id,
                Entry {
                    feed,
                    params,
                    deliver,
                },
            );
            (id, inner.ready)
        });
        if ready {
            self.send_subscribe(id);
        }
        id
    }

    fn unsubscribe(self, id: u32) {
        let removed = self
            .inner
            .try_update_value(|inner| inner.entries.remove(&id).is_some() && inner.ready)
            .unwrap_or(false);
        if removed {
            self.send(&ClientMessage::Unsubscribe { id });
        }
    }

    fn refresh(self, id: u32) {
        let ready = self
            .inner
            .try_with_value(|inner| inner.ready && inner.entries.contains_key(&id))
            .unwrap_or(false);
        if ready {
            self.send(&ClientMessage::Refresh { id });
        }
    }
}

trait UpdateReturning<T> {
    fn update_value_returning<R>(&self, fun: impl FnOnce(&mut T) -> R) -> R;
}

impl<T: 'static> UpdateReturning<T> for StoredValue<T, LocalStorage> {
    fn update_value_returning<R>(&self, fun: impl FnOnce(&mut T) -> R) -> R {
        self.try_update_value(fun)
            .expect("the live socket outlives its subscribers")
    }
}

/// Wait before reconnecting after `failures` failed or dropped sockets in a
/// row: doubling from [`FIRST_RETRY_MS`] up to [`MAX_RETRY_MS`].
fn retry_delay(failures: u32) -> u32 {
    FIRST_RETRY_MS
        .saturating_mul(1 << failures.saturating_sub(1).min(8))
        .min(MAX_RETRY_MS)
}

/// `ws://` or `wss://` URL of the live socket on the page's own host.
fn socket_url() -> Option<String> {
    let location = web_sys::window()?.location();
    let scheme = if location.protocol().ok()? == "https:" {
        "wss"
    } else {
        "ws"
    };
    Some(format!(
        "{scheme}://{}/api{LIVE_PATH}",
        location.host().ok()?
    ))
}

/// A component's subscription. Cheap to copy.
#[derive(Clone, Copy)]
pub struct FeedHandle {
    live: Option<Live>,
    current: StoredValue<Option<u32>>,
}

impl FeedHandle {
    /// Ask the daemon to read the feed now, for example after a save.
    pub fn refresh(self) {
        if let (Some(live), Some(Some(id))) = (self.live, self.current.try_get_value()) {
            live.refresh(id);
        }
    }
}

/// Subscribe to feed `F` while the calling component lives, passing each
/// event to `on_event`.
///
/// `params` is tracked: when what it reads changes, the subscription starts
/// over with the new parameters, and `None` stops it. It is read again,
/// untracked, when the socket reconnects, so a cursor it reads with
/// `get_untracked` resumes where the page stopped.
pub fn use_feed<F>(
    params: impl Fn() -> Option<F::Params> + 'static,
    on_event: impl Fn(FeedEvent<F::Update>) + 'static,
) -> FeedHandle
where
    F: Feed + 'static,
{
    let live = use_context::<Live>();
    let current = StoredValue::new(None::<u32>);
    let handle = FeedHandle { live, current };
    let Some(live) = live else { return handle };

    let params = Rc::new(params);
    let on_event = Rc::new(on_event);
    Effect::new(move |_| {
        let wanted = params().is_some();
        if let Some(id) = current.get_value() {
            live.unsubscribe(id);
            current.set_value(None);
        }
        if !wanted {
            return;
        }
        let read = Rc::clone(&params);
        let encoded: Rc<dyn Fn() -> Option<serde_json::Value>> =
            Rc::new(move || read().and_then(|params| serde_json::to_value(params).ok()));
        let on_event = Rc::clone(&on_event);
        let deliver: Rc<dyn Fn(Delivery<'_>)> = Rc::new(move |delivery| match delivery {
            Delivery::Update(data) => match serde_json::from_str::<F::Update>(data) {
                Ok(update) => on_event(FeedEvent::Update(update)),
                Err(error) => {
                    on_event(FeedEvent::Error(format!("Unreadable live update: {error}")))
                }
            },
            Delivery::Error(message) => on_event(FeedEvent::Error(message)),
            Delivery::Ended => {
                current.set_value(None);
                on_event(FeedEvent::Ended);
            }
        });
        current.set_value(Some(live.subscribe(F::NAME, encoded, deliver)));
    });
    on_cleanup(move || {
        if let Some(Some(id)) = current.try_get_value() {
            live.unsubscribe(id);
        }
    });
    handle
}

/// The latest value of a feed and its latest error. An update clears the
/// error.
pub struct FeedValue<T: Send + Sync + 'static> {
    pub value: ReadSignal<Option<T>>,
    pub error: ReadSignal<Option<String>>,
}

/// Keep the latest value of feed `F` while the calling component lives. See
/// [`use_feed`] for `params`.
pub fn use_feed_value<F>(params: impl Fn() -> Option<F::Params> + 'static) -> FeedValue<F::Update>
where
    F: Feed + 'static,
    F::Update: Send + Sync + 'static,
{
    let (value, set_value) = signal(None::<F::Update>);
    let (error, set_error) = signal(None::<String>);
    use_feed::<F>(params, move |event| match event {
        FeedEvent::Update(update) => {
            set_error.set(None);
            set_value.set(Some(update));
        }
        FeedEvent::Error(message) => set_error.set(Some(message)),
        FeedEvent::Ended => {}
    });
    FeedValue { value, error }
}

/// Shown while the live socket is down for more than a moment.
#[component]
pub fn LiveNotice() -> impl IntoView {
    let live = expect_context::<Live>();
    let status = live.status();
    // Brief reconnects are not worth a notice.
    let shown = RwSignal::new(false);
    Effect::new(move |previous: Option<Option<Timeout>>| {
        drop(previous);
        if status.get() == LiveStatus::Open {
            shown.set(false);
            None
        } else {
            Some(Timeout::new(3_000, move || {
                let _ = shown.try_set(true);
            }))
        }
    });
    view! {
        <Show when=move || shown.get()>
            <div
                role="status"
                class="border-b border-amber-700/60 bg-amber-950/90 px-5 py-2 text-sm text-amber-100"
            >
                "Live updates are reconnecting. Values on this page may be out of date."
            </div>
        </Show>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnects_back_off_to_a_ceiling() {
        assert_eq!(retry_delay(1), FIRST_RETRY_MS);
        assert_eq!(retry_delay(2), FIRST_RETRY_MS * 2);
        assert!((1..100).all(|failures| retry_delay(failures) <= MAX_RETRY_MS));
        assert_eq!(retry_delay(u32::MAX), MAX_RETRY_MS);
    }
}
