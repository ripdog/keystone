//! LAN notifications page: turn ntfy on, see how to subscribe a phone or PC,
//! and send a test notification.
//!
//! Saving writes the setting to the database. The daemon applies it as a
//! separate step, so this page has no apply button of its own.

use crate::api;
use crate::components::form_utils::event_target_checked;
use crate::components::use_config_changed;
use crate::components::use_toasts;
use keystone_core::notifications::{NotificationsConfig, NotificationsStateResponse};
use leptos::prelude::*;
use leptos::task::spawn_local;

const CHECKBOX_LABEL: &str = "flex items-start gap-3 text-gray-200";
const CODE: &str = "block bg-gray-900 rounded px-3 py-2 text-sm text-gray-200 break-all font-mono";
const BUTTON: &str =
    "px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded";
const SECONDARY_BUTTON: &str =
    "px-4 py-2 bg-gray-700 hover:bg-gray-600 disabled:opacity-50 text-white rounded";

/// The command that shows this router's notifications on a Linux desktop.
fn desktop_command(url: &str, topic: &str) -> String {
    format!("ntfy subscribe {url}/{topic} 'notify-send \"$t\" \"$m\"'")
}

#[component]
pub fn NotificationsPage(
    auth_token: ReadSignal<Option<String>>,
    on_unauthorized: Callback<()>,
) -> impl IntoView {
    let toasts = use_toasts();
    let config_changed = use_config_changed();
    let token = Signal::derive(move || auth_token.get().unwrap_or_default());
    let state = RwSignal::new(Option::<NotificationsStateResponse>::None);
    let enabled = RwSignal::new(false);
    let saving = RwSignal::new(false);
    let testing = RwSignal::new(false);
    let error_msg = RwSignal::new(Option::<String>::None);

    Effect::new(move || {
        let token_val = token.get();
        if token_val.is_empty() {
            return;
        }
        spawn_local(async move {
            match api::fetch_notifications_state(&token_val).await {
                Ok(next) => {
                    enabled.set(next.config.enabled);
                    state.set(Some(next));
                }
                Err(e) if e.contains("Unauthorized") => on_unauthorized.run(()),
                Err(e) => error_msg.set(Some(e)),
            }
        });
    });

    let save = move |ev: web_sys::SubmitEvent| {
        ev.prevent_default();
        error_msg.set(None);
        saving.set(true);
        let token_val = token.get();
        let config = NotificationsConfig {
            enabled: enabled.get(),
        };
        spawn_local(async move {
            match api::save_notifications_config(&token_val, config).await {
                Ok(()) => {
                    toasts.success(
                        "Notification settings saved. They take effect once the configuration is applied."
                            .to_string(),
                    );
                    config_changed.run(());
                }
                Err(e) if e.contains("Unauthorized") => on_unauthorized.run(()),
                Err(e) => error_msg.set(Some(format!("Error: {e}"))),
            }
            saving.set(false);
        });
    };

    let send_test = move |_| {
        testing.set(true);
        let token_val = token.get();
        spawn_local(async move {
            match api::send_test_notification(&token_val).await {
                Ok(response) if response.success => toasts.success(response.message),
                Ok(response) => error_msg.set(Some(response.message)),
                Err(e) if e.contains("Unauthorized") => on_unauthorized.run(()),
                Err(e) => error_msg.set(Some(format!("Error: {e}"))),
            }
            testing.set(false);
        });
    };

    let missing_binary = move || state.get().is_some_and(|s| !s.installed);
    let service_active = move || state.get().is_some_and(|s| s.service_active);
    let topic = move || state.get().map(|s| s.topic).unwrap_or_default();
    let urls = move || state.get().map(|s| s.subscribe_urls).unwrap_or_default();

    view! {
        <div class="space-y-6">
            <div>
                <h1 class="text-2xl font-semibold text-blue-300">"Notifications"</h1>
                <p class="text-gray-400 mt-1">
                    "The router tells devices on your LAN when the internet goes down or comes back. Delivery stays on the LAN, so it keeps working during an outage."
                </p>
            </div>

            <Show when=missing_binary>
                <div class="bg-red-900/60 border border-red-500 rounded-lg p-4 text-red-100">
                    {move || state.get().map(|s| s.binary_message).unwrap_or_default()}
                </div>
            </Show>

            <Show when=move || error_msg.get().is_some()>
                <div class="bg-red-900/50 border border-red-500 rounded p-4 text-red-200">
                    {move || error_msg.get().unwrap_or_default()}
                </div>
            </Show>

            <form on:submit=save class="bg-gray-800 rounded-lg shadow-lg p-6 space-y-4">
                <label class=CHECKBOX_LABEL>
                    <input
                        type="checkbox"
                        class="mt-1 w-4 h-4"
                        prop:checked=move || enabled.get()
                        on:change=move |ev| enabled.set(event_target_checked(&ev))
                    />
                    <span>
                        "Enable LAN notifications"
                        <span class="block text-sm text-gray-500 mt-1">
                            "Any device your firewall lets reach the router on this port can read them without a password. Only the router can send them."
                        </span>
                    </span>
                </label>
                <div class="flex flex-wrap items-center gap-3">
                    <button type="submit" class=BUTTON disabled=move || saving.get()>
                        {move || if saving.get() { "Saving..." } else { "Save" }}
                    </button>
                    <button
                        type="button"
                        class=SECONDARY_BUTTON
                        disabled=move || testing.get() || !service_active()
                        on:click=send_test
                    >
                        {move || if testing.get() { "Sending..." } else { "Send test notification" }}
                    </button>
                    <span class="text-sm text-gray-400">
                        {move || if service_active() { "ntfy is running" } else { "ntfy is not running" }}
                    </span>
                </div>
            </form>

            <div class="bg-gray-800 rounded-lg shadow-lg p-6 space-y-4">
                <h2 class="text-lg font-medium text-gray-100">"Subscribe a device"</h2>
                <div class="space-y-2">
                    <p class="text-gray-300">"Server address"</p>
                    {move || {
                        urls()
                            .into_iter()
                            .map(|url| view! { <code class=CODE>{url}</code> })
                            .collect_view()
                    }}
                    <p class="text-gray-300">"Topic"</p>
                    <code class=CODE>{topic}</code>
                </div>
                <div class="space-y-2">
                    <p class="font-medium text-gray-200">"Android"</p>
                    <p class="text-sm text-gray-400">
                        "In the ntfy app, add a subscription to this topic and choose to use another server. Set the app's battery usage to Unrestricted, or Android may stop its connection. A phone that leaves the Wi-Fi during an outage gets the alert when it returns."
                    </p>
                </div>
                <div class="space-y-2">
                    <p class="font-medium text-gray-200">"Linux desktop"</p>
                    <p class="text-sm text-gray-400">
                        "Install ntfy on the PC and keep this running, for example in a user service:"
                    </p>
                    {move || {
                        urls()
                            .first()
                            .map(|url| view! { <code class=CODE>{desktop_command(url, &topic())}</code> })
                    }}
                </div>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_desktop_command_subscribes_to_the_full_topic_url() {
        let command = desktop_command("http://router.local:2586", "keystone");
        assert!(command.starts_with("ntfy subscribe http://router.local:2586/keystone "));
    }
}
