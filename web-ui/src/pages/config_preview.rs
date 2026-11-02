//! Config Preview Page
//!
//! Displays every configuration file the live configuration would deploy,
//! grouped by component, without writing anything to disk.

use crate::api;
use crate::components::component_display_name;
use keystone_core::changes::{ComponentPreview, ConfigPreviewResponse};
use leptos::prelude::*;
use leptos::task::spawn_local;

/// Total number of files across every component.
fn file_count(preview: &ConfigPreviewResponse) -> usize {
    preview
        .components
        .iter()
        .map(|component| component.files.len())
        .sum()
}

#[component]
pub fn ConfigPreviewPage(
    auth_token: ReadSignal<Option<String>>,
    on_unauthorized: Callback<()>,
) -> impl IntoView {
    let (preview_data, set_preview_data) = signal::<Option<ConfigPreviewResponse>>(None);
    let (error, set_error) = signal::<Option<String>>(None);
    let (loading, set_loading) = signal(true);

    let load = move || {
        let Some(token) = auth_token.get_untracked() else {
            return;
        };

        set_loading.set(true);
        set_error.set(None);

        spawn_local(async move {
            match api::get_config_preview(&token).await {
                Ok(data) => {
                    set_preview_data.set(Some(data));
                    set_loading.set(false);
                }
                Err(e) => {
                    if e.contains("401") || e.contains("Unauthorized") {
                        on_unauthorized.run(());
                    } else {
                        set_error.set(Some(format!("Failed to load preview: {}", e)));
                        set_loading.set(false);
                    }
                }
            }
        });
    };

    // Load preview on mount, and again once a token becomes available
    Effect::new(move |_| {
        if auth_token.get().is_some() {
            load();
        }
    });

    view! {
        <div class="space-y-6">
            <div class="flex justify-between items-start">
                <div>
                    <h1 class="text-2xl font-semibold text-blue-300">"Config Preview"</h1>
                    <p class="text-sm text-slate-400 mt-1">
                        "Every configuration file the saved settings would deploy on the next apply."
                    </p>
                </div>
                <button
                    class="bg-blue-600 hover:bg-blue-700 disabled:bg-blue-800 text-white px-4 py-2 rounded"
                    on:click=move |_| load()
                    disabled=move || loading.get()
                >
                    {move || if loading.get() { "Loading..." } else { "Refresh" }}
                </button>
            </div>

            // Error message
            <Show when=move || error.get().is_some()>
                <div class="bg-red-900/50 border border-red-500 text-red-200 px-4 py-2 rounded">
                    {move || error.get().unwrap_or_default()}
                </div>
            </Show>

            <Show
                when=move || !loading.get()
                fallback=|| view! {
                    <div class="text-gray-400">"Loading preview..."</div>
                }
            >
                {move || preview_data.get().map(|data| {
                    if file_count(&data) == 0 && data.components.iter().all(|c| c.error.is_none()) {
                        view! {
                            <div class="bg-blue-900/50 border border-blue-500 text-blue-200 px-4 py-2 rounded">
                                "No configuration files would be deployed. Configure interfaces or enable a service to see its files here."
                            </div>
                        }.into_any()
                    } else {
                        view! {
                            <div class="space-y-8">
                                <div class="text-sm text-slate-400">
                                    {format!("Showing {} configuration file(s)", file_count(&data))}
                                </div>
                                <For
                                    each=move || data.components.clone()
                                    key=|component| component.component
                                    children=move |component| {
                                        view! { <ComponentSection preview=component /> }
                                    }
                                />
                            </div>
                        }.into_any()
                    }
                })}
            </Show>
        </div>
    }
}

/// One component's heading, its error if generation failed, and a card per file.
#[component]
fn ComponentSection(preview: ComponentPreview) -> impl IntoView {
    if preview.files.is_empty() && preview.error.is_none() {
        return ().into_any();
    }
    let name = component_display_name(preview.component);
    let error = preview.error.clone();

    view! {
        <section class="space-y-4">
            <h2 class="text-xl font-semibold text-blue-200">{name}</h2>
            {error.map(|message| view! {
                <div class="bg-red-900/50 border border-red-500 text-red-200 px-4 py-2 rounded">
                    {format!("Could not generate {name} configuration: {message}")}
                </div>
            })}
            <For
                each=move || preview.files.clone()
                key=|file| file.path.clone()
                children=move |file| {
                    view! {
                        <div class="bg-gray-800 rounded-lg shadow-lg overflow-hidden">
                            <div class="px-4 py-3 bg-gray-700 border-b border-gray-600">
                                <h3 class="text-lg font-mono text-blue-300 break-all">
                                    {file.path.clone()}
                                </h3>
                            </div>
                            <div class="p-4">
                                <pre class="bg-gray-900 p-4 rounded overflow-x-auto text-sm font-mono text-gray-300 whitespace-pre">
                                    {file.content.clone()}
                                </pre>
                            </div>
                        </div>
                    }
                }
            />
        </section>
    }
    .into_any()
}
