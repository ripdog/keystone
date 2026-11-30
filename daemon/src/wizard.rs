//! Setup wizard API routes.

use keystone_core::api::{AdvanceWizard, Endpoint, Req, Res, SaveWizardInterfaces, SkipWizard};
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Extension, State},
    routing::{get, post},
};
use keystone_core::{
    FirewallZone, InterfaceConfig, InterfaceRole, WizardAdvanceResponse,
    WizardSaveInterfacesResponse, WizardSkipResponse, WizardState, WizardStateResponse, WizardStep,
};
use tracing::{debug, info, warn};

use crate::{AppError, AppState, apply, soho, status};

/// Create wizard routes using the daemon's shared application state.
pub fn wizard_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/wizard", get(get_wizard_state))
        .route(AdvanceWizard::PATH, post(advance_wizard))
        .route(SkipWizard::PATH, post(skip_wizard))
        .route(SaveWizardInterfaces::PATH, post(save_wizard_interfaces))
}

/// GET /wizard - Get current wizard state.
async fn get_wizard_state(
    State(state): State<Arc<AppState>>,
) -> Result<Json<WizardStateResponse>, AppError> {
    debug!("Getting wizard state");

    let settings = state.db.get_global_settings().await?;
    let current_step = WizardStep::from_u8(settings.wizard_step);
    let system_status = if current_step == WizardStep::PasswordChanged
        || current_step == WizardStep::SystemChecksCompleted
    {
        Some(status::perform_all_checks(settings.setup_complete))
    } else {
        None
    };

    Ok(Json(WizardStateResponse {
        state: WizardState {
            current_step,
            is_complete: current_step.is_complete(),
            total_steps: WizardStep::Complete.as_u8(),
            system_status,
        },
    }))
}

/// POST /wizard/advance - Advance to the next wizard step.
async fn advance_wizard(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<AdvanceWizard>>,
) -> Result<Json<Res<AdvanceWizard>>, AppError> {
    info!("Advancing wizard from step: {:?}", request.completing_step);

    let settings = state.db.get_global_settings().await?;
    let current_step = WizardStep::from_u8(settings.wizard_step);

    if request.completing_step != current_step {
        return Ok(Json(WizardAdvanceResponse {
            success: false,
            message: format!(
                "Cannot complete step {:?} when current step is {:?}",
                request.completing_step, current_step
            ),
            new_step: current_step,
        }));
    }

    match current_step {
        WizardStep::NotStarted | WizardStep::PasswordChanged => {}
        WizardStep::SystemChecksCompleted => {
            let status = status::perform_all_checks(settings.setup_complete);
            if !status.all_checks_pass {
                return Ok(Json(WizardAdvanceResponse {
                    success: false,
                    message: format!(
                        "Cannot proceed: {} errors and {} warnings remain",
                        status.error_count, status.warning_count
                    ),
                    new_step: current_step,
                }));
            }
        }
        WizardStep::InterfacesAssigned => {
            let interfaces = state.db.get_interface_configs().await?;
            let zones = state.db.get_firewall_zones().await?;
            if !router_profile_active(&interfaces, &zones) {
                return Ok(Json(WizardAdvanceResponse {
                    success: false,
                    message: "Activate the WAN/LAN router profile before continuing".to_string(),
                    new_step: current_step,
                }));
            }
        }
        WizardStep::Complete => {
            return Ok(Json(WizardAdvanceResponse {
                success: true,
                message: "Wizard is already complete".to_string(),
                new_step: WizardStep::Complete,
            }));
        }
    }

    let new_step = current_step.next();
    state.db.set_wizard_step(new_step).await?;
    if new_step == WizardStep::Complete {
        state.db.mark_setup_complete().await?;
    }

    Ok(Json(WizardAdvanceResponse {
        success: true,
        message: format!("Advanced to step: {}", new_step.name()),
        new_step,
    }))
}

/// Whether the WAN/LAN router profile is in place: an enabled WAN and LAN
/// interface, each with a firewall zone of its kind that has interfaces.
fn router_profile_active(interfaces: &[InterfaceConfig], zones: &[FirewallZone]) -> bool {
    let has_role = |role| {
        interfaces
            .iter()
            .any(|interface| interface.enabled && interface.role == role)
    };
    let has_zone = |is_wan| {
        zones
            .iter()
            .any(|zone| zone.is_wan == is_wan && !zone.interfaces.is_empty())
    };
    has_role(InterfaceRole::WAN)
        && has_role(InterfaceRole::LAN)
        && has_zone(true)
        && has_zone(false)
}

/// POST /wizard/skip - Skip the wizard entirely.
async fn skip_wizard(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SkipWizard>>,
) -> Result<Json<Res<SkipWizard>>, AppError> {
    if !request.confirm_skip {
        return Ok(Json(WizardSkipResponse {
            success: false,
            message: "Must confirm skip by setting confirm_skip to true".to_string(),
        }));
    }

    warn!("Wizard being skipped by user request");
    state.db.set_wizard_step(WizardStep::Complete).await?;
    state.db.mark_setup_complete().await?;

    Ok(Json(WizardSkipResponse {
        success: true,
        message: "Wizard skipped. You can configure settings manually.".to_string(),
    }))
}

/// POST /wizard/interfaces - Build and activate a basic SOHO router profile.
async fn save_wizard_interfaces(
    State(state): State<Arc<AppState>>,
    actor: Option<Extension<crate::Actor>>,
    Json(request): Json<Req<SaveWizardInterfaces>>,
) -> Result<Json<Res<SaveWizardInterfaces>>, AppError> {
    info!(assignments = ?request.assignments, "Activating wizard router profile");

    let summary = match soho::configure_soho_profile(&state.db, &request.assignments).await {
        Ok(summary) => summary,
        Err(error) => {
            return Ok(Json(WizardSaveInterfacesResponse {
                success: false,
                message: error.to_string(),
                apply_result: None,
            }));
        }
    };

    let actor = actor.as_ref().map(|Extension(actor)| actor.0.as_str());
    let apply_result = apply::apply_all(&state.db, &state.firewall_manager, None, actor).await?;
    let success = apply_result.success;
    let message = if success {
        format!(
            "Activated SOHO profile: WAN {}, LAN {}",
            summary.wan_interface,
            summary.lan_interfaces.join(", ")
        )
    } else {
        apply_result.message.clone()
    };

    Ok(Json(WizardSaveInterfacesResponse {
        success,
        message,
        apply_result: Some(apply_result),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use keystone_core::{WizardAdvanceRequest, WizardSkipRequest};

    fn interface(name: &str, role: InterfaceRole, enabled: bool) -> InterfaceConfig {
        InterfaceConfig {
            name: name.to_string(),
            role,
            enabled,
            ..Default::default()
        }
    }

    fn zone(name: &str, is_wan: bool, interfaces: &[&str]) -> FirewallZone {
        FirewallZone {
            name: name.to_string(),
            is_wan,
            interfaces: interfaces.iter().map(|i| i.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn the_router_profile_needs_both_roles_enabled_and_bound() {
        let interfaces = [
            interface("wan0", InterfaceRole::WAN, true),
            interface("lan0", InterfaceRole::LAN, true),
        ];
        let zones = [zone("wan", true, &["wan0"]), zone("lan", false, &["lan0"])];
        assert!(router_profile_active(&interfaces, &zones));

        let lan_disabled = [
            interface("wan0", InterfaceRole::WAN, true),
            interface("lan0", InterfaceRole::LAN, false),
        ];
        assert!(!router_profile_active(&lan_disabled, &zones));

        let unbound_lan = [zone("wan", true, &["wan0"]), zone("lan", false, &[])];
        assert!(!router_profile_active(&interfaces, &unbound_lan));

        let no_wan_zone = [zone("lan", false, &["lan0"])];
        assert!(!router_profile_active(&interfaces, &no_wan_zone));
    }

    async fn advance(state: &Arc<AppState>, step: WizardStep) -> WizardAdvanceResponse {
        let request = WizardAdvanceRequest {
            completing_step: step,
        };
        let Json(response) = advance_wizard(State(Arc::clone(state)), Json(request))
            .await
            .unwrap_or_else(|_| panic!("advance failed internally"));
        response
    }

    #[tokio::test]
    async fn steps_complete_only_in_order() {
        let state = AppState::for_tests(Database::new_in_memory().await.unwrap()).await;
        let skipped_ahead = advance(&state, WizardStep::SystemChecksCompleted).await;
        assert!(!skipped_ahead.success);
        assert_eq!(skipped_ahead.new_step, WizardStep::NotStarted);

        let started = advance(&state, WizardStep::NotStarted).await;
        assert!(started.success);
        assert_eq!(started.new_step, WizardStep::PasswordChanged);
        assert_eq!(
            state.db.get_global_settings().await.unwrap().wizard_step,
            WizardStep::PasswordChanged.as_u8()
        );
    }

    #[tokio::test]
    async fn interfaces_cannot_be_passed_without_the_router_profile() {
        let state = AppState::for_tests(Database::new_in_memory().await.unwrap()).await;
        state
            .db
            .set_wizard_step(WizardStep::InterfacesAssigned)
            .await
            .unwrap();
        let response = advance(&state, WizardStep::InterfacesAssigned).await;
        assert!(!response.success);
        assert!(!state.db.get_global_settings().await.unwrap().setup_complete);
    }

    #[tokio::test]
    async fn skipping_needs_confirmation_and_then_completes_setup() {
        let state = AppState::for_tests(Database::new_in_memory().await.unwrap()).await;
        let skip = |confirm_skip| {
            skip_wizard(
                State(Arc::clone(&state)),
                Json(WizardSkipRequest { confirm_skip }),
            )
        };
        let Json(unconfirmed) = skip(false).await.unwrap_or_else(|_| panic!("skip failed"));
        assert!(!unconfirmed.success);
        assert!(!state.db.get_global_settings().await.unwrap().setup_complete);

        let Json(confirmed) = skip(true).await.unwrap_or_else(|_| panic!("skip failed"));
        assert!(confirmed.success);
        assert!(state.db.get_global_settings().await.unwrap().setup_complete);
    }
}
