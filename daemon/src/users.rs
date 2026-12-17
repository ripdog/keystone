//! User account routes.

use crate::auth::AuthManager;
use crate::{AppError, AppState};
use axum::{
    Json, Router,
    extract::State,
    routing::{delete, get, post},
};
use keystone_core::api::{DeleteUser, Endpoint, Req, Res, SaveUser};
use keystone_core::{DeleteUserResponse, SaveUserResponse, UsersResponse};
use std::sync::Arc;
use tracing::{debug, info};

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/users", get(get_users))
        .route(SaveUser::PATH, post(save_user))
        .route(DeleteUser::PATH, delete(delete_user))
}

/// GET /users - Get all users
async fn get_users(State(state): State<Arc<AppState>>) -> Result<Json<UsersResponse>, AppError> {
    debug!("Retrieving users");

    let users = state.db.get_users().await?;

    Ok(Json(UsersResponse { users }))
}

/// Why `username` cannot be used, if it cannot. Usernames appear in logs and
/// in every log line of the user's requests, so control characters, which
/// could forge log lines, are refused as `keystonectl bootstrap-admin` does.
fn username_error(username: &str) -> Option<&'static str> {
    if username.is_empty() || username.len() > 50 {
        Some("Username must be 1-50 characters")
    } else if !keystone_core::validation::is_single_line(username) {
        Some("Username must not contain control characters")
    } else {
        None
    }
}

/// POST /users - Create or update a user
async fn save_user(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<SaveUser>>,
) -> Result<Json<Res<SaveUser>>, AppError> {
    info!("Saving user: {}", request.username);

    if let Some(message) = username_error(&request.username) {
        return Ok(Json(SaveUserResponse {
            success: false,
            message: message.to_string(),
            user_id: None,
        }));
    }

    match request.id {
        Some(id) => {
            // Update existing user
            let password_hash = if let Some(password) = request.password {
                if password.len() < 6 {
                    return Ok(Json(SaveUserResponse {
                        success: false,
                        message: "Password must be at least 6 characters".to_string(),
                        user_id: None,
                    }));
                }
                Some(AuthManager::hash_password(&password)?)
            } else {
                None
            };

            state
                .db
                .update_user(
                    id,
                    &request.username,
                    request.email.as_deref(),
                    password_hash.as_deref(),
                )
                .await?;

            Ok(Json(SaveUserResponse {
                success: true,
                message: "User updated successfully".to_string(),
                user_id: Some(id),
            }))
        }
        None => {
            // Create new user
            let password = request
                .password
                .ok_or_else(|| anyhow::anyhow!("Password required for new user"))?;

            if password.len() < 6 {
                return Ok(Json(SaveUserResponse {
                    success: false,
                    message: "Password must be at least 6 characters".to_string(),
                    user_id: None,
                }));
            }

            let password_hash = AuthManager::hash_password(&password)?;
            let user_id = state
                .db
                .create_user(&request.username, request.email.as_deref(), &password_hash)
                .await?;

            Ok(Json(SaveUserResponse {
                success: true,
                message: "User created successfully".to_string(),
                user_id: Some(user_id),
            }))
        }
    }
}

/// DELETE /users - Delete a user
async fn delete_user(
    State(state): State<Arc<AppState>>,
    Json(request): Json<Req<DeleteUser>>,
) -> Result<Json<Res<DeleteUser>>, AppError> {
    info!("Deleting user id: {}", request.id);

    // Don't allow deleting the last user
    let users = state.db.get_users().await?;
    if users.len() <= 1 {
        return Ok(Json(DeleteUserResponse {
            success: false,
            message: "Cannot delete the last user".to_string(),
        }));
    }

    state.db.delete_user(request.id).await?;

    Ok(Json(DeleteUserResponse {
        success: true,
        message: "User deleted successfully".to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::username_error;

    #[test]
    fn usernames_are_short_single_lines() {
        assert_eq!(username_error("admin"), None);
        assert!(username_error("").is_some());
        assert!(username_error(&"a".repeat(51)).is_some());
        assert!(username_error("admin\nINFO forged line").is_some());
        assert!(username_error("bell\u{7}").is_some());
    }
}
