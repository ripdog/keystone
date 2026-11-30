//! keystonectl - Command-line interface for Keystone
//!
//! Communicates with the keystone-daemon over Unix socket at /run/keystone/keystone.sock

// CLI argument enums naturally have variant size differences - this is expected
#![allow(clippy::large_enum_variant)]

use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches};
use keystone_core::api::{DeleteUser, Login, SaveManagedInterfaces, SaveUser};
use keystone_core::{
    ApplyAllResponse, CompleteSetupResponse, DashboardResponse, DeleteUserRequest,
    DeleteUserResponse, LoginRequest, LoginResponse, ManagedInterfacesResponse,
    SaveManagedInterfacesRequest, SaveManagedInterfacesResponse, SaveUserRequest, SaveUserResponse,
    SystemState, UsersResponse,
};

mod banner;
mod bootstrap;
mod client;
mod commands;
mod completion;
mod handlers;
mod io;
mod pretty;
mod token;
mod wizard;

use crate::client::DaemonClient;
use crate::commands::*;
use crate::handlers::changes::{
    handle_changes_command, handle_preview_command, handle_snapshots_command,
};
use crate::handlers::dnsmasq::handle_dnsmasq_command;
use crate::handlers::firewall::handle_firewall_command;
use crate::io::{output, read_json_input};
use crate::token::get_token;

use std::path::Path;

pub const SOCKET_PATH: &str = "/run/keystone/keystone.sock";

/// The firewall zones for a human-readable summary: not fetched for JSON
/// output, and `None` when the daemon cannot list them (before setup, say).
async fn pretty_zones(
    authed: &client::AuthedDaemonClient<'_>,
    json: bool,
) -> Option<Vec<keystone_core::FirewallZone>> {
    if json {
        return None;
    }
    authed
        .get::<keystone_core::FirewallZonesResponse>("/firewall/zones")
        .await
        .ok()
        .map(|response| response.zones)
}

fn main() -> Result<()> {
    // When a shell is asking for completions, answer and exit. This must run
    // outside the async runtime: completers perform their own blocking lookups.
    clap_complete::CompleteEnv::with_factory(Cli::command).complete();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to start async runtime")?
        .block_on(run())
}

async fn run() -> Result<()> {
    let matches = match friendly(Cli::command()).try_get_matches() {
        Ok(matches) => matches,
        Err(e) => {
            let missing = e.kind() == clap::error::ErrorKind::MissingRequiredArgument;
            if missing {
                // Show the full option list of the command that was being run,
                // not just the one-line error.
                let _ = e.print();
                let mut help = commands::subcommand_for_args(
                    friendly(Cli::command()),
                    std::env::args().skip(1),
                );
                eprintln!("{}", help.render_help());
                std::process::exit(2);
            }
            e.exit()
        }
    };
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());

    if let Some(Commands::Completions { shell }) = &cli.command {
        completion::write_registration(*shell)?;
        return Ok(());
    }

    // Bootstrapping operates on the local database, not the daemon socket.
    if let Some(Commands::BootstrapAdmin { username }) = &cli.command {
        return bootstrap::run(username).await;
    }

    // The login banner reads local facts only; it must work with the daemon down.
    if let Some(Commands::Banner) = &cli.command {
        banner::run();
        return Ok(());
    }

    // Check socket exists before trying to connect
    if !Path::new(&cli.socket).exists() {
        eprintln!(
            "Error: Daemon socket not found at {}\n\
             Is keystone-daemon running?",
            cli.socket
        );
        std::process::exit(1);
    }

    let client = DaemonClient::new(cli.socket);

    match cli.command {
        None => {
            // No command specified - default to dashboard
            // If the daemon rejects dashboard because setup isn't complete,
            // fall back to prompting the user to run the setup wizard.
            let authed = client.authed(get_token(None)?);
            match authed.get::<DashboardResponse>("/dashboard").await {
                Ok(response) => {
                    let zones = pretty_zones(&authed, cli.json).await;
                    output(cli.json, &response, |r| {
                        pretty::dashboard(r, zones.as_deref())
                    });
                }
                Err(e) => {
                    eprintln!("{e}");
                    eprintln!(
                        "If this system is not set up yet, configure it and then run: keystonectl complete-setup-now"
                    );
                    eprintln!("For interactive setup, run: keystonectl setup");
                    std::process::exit(1);
                }
            }
        }

        Some(Commands::BootstrapAdmin { .. } | Commands::Banner | Commands::Completions { .. }) => {
            unreachable!("handled before socket connection")
        }

        Some(Commands::Health) => {
            let response: serde_json::Value = client.get("/health", None).await?;
            output(cli.json, &response, pretty::health);
        }

        Some(Commands::Login { username, password }) => {
            let password = match password {
                Some(p) => p,
                None => {
                    // Prompt for password securely
                    rpassword::prompt_password(format!("Password for {}: ", username))
                        .context("Failed to read password")?
                }
            };
            let request = LoginRequest {
                username,
                password,
                use_cookie: false,
            };
            let response: LoginResponse = client.call::<Login>(&request, None).await?;
            output(cli.json, &response, pretty::login);
            if !response.success {
                std::process::exit(1);
            }
        }

        Some(Commands::State { token }) => {
            let authed = client.authed(get_token(token)?);
            let response: SystemState = authed.get("/state").await?;
            let zones = pretty_zones(&authed, cli.json).await;
            output(cli.json, &response, |r| pretty::state(r, zones.as_deref()));
        }

        Some(Commands::Dashboard { token }) => {
            let authed = client.authed(get_token(token)?);
            let response: DashboardResponse = authed.get("/dashboard").await?;
            let zones = pretty_zones(&authed, cli.json).await;
            output(cli.json, &response, |r| {
                pretty::dashboard(r, zones.as_deref())
            });
        }

        Some(Commands::Apply { token, confirm }) => {
            let authed = client.authed(get_token(token)?);
            let response: ApplyAllResponse =
                authed.post("/apply-all", &serde_json::json!({})).await?;
            output(cli.json, &response, |r| pretty::apply_all(r, !confirm));
            // Confirm even when a component failed: the user asked to keep the
            // applied network/firewall state rather than have it roll back.
            if confirm && response.firewall_pending_confirmation {
                handlers::firewall::confirm_session(
                    &authed,
                    response.firewall_session_id,
                    cli.json,
                )
                .await?;
            }
            if !response.success {
                std::process::exit(1);
            }
        }

        Some(Commands::Confirm { token }) => {
            let authed = client.authed(get_token(token)?);
            handlers::firewall::confirm_session(&authed, None, cli.json).await?;
        }

        Some(Commands::Users(subcmd)) => match subcmd {
            UsersCommands::List { token } => {
                let authed = client.authed(get_token(token)?);
                let response: UsersResponse = authed.get("/users").await?;
                output(cli.json, &response, pretty::users);
            }

            UsersCommands::Create {
                token,
                username,
                email,
                password,
            } => {
                let authed = client.authed(get_token(token)?);
                let password = match password {
                    Some(p) => p,
                    None => {
                        // Prompt for password securely
                        let pass1 =
                            rpassword::prompt_password(format!("Password for {}: ", username))
                                .context("Failed to read password")?;
                        let pass2 = rpassword::prompt_password("Confirm password: ")
                            .context("Failed to read password confirmation")?;
                        if pass1 != pass2 {
                            eprintln!("Error: Passwords do not match");
                            std::process::exit(1);
                        }
                        pass1
                    }
                };
                let request = SaveUserRequest {
                    id: None,
                    username,
                    email,
                    password: Some(password),
                };
                let response: SaveUserResponse = authed.call::<SaveUser>(&request).await?;
                output(cli.json, &response, pretty::save_user);
                if !response.success {
                    std::process::exit(1);
                }
            }

            UsersCommands::Update {
                token,
                id,
                username,
                email,
                password,
            } => {
                let authed = client.authed(get_token(token)?);
                let request = SaveUserRequest {
                    id: Some(id),
                    username,
                    email,
                    password,
                };
                let response: SaveUserResponse = authed.call::<SaveUser>(&request).await?;
                output(cli.json, &response, pretty::save_user);
                if !response.success {
                    std::process::exit(1);
                }
            }

            UsersCommands::Delete { token, id } => {
                let authed = client.authed(get_token(token)?);
                let request = DeleteUserRequest { id };
                let response: DeleteUserResponse = authed.call::<DeleteUser>(&request).await?;
                output(cli.json, &response, pretty::delete_user);
                if !response.success {
                    std::process::exit(1);
                }
            }
        },

        Some(Commands::Interfaces(subcmd)) => match subcmd {
            InterfacesCommands::List { token } => {
                let authed = client.authed(get_token(token)?);
                let response: ManagedInterfacesResponse = authed.get("/managed-interfaces").await?;
                output(cli.json, &response, pretty::managed_interfaces);
            }

            InterfacesCommands::Save { token, file } => {
                let authed = client.authed(get_token(token)?);
                let json_input = read_json_input(file.as_deref())?;
                let request: SaveManagedInterfacesRequest =
                    serde_json::from_str(&json_input).context("Invalid JSON input")?;
                let response: SaveManagedInterfacesResponse =
                    authed.call::<SaveManagedInterfaces>(&request).await?;
                output(cli.json, &response, pretty::save_interfaces);
                if !response.success {
                    std::process::exit(1);
                }
            }
        },

        Some(Commands::Firewall(subcmd)) => {
            handle_firewall_command(&client, cli.json, subcmd).await?
        }

        Some(Commands::Setup) => {
            wizard::run_wizard(&client).await?;
        }

        Some(Commands::CompleteSetupNow { token }) => {
            let authed = client.authed(get_token(token)?);
            let response: CompleteSetupResponse = authed.post("/complete-setup", &()).await?;
            output(cli.json, &response, |r| println!("{}", r.message));
            if !response.success {
                std::process::exit(1);
            }
        }

        Some(Commands::Dnsmasq(subcmd)) => {
            handle_dnsmasq_command(&client, cli.json, subcmd).await?
        }

        Some(Commands::Preview { component, token }) => {
            handle_preview_command(&client, cli.json, token, component).await?
        }

        Some(Commands::Changes { token, action }) => {
            handle_changes_command(&client, cli.json, token, action).await?
        }

        Some(Commands::Snapshots(subcmd)) => {
            handle_snapshots_command(&client, cli.json, subcmd).await?
        }
    }

    Ok(())
}
