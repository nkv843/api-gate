mod audit;
mod commands;
mod config;
mod dialog;
mod dpapi;
mod http_client;
mod paths;
mod redact;
mod vault;

use clap::{Args, Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::commands::{
    cmd_cli, cmd_init, cmd_passwd, cmd_remove, cmd_req, cmd_set, cmd_status, print_json, ReqOptions,
};
use crate::paths::GatePaths;

#[derive(Parser)]
#[command(
    name = "api-gate",
    version,
    about = "Windows-only single-folder credential-gating CLI with Argon2id + DPAPI vault"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show configured providers, read-only token status, and vault path (non-interactive)
    Status,

    /// Create an empty encrypted vault (Argon2id + Windows DPAPI)
    Init {
        /// Overwrite an existing vault.enc
        #[arg(long)]
        force: bool,
    },

    /// Store or update a full-access API token in vault.enc
    Set {
        /// Provider key from providers.json (e.g. cloudflare, polar, github)
        service: String,
    },

    /// Remove a full-access API token from vault.enc
    Remove {
        /// Provider key from providers.json
        service: String,
    },

    /// Rotate the vault passphrase / PIN
    Passwd,

    /// Send an API request (tries read-only first, auto-elevates on 401/403 or --elevate)
    Req(ReqArgs),

    /// Run a vendor CLI with read-only token (or full-access with --elevate)
    Cli(CliArgs),

    /// Legacy v1 alias for explicit elevation (`elevate req ...` / `elevate cli ...`)
    #[command(hide = true)]
    Elevate {
        #[command(subcommand)]
        sub: ElevateCommands,
    },
}

#[derive(Subcommand)]
enum ElevateCommands {
    Req(ReqArgs),
    Cli(CliArgs),
}

#[derive(Args)]
struct ReqArgs {
    /// Provider key from providers.json
    service: String,
    /// HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD)
    method: String,
    /// Path starting with '/' relative to provider baseUrl
    path: String,
    /// Inline request body (typically JSON)
    #[arg(long)]
    body: Option<String>,
    /// File containing the request body (max 10 MB)
    #[arg(long)]
    body_file: Option<PathBuf>,
    /// Extra HTTP header in 'Name: Value' form (repeatable)
    #[arg(long = "header", short = 'H')]
    headers: Vec<String>,
    /// Short summary from caller/agent explaining what this request aims to do
    #[arg(long)]
    summary: Option<String>,
    /// Potential risks or side effects to highlight in the approval dialog
    #[arg(long)]
    risk: Option<String>,
    /// Skip read-only attempt and prompt immediately for full-access elevation
    #[arg(long)]
    elevate: bool,
    /// Fail with exit code 3 instead of prompting if read-only is missing/rejected
    #[arg(long)]
    readonly_only: bool,
}

#[derive(Args)]
struct CliArgs {
    /// Provider key from providers.json
    service: String,
    /// Prompt for full-access token instead of using read-only token
    #[arg(long)]
    elevate: bool,
    /// Short summary from caller/agent explaining what this command aims to do
    #[arg(long)]
    summary: Option<String>,
    /// Potential risks or side effects to highlight in the approval dialog
    #[arg(long)]
    risk: Option<String>,
    /// Command and arguments after `--`
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let paths = match GatePaths::resolve() {
        Ok(p) => p,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "path_resolution_failed", "message": msg }));
            return ExitCode::from(1);
        }
    };

    let code = match cli.command {
        Commands::Status => cmd_status(&paths),
        Commands::Init { force } => cmd_init(&paths, force),
        Commands::Set { service } => cmd_set(&paths, &service),
        Commands::Remove { service } => cmd_remove(&paths, &service),
        Commands::Passwd => cmd_passwd(&paths),
        Commands::Req(args) => cmd_req(
            &paths,
            ReqOptions {
                service: args.service,
                method: args.method,
                path: args.path,
                body: args.body,
                body_file: args.body_file,
                headers: args.headers,
                summary: args.summary,
                risk: args.risk,
                elevate: args.elevate,
                readonly_only: args.readonly_only,
            },
        ),
        Commands::Cli(args) => cmd_cli(
            &paths,
            &args.service,
            args.elevate,
            args.summary,
            args.risk,
            &args.command,
        ),
        Commands::Elevate { sub } => match sub {
            ElevateCommands::Req(args) => cmd_req(
                &paths,
                ReqOptions {
                    service: args.service,
                    method: args.method,
                    path: args.path,
                    body: args.body,
                    body_file: args.body_file,
                    headers: args.headers,
                    summary: args.summary,
                    risk: args.risk,
                    elevate: true,
                    readonly_only: false,
                },
            ),
            ElevateCommands::Cli(args) => cmd_cli(
                &paths,
                &args.service,
                true,
                args.summary,
                args.risk,
                &args.command,
            ),
        },
    };

    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
