use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

use crate::audit::append_audit_log;
use crate::config::{
    build_validated_url, get_readonly_token, load_providers, ProviderConfig, ProvidersMap,
};
use crate::dialog::{
    show_approval_dialog, show_init_dialog, show_passwd_dialog, show_password_confirm_dialog,
    show_set_token_dialog, ApprovalDialogMeta, ApprovalKind, DialogOutcome,
};
use crate::http_client::{
    assemble_headers, build_client, is_auth_rejection, send_request, summarize_rejection,
};
use crate::paths::GatePaths;
use crate::redact::{
    format_payload_preview, redact_cli_args, redact_headers, redact_url, MAX_BODY_BYTES,
};
use crate::vault::{load_vault, save_vault, VaultData, VaultError};

const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

pub fn print_json(value: &Value) {
    if let Ok(pretty) = serde_json::to_string_pretty(value) {
        println!("{pretty}");
    }
}

fn resolve_provider<'a>(
    providers: &'a ProvidersMap,
    service: &str,
) -> Result<&'a ProviderConfig, i32> {
    if let Some(provider) = providers.get(service) {
        return Ok(provider);
    }
    let available: Vec<&String> = providers.keys().collect();
    print_json(&json!({
        "ok": false,
        "error": "unknown_service",
        "service": service,
        "availableServices": available,
    }));
    Err(1)
}

pub fn cmd_status(paths: &GatePaths) -> i32 {
    let providers = match load_providers(&paths.providers) {
        Ok(p) => p,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "providers_load_failed", "message": msg }));
            return 1;
        }
    };

    let mut services = BTreeMap::new();
    for (name, p) in &providers {
        let ro = get_readonly_token(p);
        services.insert(
            name.clone(),
            json!({
                "label": p.label,
                "baseUrl": p.base_url,
                "envVar": p.env_var,
                "readonlyConfigured": !ro.token.is_empty(),
                "readonlySource": ro.source,
            }),
        );
    }

    print_json(&json!({
        "ok": true,
        "rootDir": paths.root,
        "providersPath": paths.providers,
        "vaultPath": paths.vault,
        "vaultExists": paths.vault.exists(),
        "auditLogPath": paths.audit_log,
        "services": services,
    }));
    0
}

pub fn cmd_init(paths: &GatePaths, force: bool) -> i32 {
    if paths.vault.exists() && !force {
        print_json(&json!({
            "ok": false,
            "error": "vault_already_exists",
            "vaultPath": paths.vault,
            "message": "Vault already exists. Use --force to overwrite or `api-gate set <service>` to add tokens.",
        }));
        return 1;
    }

    let passphrase = match show_init_dialog() {
        Ok(DialogOutcome::Approved(pw)) => pw,
        Ok(DialogOutcome::Cancelled | DialogOutcome::DismissedWithComment(_)) => {
            print_json(&json!({ "ok": false, "error": "cancelled_by_user" }));
            return 2;
        }
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "dialog_failed", "message": msg }));
            return 1;
        }
    };

    let empty = VaultData::default();
    if let Err(err) = save_vault(&paths.vault, &empty, &passphrase) {
        print_json(&json!({ "ok": false, "error": "vault_save_failed", "message": err.to_string() }));
        return 1;
    }

    print_json(&json!({
        "ok": true,
        "vaultPath": paths.vault,
        "storedServices": [],
    }));
    0
}

pub fn cmd_set(paths: &GatePaths, service: &str) -> i32 {
    let providers = match load_providers(&paths.providers) {
        Ok(p) => p,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "providers_load_failed", "message": msg }));
            return 1;
        }
    };
    let provider = match resolve_provider(&providers, service) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let vault_exists = paths.vault.exists();
    let mut stored_services: Vec<String> = Vec::new();
    let mut saved_token: Option<Zeroizing<String>> = None;

    let outcome = show_set_token_dialog(service, &provider.label, vault_exists, |token, pw| {
        let mut vault = if vault_exists {
            match load_vault(&paths.vault, &pw) {
                Ok(v) => v,
                Err(VaultError::WrongPassphrase) => {
                    return Err("Incorrect existing vault passphrase.".to_string());
                }
                Err(err) => {
                    return Err(err.to_string());
                }
            }
        } else {
            VaultData::default()
        };

        vault
            .tokens
            .insert(service.to_string(), token.as_str().to_string());
        save_vault(&paths.vault, &vault, &pw).map_err(|err| err.to_string())?;
        stored_services = vault.tokens.keys().cloned().collect();
        saved_token = Some(token);
        Ok(())
    });

    match outcome {
        Ok(DialogOutcome::Cancelled | DialogOutcome::DismissedWithComment(_)) => {
            print_json(&json!({ "ok": false, "error": "cancelled_by_user", "service": service }));
            return 2;
        }
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "dialog_failed", "message": msg }));
            return 1;
        }
        Ok(DialogOutcome::Approved(())) => {}
    }

    let mut verified: Option<bool> = None;
    if let (Some(verify_path), Some(token)) = (&provider.verify_path, &saved_token) {
        if let (Ok(client), Ok(url)) = (build_client(), build_validated_url(provider, verify_path)) {
            verified = Some(
                send_request(&client, provider, "GET", &url, token, &[], None)
                    .map(|r| r.ok)
                    .unwrap_or(false),
            );
        } else {
            verified = Some(false);
        }
    }

    print_json(&json!({
        "ok": true,
        "service": service,
        "vaultPath": paths.vault,
        "storedServices": stored_services,
        "tokenVerified": verified,
    }));
    0
}

pub fn cmd_remove(paths: &GatePaths, service: &str) -> i32 {
    let providers = match load_providers(&paths.providers) {
        Ok(p) => p,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "providers_load_failed", "message": msg }));
            return 1;
        }
    };
    if let Err(code) = resolve_provider(&providers, service) {
        return code;
    }

    if !paths.vault.exists() {
        print_json(&json!({ "ok": false, "error": "vault_not_initialized", "vaultPath": paths.vault }));
        return 1;
    }

    let title = format!("api-gate — Remove Token ({service})");
    let prompt = format!("Enter Vault Passphrase to remove '{service}':");

    let outcome = show_password_confirm_dialog(&title, &prompt, "Remove", |pw| {
        let mut vault = match load_vault(&paths.vault, &pw) {
            Ok(v) => v,
            Err(VaultError::WrongPassphrase) => {
                return Err("Incorrect vault passphrase.".to_string());
            }
            Err(err) => {
                return Err(err.to_string());
            }
        };
        let existed = vault.tokens.remove(service).is_some();
        save_vault(&paths.vault, &vault, &pw).map_err(|err| err.to_string())?;
        let remaining: Vec<String> = vault.tokens.keys().cloned().collect();
        Ok((existed, remaining))
    });

    match outcome {
        Ok(DialogOutcome::Approved((removed, stored_services))) => {
            print_json(&json!({
                "ok": true,
                "service": service,
                "removed": removed,
                "storedServices": stored_services,
            }));
            0
        }
        Ok(DialogOutcome::Cancelled | DialogOutcome::DismissedWithComment(_)) => {
            print_json(&json!({ "ok": false, "error": "cancelled_by_user", "service": service }));
            2
        }
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "dialog_failed", "message": msg }));
            1
        }
    }
}

pub fn cmd_passwd(paths: &GatePaths) -> i32 {
    if !paths.vault.exists() {
        print_json(&json!({ "ok": false, "error": "vault_not_initialized", "vaultPath": paths.vault }));
        return 1;
    }

    let mut stored_services: Vec<String> = Vec::new();
    let outcome = show_passwd_dialog(|old_pw, new_pw| {
        let vault = match load_vault(&paths.vault, &old_pw) {
            Ok(v) => v,
            Err(VaultError::WrongPassphrase) => {
                return Err("Current passphrase is incorrect.".to_string());
            }
            Err(err) => {
                return Err(err.to_string());
            }
        };
        save_vault(&paths.vault, &vault, &new_pw).map_err(|err| err.to_string())?;
        stored_services = vault.tokens.keys().cloned().collect();
        Ok(())
    });

    match outcome {
        Ok(DialogOutcome::Approved(())) => {
            print_json(&json!({
                "ok": true,
                "vaultPath": paths.vault,
                "storedServices": stored_services,
            }));
            0
        }
        Ok(DialogOutcome::Cancelled | DialogOutcome::DismissedWithComment(_)) => {
            print_json(&json!({ "ok": false, "error": "cancelled_by_user" }));
            2
        }
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "dialog_failed", "message": msg }));
            1
        }
    }
}

pub struct ReqOptions {
    pub service: String,
    pub method: String,
    pub path: String,
    pub body: Option<String>,
    pub body_file: Option<PathBuf>,
    pub headers: Vec<String>,
    pub summary: Option<String>,
    pub risk: Option<String>,
    pub elevate: bool,
    pub readonly_only: bool,
}

fn parse_header_args(raw_headers: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut parsed = Vec::with_capacity(raw_headers.len());
    for entry in raw_headers {
        let Some((name, val)) = entry.split_once(':') else {
            return Err(format!(
                "Invalid --header '{entry}'. Expected 'Name: Value'."
            ));
        };
        let trimmed_name = name.trim();
        let trimmed_val = val.trim();
        if trimmed_name.is_empty() {
            return Err(format!("Empty header name in '{entry}'."));
        }
        parsed.push((trimmed_name.to_string(), trimmed_val.to_string()));
    }
    Ok(parsed)
}

fn load_body_bytes(opts: &ReqOptions) -> Result<Option<Vec<u8>>, String> {
    if opts.body.is_some() && opts.body_file.is_some() {
        return Err("Specify only one of --body or --body-file.".to_string());
    }
    let bytes = if let Some(path) = &opts.body_file {
        let meta = fs::metadata(path)
            .map_err(|err| format!("Failed to read body file '{}': {err}", path.display()))?;
        if meta.len() as usize > MAX_BODY_BYTES {
            return Err(format!(
                "Request body exceeds 10 MB safety cap ({} bytes).",
                meta.len()
            ));
        }
        let mut raw = fs::read(path)
            .map_err(|err| format!("Failed to read body file '{}': {err}", path.display()))?;
        // Strip UTF-8 BOM (commonly written by Windows PowerShell 5.1 Set-Content -Encoding UTF8)
        if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
            raw.drain(..3);
        }
        Some(raw)
    } else if let Some(raw) = &opts.body {
        let b = raw.as_bytes().to_vec();
        if b.len() > MAX_BODY_BYTES {
            return Err(format!(
                "Request body exceeds 10 MB safety cap ({} bytes).",
                b.len()
            ));
        }
        Some(b)
    } else {
        None
    };
    Ok(bytes)
}

pub fn cmd_req(paths: &GatePaths, opts: ReqOptions) -> i32 {
    let providers = match load_providers(&paths.providers) {
        Ok(p) => p,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "providers_load_failed", "message": msg }));
            return 1;
        }
    };
    let provider = match resolve_provider(&providers, &opts.service) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let method = opts.method.to_ascii_uppercase();
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        print_json(&json!({
            "ok": false,
            "error": "invalid_method",
            "method": opts.method,
            "allowedMethods": ALLOWED_METHODS,
        }));
        return 1;
    }

    let url = match build_validated_url(provider, &opts.path) {
        Ok(u) => u,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "invalid_url", "message": msg }));
            return 1;
        }
    };
    let redacted_target = redact_url(&url);

    let caller_headers = match parse_header_args(&opts.headers) {
        Ok(h) => h,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "invalid_header", "message": msg }));
            return 1;
        }
    };

    let body_bytes = match load_body_bytes(&opts) {
        Ok(b) => b,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "invalid_body", "message": msg }));
            return 1;
        }
    };

    let client = match build_client() {
        Ok(c) => c,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "http_client_failed", "message": msg }));
            return 1;
        }
    };

    let rejection_reason;

    if !opts.elevate {
        let ro = get_readonly_token(provider);
        if ro.token.is_empty() {
            if opts.readonly_only {
                append_audit_log(
                    &paths.audit_log,
                    &opts.service,
                    "req",
                    "readonly",
                    &method,
                    &redacted_target,
                    Some(401),
                    "denied",
                );
                print_json(&json!({
                    "ok": false,
                    "status": 401,
                    "elevationRequired": true,
                    "service": opts.service,
                    "reason": "readonly_token_not_configured",
                }));
                return 3;
            }
            rejection_reason = format!(
                "No read-only token configured for '{}' — elevation required.",
                opts.service
            );
        } else {
            match send_request(
                &client,
                provider,
                &method,
                &url,
                &ro.token,
                &caller_headers,
                body_bytes.as_deref(),
            ) {
                Ok(ro_res) => {
                    if !is_auth_rejection(provider, &ro_res) {
                        let outcome = if ro_res.ok { "ok" } else { "failed" };
                        append_audit_log(
                            &paths.audit_log,
                            &opts.service,
                            "req",
                            "readonly",
                            &method,
                            &redacted_target,
                            Some(ro_res.status),
                            outcome,
                        );
                        print_json(&json!({
                            "ok": ro_res.ok,
                            "status": ro_res.status,
                            "authMode": "readonly",
                            "service": opts.service,
                            "data": ro_res.data,
                        }));
                        return if ro_res.ok { 0 } else { 1 };
                    }

                    if opts.readonly_only {
                        append_audit_log(
                            &paths.audit_log,
                            &opts.service,
                            "req",
                            "readonly",
                            &method,
                            &redacted_target,
                            Some(ro_res.status),
                            "denied",
                        );
                        print_json(&json!({
                            "ok": false,
                            "status": ro_res.status,
                            "elevationRequired": true,
                            "service": opts.service,
                            "reason": format!("readonly_rejected_http_{}", ro_res.status),
                            "data": ro_res.data,
                        }));
                        return 3;
                    }

                    rejection_reason = summarize_rejection(&ro_res);
                }
                Err(msg) => {
                    append_audit_log(
                        &paths.audit_log,
                        &opts.service,
                        "req",
                        "readonly",
                        &method,
                        &redacted_target,
                        None,
                        "failed",
                    );
                    print_json(&json!({ "ok": false, "error": "request_failed", "message": msg }));
                    return 1;
                }
            }
        }
    } else {
        rejection_reason = "Explicit --elevate requested by caller.".to_string();
    }

    if !paths.vault.exists() {
        print_json(&json!({
            "ok": false,
            "error": "vault_not_initialized",
            "service": opts.service,
            "vaultPath": paths.vault,
            "message": format!("No vault at {}. Run `api-gate set {}` first.", paths.vault.display(), opts.service),
        }));
        return 1;
    }

    let (_, raw_display_headers) = match assemble_headers(
        provider,
        "placeholder",
        &caller_headers,
        body_bytes.is_some(),
    ) {
        Ok(h) => h,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "invalid_header", "message": msg }));
            return 1;
        }
    };
    let redacted_hdrs = redact_headers(&raw_display_headers, &provider.auth_header);
    let headers_text = redacted_hdrs
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let content_encoding = caller_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.as_str());
    let payload_text = format_payload_preview(body_bytes.as_deref(), content_encoding);
    let payload_bytes = body_bytes.as_ref().map_or(0, Vec::len);
    let host = url.host_str().unwrap_or("(unknown host)").to_string();

    let meta = ApprovalDialogMeta {
        service: opts.service.clone(),
        provider_label: provider.label.clone(),
        summary: opts.summary.clone(),
        risk: opts.risk.clone(),
        kind: ApprovalKind::HttpRequest {
            method: method.clone(),
            host,
            url: redacted_target.clone(),
            rejection_reason,
            headers_text,
            payload_text,
            payload_bytes,
        },
    };

    let service_key = opts.service.clone();
    let vault_path = paths.vault.clone();
    let unlocked = show_approval_dialog(&meta, |pw| {
        let vault = match load_vault(&vault_path, &pw) {
            Ok(v) => v,
            Err(VaultError::WrongPassphrase) => {
                return Err("Incorrect vault passphrase. Try again or press Esc.".to_string());
            }
            Err(err) => {
                return Err(err.to_string());
            }
        };
        match vault.tokens.get(&service_key) {
            Some(tok) if !tok.is_empty() => Ok(Zeroizing::new(tok.clone())),
            _ => Err(format!(
                "No full-access token stored for '{service_key}'. Run `api-gate set {service_key}`."
            )),
        }
    });

    let token = match unlocked {
        Ok(DialogOutcome::Approved(tok)) => tok,
        Ok(DialogOutcome::DismissedWithComment(comment)) => {
            append_audit_log(
                &paths.audit_log,
                &opts.service,
                "req",
                "elevated",
                &method,
                &redacted_target,
                None,
                "denied_with_comment",
            );
            print_json(&json!({
                "ok": false,
                "error": "cancelled_by_user",
                "service": opts.service,
                "userComment": comment,
            }));
            return 2;
        }
        Ok(DialogOutcome::Cancelled) => {
            append_audit_log(
                &paths.audit_log,
                &opts.service,
                "req",
                "elevated",
                &method,
                &redacted_target,
                None,
                "denied",
            );
            print_json(&json!({
                "ok": false,
                "error": "cancelled_by_user",
                "service": opts.service,
            }));
            return 2;
        }
        Err(msg) => {
            append_audit_log(
                &paths.audit_log,
                &opts.service,
                "req",
                "elevated",
                &method,
                &redacted_target,
                None,
                "failed",
            );
            print_json(&json!({ "ok": false, "error": "dialog_failed", "message": msg }));
            return 1;
        }
    };

    match send_request(
        &client,
        provider,
        &method,
        &url,
        &token,
        &caller_headers,
        body_bytes.as_deref(),
    ) {
        Ok(res) => {
            let outcome = if res.ok { "ok" } else { "failed" };
            append_audit_log(
                &paths.audit_log,
                &opts.service,
                "req",
                "elevated",
                &method,
                &redacted_target,
                Some(res.status),
                outcome,
            );
            print_json(&json!({
                "ok": res.ok,
                "status": res.status,
                "authMode": "elevated",
                "service": opts.service,
                "data": res.data,
            }));
            if res.ok {
                0
            } else {
                1
            }
        }
        Err(msg) => {
            append_audit_log(
                &paths.audit_log,
                &opts.service,
                "req",
                "elevated",
                &method,
                &redacted_target,
                None,
                "failed",
            );
            print_json(&json!({ "ok": false, "error": "request_failed", "message": msg }));
            1
        }
    }
}

fn spawn_child_with_token(
    cmd: &str,
    cmd_args: &[String],
    env_var: &str,
    token: &str,
) -> Result<i32, String> {
    let try_spawn = |program: &str| {
        Command::new(program)
            .args(cmd_args)
            .env(env_var, token)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
    };

    let status = match try_spawn(cmd) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let cmd_shim = format!("{cmd}.cmd");
            match try_spawn(&cmd_shim) {
                Ok(s) => s,
                Err(err2) if err2.kind() == ErrorKind::NotFound => {
                    let bat_shim = format!("{cmd}.bat");
                    try_spawn(&bat_shim).map_err(|e| format!("Failed to spawn '{cmd}': {e}"))?
                }
                Err(err2) => return Err(format!("Failed to spawn '{cmd_shim}': {err2}")),
            }
        }
        Err(err) => return Err(format!("Failed to spawn '{cmd}': {err}")),
    };

    Ok(status.code().unwrap_or(1))
}

pub fn cmd_cli(
    paths: &GatePaths,
    service: &str,
    elevate: bool,
    summary: Option<String>,
    risk: Option<String>,
    command: &[String],
) -> i32 {
    let providers = match load_providers(&paths.providers) {
        Ok(p) => p,
        Err(msg) => {
            print_json(&json!({ "ok": false, "error": "providers_load_failed", "message": msg }));
            return 1;
        }
    };
    let provider = match resolve_provider(&providers, service) {
        Ok(p) => p,
        Err(code) => return code,
    };

    if provider.env_var.trim().is_empty() {
        print_json(&json!({
            "ok": false,
            "error": "missing_env_var",
            "service": service,
            "message": format!("Provider '{}' has no envVar configured in providers.json.", service),
        }));
        return 1;
    }

    if command.is_empty() {
        print_json(&json!({
            "ok": false,
            "error": "invalid_arguments",
            "message": "Expected: api-gate cli <service> [--elevate] -- <command> [args...]",
        }));
        return 1;
    }

    let program = &command[0];
    let args = &command[1..];
    let redacted_cmd = format!("{} {}", program, redact_cli_args(args)).trim().to_string();

    let ro = get_readonly_token(provider);
    if !elevate && !ro.token.is_empty() {
        match spawn_child_with_token(program, args, &provider.env_var, &ro.token) {
            Ok(code) => {
                let outcome = if code == 0 { "ok" } else { "failed" };
                append_audit_log(
                    &paths.audit_log,
                    service,
                    "cli",
                    "readonly",
                    program,
                    &redacted_cmd,
                    None,
                    outcome,
                );
                return code;
            }
            Err(msg) => {
                append_audit_log(
                    &paths.audit_log,
                    service,
                    "cli",
                    "readonly",
                    program,
                    &redacted_cmd,
                    None,
                    "failed",
                );
                print_json(&json!({ "ok": false, "error": "spawn_failed", "message": msg }));
                return 1;
            }
        }
    }

    if !paths.vault.exists() {
        print_json(&json!({
            "ok": false,
            "error": "vault_not_initialized",
            "service": service,
            "vaultPath": paths.vault,
            "message": format!("No vault at {}. Run `api-gate set {}` first.", paths.vault.display(), service),
        }));
        return 1;
    }

    let cwd = env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "(unknown)".to_string());

    let meta = ApprovalDialogMeta {
        service: service.to_string(),
        provider_label: provider.label.clone(),
        summary,
        risk,
        kind: ApprovalKind::CliCommand {
            command_line: redacted_cmd.clone(),
            working_dir: cwd,
            env_var: provider.env_var.clone(),
        },
    };

    let service_key = service.to_string();
    let vault_path = paths.vault.clone();
    let unlocked = show_approval_dialog(&meta, |pw| {
        let vault = match load_vault(&vault_path, &pw) {
            Ok(v) => v,
            Err(VaultError::WrongPassphrase) => {
                return Err("Incorrect vault passphrase. Try again or press Esc.".to_string());
            }
            Err(err) => {
                return Err(err.to_string());
            }
        };
        match vault.tokens.get(&service_key) {
            Some(tok) if !tok.is_empty() => Ok(Zeroizing::new(tok.clone())),
            _ => Err(format!(
                "No full-access token stored for '{service_key}'. Run `api-gate set {service_key}`."
            )),
        }
    });

    let token = match unlocked {
        Ok(DialogOutcome::Approved(tok)) => tok,
        Ok(DialogOutcome::DismissedWithComment(comment)) => {
            append_audit_log(
                &paths.audit_log,
                service,
                "cli",
                "elevated",
                program,
                &redacted_cmd,
                None,
                "denied_with_comment",
            );
            print_json(&json!({
                "ok": false,
                "error": "cancelled_by_user",
                "service": service,
                "userComment": comment,
            }));
            return 2;
        }
        Ok(DialogOutcome::Cancelled) => {
            append_audit_log(
                &paths.audit_log,
                service,
                "cli",
                "elevated",
                program,
                &redacted_cmd,
                None,
                "denied",
            );
            print_json(&json!({
                "ok": false,
                "error": "cancelled_by_user",
                "service": service,
            }));
            return 2;
        }
        Err(msg) => {
            append_audit_log(
                &paths.audit_log,
                service,
                "cli",
                "elevated",
                program,
                &redacted_cmd,
                None,
                "failed",
            );
            print_json(&json!({ "ok": false, "error": "dialog_failed", "message": msg }));
            return 1;
        }
    };

    match spawn_child_with_token(program, args, &provider.env_var, &token) {
        Ok(code) => {
            let outcome = if code == 0 { "ok" } else { "failed" };
            append_audit_log(
                &paths.audit_log,
                service,
                "cli",
                "elevated",
                program,
                &redacted_cmd,
                None,
                outcome,
            );
            code
        }
        Err(msg) => {
            append_audit_log(
                &paths.audit_log,
                service,
                "cli",
                "elevated",
                program,
                &redacted_cmd,
                None,
                "failed",
            );
            print_json(&json!({ "ok": false, "error": "spawn_failed", "message": msg }));
            1
        }
    }
}
