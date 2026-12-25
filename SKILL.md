---
name: api-gate
description: >-
  Call external service APIs (Cloudflare, Polar.sh sandbox/prod, GitHub, Coolify,
  Resend) safely using read-only tokens in providers.json with automatic
  single-command elevation via a native Win32 inspection dialog and a local
  Argon2id + Windows DPAPI encrypted vault (D:\dev\tools\api-gate\vault.enc).
  Use whenever inspecting or modifying Cloudflare DNS/Transform Rules/Access,
  Polar products/webhooks, GitHub, Coolify, Resend, or other configured services.
---

# `api-gate` v2 — Single-Folder Windows Credential-Gating CLI

All runtime files live in **one private folder** at `D:\dev\tools\api-gate\`:
- `api-gate.exe` — native Rust CLI (source in `D:\dev\skill-registry\api-gate\crate\`)
- `providers.json` — provider base URLs, `authFailureCodes`, and read-only tokens
- `vault.enc` — full-access tokens double-encrypted with **Argon2id + AES-256-GCM** wrapped in **Windows DPAPI**
- `logs\audit.jsonl` — append-only redacted audit log

## Two-Tier Flow (Single Command, Zero Cooldown)

1. **Read-only first (`req` / `cli`):** Uses `readonlyToken` from `providers.json` (or the provider's `envVar`). Permitted calls succeed with **zero prompts**.
2. **Automatic in-place elevation:** When `readonlyToken` is missing or rejected (`401`/`403` or provider `authFailureCodes` such as Cloudflare `10000`), `api-gate req` pauses *within the same invocation* and opens an inspection dialog (matching system Light/Dark mode) displaying:
   - Service name + HTTP Method + highlighted target host
   - Agent note & potential risks (`--summary` / `--risk`)
   - Full redacted target URL + why elevation is needed (`HTTP 403 ...`)
   - Redacted request headers and pretty-printed, syntax-highlighted JSON payload + byte count (with working Copy buttons)
   - Focused masked vault passphrase/PIN input (Enter to approve, Esc to cancel) and an optional **Dismiss with note to the agent** field
3. **Single-request execution:** Decrypts the service token in a zeroizing buffer, retries that exact request once (redirects never forward credentials), wipes memory, logs to `logs\audit.jsonl`, and exits immediately. No session cache or cooldown.

## Commands

Run `D:\dev\tools\api-gate\api-gate.exe` with `BypassSandbox: true` (needs outbound HTTPS, DPAPI access to `vault.enc`, and native Win32 GUI prompt).

```powershell
# Check configured providers, read-only status, and vault path (non-interactive)
D:\dev\tools\api-gate\api-gate.exe status

# Initialize empty vault or store/update a full-access token (opens native Win32 dialog)
D:\dev\tools\api-gate\api-gate.exe init
D:\dev\tools\api-gate\api-gate.exe set cloudflare
D:\dev\tools\api-gate\api-gate.exe remove cloudflare
D:\dev\tools\api-gate\api-gate.exe passwd

# REST request (tries read-only first; auto-prompts for elevation if 401/403 or missing readonlyToken)
D:\dev\tools\api-gate\api-gate.exe req cloudflare GET "/zones?name=loopi.studio"
D:\dev\tools\api-gate\api-gate.exe req cloudflare POST "/zones/<ZONE_ID>/dns_records" --body-file <TEMP_JSON> --summary "Add CNAME record for dev.loopi.studio" --risk "Exposes subdomain in public DNS"

# Explicit flags when needed:
#   --summary "..."   short explanation of what the request aims to do (ALWAYS pass on writes/elevations)
#   --risk "..."      potential risks or irreversible side effects (pass whenever risk exists)
#   --elevate         skip read-only attempt (e.g. GitHub private-repo 404s)
#   --readonly-only   exit with code 3 instead of prompting if read-only is rejected
#   -H "Name: Value"  add extra HTTP headers (provider authHeader cannot be overridden)

# Vendor CLI (injects readonlyToken by default; add --elevate for full-access child-process injection)
D:\dev\tools\api-gate\api-gate.exe cli cloudflare -- cf dns list
D:\dev\tools\api-gate\api-gate.exe cli cloudflare --elevate --summary "Create DNS record via cf CLI" --risk "Modifies production DNS" -- cf dns create ...
```

## Operating Rules

1. **Always inspect with `req <service> GET ...` first** before proposing any `POST`/`PUT`/`PATCH`/`DELETE` write so mutations are minimal and idempotent.
2. **Always provide `--summary` (and `--risk` when applicable) on any mutating or elevated call:** Clearly explain in 1–2 concise sentences what the call aims to achieve, and state concrete risks (e.g., production impact, billing/checkout visibility, DNS/TLS disruption, irreversible deletion) when they exist—omit `--risk` only for harmless read-only calls.
3. **Prefer `req` over `cli --elevate` for mutations** whenever possible so the user can inspect the exact HTTP URL, headers, and JSON body before approving.
4. **Respect cancellation and user feedback (exit code `2`):**
   - If `api-gate` returns `{ "ok": false, "error": "cancelled_by_user", "userComment": "..." }`, treat `"userComment"` as direct instructions from the user (e.g., revise the payload/target/command accordingly or answer their question before re-requesting approval).
   - If `"userComment"` is absent, stop immediately and ask the user how to proceed.
5. **Never ask for or print raw tokens or passphrases** in chat, `.env`, or commit history.
6. **Clean up temporary `--body-file` files** after each request.
