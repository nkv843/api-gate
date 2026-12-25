# `api-gate`

Single-folder Windows credential-gating CLI for AI coding agents.

`api-gate` lets agents run read-only API calls freely with zero prompts while forcing a fresh human inspection and passphrase/PIN unlock before any write or privileged request leaves your machine — with no background daemon, no open ports, no local Root CA, and no session cache.

## How It Works

1. **Read-only first:** `api-gate req` and `api-gate cli` first try the provider's `readonlyToken` from `providers.json` (or its configured `envVar`). Permitted reads succeed immediately with zero UI prompts.
2. **Automatic in-place elevation:** If the read-only token is missing or rejected (`401`, `403`, or a provider-specific code in `authFailureCodes` such as Cloudflare `10000`), the **same command** pauses and opens a native GPU-rendered inspection dialog showing:
   - Service label, HTTP method, and target host
   - Self-reported agent summary and risk note (`--summary` / `--risk`)
   - Full redacted target URL and elevation reason
   - Redacted request headers and pretty-printed, syntax-highlighted JSON body with copy buttons
   - Masked vault passphrase/PIN input (Enter to approve, Esc to cancel)
   - Optional **Dismiss with a note** box that exits with code `2` and returns `userComment` to the agent
3. **Single-request execution:** Decrypts the full-access token into a zeroizing buffer, sends that exact request once (with HTTP 3xx redirects disabled so credentials can never follow a redirect), wipes memory, appends a redacted entry to `logs/audit.jsonl`, and exits.

<p align="center">
  <img src="docs/screenshots/inspection-dialog.png" alt="api-gate native inspection and elevation dialog" width="520" />
</p>

## Repository Layout

```text
api-gate/
├── crate/           # Rust CLI & eframe/egui inspection dialog (v2)
├── providers.json   # Starter provider registry template (empty readonlyToken fields)
├── SKILL.md         # Agent skill instructions for wiring api-gate into coding agents
└── scripts/         # Legacy v1 Node.js + PowerShell prototype
```

## Prerequisites

- **Windows 10 / 11** (uses Windows DPAPI `CryptProtectData` / `CryptUnprotectData` and registry theme detection)
- **Rust toolchain** (`rustup` / `cargo` 1.75+) with the **Visual Studio C++ Build Tools** (MSVC linker)

## Build

```powershell
cd crate
cargo test
cargo build --release
```

The compiled binary is written to `crate\target\release\api-gate.exe`.

## Installation (Single-Folder Runtime)

Create one private, **non-git** directory for all runtime files (for example `D:\dev\tools\api-gate\`):

```powershell
$gateDir = "D:\dev\tools\api-gate"
New-Item -ItemType Directory -Force -Path $gateDir | Out-Null

Copy-Item .\crate\target\release\api-gate.exe $gateDir\api-gate.exe
Copy-Item .\providers.json $gateDir\providers.json
```

By default, `api-gate.exe` resolves `providers.json`, `vault.enc`, and `logs\audit.jsonl` relative to the directory containing the executable. You can override the runtime directory with the `API_GATE_HOME` environment variable.

## Configuration

### 1. Configure `providers.json`

Edit `providers.json` inside your runtime folder (`D:\dev\tools\api-gate\providers.json`). Each top-level key is the `<service>` name used on the CLI:

```json
{
  "cloudflare": {
    "label": "Cloudflare",
    "baseUrl": "https://api.cloudflare.com/client/v4",
    "envVar": "CLOUDFLARE_API_TOKEN",
    "authHeader": "Authorization",
    "authPrefix": "Bearer ",
    "readonlyToken": "",
    "authFailureCodes": [10000, 9109, 9106, 6003],
    "verifyPath": "/user/tokens/verify"
  }
}
```

| Field | Required | Description |
| --- | --- | --- |
| `label` | Yes | Human-readable service name shown in the approval dialog |
| `baseUrl` | Yes | HTTPS base URL; all requests are strictly locked to this origin and base path |
| `envVar` | No | Environment variable injected by `api-gate cli` and checked as a fallback read-only token |
| `authHeader` | No | Header name for credentials (defaults to `"Authorization"`; cannot be overridden via `-H`) |
| `authPrefix` | No | Prefix prepended to the token (defaults to `"Bearer "`) |
| `readonlyToken` | No | Scoped read-only token used automatically without prompts (leave `""` to always elevate) |
| `extraHeaders` | No | Map of static headers attached to every request (e.g. GitHub `Accept` / `X-GitHub-Api-Version`) |
| `authFailureCodes` | No | Provider-specific numeric error codes in JSON responses that trigger automatic elevation |
| `verifyPath` | No | Optional read-only endpoint for verifying tokens |
| `elevateOnEmptyReadonly` | No | Boolean; if `true`, prompts immediately when no read-only token is configured |

### 2. Initialize the Encrypted Vault & Store Full-Access Tokens

All secret entry happens through native GUI dialogs so passphrases and tokens never appear in shell history or agent logs:

```powershell
# Create an empty vault.enc (Argon2id + AES-256-GCM wrapped in Windows DPAPI)
D:\dev\tools\api-gate\api-gate.exe init

# Store or update a full-access token for a provider from providers.json
D:\dev\tools\api-gate\api-gate.exe set cloudflare
D:\dev\tools\api-gate\api-gate.exe set github

# Verify configured providers, read-only sources, and vault path (non-interactive)
D:\dev\tools\api-gate\api-gate.exe status

# Rotate the vault passphrase or remove a stored token
D:\dev\tools\api-gate\api-gate.exe passwd
D:\dev\tools\api-gate\api-gate.exe remove cloudflare
```

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/store-token-dialog.png" alt="Store full-access API token dialog" width="380" /><br />
      <sub><code>api-gate set &lt;service&gt;</code></sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/change-passphrase-dialog.png" alt="Rotate vault passphrase dialog" width="350" /><br />
      <sub><code>api-gate passwd</code></sub>
    </td>
  </tr>
</table>

### 3. Wire `SKILL.md` Into Your Coding Agent

Copy or symlink `SKILL.md` into your agent's skills directory and update the executable path inside `SKILL.md` if your runtime folder differs from `D:\dev\tools\api-gate\`.

## Usage

### REST Requests (`req`)

```powershell
# Read-only call (zero prompts when readonlyToken is permitted)
D:\dev\tools\api-gate\api-gate.exe req cloudflare GET "/zones?name=example.com"

# Mutating call (auto-elevates with native inspection dialog)
D:\dev\tools\api-gate\api-gate.exe req cloudflare POST "/zones/<ZONE_ID>/dns_records" `
  --body-file payload.json `
  --summary "Add CNAME record for dev.example.com" `
  --risk "Exposes subdomain in public DNS"
```

Useful flags:
- `--body <STRING>` / `--body-file <PATH>` — inline or file request body (max 10 MB; UTF-8 BOM stripped automatically)
- `-H "Name: Value"` — extra request header (repeatable; cannot override `authHeader`)
- `--summary "..."` — short explanation displayed at the top of the approval dialog
- `--risk "..."` — risks or side effects highlighted in the approval dialog
- `--elevate` — skip the read-only attempt and prompt immediately (useful for APIs like GitHub that return `404` on private resources)
- `--readonly-only` — fail with exit code `3` instead of prompting if read-only access is missing or rejected

### Vendor CLIs (`cli`)

```powershell
# Injects readonlyToken via provider.envVar
D:\dev\tools\api-gate\api-gate.exe cli cloudflare -- cf dns list

# Prompts for full-access token and injects it into the child process only
D:\dev\tools\api-gate\api-gate.exe cli cloudflare --elevate `
  --summary "Create DNS record via cf CLI" `
  --risk "Modifies production DNS" `
  -- cf dns create ...
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Request / command succeeded |
| `1` | Configuration, validation, vault, or upstream error |
| `2` | Cancelled or dismissed by user (JSON output includes optional `userComment`) |
| `3` | Read-only token missing or rejected when `--readonly-only` is set |

## Security Model

- **Two-layer vault (`vault.enc`):** Inner layer encrypts the token map with **AES-256-GCM** using a 256-bit key derived via **Argon2id** (64 MiB, `t=3`, `p=1`, fresh random salt and 96-bit nonce on every write, version and KDF parameters bound as AAD). Outer layer wraps the envelope with **Windows DPAPI** (`CryptProtectData`, `CurrentUser` scope).
- **Origin & path locking:** Every request URL must be `https://`, match the provider's exact origin, and stay within `baseUrl`'s path prefix. HTTP redirects are disabled.
- **No persistence or daemon:** No background process, no localhost port, no token cache, and secret buffers are wiped via `zeroize` immediately after the single upstream call.
- **Redacted audit log:** Every invocation is recorded in `logs\audit.jsonl` with credentials and sensitive fields redacted.
