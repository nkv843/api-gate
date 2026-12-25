import { spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const SCRIPT_DIR = path.dirname(SCRIPT_PATH);
const PROVIDERS_PATH = path.join(SCRIPT_DIR, '..', 'providers.json');
const WIN_PROMPT_SCRIPT = path.join(SCRIPT_DIR, 'winPrompt.ps1');
const VAULT_PATH = path.join(os.homedir(), '.api-gate.enc');

const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const printJson = (obj) => {
  process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`);
};

const loadProviders = () => {
  return JSON.parse(readFileSync(PROVIDERS_PATH, 'utf8'));
};

const resolveProvider = (providers, service) => {
  const provider = providers[service];
  if (!provider) {
    printJson({
      ok: false,
      error: 'unknown_service',
      service,
      availableServices: Object.keys(providers),
    });
    process.exit(1);
  }
  return provider;
};

const encryptVault = (vaultData, password) => {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = scryptSync(password, salt, 32, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });

  try {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const plaintext = Buffer.from(JSON.stringify(vaultData), 'utf8');
    try {
      const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      const envelope = {
        v: 1,
        alg: 'aes-256-gcm',
        kdf: 'scrypt',
        n: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
        saltB64: salt.toString('base64'),
        ivB64: iv.toString('base64'),
        tagB64: tag.toString('base64'),
        ctB64: ct.toString('base64'),
      };
      writeFileSync(VAULT_PATH, `${JSON.stringify(envelope, null, 2)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
    } finally {
      plaintext.fill(0);
    }
  } finally {
    key.fill(0);
  }
};

const decryptVault = (password) => {
  if (!existsSync(VAULT_PATH)) {
    throw new Error(`Vault not found at ${VAULT_PATH}`);
  }
  const envelope = JSON.parse(readFileSync(VAULT_PATH, 'utf8'));
  if (!envelope || envelope.v !== 1 || envelope.alg !== 'aes-256-gcm') {
    throw new Error('Unsupported vault envelope format.');
  }

  const salt = Buffer.from(envelope.saltB64, 'base64');
  const iv = Buffer.from(envelope.ivB64, 'base64');
  const tag = Buffer.from(envelope.tagB64, 'base64');
  const ct = Buffer.from(envelope.ctB64, 'base64');
  const key = scryptSync(password, salt, 32, {
    N: envelope.n ?? SCRYPT_N,
    r: envelope.r ?? SCRYPT_R,
    p: envelope.p ?? SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
    try {
      return JSON.parse(plaintext.toString('utf8'));
    } finally {
      plaintext.fill(0);
    }
  } catch {
    const err = new Error('Wrong vault password.');
    err.code = 'WRONG_PASSWORD';
    throw err;
  } finally {
    key.fill(0);
  }
};

const runOsPrompt = ({ mode, service, vaultExists, meta, errorMessage }) => {
  if (process.platform === 'win32') {
    let metaPath = '';
    if (meta) {
      metaPath = path.join(os.tmpdir(), `api-gate-meta-${process.pid}-${Date.now()}.json`);
      writeFileSync(metaPath, JSON.stringify(meta), 'utf8');
    }
    try {
      const args = [
        '-NoProfile',
        '-STA',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        WIN_PROMPT_SCRIPT,
        '-Mode',
        mode,
      ];
      if (service) {
        args.push('-Service', service);
      }
      if (vaultExists) {
        args.push('-VaultExists');
      }
      if (metaPath) {
        args.push('-MetaPath', metaPath);
      }
      if (errorMessage) {
        args.push('-ErrorMessage', errorMessage);
      }
      const res = spawnSync('powershell.exe', args, {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return {
        status: res.status ?? 1,
        stdout: res.stdout ?? '',
        stderr: res.stderr ?? '',
      };
    } finally {
      if (metaPath) {
        try {
          unlinkSync(metaPath);
        } catch {
          // Ignore temp cleanup failure
        }
      }
    }
  }

  if (process.platform === 'darwin') {
    const askMac = (prompt, buttonLabel) => {
      const safeMsg = prompt.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
      const script = `text returned of (display dialog "${safeMsg}" default answer "" with hidden answer buttons {"Cancel", "${buttonLabel}"} default button "${buttonLabel}")`;
      const res = spawnSync('osascript', ['-e', script], { encoding: 'utf8' });
      if (res.status !== 0) {
        return null;
      }
      return (res.stdout ?? '').replace(/\r?\n$/, '');
    };

    if (mode === 'set') {
      const errSuffix = errorMessage ? `\n\n${errorMessage}` : '';
      const token = askMac(`Paste full-access API token for "${service}":${errSuffix}`, 'Next');
      if (token === null) {
        return { status: 2, stdout: '', stderr: '' };
      }
      const pwLabel = vaultExists
        ? `Enter existing api-gate vault password (~/.api-gate.enc):`
        : `Choose a new api-gate vault password (~/.api-gate.enc):`;
      const password = askMac(pwLabel, 'Save');
      if (password === null) {
        return { status: 2, stdout: '', stderr: '' };
      }
      if (!vaultExists) {
        const confirm = askMac('Confirm new api-gate vault password:', 'Save');
        if (confirm === null) {
          return { status: 2, stdout: '', stderr: '' };
        }
        if (confirm !== password) {
          return { status: 1, stdout: '', stderr: 'Passwords do not match.' };
        }
      }
      return { status: 0, stdout: JSON.stringify({ token: token.trim(), password }), stderr: '' };
    }

    const summary = meta
      ? `${meta.title}\n\n${meta.target}${meta.body ? `\n\n${meta.body.slice(0, 600)}` : ''}${errorMessage ? `\n\n${errorMessage}` : ''}`
      : `Enter api-gate vault password (${service})${errorMessage ? `\n\n${errorMessage}` : ''}`;
    const pw = askMac(summary, 'Approve');
    if (pw === null) {
      return { status: 2, stdout: '', stderr: '' };
    }
    return { status: 0, stdout: pw, stderr: '' };
  }

  const askZenity = (title, text) => {
    const res = spawnSync('zenity', ['--password', '--title', title, '--text', text], {
      encoding: 'utf8',
    });
    if (res.status !== 0) {
      return null;
    }
    return (res.stdout ?? '').replace(/\r?\n$/, '');
  };

  if (mode === 'set') {
    const token = askZenity(`api-gate (${service})`, `Paste full-access API token for ${service}`);
    if (token === null) {
      return { status: 2, stdout: '', stderr: '' };
    }
    const pw = askZenity(
      `api-gate (${service})`,
      vaultExists ? 'Enter existing vault password' : 'Choose new vault password',
    );
    if (pw === null) {
      return { status: 2, stdout: '', stderr: '' };
    }
    return { status: 0, stdout: JSON.stringify({ token: token.trim(), password: pw }), stderr: '' };
  }

  const promptText = meta
    ? `${meta.title}: ${meta.target}${errorMessage ? ` (${errorMessage})` : ''}`
    : `Vault password for ${service}`;
  const zenityPw = askZenity(`api-gate (${service})`, promptText);
  if (zenityPw !== null) {
    return { status: 0, stdout: zenityPw, stderr: '' };
  }
  return { status: 2, stdout: '', stderr: 'No GUI password prompt available.' };
};

const buildValidatedUrl = (provider, rawPath) => {
  if (typeof rawPath !== 'string' || !rawPath.startsWith('/')) {
    throw new Error('Request path must start with "/".');
  }
  if (rawPath.startsWith('//') || rawPath.includes('\\')) {
    throw new Error('Invalid request path.');
  }
  const base = new URL(provider.baseUrl.replace(/\/+$/, '') + '/');
  const full = new URL(`${provider.baseUrl.replace(/\/+$/, '')}${rawPath}`);
  if (full.origin !== base.origin || !full.pathname.startsWith(base.pathname)) {
    throw new Error(`Refusing to send credentials outside ${provider.baseUrl}.`);
  }
  return full.toString();
};

const sendHttpRequest = async ({ provider, method, url, token, bodyString }) => {
  const headers = {
    Accept: 'application/json',
    ...(provider.extraHeaders ?? {}),
    [provider.authHeader || 'Authorization']: `${provider.authPrefix ?? 'Bearer '}${token}`,
  };
  if (bodyString !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(url, {
    method,
    headers,
    body: bodyString,
  });
  const text = await res.text();
  let data = null;
  if (text.length > 0) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { rawText: text };
    }
  }
  const ok = res.ok && (data === null || data.success !== false);
  return { ok, status: res.status, data };
};

const isAuthRejection = (provider, res) => {
  if (res.status === 401 || res.status === 403) {
    return true;
  }
  const codes = new Set(Array.isArray(provider.authFailureCodes) ? provider.authFailureCodes : []);
  const errors = Array.isArray(res.data?.errors) ? res.data.errors : [];
  for (const err of errors) {
    if (err && codes.has(err.code)) {
      return true;
    }
  }
  return false;
};

const getReadonlyToken = (provider) => {
  const fromJson = typeof provider.readonlyToken === 'string' ? provider.readonlyToken.trim() : '';
  if (fromJson.length > 0) {
    return { token: fromJson, source: 'providers.json' };
  }
  const fromEnv = provider.envVar ? (process.env[provider.envVar] ?? '').trim() : '';
  if (fromEnv.length > 0) {
    return { token: fromEnv, source: `env:${provider.envVar}` };
  }
  return { token: '', source: 'none' };
};

const unlockTokenForService = ({ service, title, target, body }) => {
  if (!existsSync(VAULT_PATH)) {
    printJson({
      ok: false,
      error: 'vault_not_initialized',
      message: `No encrypted vault at ${VAULT_PATH}. Run: node "${SCRIPT_PATH}" set ${service}`,
    });
    process.exit(1);
  }

  let errorMessage = '';
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const res = runOsPrompt({
      mode: 'approve',
      service,
      meta: { service, title, target, body },
      errorMessage,
    });
    if (res.status === 2) {
      return { cancelled: true };
    }
    if (res.status !== 0) {
      throw new Error(`Approval dialog failed: ${res.stderr.trim()}`);
    }
    try {
      const vault = decryptVault(res.stdout);
      const token = vault?.tokens?.[service];
      if (typeof token !== 'string' || token.length === 0) {
        return { missingService: true };
      }
      return { cancelled: false, token };
    } catch (err) {
      if (err && err.code === 'WRONG_PASSWORD') {
        const left = 2 - attempt;
        errorMessage = `Incorrect password (${left} attempt${left === 1 ? '' : 's'} left).`;
        continue;
      }
      throw err;
    }
  }
  return { wrongPasswordExhausted: true };
};

const parseBodyFlags = (args) => {
  let bodyRaw;
  let bodyFile;
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--body' && i + 1 < args.length) {
      bodyRaw = args[i + 1];
      i += 1;
    } else if (arg === '--body-file' && i + 1 < args.length) {
      bodyFile = args[i + 1];
      i += 1;
    } else {
      positional.push(arg);
    }
  }
  let bodyString;
  let bodyPretty = '';
  if (bodyFile !== undefined) {
    bodyString = readFileSync(bodyFile, 'utf8');
  } else if (bodyRaw !== undefined) {
    bodyString = bodyRaw;
  }
  if (bodyString !== undefined) {
    const parsed = JSON.parse(bodyString);
    bodyString = JSON.stringify(parsed);
    bodyPretty = JSON.stringify(parsed, null, 2);
  }
  return { positional, bodyString, bodyPretty, bodyFile };
};

const handleStatus = (providers) => {
  const services = {};
  for (const [name, p] of Object.entries(providers)) {
    const ro = getReadonlyToken(p);
    services[name] = {
      label: p.label,
      baseUrl: p.baseUrl,
      readonlyConfigured: ro.token.length > 0,
      readonlySource: ro.source,
    };
  }
  printJson({
    ok: true,
    providersPath: PROVIDERS_PATH,
    vaultPath: VAULT_PATH,
    vaultExists: existsSync(VAULT_PATH),
    services,
  });
};

const handleSet = async (providers, service) => {
  const provider = resolveProvider(providers, service);
  const hasVault = existsSync(VAULT_PATH);

  let errorMessage = '';
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const res = runOsPrompt({
      mode: 'set',
      service,
      vaultExists: hasVault,
      errorMessage,
    });
    if (res.status === 2) {
      printJson({ ok: false, error: 'cancelled_by_user' });
      process.exit(2);
    }
    if (res.status !== 0) {
      printJson({ ok: false, error: 'prompt_failed', message: res.stderr.trim() });
      process.exit(1);
    }

    const parsed = JSON.parse(res.stdout);
    const token = String(parsed.token ?? '').trim();
    const password = String(parsed.password ?? '');

    let vaultData = { tokens: {} };
    if (hasVault) {
      try {
        vaultData = decryptVault(password);
        if (!vaultData.tokens || typeof vaultData.tokens !== 'object') {
          vaultData.tokens = {};
        }
      } catch (err) {
        if (err && err.code === 'WRONG_PASSWORD') {
          errorMessage = 'Incorrect existing vault password.';
          continue;
        }
        throw err;
      }
    }

    vaultData.tokens[service] = token;
    encryptVault(vaultData, password);

    let verified = null;
    if (provider.verifyPath) {
      try {
        const verifyUrl = buildValidatedUrl(provider, provider.verifyPath);
        const verifyRes = await sendHttpRequest({
          provider,
          method: 'GET',
          url: verifyUrl,
          token,
        });
        verified = verifyRes.ok;
      } catch {
        verified = false;
      }
    }

    printJson({
      ok: true,
      service,
      vaultPath: VAULT_PATH,
      storedServices: Object.keys(vaultData.tokens),
      tokenVerified: verified,
    });
    return;
  }

  printJson({ ok: false, error: 'wrong_password' });
  process.exit(1);
};

const handleRemove = (providers, service) => {
  resolveProvider(providers, service);
  if (!existsSync(VAULT_PATH)) {
    printJson({ ok: false, error: 'vault_not_initialized' });
    process.exit(1);
  }
  let errorMessage = '';
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const res = runOsPrompt({ mode: 'password', service, errorMessage });
    if (res.status === 2) {
      printJson({ ok: false, error: 'cancelled_by_user' });
      process.exit(2);
    }
    try {
      const vault = decryptVault(res.stdout);
      const existed = Boolean(vault?.tokens && service in vault.tokens);
      if (vault?.tokens) {
        delete vault.tokens[service];
      }
      encryptVault(vault, res.stdout);
      printJson({ ok: true, service, removed: existed, storedServices: Object.keys(vault.tokens ?? {}) });
      return;
    } catch (err) {
      if (err && err.code === 'WRONG_PASSWORD') {
        errorMessage = 'Incorrect vault password.';
        continue;
      }
      throw err;
    }
  }
  printJson({ ok: false, error: 'wrong_password' });
  process.exit(1);
};

const handleReq = async (providers, args, elevated) => {
  const { positional, bodyString, bodyPretty, bodyFile } = parseBodyFlags(args);
  const [service, rawMethod, rawPath] = positional;
  const provider = resolveProvider(providers, service);
  const method = (rawMethod ?? '').toUpperCase();
  if (!ALLOWED_METHODS.has(method) || !rawPath) {
    printJson({ ok: false, error: 'invalid_arguments', message: 'Expected <service> <METHOD> <PATH>.' });
    process.exit(1);
  }

  const url = buildValidatedUrl(provider, rawPath);

  const bodyHint = bodyFile
    ? ` --body-file "${bodyFile}"`
    : bodyString !== undefined
      ? ' --body <JSON>'
      : '';

  if (!elevated) {
    const ro = getReadonlyToken(provider);
    if (!ro.token) {
      printJson({
        ok: false,
        status: 401,
        elevationRequired: true,
        service,
        reason: 'readonly_token_not_configured',
        retryHint: `No read-only token configured for "${service}". Retry with user password approval: node "${SCRIPT_PATH}" elevate req ${service} ${method} "${rawPath}"${bodyHint}`,
      });
      process.exit(3);
    }

    const roRes = await sendHttpRequest({ provider, method, url, token: ro.token, bodyString });
    if (isAuthRejection(provider, roRes)) {
      printJson({
        ok: false,
        status: roRes.status,
        elevationRequired: true,
        service,
        reason: `readonly_rejected_http_${roRes.status}`,
        retryHint: `Read-only token for "${service}" was rejected (HTTP ${roRes.status}). Retry with user password approval: node "${SCRIPT_PATH}" elevate req ${service} ${method} "${rawPath}"${bodyHint}`,
        data: roRes.data,
      });
      process.exit(3);
    }

    printJson({
      ok: roRes.ok,
      status: roRes.status,
      authMode: 'readonly',
      service,
      data: roRes.data,
    });
    if (!roRes.ok) {
      process.exit(1);
    }
    return;
  }

  const unlocked = unlockTokenForService({
    service,
    title: `[${provider.label}] Full-access elevation required`,
    target: `${method} ${url}`,
    body: bodyPretty,
  });
  if (unlocked.cancelled) {
    printJson({ ok: false, error: 'cancelled_by_user', service });
    process.exit(2);
  }
  if (unlocked.missingService) {
    printJson({
      ok: false,
      error: 'service_token_not_in_vault',
      service,
      message: `No full-access token stored for "${service}". Run: node "${SCRIPT_PATH}" set ${service}`,
    });
    process.exit(1);
  }
  if (unlocked.wrongPasswordExhausted || !unlocked.token) {
    printJson({ ok: false, error: 'wrong_password', service });
    process.exit(1);
  }

  const res = await sendHttpRequest({ provider, method, url, token: unlocked.token, bodyString });
  printJson({
    ok: res.ok,
    status: res.status,
    authMode: 'elevated',
    service,
    data: res.data,
  });
  if (!res.ok) {
    process.exit(1);
  }
};

const handleElevateCli = (providers, args) => {
  const dashIdx = args.indexOf('--');
  if (dashIdx < 1 || dashIdx >= args.length - 1) {
    printJson({
      ok: false,
      error: 'invalid_arguments',
      message: 'Expected: elevate cli <service> -- <command> [args...]',
    });
    process.exit(1);
  }
  const service = args[0];
  const provider = resolveProvider(providers, service);
  const cmd = args[dashIdx + 1];
  const cmdArgs = args.slice(dashIdx + 2);

  const unlocked = unlockTokenForService({
    service,
    title: `[${provider.label}] CLI elevation (injects ${provider.envVar})`,
    target: `${cmd} ${cmdArgs.join(' ')}`.trim(),
    body: '',
  });
  if (unlocked.cancelled) {
    printJson({ ok: false, error: 'cancelled_by_user', service });
    process.exit(2);
  }
  if (unlocked.missingService) {
    printJson({
      ok: false,
      error: 'service_token_not_in_vault',
      service,
      message: `No full-access token stored for "${service}". Run: node "${SCRIPT_PATH}" set ${service}`,
    });
    process.exit(1);
  }
  if (unlocked.wrongPasswordExhausted || !unlocked.token) {
    printJson({ ok: false, error: 'wrong_password', service });
    process.exit(1);
  }

  const child = spawnSync(cmd, cmdArgs, {
    stdio: 'inherit',
    shell: process.platform === 'win32',
    env: {
      ...process.env,
      [provider.envVar]: unlocked.token,
    },
  });
  process.exit(child.status ?? 1);
};

const main = async () => {
  const argv = process.argv.slice(2);
  const providers = loadProviders();
  const cmd = argv[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printJson({
      usage: [
        'node api-gate.mjs status',
        'node api-gate.mjs set <service>',
        'node api-gate.mjs remove <service>',
        'node api-gate.mjs req <service> <METHOD> <PATH> [--body JSON | --body-file FILE]',
        'node api-gate.mjs elevate req <service> <METHOD> <PATH> [--body JSON | --body-file FILE]',
        'node api-gate.mjs elevate cli <service> -- <command> [args...]',
      ],
      providersPath: PROVIDERS_PATH,
      vaultPath: VAULT_PATH,
      services: Object.keys(providers),
    });
    return;
  }

  if (cmd === 'status') {
    handleStatus(providers);
    return;
  }
  if (cmd === 'set') {
    await handleSet(providers, argv[1]);
    return;
  }
  if (cmd === 'remove') {
    handleRemove(providers, argv[1]);
    return;
  }
  if (cmd === 'req') {
    await handleReq(providers, argv.slice(1), false);
    return;
  }
  if (cmd === 'elevate' && argv[1] === 'req') {
    await handleReq(providers, argv.slice(2), true);
    return;
  }
  if (cmd === 'elevate' && argv[1] === 'cli') {
    handleElevateCli(providers, argv.slice(2));
    return;
  }

  printJson({ ok: false, error: 'unknown_command', command: cmd });
  process.exit(1);
};

main().catch((err) => {
  printJson({
    ok: false,
    error: 'unexpected_error',
    message: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
});
