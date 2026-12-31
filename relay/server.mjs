import http from 'node:http';
import https from 'node:https';
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { createReadStream, promises as fs } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const LOOPBACK_NET = 127;
export const DEFAULT_HOST = [LOOPBACK_NET, 0, 0, 1].join('.');
const WINDOW_MS = 10 * 60_000;
const MAX_FAILURES = 5;
const MAX_TRACKED_IPS = 10_000;
const CHAT_LIMIT = 16 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 180_000;
const PROFILE_ID = /^[a-zA-Z0-9_-]{1,64}$/;

function normalizeIP(value) {
  if (!value || !/^[0-9a-f.:]+$/i.test(value)) return;
  const v6 = value.includes(':');
  if (!v6 && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return;
  try {
    const host = new URL('http://' + (v6 ? '[' + value + ']' : value)).hostname;
    if (!v6) return host;
    const ip = host.slice(1, -1);
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ip);
    if (!mapped) return ip;
    return mapped.slice(1).flatMap(hex => {
      const word = parseInt(hex, 16);
      return [word >> 8, word & 255];
    }).join('.');
  } catch {
    return undefined;
  }
}

function isLoopback(ip) {
  return ip?.startsWith(LOOPBACK_NET + '.') || /^::1$/.test(ip);
}

function clientIP(req) {
  const peer = normalizeIP(req.socket.remoteAddress) ?? req.socket.remoteAddress;
  if (!isLoopback(peer)) return peer;
  // A loopback reverse proxy must append the actual peer, or replace XFF.
  const last = req.headers['x-forwarded-for']?.split(',').at(-1).trim();
  return normalizeIP(last) ?? peer;
}

function endpoint(value) {
  const url = new URL(value);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const local = isLoopback(normalizeIP(host));
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) ||
      url.username || url.password || url.hash || !/^[\w.:-]+$/.test(host)) {
    throw new Error('Expected an HTTPS endpoint or a local test server');
  }
  return url;
}

function positive(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function configuration(config) {
  const prefix = (config.route_prefix ?? '/p').replace(/\/$/, '');
  const url = endpoint(config.public_base_url);
  const publicPath = url.pathname.replace(/\/$/, '');
  const safePath = /^(?:\/(?!\.{1,2}(?:\/|$))[\w.~\-]+)*$/;
  if (!safePath.test(prefix) || !safePath.test(publicPath) || url.search) {
    throw new Error('Invalid route prefix or public base URL');
  }
  const base = url.origin + publicPath;
  const ttl = config.session_ttl_seconds ?? 14400;
  const maxSessions = config.max_sessions ?? 16;
  const binDir = config.bin_dir ?? '/var/lib/pocket-relay/bin';
  if (!positive(ttl) || !positive(Date.now() + ttl * 1000) || !positive(maxSessions) ||
      typeof binDir !== 'string' || !binDir) throw new Error('Invalid relay limits or binary directory');

  const match = /^scrypt\$16384\$8\$1\$((?:[a-f0-9]{2})+)\$((?:[a-f0-9]{2}){32,64})$/i
    .exec(config.passphrase_scrypt);
  if (!match) throw new Error('Invalid passphrase_scrypt');
  const salt = Buffer.from(match[1], 'hex');
  const digest = Buffer.from(match[2], 'hex');

  const upstreams = new Map();
  const providers = Object.create(null);
  const ids = new Set();
  for (const [id, spec] of Object.entries(config.upstreams)) {
    const { api_key, model, context_window, max_output_tokens } = spec;
    if (!PROFILE_ID.test(id) || ids.has(id.toLowerCase()) ||
        typeof api_key !== 'string' || !/^[!-~]+$/.test(api_key) || typeof model !== 'string' || !model ||
        !positive(context_window) || !positive(max_output_tokens) || max_output_tokens >= context_window) {
      throw new Error('Invalid upstream configuration');
    }
    ids.add(id.toLowerCase()); // Windows PowerShell treats JSON property names case-insensitively.
    upstreams.set(id, { url: endpoint(spec.url), key: api_key });
    providers[id] = { model, context_window, max_output_tokens };
  }
  const defaultProvider = config.default_provider;
  if (!upstreams.has(defaultProvider)) throw new Error('Missing default upstream');
  return { prefix, base, ttl, maxSessions, binDir, salt, digest, upstreams, providers, defaultProvider };
}

function json(res, status, data) {
  if (res.destroyed || res.writableEnded) return;
  if (res.headersSent) return res.destroy();
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

async function readBody(req, res, limit) {
  function tooLarge() {
    res.setHeader('Connection', 'close');
    json(res, 413, { error: 'payload too large' });
    req.resume();
    return null;
  }
  if (Number(req.headers['content-length']) > limit) return tooLarge();
  const chunks = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) return tooLarge();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

function makeAuthenticator({ salt, digest }) {
  const failures = new Map();
  return (ip, passphrase, res) => {
    const now = Date.now();
    // Reinsert on failure so the oldest last failure is always first.
    for (const [key, times] of failures) {
      if (times.at(-1) > now - WINDOW_MS) break;
      failures.delete(key);
    }
    const attempts = (failures.get(ip) ?? []).filter(time => time > now - WINDOW_MS);
    if (attempts.length >= MAX_FAILURES || (!attempts.length && failures.size >= MAX_TRACKED_IPS)) {
      const retry = attempts.length ? Math.ceil((attempts[0] + WINDOW_MS - now) / 1000) : 1;
      res.setHeader('Retry-After', retry);
      json(res, 429, { error: 'too many requests' });
      return false;
    }
    failures.delete(ip);
    if (typeof passphrase === 'string' && passphrase.length &&
        timingSafeEqual(scryptSync(passphrase, salt, digest.length, { N: 16384, r: 8, p: 1 }), digest)) {
      return true;
    }
    failures.set(ip, [...attempts, now]);
    json(res, 401, { error: 'invalid passphrase' });
    return false;
  };
}

function binaries(dir) {
  const files = { win: join(dir, 'pocket-agent.exe'), linux: join(dir, 'pocket-agent') };
  const cache = new Map();
  async function checksum(platform) {
    const path = files[platform];
    const stat = await fs.stat(path, { bigint: true });
    if (!stat.isFile()) throw new Error('Missing binary');
    const version = [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(':');
    const cached = cache.get(platform);
    if (cached?.version === version) return cached.hash;
    const hash = createHash('sha256');
    for await (const chunk of createReadStream(path)) hash.update(chunk);
    const result = hash.digest('hex');
    cache.set(platform, { version, hash: result });
    return result;
  }
  async function download(platform, res) {
    const file = await fs.open(files[platform], 'r');
    try {
      const stat = await file.stat();
      if (!stat.isFile()) throw new Error('Missing binary');
      if (res.destroyed) return await file.close();
      const stream = file.createReadStream();
      stream.on('error', () => res.destroy());
      res.once('close', () => stream.destroy());
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': stat.size });
      stream.pipe(res);
    } catch (error) {
      await file.close();
      throw error;
    }
  }
  return { checksum, download };
}

function proxy(req, res, upstream, body) {
  const { key, url } = upstream;
  const transport = url.protocol === 'https:' ? https : http;
  const headers = { Authorization: 'Bearer ' + key, 'Content-Length': body.length };
  for (const name of ['content-type', 'accept']) {
    if (req.headers[name]) headers[name] = req.headers[name];
  }
  const outgoing = transport.request(url, { method: 'POST', headers, agent: false });
  const timeout = setTimeout(() => {
    json(res, 504, { error: 'upstream timeout' });
    outgoing.destroy();
  }, UPSTREAM_TIMEOUT_MS);
  // IncomingMessage.close also fires on a fully read POST. Watch the response
  // so a client leaving mid-stream actually terminates the upstream request.
  res.once('close', () => {
    clearTimeout(timeout);
    if (!res.writableFinished) outgoing.destroy();
  });
  outgoing.on('error', () => json(res, 502, { error: 'upstream unavailable' }));
  outgoing.on('response', incoming => {
    incoming.on('error', () => res.destroy());
    if (res.destroyed || res.writableEnded) return incoming.destroy();
    if (incoming.statusCode < 200 || incoming.statusCode > 599) {
      incoming.destroy();
      return json(res, 502, { error: 'unexpected upstream response' });
    }
    res.writeHead(incoming.statusCode, {
      'Content-Type': incoming.headers['content-type'] || 'application/octet-stream',
    });
    res.flushHeaders();
    incoming.pipe(res);
  });
  outgoing.end(body);
}

export function createServer(config) {
  const settings = configuration(config);
  const { prefix, ttl, maxSessions, upstreams, providers, defaultProvider } = settings;
  const sessions = new Map();
  const authenticate = makeAuthenticator(settings);
  const { checksum, download } = binaries(settings.binDir);
  const ps = powershell(settings);
  const sh = bash(settings);

  function valid(token) {
    if (sessions.get(token) > Date.now()) return true;
    sessions.delete(token);
    return false;
  }

  async function login(req, res) {
    const body = await readBody(req, res, 4096);
    if (!body) return;
    let data;
    try {
      data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
    } catch {
      return json(res, 400, { error: 'invalid JSON' });
    }
    if (!authenticate(clientIP(req), data?.passphrase, res)) return;
    const [sha256_win, sha256_linux] = await Promise.all([checksum('win'), checksum('linux')]);
    if (res.destroyed) return;
    const now = Date.now();
    for (const [id, expires] of sessions) {
      if (expires > now && sessions.size < maxSessions) break;
      sessions.delete(id);
    }
    const token = 'pa_sess_' + randomBytes(32).toString('hex');
    sessions.set(token, now + ttl * 1000);
    json(res, 200, {
      token, expires_in: ttl, sha256_win, sha256_linux, default_provider: defaultProvider, providers,
    });
  }

  async function route(req, res) {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const notFound = () => json(res, 404, { error: 'not found' });
    const unauthorized = () => json(res, 401, { error: 'unauthorized' });
    // Match the raw target. URL normalization must never turn traversal into a valid route.
    if (req.url !== prefix && !req.url.startsWith(prefix + '/')) return notFound();
    const path = req.url.slice(prefix.length);
    const get = req.method === 'GET';
    const post = req.method === 'POST';
    if (get && path === '/health') return json(res, 200, { ok: true });
    if (get && ['', '/', '/ps1', '/sh'].includes(path)) {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(path === '/sh' ? sh : ps);
    }
    if (post && path === '/auth') return login(req, res);
    const binary = get && /^\/bin\/(win|linux)$/.exec(path);
    const chat = post && /^\/api\/([a-zA-Z0-9_-]{1,64})\/v1\/chat\/completions$/.exec(path);
    const logout = post && path === '/logout';
    if (!binary && !logout && !(chat && upstreams.has(chat[1]))) return notFound();
    const token = /^Bearer (pa_sess_[a-f0-9]{64})$/i.exec(req.headers.authorization)?.[1];
    if (!valid(token)) return unauthorized();
    if (logout) {
      sessions.delete(token);
      return json(res, 200, { ok: true });
    }
    if (binary) return download(binary[1], res);
    const body = await readBody(req, res, CHAT_LIMIT);
    if (!body || res.destroyed) return;
    if (!valid(token)) return unauthorized();
    proxy(req, res, upstreams.get(chat[1]), body);
  }

  return http.createServer({ requestTimeout: 60_000, headersTimeout: 15_000 }, (req, res) => {
    route(req, res).catch(() => json(res, 503, { error: 'service unavailable' }));
  });
}

function powershell({ base, providers, defaultProvider }) {
  return String.raw`# PocketAgent | Providers: ${Object.keys(providers).join(', ')} | Default: ${defaultProvider}
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    $base = '${base}'
    $body = $null
    try {
        if ($null -ne $env:PA_RELAY_PASS) {
            $pass = $env:PA_RELAY_PASS
            $env:PA_RELAY_PASS = $null
        } else {
            $secure = Read-Host "PocketAgent Passphrase" -AsSecureString
            $ptr = [IntPtr]::Zero
            try {
                $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
                $pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
            } finally {
                if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
                $secure.Dispose()
            }
        }
        $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{ passphrase = $pass } -Compress))
        $auth = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/auth" -ContentType 'application/json; charset=utf-8' -Body $body -TimeoutSec 30 -MaximumRedirection 0
    } catch {
        $status = [int]$_.Exception.Response.StatusCode
        if ($status -eq 401) { Write-Host '[PocketAgent] Invalid passphrase.' }
        elseif ($status -eq 429) { Write-Host '[PocketAgent] Too many attempts. Try again later.' }
        else { Write-Host '[PocketAgent] Authentication failed.' }
        return
    } finally {
        $pass = $null
        if ($null -ne $body) { [Array]::Clear($body, 0, $body.Length) }
    }

    $headers = @{ Authorization = "Bearer $($auth.token)" }
    $tmp = $null
    $keyFile = $null
    try {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ("pa-" + [Guid]::NewGuid().ToString("N").Substring(0,12))
        $tmp = (New-Item -ItemType Directory -Path $dir).FullName
        $exe = Join-Path $tmp 'pocket-agent.exe'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/bin/win" -Headers $headers -OutFile $exe -TimeoutSec 180 -MaximumRedirection 0
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower() -ne $auth.sha256_win) {
            throw '[PocketAgent] SHA-256 mismatch. Download rejected.'
        }
        [IO.File]::WriteAllBytes((Join-Path $tmp '.pocket-portable'), [byte[]]@())
        $pocket = Join-Path $tmp '.pocket'
        [void][IO.Directory]::CreateDirectory($pocket)
        $profiles = @{}
        $keys = @{}
        foreach ($prop in $auth.providers.PSObject.Properties) {
            $id = $prop.Name
            $info = $prop.Value
            $profiles[$id] = @{
                kind = 'openai_chat'
                model = $info.model
                base_url = "$base/api/$id"
                trusted_origin = $true
                context_window = $info.context_window
                max_output_tokens = $info.max_output_tokens
            }
            $keys[$id] = $auth.token
        }
        $config = @{ active_provider = $auth.default_provider; storage = 'ephemeral'; providers = $profiles }
        $utf8 = [Text.UTF8Encoding]::new($false)
        $keyFile = Join-Path $pocket 'keys.json'
        [IO.File]::WriteAllText((Join-Path $pocket 'config.json'), (ConvertTo-Json -InputObject $config -Depth 6 -Compress), $utf8)
        [IO.File]::WriteAllText($keyFile, (ConvertTo-Json -InputObject $keys -Compress), $utf8)
        $agentArgs = @()
        if ($env:PA_ARGS) {
            # Preserve quoted arguments without evaluating environment text as code.
            $argErrors = $null
            $parts = [System.Management.Automation.PSParser]::Tokenize('pocket-agent ' + $env:PA_ARGS, [ref]$argErrors)
            if ($argErrors.Count) { throw '[PocketAgent] Invalid PA_ARGS.' }
            $agentArgs = @($parts | Select-Object -Skip 1 -ExpandProperty Content)
        }
        & $exe --portable --ephemeral --workspace (Get-Location).Path @agentArgs
    } finally {
        $revoked = $false
        try {
            $reply = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/logout" -Headers $headers -TimeoutSec 3 -MaximumRedirection 0
            $revoked = $reply.ok
        } catch {}
        if ($keyFile -and [IO.File]::Exists($keyFile)) {
            try { [IO.File]::WriteAllBytes($keyFile, [byte[]]@()) } catch {}
        }
        if ($tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
        if ($revoked -and (!$tmp -or ![IO.Directory]::Exists($tmp))) {
            Write-Host '[PocketAgent] Session revoked and local temp files cleaned.'
        } else {
            Write-Warning '[PocketAgent] Could not confirm logout or local cleanup.'
        }
    }
}
`;
}

function bash({ base, providers, defaultProvider }) {
  return String.raw`#!/usr/bin/env bash
# PocketAgent | Providers: ${Object.keys(providers).join(', ')} | Default: ${defaultProvider}
# Requires bash, curl, python3 and sha256sum.
{
set -euo pipefail
umask 077
base='${base}'
tmp=''
token=''
authorized() {
    printf 'Authorization: Bearer %s\n' "$token" | curl -q -fsS -H @- "$@"
}
cleanup() {
    trap - EXIT INT TERM
    if [[ -n "$token" ]]; then
        authorized --max-time 3 -X POST "$base/logout" >/dev/null || true
    fi
    if [[ -n "$tmp" ]]; then
        if [[ -f "$tmp/.pocket/keys.json" ]]; then : > "$tmp/.pocket/keys.json" || true; fi
        rm -rf -- "$tmp"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -v PA_RELAY_PASS ]]; then
    passphrase=$PA_RELAY_PASS
    unset PA_RELAY_PASS
else
    exec </dev/tty
    IFS= read -r -s -p 'PocketAgent Passphrase: ' passphrase </dev/tty
    printf '\n' >&2
fi
auth=$(printf '%s' "$passphrase" |
    python3 -I -c 'import json, sys
data = {"passphrase": sys.stdin.buffer.read().decode("utf-8")}
sys.stdout.buffer.write(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))' |
    curl -q -fsS --max-time 30 -H 'Content-Type: application/json' --data-binary @- "$base/auth")
unset passphrase
IFS=$' \t\r' read -r token expected < <(printf '%s' "$auth" | python3 -I -c '
import json, sys
a = json.load(sys.stdin.buffer)
print(a["token"], a["sha256_linux"])')
[[ "$token" =~ ^pa_sess_[a-f0-9]{64}$ && "$expected" =~ ^[a-f0-9]{64}$ ]]

tmp=$(mktemp -d)
exe="$tmp/pocket-agent"
authorized --max-time 180 -o "$exe" "$base/bin/linux"
read -r actual _ < <(sha256sum < "$exe")
if [[ "$actual" != "$expected" ]]; then
    echo '[PocketAgent] SHA-256 mismatch. Download rejected.' >&2
    exit 1
fi
chmod 700 "$exe"
: > "$tmp/.pocket-portable"
mkdir "$tmp/.pocket"
printf '%s' "$auth" | python3 -I -c '
import json, pathlib, sys
folder, base = pathlib.Path(sys.argv[1]), sys.argv[2]
auth = json.load(sys.stdin.buffer)
providers = {
    key: dict(kind="openai_chat", model=info["model"], base_url=base + "/api/" + key,
              trusted_origin=True, context_window=info["context_window"],
              max_output_tokens=info["max_output_tokens"])
    for key, info in auth["providers"].items()
}
config = dict(active_provider=auth["default_provider"], storage="ephemeral", providers=providers)
keys = {key: auth["token"] for key in providers}
(folder / "config.json").write_text(json.dumps(config), encoding="utf-8")
(folder / "keys.json").write_text(json.dumps(keys), encoding="utf-8")
' "$tmp/.pocket" "$base"
unset auth
args=()
if [[ -v PA_ARGS ]]; then
    mapfile -d '' -t args < <(python3 -I -c '
import os, shlex
for arg in shlex.split(os.environ["PA_ARGS"]):
    print(arg, end="\0")')
    wait "$!"
fi
"$exe" --portable --ephemeral --workspace "$PWD" "${'${args[@]}'}"
}
`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const path = process.env.RELAY_CONFIG || '/etc/pocket-relay/config.json';
    const config = JSON.parse((await fs.readFile(path, 'utf8')).replace(/^\uFEFF/, ''));
    const port = Number(process.env.RELAY_PORT || 18789);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid port');
    const server = createServer(config);
    server.on('error', () => {
      console.error('PocketAgent relay could not listen on the configured address.');
      process.exitCode = 1;
    });
    server.listen(port, process.env.RELAY_HOST || DEFAULT_HOST, () => {
      console.log('PocketAgent relay listening on port', server.address().port);
    });
  } catch {
    // JSON and URL parse exceptions may include fragments of server secrets.
    console.error('PocketAgent relay could not load its configuration.');
    process.exitCode = 1;
  }
}
