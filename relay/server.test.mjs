import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { createServer, DEFAULT_HOST } from './server.mjs';
import { hashPassphrase } from './hash-passphrase.mjs';

const passphrase = randomUUID() + ' "雪\\';
const passphrase_scrypt = hashPassphrase(passphrase);
const chat = '/api/venice/v1/chat/completions';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function listen(t, server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject).listen(0, DEFAULT_HOST, resolve);
  });
  t.after(() => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  return 'http://' + DEFAULT_HOST + ':' + server.address().port;
}

// Use raw targets so even traversal attempts reach the relay unnormalized.
function open(origin, path, { method = 'GET', token, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    if (token) headers = { ...headers, Authorization: 'Bearer ' + token };
    const req = http.request(origin, { method, path, headers, agent: false }, resolve);
    req.on('error', reject);
    if (Array.isArray(body)) {
      for (const chunk of body) req.write(chunk);
      req.end();
    } else {
      req.end(body);
    }
  });
}

async function request(origin, path, options) {
  const response = await open(origin, path, options);
  const chunks = [];
  for await (const chunk of response) chunks.push(chunk);
  const bytes = Buffer.concat(chunks);
  const { statusCode: status, headers } = response;
  assert.equal(headers['cache-control'], 'no-store');
  return { status, headers, bytes, json: () => JSON.parse(bytes.toString()) };
}

async function fixture(t, overrides = {}, handler) {
  const parent = process.env.TMPDIR || process.env.TEMP || process.env.TMP || process.cwd();
  const dir = mkdtempSync(join(parent, 'relay-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const win = randomBytes(80_000);
  const linux = randomBytes(93_007);
  writeFileSync(join(dir, 'pocket-agent.exe'), win);
  writeFileSync(join(dir, 'pocket-agent'), linux);
  const host = 'http://' + DEFAULT_HOST;
  const upstream = handler ? await listen(t, http.createServer(handler)) : host;
  const prefix = overrides.route_prefix ?? '/p';
  const provider = {
    url: upstream + '/fixed/chat', api_key: randomUUID(),
    model: 'test-model', context_window: 131072, max_output_tokens: 8192,
  };
  const config = {
    public_base_url: host + prefix, passphrase_scrypt, bin_dir: dir, default_provider: 'venice',
    upstreams: { venice: provider, deepseek: { ...provider, model: 'other', api_key: randomUUID() } },
    ...overrides,
  };
  const origin = await listen(t, createServer(config));
  const call = (path, options) => request(origin, prefix + path, options);
  const login = (phrase = passphrase, forwarded) => call('/auth', {
    method: 'POST', body: JSON.stringify({ passphrase: phrase }),
    headers: forwarded ? { 'X-Forwarded-For': forwarded } : {},
  });
  const getToken = async () => {
    const result = await login();
    assert.equal(result.status, 200);
    return result.json().token;
  };
  return { config, origin, dir, win, linux, call, login, getToken };
}

function assertPublic(text, config) {
  for (const secret of [passphrase, passphrase_scrypt, config.bin_dir, ...Object.values(config.upstreams)
    .flatMap(p => [p.url, p.api_key])]) {
    assert.ok(!text.includes(secret), 'private configuration was returned');
  }
}

test('health is minimal and all protected routes require a valid token', async t => {
  const { call } = await fixture(t);
  const health = await call('/health');
  assert.equal(health.status, 200);
  assert.deepEqual(health.json(), { ok: true });
  for (const [path, method] of [['/bin/win', 'GET'], ['/bin/linux', 'GET'], [chat, 'POST'], ['/logout', 'POST']]) {
    assert.equal((await call(path, { method })).status, 401);
    assert.equal((await call(path, { method, token: 'pa_sess_' + randomBytes(32).toString('hex') })).status, 401);
  }
});

test('five failures block the sixth, with rolling expiry and rightmost proxy address', async t => {
  const { login } = await fixture(t);
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const address = randomBytes(4).join('.');
  const forwarded = () => randomBytes(4).join('.') + ', ' + address;
  for (let i = 0; i < 5; ++i) {
    const result = await login(randomUUID(), forwarded());
    assert.equal(result.status, 401);
    assert.deepEqual(result.json(), { error: 'invalid passphrase' });
    now += 1000;
  }
  const blocked = await login(randomUUID(), forwarded());
  assert.equal(blocked.status, 429);
  assert.equal(blocked.headers['retry-after'], '595');
  assert.equal((await login(passphrase, forwarded())).status, 429);
  assert.equal((await login()).status, 200);
  now += 595_000;
  assert.equal((await login(randomUUID(), forwarded())).status, 401);
  assert.equal((await login(passphrase, forwarded())).status, 429);
  now += 1000;
  assert.equal((await login(passphrase, forwarded())).status, 200);
  for (let i = 0; i < 5; ++i) assert.equal((await login(randomUUID(), forwarded())).status, 401);
});

test('auth returns only public metadata and current hashes, downloads stream exact bytes', async t => {
  const { call, login, config, dir, win, linux } = await fixture(t);
  const result = await login();
  assert.equal(result.status, 200);
  assertPublic(result.bytes.toString(), config);
  const auth = result.json();
  assert.match(auth.token, /^pa_sess_[0-9a-f]{64}$/);
  assert.deepEqual(auth, {
    token: auth.token, expires_in: 14400, sha256_win: sha256(win), sha256_linux: sha256(linux),
    default_provider: 'venice',
    providers: {
      venice: { model: 'test-model', context_window: 131072, max_output_tokens: 8192 },
      deepseek: { model: 'other', context_window: 131072, max_output_tokens: 8192 },
    },
  });
  for (const [platform, bytes] of Object.entries({ win, linux })) {
    const bin = await call('/bin/' + platform, { token: auth.token });
    assert.equal(bin.status, 200);
    assert.equal(bin.headers['content-type'], 'application/octet-stream');
    assert.equal(Number(bin.headers['content-length']), bytes.length);
    assert.deepEqual(bin.bytes, bytes);
    assert.equal(sha256(bin.bytes), auth['sha256_' + platform]);
  }
  const next = randomBytes(win.length + 1);
  writeFileSync(join(dir, 'pocket-agent.exe'), next);
  assert.equal((await login()).json().sha256_win, sha256(next));
});

test('allowlist matches exact raw paths, prefix boundaries, provider IDs and methods', async t => {
  const { call, origin, getToken } = await fixture(t, { route_prefix: '/path/relay' });
  const token = await getToken();
  assert.equal((await call('/health')).status, 200);
  assert.equal((await request(origin, '/p/health')).status, 404);
  for (const path of ['/api/unknown/v1/chat/completions', '/api/constructor/v1/chat/completions',
    '/api/venice/v1/models', chat + '/', chat + '?url=other', '/../auth', '/%2e%2e/auth',
    '/api/other/../venice/v1/chat/completions', '/api/venice%2fv1/chat/completions']) {
    assert.equal((await call(path, { method: 'POST', token })).status, 404, path);
  }
  for (const path of [chat, '/logout', '/auth', 'more/health', '/bin/../health', '//health']) {
    assert.equal((await call(path, { token })).status, 404, path);
  }
  assert.equal((await call('/bin/win', { method: 'POST', token })).status, 404);
});

test('SSE flushes before the next event, replacing authorization and dropping unsafe headers', { timeout: 10_000 }, async t => {
  let observed, stream;
  const first = 'data: {"delta":"雪"}\n\n';
  const second = 'data: [DONE]\n\n';
  const { origin, getToken, config } = await fixture(t, {}, async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    observed = { headers: req.headers, url: req.url, method: req.method, body: Buffer.concat(chunks) };
    res.writeHead(201, {
      'Content-Type': 'text/event-stream', 'Set-Cookie': 'private=true',
      'Cache-Control': 'public', 'X-Internal': req.headers.authorization,
    });
    stream = res;
    res.write(first);
  });
  const token = await getToken();
  const body = Buffer.from(' { "stream": true, "message": "雪" }\n');
  const response = await open(origin, '/p' + chat, {
    method: 'POST', token, body,
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream', Cookie: 'a=b', 'X-Other': token },
  });
  assert.equal(response.statusCode, 201);
  assert.equal(response.headers['content-type'], 'text/event-stream');
  assert.equal(response.headers['cache-control'], 'no-store');
  assert.equal(response.headers['set-cookie'], undefined);
  assert.equal(response.headers['x-internal'], undefined);
  assert.equal(observed.url, '/fixed/chat');
  assert.equal(observed.method, 'POST');
  assert.deepEqual(observed.body, body);
  assert.equal(observed.headers.authorization, 'Bearer ' + config.upstreams.venice.api_key);
  assert.equal(observed.headers.accept, 'text/event-stream');
  assert.equal(observed.headers['content-type'], 'application/json');
  assert.equal(observed.headers.cookie, undefined);
  assert.ok(!JSON.stringify(observed.headers).includes(token));
  const chunks = response[Symbol.asyncIterator]();
  assert.equal((await chunks.next()).value.toString(), first);
  stream.end(second);
  assert.equal((await chunks.next()).value.toString(), second);
  assert.ok((await chunks.next()).done);
});

test('logout immediately revokes both downloads and chat', async t => {
  const { call, getToken } = await fixture(t);
  const token = await getToken();
  const result = await call('/logout', { method: 'POST', token });
  assert.equal(result.status, 200);
  assert.deepEqual(result.json(), { ok: true });
  for (const path of ['/bin/win', '/bin/linux', '/logout', chat]) {
    const method = path.startsWith('/bin/') ? 'GET' : 'POST';
    assert.equal((await call(path, { method, token })).status, 401);
  }
});

test('session cap evicts the oldest and TTL is enforced at the boundary', async t => {
  const { call, getToken, login } = await fixture(t, { max_sessions: 2, session_ttl_seconds: 5 });
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const oldest = await getToken();
  const other = await getToken();
  const { token, expires_in } = (await login()).json();
  assert.equal(expires_in, 5);
  assert.equal((await call('/bin/win', { token: oldest })).status, 401);
  assert.equal((await call('/bin/win', { token: other })).status, 200);
  now += 4999;
  assert.equal((await call('/bin/win', { token })).status, 200);
  now++;
  assert.equal((await call('/bin/win', { token })).status, 401);
  assert.equal((await call(chat, { method: 'POST', token })).status, 401);
});

test('auth and chat byte limits apply to fixed and chunked requests before forwarding', async t => {
  let calls = 0;
  const { call } = await fixture(t, {}, async (req, res) => {
    calls++;
    let size = 0;
    for await (const chunk of req) size += chunk.length;
    res.end(String(size));
  });
  const method = 'POST';
  const authBody = Buffer.from(JSON.stringify({ passphrase }));
  const padded = Buffer.concat([authBody, Buffer.alloc(4096 - authBody.length, 32)]);
  const auth = await call('/auth', { method, body: padded });
  assert.equal(auth.status, 200);
  const { token } = auth.json();
  assert.equal((await call('/auth', { method, body: '{' })).status, 400);
  assert.equal((await call('/auth', { method, body: [padded, ' '] })).status, 413);
  assert.equal((await call('/auth', { method, body: Buffer.alloc(4097) })).status, 413);
  const limit = 16 * 1024 * 1024;
  const exact = Buffer.alloc(limit, 32);
  const chatResult = await call(chat, { method, token, body: exact });
  assert.equal(chatResult.status, 200);
  assert.equal(chatResult.bytes.toString(), String(limit));
  assert.equal((await call(chat, { method, token, body: [exact, 'x'] })).status, 413);
  const headers = { 'Content-Length': String(limit + 1) };
  assert.equal((await call(chat, { method, token, headers })).status, 413);
  assert.equal(calls, 1);
});

test('disconnecting during SSE closes the upstream stream', { timeout: 5000 }, async t => {
  let disconnected;
  const closed = new Promise(resolve => { disconnected = resolve; });
  const { origin, getToken } = await fixture(t, {}, (req, res) => {
    res.once('close', disconnected);
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write('data: initial\n\n');
  });
  const response = await open(origin, '/p' + chat, { method: 'POST', token: await getToken() });
  response.destroy();
  await closed;
});

test('a stalled upstream times out after 180 seconds and the relay closes its socket', { timeout: 5000 }, async t => {
  let disconnected;
  const closed = new Promise(resolve => { disconnected = resolve; });
  const { call, getToken } = await fixture(t, {}, (req, res) => {
    res.once('close', disconnected);
    t.mock.timers.tick(180_000);
  });
  const token = await getToken();
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const response = await call(chat, { method: 'POST', token });
  assert.equal(response.status, 504);
  await closed;
});

test('transport errors do not expose upstream details', async t => {
  const { call, config, getToken } = await fixture(t, {}, req => req.socket.destroy());
  const response = await call(chat, { method: 'POST', token: await getToken() });
  assert.equal(response.status, 502);
  assertPublic(response.bytes.toString(), config);
});

test('all bootstrap routes are plain text, secret-free and include validation and cleanup', async t => {
  const { config, call } = await fixture(t);
  const scripts = {};
  for (const path of ['', '/', '/ps1', '/sh']) {
    const response = await call(path);
    assert.equal(response.status, 200);
    assert.equal(response.headers['content-type'], 'text/plain; charset=utf-8');
    const script = response.bytes.toString();
    assertPublic(script, config);
    for (const part of [config.public_base_url, 'venice', 'deepseek', '/auth', '/logout',
      'keys.json', 'config.json', '.pocket-portable', '--portable --ephemeral --workspace', 'trusted_origin']) {
      assert.ok(script.includes(part), part);
    }
    scripts[path] = script;
  }
  assert.equal(scripts[''], scripts['/']);
  assert.equal(scripts[''], scripts['/ps1']);
  const ps = scripts[''];
  for (const part of ['-AsSecureString', 'SecureStringToBSTR', 'ZeroFreeBSTR', '$env:PA_RELAY_PASS = $null',
    'Invoke-WebRequest -UseBasicParsing', 'Get-FileHash -Algorithm SHA256', '$auth.sha256_win',
    'finally', 'Remove-Item -LiteralPath $tmp', '-TimeoutSec 3']) assert.ok(ps.includes(part), part);
  assert.doesNotMatch(ps, /\?\?|&&|-SkipHttpErrorCheck/);
  assert.ok(ps.indexOf('Get-FileHash') < ps.indexOf('& $exe'));
  const sh = scripts['/sh'];
  for (const part of ['read -r -s', '/dev/tty', 'mktemp -d', 'sha256sum', 'sha256_linux',
    'trap cleanup EXIT', ' INT', ' TERM', 'rm -rf -- "$tmp"']) assert.ok(sh.includes(part), part);
  assert.ok(sh.indexOf('sha256sum') < sh.indexOf('chmod 700'));
});
