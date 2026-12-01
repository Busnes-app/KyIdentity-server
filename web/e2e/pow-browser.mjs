// End-to-end check of the invisible proof-of-work in a real headless Chrome: a fresh server
// (the built binary, which embeds web/dist), the real sign-in page, the real Web Worker.
//
//   node web/e2e/pow-browser.mjs <kyidentity binary>      (from the repository root)
//
// Chrome comes from $CHROME, else google-chrome, chromium or chromium-browser on PATH. Passes
// when the page's sign-in carries a KyIdentity-PoW header the server accepts (200), the
// solver ran in a worker, and the same request without a proof is refused 428 pow_required.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';

const binary = process.argv[2];
if (!binary) throw new Error('usage: node web/e2e/pow-browser.mjs <kyidentity binary>');
const password = 'pow-e2e-' + Math.random().toString(36).slice(2) + '-Aa1';
const dir = mkdtempSync(join(tmpdir(), 'kypow-'));
const children = [];
const cleanup = () => { for (const c of children) c.kill('SIGKILL'); rmSync(dir, { recursive: true, force: true }); };
process.on('exit', cleanup);
const deadline = setTimeout(() => { console.error('FAIL: timed out'); process.exit(1); }, 90_000);

const freePort = () => new Promise((resolve) => {
  const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const name of ['google-chrome', 'chromium', 'chromium-browser']) {
    try { return execFileSync('which', [name]).toString().trim(); } catch { /* next */ }
  }
  throw new Error('no Chrome found; set CHROME');
}

// The server: SQLite in the temp directory, loopback HTTP, a known bootstrap password.
const port = await freePort();
const origin = `http://127.0.0.1:${port}`;
const server = spawn(binary, [], {
  env: { PATH: process.env.PATH, HOME: dir, KYIDENTITY_DATA_DIR: join(dir, 'data'), KYIDENTITY_PORT: String(port),
    KYIDENTITY_LISTEN_HOST: '127.0.0.1', KYIDENTITY_ISSUER_URL: origin, BOOTSTRAP_ADMIN_PASS: password,
    PUSH_RELAY_URL: '', APNS_RELAY_URL: '' },
  stdio: ['ignore', 'inherit', 'inherit'],
});
children.push(server);
for (let i = 0; ; i++) {
  try { if ((await fetch(origin + '/readyz')).ok) break; } catch { /* starting */ }
  if (i > 200) throw new Error('server never became ready');
  await sleep(100);
}

// Chrome, driven over the DevTools protocol with Node's built-in WebSocket.
const chrome = spawn(findChrome(), ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${join(dir, 'chrome')}`,
  '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--no-sandbox', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
children.push(chrome);
const wsURL = await new Promise((resolve, reject) => {
  let buf = '';
  chrome.stderr.on('data', (d) => { buf += d; const m = buf.match(/DevTools listening on (ws:\/\/\S+)/); if (m) resolve(m[1]); });
  chrome.on('exit', (code) => reject(new Error('chrome exited ' + code + ': ' + buf)));
});
const ws = new WebSocket(wsURL);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let nextId = 1;
const pending = new Map();
const listeners = [];
ws.addEventListener('message', (e) => {
  const msg = JSON.parse(e.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
  } else if (msg.method) for (const l of listeners) l(msg);
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = nextId++;
  pending.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params, sessionId }));
});

const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
const page = (method, params) => send(method, params, sessionId);
const evaluate = async (expression) => {
  const r = await page('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
};

// Record what the page sends: the challenge fetch, the worker script, and the sign-in.
const requests = new Map();
let workerLoaded = false;
listeners.push((msg) => {
  if (msg.sessionId !== sessionId) return;
  if (msg.method === 'Network.requestWillBeSent') {
    const { requestId, request } = msg.params;
    if (/\/assets\/pow\.worker-[^/]+\.js$/.test(request.url)) workerLoaded = true;
    requests.set(requestId, { url: request.url, method: request.method, headers: request.headers });
  } else if (msg.method === 'Network.requestWillBeSentExtraInfo') {
    const r = requests.get(msg.params.requestId);
    if (r) r.headers = { ...r.headers, ...msg.params.headers };
  } else if (msg.method === 'Network.responseReceived') {
    const r = requests.get(msg.params.requestId);
    if (r) r.status = msg.params.response.status;
  }
});
await page('Network.enable');
await page('Runtime.enable');
await page('Page.enable');
await page('Page.navigate', { url: origin + '/' });

const waitFor = async (expression, what) => {
  for (let i = 0; i < 300; i++) {
    if (await evaluate(expression).catch(() => false)) return;
    await sleep(100);
  }
  throw new Error('timed out waiting for ' + what);
};
await waitFor(`!!document.querySelector('#username')`, 'the sign-in form');

const type = async (selector, text) => {
  await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
  await page('Input.insertText', { text });
};
await type('#username', 'admin');
await type('#password', password);
await evaluate(`document.querySelector('form button[type=submit]').click()`);

const login = () => [...requests.values()].find((r) => r.method === 'POST' && r.url === origin + '/api/auth/login' && r.status);
for (let i = 0; i < 300 && !login(); i++) await sleep(100);
const signIn = login();
const challenge = [...requests.values()].find((r) => r.url.startsWith(origin + '/api/auth/pow?'));
const header = signIn && Object.entries(signIn.headers).find(([k]) => k.toLowerCase() === 'kyidentity-pow');

// The server refuses a sign-in without a proof (a real CSRF token, so only the proof is missing).
const bare = await evaluate(`(async () => {
  const t = (await (await fetch('/api/auth/csrf')).json()).csrfToken;
  const r = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': t },
    body: JSON.stringify({ username: 'admin', password: 'not-the-password' }) });
  return { status: r.status, body: await r.json() };
})()`);
const bareBody = bare.body;

const checks = [
  ['the page fetched a challenge bound to the login purpose and account', challenge && /purpose=login/.test(challenge.url) && /account=admin/.test(challenge.url) && challenge.status === 200],
  ['the solver script loaded as a Web Worker', workerLoaded],
  ['the sign-in carried a KyIdentity-PoW header', Boolean(header)],
  ['the server accepted the sign-in (200)', signIn?.status === 200],
  ['a sign-in without a proof is refused 428 pow_required', bare.status === 428 && bareBody.error === 'pow_required'],
];
let failed = false;
for (const [name, ok] of checks) { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`); failed ||= !ok; }
clearTimeout(deadline);
ws.close();
process.exit(failed ? 1 : 0);
