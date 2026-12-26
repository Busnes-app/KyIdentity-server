// End-to-end check of the proof of work in a real headless Chrome: the built server (which
// embeds web/dist), the real sign-in page and the real Web Worker.
//
//   node web/e2e/pow-browser.mjs <kyidentity binary> [screenshot directory]
//
// Run from the repository root. Chrome comes from $CHROME, else google-chrome, chromium or
// chromium-browser on PATH. Two servers: one at the default sizes (the check stays invisible)
// and one whose every challenge is busy (the visible check holds the button).
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { randomBytes } from 'node:crypto';

const [binary, shots] = process.argv.slice(2);
if (!binary) throw new Error('usage: node web/e2e/pow-browser.mjs <kyidentity binary> [screenshot directory]');
const dir = mkdtempSync(join(tmpdir(), 'kypow-'));
const children = [];
process.on('exit', () => { for (const c of children) c.kill('SIGKILL'); rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); });
const deadline = setTimeout(() => { console.error('FAIL: timed out'); process.exit(1); }, 240_000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

const results = [];
const check = (name, ok, detail = '') => { results.push([name, Boolean(ok)]); console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok || !detail ? '' : ': ' + detail}`); };

async function startServer(name, env) {
  const port = await freePort();
  const origin = `http://127.0.0.1:${port}`;
  const password = 'pow-e2e-' + randomBytes(12).toString('hex') + '-Aa1';
  const data = join(dir, name);
  const server = spawn(binary, [], {
    env: { PATH: process.env.PATH, HOME: data, KYIDENTITY_DATA_DIR: join(data, 'data'), KYIDENTITY_PORT: String(port),
      KYIDENTITY_LISTEN_HOST: '127.0.0.1', KYIDENTITY_ISSUER_URL: origin,
      PUSH_RELAY_URL: '', APNS_RELAY_URL: '', ...env },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  children.push(server);
  for (let i = 0; ; i++) {
    try { if ((await fetch(origin + '/readyz')).ok) break; } catch { /* starting */ }
    if (i > 200) throw new Error(name + ' server never became ready');
    await sleep(100);
  }
  // No password is configured anywhere: the first start writes a one-time activation link,
  // and the administrator sets the password in the browser over OPAQUE.
  const file = readFileSync(join(data, 'data', 'first-run-password.txt'), 'utf8');
  // Only the 64-hex token is taken from the file; the page is always this server's own.
  const token = /\/activate\?token=([0-9a-f]{64})\s/.exec(file)?.[1];
  if (!token || !/^[0-9a-f]{64}$/.test(token) || file.includes(password)) throw new Error(name + ': no activation link in the first-run file');
  const p = await openPage(origin, { path: '/activate?token=' + token });
  await p.waitFor(`!!document.querySelector('#new-password')`, 'the activation form');
  await p.type('#new-password', password);
  await p.type('#confirm-password', password);
  await p.waitFor(`document.querySelector('form button[type=submit]').getAttribute('aria-disabled') !== 'true'`, 'the activation check', 120_000);
  await p.evaluate(`document.querySelector('form button[type=submit]').click()`);
  // Nothing more to set up without a policy, so the same page signs in and opens the account.
  await p.waitFor(`!!document.querySelector('.ky-sidebar')`, 'the sign-in after the activation', 120_000);
  check(`${name}: the activation link set the password in the browser (OPAQUE), and no request carried it`,
    p.all().some((r) => r.url.endsWith('/api/auth/opaque/register/finish') && r.status === 200) && !p.leaked(password));
  await p.forgetCookies(); // the pages below begin signed out
  await p.close();
  return { origin, password };
}

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const name of ['google-chrome', 'chromium', 'chromium-browser']) {
    try { return execFileSync('which', [name]).toString().trim(); } catch { /* next */ }
  }
  throw new Error('no Chrome found; set CHROME');
}

// Chrome over the DevTools protocol, with Node's built-in WebSocket.
const chrome = spawn(findChrome(), ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${join(dir, 'chrome')}`,
  '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--no-sandbox', '--window-size=480,900', 'about:blank'],
{ stdio: ['ignore', 'ignore', 'pipe'] });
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

/** A fresh tab recording its requests; rewrite(url, body) may change challenge responses. */
async function openPage(origin, { rewrite, media, scripts = true, path = '/' } = {}) {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const page = (method, params) => send(method, params, sessionId);
  const requests = new Map();
  let workers = 0;
  listeners.push(async (msg) => {
    if (msg.sessionId !== sessionId) return;
    if (msg.method === 'Network.requestWillBeSent') {
      const { requestId, request } = msg.params;
      if (/\/assets\/pow\.worker-[^/]+\.js$/.test(request.url)) workers++;
      requests.set(requestId, { url: request.url, method: request.method, headers: request.headers, body: request.postData ?? '', at: Date.now() });
    } else if (msg.method === 'Network.requestWillBeSentExtraInfo') {
      const r = requests.get(msg.params.requestId);
      if (r) r.headers = { ...r.headers, ...msg.params.headers };
    } else if (msg.method === 'Network.responseReceived') {
      const r = requests.get(msg.params.requestId);
      if (r) { r.status = msg.params.response.status; r.doneAt = Date.now(); }
    } else if (msg.method === 'Fetch.requestPaused') {
      const { requestId, request } = msg.params;
      const { body, base64Encoded } = await page('Fetch.getResponseBody', { requestId });
      const text = rewrite(request.url, base64Encoded ? Buffer.from(body, 'base64').toString() : body);
      await page('Fetch.fulfillRequest', { requestId, responseCode: msg.params.responseStatusCode,
        responseHeaders: msg.params.responseHeaders, body: Buffer.from(text).toString('base64') });
    }
  });
  await page('Network.enable');
  await page('Runtime.enable');
  await page('Page.enable');
  if (rewrite) await page('Fetch.enable', { patterns: [{ urlPattern: '*/api/auth/pow?*', requestStage: 'Response' }] });
  if (media) await page('Emulation.setEmulatedMedia', { features: media });
  if (!scripts) await page('Emulation.setScriptExecutionDisabled', { value: true });
  await page('Page.navigate', { url: origin + path });
  const evaluate = async (expression) => {
    const r = await page('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  };
  const waitFor = async (expression, what, ms = 30_000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
      if (await evaluate(expression).catch(() => false)) return true;
    }
    throw new Error('timed out waiting for ' + what);
  };
  const type = async (selector, text) => {
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
    await page('Input.insertText', { text });
  };
  const all = () => [...requests.values()];
  const challenges = () => all().filter((r) => r.url.startsWith(origin + '/api/auth/pow?'));
  // A sign-in is two requests: start carries the proof of work, finish the result.
  const logins = () => all().filter((r) => r.method === 'POST' && r.url === origin + '/api/auth/opaque/login/start');
  const finishes = () => all().filter((r) => r.method === 'POST' && r.url === origin + '/api/auth/opaque/login/finish');
  const leaked = (password) => all().some((r) => r.body.includes(password) || r.url.includes(encodeURIComponent(password)));
  const screenshot = async (name) => {
    if (!shots) return;
    mkdirSync(shots, { recursive: true });
    const { data } = await page('Page.captureScreenshot', { format: 'png' });
    writeFileSync(join(shots, name), Buffer.from(data, 'base64'));
  };
  const forgetCookies = () => page('Network.clearBrowserCookies');
  const close = () => send('Target.closeTarget', { targetId });
  return { forgetCookies, evaluate, waitFor, type, challenges, logins, finishes, leaked, all, screenshot, close, workers: () => workers };
}

const proofHeader = (r) => r && Object.entries(r.headers).find(([k]) => k.toLowerCase() === 'kyidentity-pow');
// Records every change of the check's visible state, the button and the live region.
const recorder = `(() => {
  window.__pow = [];
  const snap = () => {
    const b = document.querySelector('form button[type=submit]');
    const f = document.querySelector('form');
    const live = document.querySelector('form [role=status]');
    const s = { t: performance.now(), check: !!document.querySelector('.ky-pow-check'), held: b?.getAttribute('aria-disabled') === 'true',
      disabledAttr: !!b?.disabled, busy: f?.getAttribute('aria-busy') === 'true', live: live?.textContent ?? '',
      described: !!(b?.getAttribute('aria-describedby') && document.getElementById(b.getAttribute('aria-describedby'))),
      tab: b?.tabIndex ?? -1, focused: !!b && document.activeElement === b,
      checkText: document.querySelector('.ky-pow-check')?.innerText ?? '',
      progressLabel: document.querySelector('.ky-pow-check progress')?.getAttribute('aria-label') ?? '',
      transition: document.querySelector('.ky-pow-check progress') ? getComputedStyle(document.querySelector('.ky-pow-check progress')).transitionDuration : '',
      animation: b ? getComputedStyle(b).animationName : '' };
    const last = window.__pow[window.__pow.length - 1];
    if (!last || JSON.stringify({ ...last, t: 0 }) !== JSON.stringify({ ...s, t: 0 })) {
      window.__pow.push(s);
      sessionStorage.setItem('pow-log', JSON.stringify(window.__pow)); // survives the sign-in's navigation
    }
    // While held, a click must send nothing.
    if (s.held && !window.__clicked) { window.__clicked = true; b.focus(); b.click(); }
  };
  new MutationObserver(snap).observe(document.body, { subtree: true, childList: true, attributes: true, characterData: true });
  snap();
})()`;

// ---------------------------------------------------------------- invisible (default sizes)
{
  const { origin, password } = await startServer('quiet', {});
  // Prefetch: typing the name starts the solve before anyone presses Sign in.
  let p = await openPage(origin);
  await p.waitFor(`!!document.querySelector('#username')`, 'the sign-in form');
  await p.evaluate(recorder);
  await p.type('#username', 'admin');
  for (let i = 0; i < 100 && !p.challenges().some((c) => c.status); i++) await sleep(50);
  const pre = p.challenges()[0];
  check('invisible: the challenge is fetched while typing, before any submit', pre?.status === 200 && /purpose=login/.test(pre.url) && /account=admin/.test(pre.url) && p.logins().length === 0);
  // The worker starts once the challenge is parsed: give a slow runner a moment.
  for (let i = 0; i < 100 && p.workers() === 0; i++) await sleep(50);
  check('invisible: the solver loaded as a Web Worker', p.workers() > 0);
  await p.type('#password', password);
  await p.screenshot('pow-invisible.png');
  await p.close();

  // Submit at once (inside the typing pause, before any solve): the page waits silently.
  p = await openPage(origin);
  await p.waitFor(`!!document.querySelector('#username')`, 'the sign-in form');
  await p.evaluate(recorder);
  await p.type('#password', password);
  await p.type('#username', 'admin');
  await p.evaluate(`document.querySelector('form button[type=submit]').click()`);
  for (let i = 0; i < 600 && !p.finishes().some((l) => l.status); i++) await sleep(50);
  const signIn = p.finishes().find((l) => l.status);
  const log = await p.evaluate(`JSON.parse(sessionStorage.getItem('pow-log') || '[]')`);
  check('invisible: a submit before the solve waits for it, then signs in (200, start with a proof)', signIn?.status === 200 && proofHeader(p.logins()[0]));
  check('OPAQUE: no sign-in request carried the password', !p.leaked(password));
  check('invisible: no visible check and the button is never held', log.every((s) => !s.check && !s.held));
  // The server stays authoritative: no proof, no sign-in.
  const bare = await p.evaluate(`(async () => {
    const t = (await (await fetch('/api/auth/csrf')).json()).csrfToken;
    const r = await fetch('/api/auth/opaque/login/start', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': t },
      body: JSON.stringify({ username: 'admin', ke1: 'AAAA' }) });
    const old = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': t },
      body: JSON.stringify({ username: 'admin', password: 'any-password-at-all' }) });
    return { status: r.status, body: await r.json(), old: old.status, oldBody: await old.json().catch(() => ({})) };
  })()`);
  check('server: a sign-in start without a proof is refused 428 pow_required', bare.status === 428 && bare.body.error === 'pow_required');
  check('server: a password sent to the old route is refused unread (400 password_not_accepted)', bare.old === 400 && bare.oldBody.error === 'password_not_accepted');
  await p.close();

  // With JavaScript off the page says it is needed, instead of a dead button.
  p = await openPage(origin, { scripts: false });
  await p.waitFor(`document.readyState === 'complete'`, 'load');
  const text = await p.evaluate('document.body.innerText');
  check('JavaScript off: the page says JavaScript is required', /needs JavaScript/.test(text));
  await p.close();
}

// ---------------------------------------------------------------- busy (every challenge busy)
{
  const size = '2000000';
  const { origin, password } = await startServer('busy', { KYIDENTITY_POW_BASE: size, KYIDENTITY_POW_CEILING: size, KYIDENTITY_POW_BUSY: size });
  // The first challenge claims a 16 s life, so the page refreshes it after 1 s, mid-solve or not.
  let rewritten = 0;
  const p = await openPage(origin, {
    media: [{ name: 'prefers-reduced-motion', value: 'reduce' }],
    rewrite: (url, body) => (rewritten++ === 0 ? body.replace(/"expires_in":\d+/, '"expires_in":16') : body),
  });
  await p.waitFor(`!!document.querySelector('#username')`, 'the sign-in form');
  await p.evaluate(recorder);
  await p.type('#password', password);
  await p.type('#username', 'admin');
  await p.waitFor(`!!document.querySelector('.ky-pow-check')`, 'the visible check', 15_000);
  await p.screenshot('pow-busy.png');
  // The refresh comes 1 s after the first challenge; wait for it, then for the check to finish.
  for (let i = 0; i < 200 && p.challenges().filter((c) => c.status).length < 2; i++) await sleep(50);
  await p.waitFor(`!document.querySelector('.ky-pow-check') && document.querySelector('form button[type=submit]').getAttribute('aria-disabled') !== 'true'`, 'the check to finish', 90_000);
  // PoWCheck announces completion in an effect after the button is released.
  await p.waitFor(`/Check complete/.test(window.__pow.at(-1)?.live)`, 'the completion announcement', 5_000);
  const log = await p.evaluate(`JSON.parse(sessionStorage.getItem('pow-log') || '[]')`);
  const during = log.find((x) => x.check) ?? {};
  check('busy: the visible check appears with its message and a labelled progress bar', /busy/.test(during.checkText) && during.progressLabel);
  check('busy: the submit button is held (aria-disabled), still focusable, form aria-busy', during.held && !during.disabledAttr && during.tab >= 0 && during.busy);
  check('reduced motion: no animation or transition while checking', during.transition === '0s' && (during.animation === 'none' || during.animation === ''));
  const after = await p.evaluate(`({ focused: document.activeElement === document.querySelector('form button[type=submit]'),
    busy: document.querySelector('form').getAttribute('aria-busy') })`);
  check('busy: a click while held sent nothing', log.some((s) => s.held) && p.logins().length === 0);
  check('busy: the live region announced the check and its completion', log.some((s) => /Checking your connection/.test(s.live)) && /Check complete/.test(log[log.length - 1].live));
  check('busy: the held button points at the check (aria-describedby)', log.filter((s) => s.held).every((s) => s.described));
  check('busy: when done the button is released, focus stays put, aria-busy clears', log.some((x) => x.held && x.focused) && after.focused && after.busy === 'false');
  check('expiry: a fresh challenge replaced the first before it expired', p.challenges().length >= 2 && rewritten >= 2);
  await p.screenshot('pow-busy-done.png');
  await p.evaluate(`document.querySelector('form button[type=submit]').click()`);
  for (let i = 0; i < 600 && !p.finishes().some((l) => l.status); i++) await sleep(50);
  const signIn = p.finishes().find((l) => l.status);
  check('busy: after the check the sign-in succeeds (200, start with a proof)', signIn?.status === 200 && proofHeader(p.logins()[0]));
  await p.close();
}

clearTimeout(deadline);
ws.close();
const failed = results.filter(([, ok]) => !ok).length;
console.log(`${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
