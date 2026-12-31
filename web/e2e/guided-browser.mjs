// Guided hosted onboarding end to end in headless Chrome: the real page (embedded web/dist),
// a virtual WebAuthn authenticator, and TestGuidedBrowserFixture for the server.
//
//   node web/e2e/guided-browser.mjs [screenshot directory]
//
// Run from the repository root after building web/dist. Chrome comes from $CHROME, else
// google-chrome or chromium on PATH. It runs twice: the Ky build, then Krotri copy as the
// hosted build shows it (KY_E2E_SCHEME=dark emulates a dark system). Each step is captured at desktop and phone width.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';

const [shots] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), 'kyguided-'));
const children = [];
process.on('exit', () => { for (const c of children) c.kill('SIGKILL'); rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); });
setTimeout(() => { console.error('FAIL: timed out'); process.exit(1); }, 600_000).unref();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = false;
const check = (name, ok, detail = '') => { failed ||= !ok; console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok || !detail ? '' : ': ' + detail}`); };

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const name of ['google-chrome', 'chromium', 'chromium-browser']) {
    try { return execFileSync('which', [name]).toString().trim(); } catch { /* next */ }
  }
  throw new Error('no Chrome found; set CHROME');
}

/** Starts the Go fixture and resolves with what it prints. */
function startFixture(hosted) {
  const go = spawn('go', ['test', '-count=1', '-run', '^TestGuidedBrowserFixture$', '-v', './internal/api/'], {
    env: { ...process.env, KY_TEST_GUIDED_BROWSER: '1', KY_TEST_GUIDED_HOSTED: hosted ? '1' : '', KY_TEST_GUIDED_VERIFY: hosted ? '1' : '' },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  children.push(go);
  return new Promise((resolve, reject) => {
    let buf = '';
    go.stdout.on('data', (d) => {
      buf += d;
      const m = /GUIDED_BROWSER origin=(\S+) grant=([0-9a-f]{64}) address=(\S+) control=([0-9a-f]{64})/.exec(buf);
      if (m) resolve({ origin: m[1], grant: m[2], address: m[3], control: m[4], go });
    });
    go.on('exit', (code) => reject(new Error('fixture exited ' + code + ':\n' + buf)));
  });
}

const chrome = spawn(findChrome(), ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${join(dir, 'chrome')}`,
  '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--no-sandbox',
  // The documents' own site stays out of the test.
  '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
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

async function openPage(url) {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const page = (method, params) => send(method, params, sessionId);
  const requests = new Map();
  listeners.push((msg) => {
    if (msg.sessionId !== sessionId) return;
    if (msg.method === 'Network.requestWillBeSent') {
      const { requestId, request } = msg.params;
      requests.set(requestId, { url: request.url, method: request.method, body: request.postData ?? '' });
    } else if (msg.method === 'Network.responseReceived') {
      const r = requests.get(msg.params.requestId);
      if (r) r.status = msg.params.response.status;
    }
  });
  await page('Network.enable');
  await page('Runtime.enable');
  // A platform authenticator that verifies the user, as a phone or laptop with a PIN does.
  await page('WebAuthn.enable');
  await page('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  if (process.env.KY_E2E_SCHEME) await page('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: process.env.KY_E2E_SCHEME }] });
  await page('Page.navigate', { url });
  const evaluate = async (expression) => {
    const r = await page('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  };
  const call = async (fn, ...args) => {
    const { result: { objectId } } = await page('Runtime.evaluate', { expression: 'globalThis' });
    try {
      const r = await page('Runtime.callFunctionOn', {
        objectId,
        functionDeclaration: fn.toString(),
        arguments: args.map((value) => ({ value })),
        awaitPromise: true,
        returnByValue: true,
      });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
      return r.result.value;
    } finally {
      await page('Runtime.releaseObject', { objectId }).catch(() => {});
    }
  };
  const waitFor = async (expression, what, ms = 30_000) => {
    const probe = typeof expression === 'function' ? expression : () => evaluate(expression);
    for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
      if (await probe().catch(() => false)) return;
    }
    throw new Error('timed out waiting for ' + what + '; page: ' + await evaluate('document.body.innerText').catch(() => '?'));
  };
  const text = (t) => () => call(function (needle) { return document.body.innerText.includes(needle); }, t);
  const type = async (selector, value) => {
    await call(function (s) { document.querySelector(s).select(); }, selector);
    await page('Input.insertText', { text: value });
  };
  const key = async (name, code, char) => {
    const k = { key: char ?? name, code: name, windowsVirtualKeyCode: code };
    await page('Input.dispatchKeyEvent', { type: 'keyDown', ...k, ...(char || name === 'Enter' ? { text: char ?? '\r' } : {}) });
    await page('Input.dispatchKeyEvent', { type: 'keyUp', ...k });
    await sleep(100);
  };
  // The agreement of the hosted build, with the keyboard only: from the last field to the two
  // links and the box. The box has to stay greyed out until both documents were opened.
  const agree = async () => {
    await page('Emulation.setFocusEmulationEnabled', { enabled: true });
    await waitFor(`!!document.querySelector('#setup-agreement')`, 'the agreement');
    const tabs = async () => (await send('Target.getTargets')).targetInfos.filter((t) => t.type === 'page').map((t) => t.targetId);
    const before = await tabs();
    const states = [];
    const state = async () => states.push(await evaluate(`(({ disabled, checked }) => (disabled ? 'grey' : checked ? 'ticked' : 'free'))(document.querySelector('#setup-agreement')) + (document.querySelector('form button[type=submit]').disabled ? '-held' : '-open')`));
    await evaluate(`document.querySelector('#confirm-password').focus()`);
    await state();
    for (let i = 0; i < 2; i++) { await key('Tab', 9); await key('Enter', 13); await state(); }
    await key('Tab', 9);
    await key('Space', 32, ' ');
    await state();
    // Back from the documents, as a person comes back: the page needs the focus for a passkey.
    const opened = (await tabs()).filter((id) => !before.includes(id));
    for (const id of opened) await send('Target.closeTarget', { targetId: id });
    await page('Page.bringToFront');
    await page('Emulation.setFocusEmulationEnabled', { enabled: false });
    return `${states.join(' ')}, ${opened.length} tabs`;
  };
  const click = (label) => call(function (l) { [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === l).click(); }, label);
  // Desktop, then phone width; the page stays at desktop width between captures.
  const capture = async (name) => {
    if (!shots) return;
    mkdirSync(shots, { recursive: true });
    for (const [width, height, mobile, tag] of [[1280, 900, false, 'desktop'], [390, 844, true, 'phone']]) {
      await page('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: mobile ? 2 : 1, mobile });
      await sleep(150);
      const { data } = await page('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
      writeFileSync(join(shots, `${name}-${tag}.png`), Buffer.from(data, 'base64'));
    }
    await page('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
  };
  const all = () => [...requests.values()];
  const forgetCookies = () => page('Network.clearBrowserCookies');
  return { evaluate, waitFor, text, type, agree, click, capture, all, forgetCookies, close: () => send('Target.closeTarget', { targetId }) };
}

for (const hosted of [false, true]) {
  const brand = hosted ? 'krotri' : 'ky';
  const fx = await startFixture(hosted);
  const control = (path, method = 'GET') => fetch(fx.origin + '/__fixture/' + path, { method, headers: { Authorization: 'Bearer ' + fx.control } });
  const password = 'guided-e2e-' + randomBytes(12).toString('hex') + '-Aa1';
  const contact = hosted ? '+33612345678' : `recovery-${brand}@example.net`;
  const p = await openPage(`${fx.origin}/onboarding#grant=${fx.grant}`);
  const enter = async (secret) => {
    await p.waitFor(`!!document.querySelector('#username')`, 'ordinary sign-in');
    await p.type('#username', fx.address);
    await p.type('#password', secret);
    await p.waitFor(`document.querySelector('form button[type=submit]').getAttribute('aria-disabled') !== 'true'`, 'sign-in proof of work', 120_000);
    await p.click('Sign in');
  };
  const signIn = async (secret) => {
    await enter(secret);
    await p.waitFor(p.text('Continue with passkey'), 'the enrolled second factor', 60_000);
    await p.click('Continue with passkey');
    await p.waitFor(`!!document.querySelector('.ky-sidebar')`, 'the authenticated account');
  };

  const agreeTo = async (page, what) => {
    if (!hosted) {
      await sleep(500);
      check(`${brand}: ${what} asks for no agreement`, !await page.evaluate(`!!document.querySelector('[type=checkbox]')`) && !page.all().some((r) => r.url.endsWith('/setup/agreement')));
      return;
    }
    const states = await page.agree();
    check(`${brand}: ${what} takes the agreement by keyboard, after both documents`, states === 'grey-held grey-held free-held ticked-open, 2 tabs', states);
  };

  // 1. Password, over OPAQUE.
  await p.waitFor(`!!document.querySelector('#new-password')`, 'the password form');
  // The brand answer arrives after the form; Ky copy must never turn into Krotri.
  const heading = `document.querySelector('.ky-auth-brand h1').textContent === ${JSON.stringify(hosted ? 'Krotri' : 'KyIdentity')}
    && document.body.innerText.replace(/\u00a0/g, ' ').includes('Krotri, built on Ky Technologies') === ${hosted}`;
  await p.waitFor(heading, 'the heading').catch(() => {});
  await sleep(500);
  check(`${brand}: the heading follows the build`, await p.evaluate(heading));
  check(`${brand}: the setup link left the address bar`, await p.evaluate('location.hash') === '');
  await p.type('#new-password', password);
  await p.type('#confirm-password', password);
  if (hosted) await p.capture(`${brand}-1-password-greyed`);
  await agreeTo(p, 'guided setup');
  await p.capture(`${brand}-1-password`);
  await p.waitFor(`document.querySelector('form button[type=submit]').getAttribute('aria-disabled') !== 'true'`, 'the proof of work', 120_000);
  await p.evaluate(`document.querySelector('form button[type=submit]').click()`);

  // 2. Recovery contact and code; a wrong code is refused first.
  await p.waitFor(`!!document.querySelector('#guided-contact')`, 'the recovery step', 60_000);
  if (hosted) {
    await p.evaluate(`document.querySelectorAll('input[name="guided-kind"]')[1].click()`);
    await p.waitFor(p.text('US1 region, including EU numbers'), 'the Verify privacy disclosure');
  }
  await p.type('#guided-contact', contact);
  await p.capture(`${brand}-2-recovery`);
  await p.click('Send code');
  await p.waitFor(`!!document.querySelector('#guided-code')`, 'the code form');
  let code = '';
  for (let i = 0; i < 100 && !code; i++, await sleep(100)) code = (await (await control('code?to=' + encodeURIComponent(contact))).json()).code;
  check(`${brand}: the code reached the recovery contact`, /^\d{6}$/.test(code));
  await p.type('#guided-code', String((Number(code) + 1) % 1e6).padStart(6, '0'));
  await p.click('Verify');
  await p.waitFor(p.text('That did not match'), 'the wrong-code alert');
  await p.capture(`${brand}-3-code-wrong`);
  if (hosted) {
    await control('cooldown', 'POST');
    await p.click('Call this number instead');
    let voice;
    for (let i = 0; i < 100; i++, await sleep(100)) {
      voice = await (await control('code?to=' + encodeURIComponent(contact))).json();
      if (voice.messages >= 2) break;
    }
    check(`${brand}: Voice fallback reaches the same number through fake Verify`, voice?.messages === 2 && /^\d{6}$/.test(voice.code));
    code = voice.code;
    await p.capture(`${brand}-3-voice-fallback`);
  }
  await p.type('#guided-code', code);
  await p.click('Verify');

  // 3. Passkey: registered, then a fresh user-verified assertion.
  await p.waitFor(p.text('Add a second factor'), 'the factor step');
  await p.capture(`${brand}-4-factor`);
  // KyAuth pairing shows a centred QR code, its PIN, and User ID (plus Server URL on Ky); Back returns to the choice.
  await p.click(hosted ? 'Use Krotri Auth' : 'Use KyAuth');
  await p.waitFor(`(() => { const c = document.querySelector('canvas'); return !!c && c.width > 0 && c.getContext('2d').getImageData(0, 0, c.width, c.height).data.some((v, i) => i % 4 !== 3 && v < 128); })()`, 'the pairing QR code');
  const pairCheck = await p.evaluate(`(() => {
    const card = document.querySelector('.ky-auth-card').getBoundingClientRect();
    const qr = document.querySelector('.ky-auth-qr canvas').getBoundingClientRect();
    const fields = Object.fromEntries([...document.querySelectorAll('.ky-auth-pairing-row')].map((r) => [r.querySelector('dt').textContent.trim(), r.querySelector('code').textContent.trim()]));
    return {
      centred: Math.abs(((qr.left + qr.right) / 2) - ((card.left + card.right) / 2)) <= 2,
      fields,
      copyButtons: [...document.querySelectorAll('.ky-auth-copy')].map((b) => b.getAttribute('aria-label')),
    };
  })()`);
  check(`${brand}: pairing QR is horizontally centred`, pairCheck.centred, JSON.stringify(pairCheck));
  check(`${brand}: pairing shows PIN, User ID, and flavour-appropriate Server URL`,
    /^\d{6}$/.test(pairCheck.fields['PIN'] ?? '') && (pairCheck.fields['User ID']?.length ?? 0) > 0
    && (hosted ? !('Server URL' in pairCheck.fields) : pairCheck.fields['Server URL'] === fx.origin)
    && pairCheck.copyButtons.includes('Copy PIN') && pairCheck.copyButtons.includes('Copy User ID'),
    JSON.stringify(pairCheck));
  await p.capture(`${brand}-4-kyauth`);
  // The number to choose is large, and a step answering invalid_setup lands on the expiry
  // view, not the raw code. The approval answers are stubbed in the page.
  await p.evaluate(`(() => {
    window.__realFetch = window.fetch;
    window.__finish = 'pending';
    const reply = (status, body) => Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
    window.fetch = (u, o) => {
      const url = String(u);
      if (url.endsWith('/kyauth/challenge')) return reply(200, { challengeId: 'stub', matchDigits: '11' });
      if (url.endsWith('/kyauth/finish')) return window.__finish === 'pending' ? reply(400, { error: 'proof_rejected' }) : reply(401, { error: 'invalid_setup' });
      return window.__realFetch(u, o);
    };
  })()`);
  await p.click(hosted ? 'I’ve paired Krotri Auth' : 'I’ve paired KyAuth');
  await p.waitFor(`!!document.querySelector('.match b')`, 'the number to choose');
  const digitsPx = await p.evaluate(`parseFloat(getComputedStyle(document.querySelector('.match b')).fontSize)`);
  check(`${brand}: the number to choose is shown large`, digitsPx >= 48 && await p.evaluate(`document.querySelector('.match b').textContent`) === '11', String(digitsPx));
  await p.capture(`${brand}-4-number-match`);
  await p.evaluate(`window.__finish = 'expired'`);
  await p.waitFor(p.text('Sign in to continue'), 'the expiry view', 15_000);
  check(`${brand}: invalid_setup from a step shows the expiry view, not the code`, await p.evaluate(`!document.body.innerText.includes('invalid_setup') && !document.querySelector('[role=alert].alert-box, .alert-box.error')`));
  await p.capture(`${brand}-4-expired`);
  // The same answer once the setup's time is over: start again, with the way to the signup page.
  await p.evaluate(`location.reload()`);
  await p.waitFor(p.text('Add a second factor'), 'the factor step after a reload');
  await p.evaluate(`(() => {
    const now = Date.now, real = window.fetch;
    Date.now = () => now() + 3 * 3600_000;
    window.fetch = (u, o) => String(u).endsWith('/kyauth/pair') ? Promise.resolve(new Response('{"error":"invalid_setup"}', { status: 401 })) : real(u, o);
  })()`);
  await p.click(hosted ? 'Use Krotri Auth' : 'Use KyAuth');
  await p.waitFor(`!!document.querySelector('a[href="https://signup.example.test/trial"]')`, 'the link to the signup page', 15_000);
  check(`${brand}: past the deadline the page says to start again`, await p.evaluate(`document.body.innerText.includes('Please start again') && !document.querySelector('a[href="/"].ky-auth-submit')`));
  await p.capture(`${brand}-4-over`);
  await p.evaluate(`location.reload()`);
  await p.waitFor(p.text('Add a second factor'), 'the factor step after a reload');
  await p.click('Use a passkey');

  // Coming back later: signing in and the same passkey lead on to the first missing step.
  await p.waitFor(`!!document.querySelector('#guided-kit')`, 'the kit step');
  await p.forgetCookies();
  await p.evaluate(`location.href = '/'`);
  await enter(password);
  await p.waitFor(p.text('Continue your setup'), 'the factor to confirm', 60_000);
  await p.capture(`${brand}-4-continue`);
  await p.click('Use your passkey');

  // 4. Emergency Kit: a wrong key is refused in the browser and nothing is posted.
  await p.waitFor(`!!document.querySelector('#guided-kit')`, 'the kit step after coming back');
  const kit = await p.evaluate(`document.querySelector('.keyring-code').textContent.match(/KYR1(?:-[0-9A-F]{8}){8}/)[0]`);
  await p.capture(`${brand}-5-kit`);
  await p.type('#guided-kit', kit.slice(0, -1) + (kit.endsWith('0') ? '1' : '0'));
  await p.click('Confirm and finish');
  await p.waitFor(p.text('does not match your Emergency Kit'), 'the kit mismatch');
  check(`${brand}: a wrong kit key posts no keyring`, !p.all().some((r) => r.url.endsWith('/api/onboarding/keyring')));
  await p.type('#guided-kit', kit);
  await p.click('Confirm and finish');

  // 5. Done.
  await p.waitFor(p.text('You’re all set'), 'completion');
  await p.capture(`${brand}-6-done`);
  const done = await (await control('done')).json();
  check(`${brand}: onboarding completed with the device and recovery wrappers`, done.completed === true && done.wrappers === 2, JSON.stringify(done));
  const guidedPosts = p.all().filter((r) => r.method === 'POST' && r.url.includes('/api/onboarding/'));
  check(`${brand}: every guided step was sent once it was right`, ['recovery/start', 'recovery/verify', 'passkey/begin', 'passkey/finish', 'passkey/assert/begin', 'passkey/assert/finish', 'keyring']
    .every((s) => guidedPosts.some((r) => r.url.endsWith('/api/onboarding/' + s) && r.status === 200)));
  check(`${brand}: no request carried the password or the kit`, !p.all().some((r) => r.body.includes(password) || r.body.includes(kit) || r.url.includes(encodeURIComponent(password))));
  const status = await p.evaluate(`fetch('/api/onboarding/status').then((r) => r.status)`);
  check(`${brand}: the setup credential ended with onboarding`, status === 401, String(status));
  if (hosted) {
    await control('security-notice', 'POST');
    await p.evaluate(`location.href = '/'`);
    await signIn(password);
    await p.evaluate(`location.hash = '#/settings/account'`);
    await p.waitFor(p.text('Your password was reset on'), 'the committed account security notice');
    await p.capture(`${brand}-7-account-notice`);
    check(`${brand}: the account displays its committed reset notice`, await p.evaluate(`!!document.querySelector('[aria-label="Security notice"]')`));

    // 6. The first sign-in to an app sets up encryption: the app's token says the key arrived.
    const forget = `new Promise((done, failed) => { const r = indexedDB.deleteDatabase('kyidentity-keyring'); r.onsuccess = () => done(true); r.onerror = r.onblocked = () => failed(new Error('not deleted')); })`;
    const openApp = async (query) => {
      const { url } = await (await control('first-app' + query, 'POST')).json();
      await p.evaluate(`location.href = ${JSON.stringify(url)}`);
    };
    const confirm = async () => {
      await p.waitFor(`!!document.querySelector('#admin-stepup-password') && !document.querySelector('.step-up-card [role=status]')`, 'the confirmation');
      await p.type('#admin-stepup-password', password);
      await p.click('Continue');
    };
    const grants = () => p.all().filter((r) => r.method === 'POST' && r.url.endsWith('/api/auth/step-up') && r.status === 200).length;
    const signedIn = async (what) => {
      await p.waitFor(p.text('Signed in to the app'), what, 60_000);
      return { key: await p.evaluate(`new URLSearchParams(location.hash.slice(1)).has('kh')`), claim: await (await control('first-app')).json() };
    };
    await openApp('?keyring=none');
    await p.waitFor(p.text('Set up encryption'), 'the encryption set-up');
    await p.click('Set up encryption');
    await p.waitFor(`!!document.querySelector('#handoff-kit-confirm')`, 'the Emergency Kit');
    const appKit = await p.evaluate(`document.querySelector('.alert-box code').textContent`);
    await p.type('#handoff-kit-confirm', appKit);
    await p.capture(`${brand}-8-first-app-kit`);
    const before = grants();
    await p.click('Finish & continue');
    await confirm();
    const first = await signedIn('the first sign-in to an app');
    check(`${brand}: the first sign-in to an app delivers its key`, first.key && first.claim.delivered === true && first.claim.key_version === 1, JSON.stringify(first));
    check(`${brand}: setting up encryption asks for one confirmation`, grants() === before + 1, String(grants() - before));

    // 7. A browser that is not trusted unlocks once with the kit: one confirmation proves it.
    await p.evaluate(`location.href = '/'`);
    await p.waitFor(`!!document.querySelector('.ky-sidebar')`, 'the account');
    await p.evaluate(forget);
    await openApp('');
    await p.waitFor(`!!document.querySelector('#handoff-recovery')`, 'the unlock page');
    await p.evaluate(`document.querySelector('.form-checkbox input').click()`);
    await p.type('#handoff-recovery', appKit);
    const wrappers = (await (await control('done')).json()).wrappers;
    await p.evaluate(`document.querySelector('#handoff-recovery').form.requestSubmit()`);
    await confirm();
    const once = await signedIn('a sign-in with the Emergency Kit');
    check(`${brand}: a one-time unlock delivers the key too`, once.key && once.claim.delivered === true, JSON.stringify(once));
    check(`${brand}: a one-time unlock trusts nothing`, (await (await control('done')).json()).wrappers === wrappers);
  }

  // 8. A forgotten password, by the recovery contact: an emailed link, or a texted code.
  await control('cooldown', 'POST');
  await p.forgetCookies();
  await p.evaluate(`location.href = '/'`);
  await p.waitFor(`[...document.querySelectorAll('button')].some((b) => b.textContent.trim() === 'Forgot your password?')`, 'the way to a forgotten password');
  await p.waitFor(`!!document.querySelector('#username')`, 'ordinary sign-in');
  await p.type('#username', fx.address);
  await p.waitFor(async () => {
    if (!await p.evaluate(`!!document.querySelector('#recovery-contact')`)) await p.click('Forgot your password?').catch(() => {});
    return p.evaluate(`!!document.querySelector('#recovery-contact')`);
  }, 'the reset form');
  if (hosted) {
    await p.waitFor(`!!document.querySelectorAll('input[name="recovery-kind"]')[1]`, 'the choice of a text message');
    await p.evaluate(`document.querySelectorAll('input[name="recovery-kind"]')[1].click()`);
  }
  await p.type('#recovery-contact', contact);
  await p.capture(`${brand}-9-forgot`);
  const ready = () => p.waitFor(`document.querySelector('form button[type=submit]').getAttribute('aria-disabled') !== 'true'`, 'the proof of work', 120_000);
  await ready();
  const texts = hosted ? (await (await control('code?to=' + encodeURIComponent(contact))).json()).messages : 0;
  await p.click(hosted ? 'Send code' : 'Send link');
  const redeemed = () => p.all().filter((r) => r.url.endsWith('/api/auth/recovery/redeem')).length;
  if (hosted) {
    await p.waitFor(`!!document.querySelector('#recovery-code')`, 'the reset code form');
    let answer;
    for (let i = 0; i < 100; i++, await sleep(100)) {
      answer = await (await control('code?to=' + encodeURIComponent(contact))).json();
      if (answer.messages > texts) break;
    }
    await p.capture(`${brand}-9-code`);
    await p.type('#recovery-code', answer.code);
  } else {
    await p.waitFor(p.text('Check your email'), 'the answer');
    await p.capture(`${brand}-9-sent`);
    const { link } = await (await control('link?to=' + encodeURIComponent(contact))).json();
    check(`${brand}: the reset link reached the recovery contact`, link.startsWith(fx.origin + '/recover#token='));
    await p.evaluate(`location.href = ${JSON.stringify(link)}`);
    await p.waitFor(p.text('Your link works once.'), 'the page the link opens');
    check(`${brand}: the link left the address bar and is not spent yet`, await p.evaluate(`location.href === location.origin + '/recover'`) && redeemed() === 0);
    await p.capture(`${brand}-9-link`);
  }
  await ready();
  await p.click('Continue');
  await p.waitFor(`!!document.querySelector('#new-password')`, 'the new password', 60_000);
  await p.waitFor(p.text('not to encrypted data'), 'what a reset does not open');
  await p.capture(`${brand}-9-new-password`);
  const renewed = 'renewed-e2e-' + randomBytes(12).toString('hex') + '-Aa1';
  await p.type('#new-password', renewed);
  await p.type('#confirm-password', renewed);
  await ready();
  await p.click('Set new password');
  await p.waitFor(p.text('Password changed'), 'the changed password', 60_000);
  await p.capture(`${brand}-9-changed`);
  await p.evaluate(`location.href = '/'`);
  await signIn(renewed);
  check(`${brand}: the new password and the same passkey sign in`, redeemed() === 1);
  check(`${brand}: no request carried the new password`, !p.all().some((r) => r.body.includes(renewed)));
  await p.forgetCookies(); // the browser's pages share them, and the member has none
  await p.close();

  // 9. An invited member, from the mailed link to an open app, doing only what the pages say.
  const invite = await control('invite', 'POST');
  if (!invite.ok) throw new Error(`no invitation: ${invite.status} ${await invite.text()}`);
  const invited = await invite.json();
  const m = await openPage(invited.link);
  const chosen = 'member-e2e-' + randomBytes(12).toString('hex') + '-Aa1';
  await m.waitFor(`!!document.querySelector('#new-password')`, 'the activation form');
  await m.type('#new-password', chosen);
  await m.type('#confirm-password', chosen);
  await agreeTo(m, 'an invitation');
  await m.capture(`${brand}-10-activate`);
  await m.waitFor(`document.querySelector('form button[type=submit]').getAttribute('aria-disabled') !== 'true'`, 'the activation proof of work', 120_000);
  await m.evaluate(`document.querySelector('form button[type=submit]').click()`);
  await m.waitFor(m.text('Add a second factor'), 'the second factor, with no sign-in typed', 120_000);
  check(`${brand}: the activation token left the address bar`, await m.evaluate(`location.href === location.origin + '/'`));
  const reach = await m.evaluate(`fetch('/api/user/applications').then((r) => r.status)`);
  check(`${brand}: before the second factor the session opens nothing`, reach === 403, String(reach));
  check(`${brand}: the page names the account`, await m.text('You are signed in as')());
  await m.capture(`${brand}-10-factor`);
  await m.click('Use a passkey');
  await m.waitFor(m.text('Continue with passkey'), 'the sign-in with the new passkey', 120_000);
  await m.capture(`${brand}-10-sign-in`);
  await m.click('Continue with passkey');
  await m.waitFor(`!!document.querySelector('.ky-sidebar')`, 'the member’s apps', 60_000);
  await m.capture(`${brand}-10-apps`);
  const memberLogins = m.all().filter((r) => r.method === 'POST' && r.url.endsWith('/api/auth/opaque/login/finish') && r.status === 200).length;
  check(`${brand}: the apps opened through two real sign-ins`, memberLogins === 2, String(memberLogins));
  const { url: appURL } = await (await control('first-app', 'POST')).json();
  await m.evaluate(`location.href = ${JSON.stringify(appURL)}`);
  await m.waitFor(m.text('Set up encryption'), 'the member’s encryption set-up');
  await m.click('Set up encryption');
  await m.waitFor(`!!document.querySelector('#handoff-kit-confirm')`, 'the member’s Emergency Kit');
  await m.type('#handoff-kit-confirm', await m.evaluate(`document.querySelector('.alert-box code').textContent`));
  await m.click('Finish & continue');
  const memberConfirms = async () => {
    await m.waitFor(`!!document.querySelector('#admin-stepup-password') && !document.querySelector('.step-up-card [role=status]')`, 'the member’s confirmation');
    await m.type('#admin-stepup-password', chosen);
    await m.click('Continue');
  };
  await memberConfirms();
  if (brand === 'ky') { // self-hosted asks before it makes each app's first key
    await m.waitFor(m.text('Enable encryption for'), 'the app’s first key', 60_000);
    await m.click('Enable encryption for KyVault');
    await memberConfirms();
  }
  await m.waitFor(m.text('Signed in to the app'), 'the member’s first app', 60_000);
  const opened = await (await control('first-app')).json();
  check(`${brand}: an invited member gets from the link to an open app`, opened.delivered === true, JSON.stringify(opened));
  check(`${brand}: no request carried the member’s password`, !m.all().some((r) => r.body.includes(chosen) || r.url.includes(encodeURIComponent(chosen))));
  await m.close();
  await fetch(fx.origin + '/__fixture/stop', { method: 'POST', headers: { Authorization: 'Bearer ' + fx.control } });
  await new Promise((r) => fx.go.on('exit', r));
}

console.log(failed ? 'FAIL' : 'PASS');
process.exit(failed ? 1 : 0);
