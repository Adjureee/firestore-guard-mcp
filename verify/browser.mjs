// Drives an installed Edge or Chrome through its debugging port, so the project needs no browser package.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const BROWSERS = [
  process.env.BROWSER_PATH,
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
];

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.jpg': 'image/jpeg', '.xml': 'application/xml', '.txt': 'text/plain' };
/** Serves a folder the way vercel.json asks: clean URLs, no trailing slash, 404.html for the rest. */
export function serve(root, port = 0) {
  root = root instanceof URL ? fileURLToPath(root) : resolve(root);
  const server = createServer((req, res) => {
    let path = '/malformed-address';
    try {
      path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    } catch {}
    const file = [path, `${path}.html`, join(path, 'index.html')].map((p) => resolve(root, `.${p}`.replaceAll('\\', '/')))
      .find((f) => (f + sep).startsWith(root + sep) && existsSync(f) && statSync(f).isFile());
    res.writeHead(file ? 200 : 404, { 'content-type': TYPES[extname(file ?? '404.html')] ?? 'application/octet-stream' });
    res.end(readFileSync(file ?? join(root, '404.html')));
  });
  return new Promise((done) => server.listen(port, '127.0.0.1', () => done({ url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() })));
}

/** Starts a hidden browser with an empty profile. Closing it removes both. Very tall pictures need `gpu` off. */
export async function launch({ gpu = false } = {}) {
  const path = BROWSERS.find((candidate) => candidate && existsSync(candidate));
  if (!path) throw new Error('No Edge or Chrome found. Set BROWSER_PATH to one.');
  const profile = mkdtempSync(join(tmpdir(), 'fg-site-'));
  const child = spawn(path, ['--headless=new', '--mute-audio', '--no-first-run', ...(gpu ? [] : ['--disable-gpu']), '--hide-scrollbars=false', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const endpoint = await new Promise((done, fail) => {
    let log = '';
    child.stderr.on('data', (d) => { log += d; const m = /DevTools listening on (ws:\S+)/.exec(log); if (m) done(m[1]); });
    child.on('exit', () => fail(new Error('browser exited: ' + log)));
    setTimeout(() => fail(new Error('browser did not start')), 20_000).unref();
  });
  const ws = new WebSocket(endpoint);
  await new Promise((done) => { ws.onopen = done; });
  let id = 0; const waiting = new Map(); const listeners = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id) { const w = waiting.get(msg.id); waiting.delete(msg.id); msg.error ? w.fail(new Error(w.method + ': ' + msg.error.message)) : w.done(msg.result); }
    else for (const l of listeners) l(msg);
  };
  const send = (method, params = {}, sessionId) => new Promise((done, fail) => { id += 1; waiting.set(id, { done, fail, method }); ws.send(JSON.stringify({ id, method, params, sessionId })); });
  async function page({ width, height, mobile = false, reducedMotion = false, scale = 1, noScript = false }) {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank', newWindow: true });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const s = (m, p) => send(m, p, sessionId);
    const problems = []; const requests = []; let loaded;
    listeners.push((msg) => {
      if (msg.sessionId !== sessionId) return;
      if (msg.method === 'Runtime.exceptionThrown') problems.push('exception: ' + (msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text));
      if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning', 'assert'].includes(msg.params.type)) problems.push('console.' + msg.params.type + ': ' + msg.params.args.map((a) => a.value ?? a.description).join(' '));
      if (msg.method === 'Log.entryAdded' && ['error', 'warning'].includes(msg.params.entry.level)) problems.push('log: ' + msg.params.entry.text + ' ' + (msg.params.entry.url ?? ''));
      if (msg.method === 'Network.requestWillBeSent') requests.push(msg.params.request.url);
      if (msg.method === 'Page.loadEventFired') loaded?.();
    });
    await Promise.all([s('Page.enable'), s('Runtime.enable'), s('Log.enable'), s('Network.enable'), s('DOM.enable'), s('Emulation.setFocusEmulationEnabled', { enabled: true })]);
    await s('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile });
    if (mobile) await s('Emulation.setTouchEmulationEnabled', { enabled: true });
    if (reducedMotion) await s('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    if (noScript) await s('Emulation.setScriptExecutionDisabled', { value: true });
    const api = {
      send: s, problems, requests, overflow: () => api.eval(`document.documentElement.scrollWidth - ${width}`),
      async goto(url) { const wait = new Promise((d) => { loaded = d; }); await s('Page.navigate', { url }); await wait; if (!noScript) await api.eval('document.fonts.ready.then(() => 1)'); },
      async eval(code, userGesture = true) {
        const r = await s('Runtime.evaluate', { expression: typeof code === 'function' ? `(${code})()` : code, awaitPromise: true, returnByValue: true, userGesture });
        if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
        return r.result.value;
      },
      async click(selector) {
        // Aims only when the target has stopped moving, so smooth scrolling cannot carry it away.
        const p = await api.eval(`(async () => { const e = document.querySelector(${JSON.stringify(selector)}); const frame = () => ${noScript ? 'null' : 'new Promise(requestAnimationFrame)'}; for (let last, still = 0; still < 3; ) { e.scrollIntoView({ block: 'center', behavior: 'instant' }); await frame(); const { x, y } = e.getBoundingClientRect(); still = last === x + ',' + y ? still + 1 : 0; last = x + ',' + y; } const b = e.getBoundingClientRect(); const x = b.x + b.width / 2, y = b.y + b.height / 2; const hit = document.elementFromPoint(x, y); return { x, y, ok: !!hit && (e === hit || e.contains(hit)), hit: hit?.outerHTML.slice(0, 90) }; })()`);
        if (!p.ok) throw new Error(`${selector} is covered by ${p.hit}`);
        for (const type of ['mousePressed', 'mouseReleased']) await s('Input.dispatchMouseEvent', { type, x: p.x, y: p.y, button: 'left', clickCount: 1 });
      },
      async key(key, modifiers = 0) {
        const codes = { Tab: 9, Enter: 13, Escape: 27, ArrowLeft: 37, ArrowRight: 39, Home: 36, End: 35, ' ': 32 };
        const text = key === 'Enter' ? '\r' : key === ' ' ? ' ' : undefined;
        await s('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: codes[key], modifiers, text });
        await s('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: codes[key], modifiers });
      },
      type: (text) => s('Input.insertText', { text }),
      async shot(file, { full = false, clip } = {}) {
        const { data } = await s('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full, ...(clip && { clip: { ...clip, scale: 1 } }), ...(full && !clip && { clip: { ...(await s('Page.getLayoutMetrics')).cssContentSize, scale: 1 } }) });
        writeFileSync(file, Buffer.from(data, 'base64'));
      },
      close: () => send('Target.closeTarget', { targetId }),
    };
    return api;
  }
  return { page, async close() { await send('Browser.close').catch(() => {}); ws.close(); await new Promise((d) => (child.exitCode === null ? child.once('exit', d) : d())); try { rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch {} } };
}
/** Asks the page until it gives the expected answer. Returns the last answer. */
export async function until(page, code, expected, limit = 5000) {
  const end = Date.now() + limit;
  let answer;
  do {
    answer = await page.eval(code);
    if (JSON.stringify(answer) === JSON.stringify(expected)) break;
    await wait(50);
  } while (Date.now() < end);
  return answer;
}
export const wait = (ms) => new Promise((d) => setTimeout(d, ms));
