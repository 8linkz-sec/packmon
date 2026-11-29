/* global process, setTimeout, fetch, WebSocket, console */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [browserPath, scriptPath] = process.argv.slice(2);
const source = await readFile(scriptPath, 'utf8');
const profile = await mkdtemp(join(tmpdir(), 'packmon-clipboard-browser-'));
const server = createServer((request, response) => {
  response.setHeader('Content-Type', 'text/html; charset=utf-8');
  response.end(`<!doctype html><html><body>
    <input id="new-api-key" value="pm_test_key" readonly>
    <button type="button" data-copy-target="#new-api-key" data-copy-status="#copy-status">Copy</button>
    <output id="copy-status" aria-live="polite"></output>
    <script>${source.replaceAll('</script', '<\\/script')}</script>
  </body></html>`);
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const pageURL = `http://127.0.0.1:${server.address().port}/`;
const browser = spawn(browserPath, [
  '--headless=new', '--no-sandbox', '--no-first-run', '--disable-background-networking',
  '--disable-component-update', '--disable-extensions', '--disable-sync',
  '--remote-debugging-port=0', `--user-data-dir=${profile}`, pageURL,
], { stdio: 'ignore' });
let socket;

async function waitForPort() {
  for (let attempt = 0; attempt < 150; attempt++) {
    try {
      const lines = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).trim().split('\n');
      return Number(lines[0]);
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw new Error('browser did not open its DevTools port');
}

async function connectPage(port) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const response = await fetch(`http://127.0.0.1:${port}/json/list`);
    const targets = await response.json();
    const target = targets.find((entry) => entry.type === 'page' && entry.url === pageURL);
    if (target) {
      const connection = new WebSocket(target.webSocketDebuggerUrl);
      await new Promise((resolve, reject) => {
        connection.addEventListener('open', resolve, { once: true });
        connection.addEventListener('error', reject, { once: true });
      });
      return connection;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('browser did not open the clipboard test page');
}

let nextID = 1;
const pending = new Map();
function send(method, params = {}) {
  const id = nextID++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
  });
}

async function evaluate(expression) {
  const reply = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (reply.exceptionDetails) {
    throw new Error(reply.exceptionDetails.exception?.description || reply.exceptionDetails.text);
  }
  return reply.result.value;
}

try {
  const port = await waitForPort();
  socket = await connectPage(port);
  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data);
    if (!message.id) return;
    const waiting = pending.get(message.id);
    if (!waiting) return;
    pending.delete(message.id);
    if (message.error) waiting.reject(new Error(message.error.message));
    else waiting.resolve(message.result);
  });

  for (let attempt = 0; attempt < 100; attempt++) {
    if (await evaluate("document.querySelector('#copy-status') !== null && document.readyState === 'complete'")) break;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.equal(await evaluate("document.querySelector('#copy-status') !== null"), true, 'clipboard page loaded');

  for (const mode of ['success', 'reject', 'throw']) {
    const rect = await evaluate(`(() => {
      window.copyCalls = [];
      window.copyErrors = [];
      window.addEventListener('unhandledrejection', (event) => window.copyErrors.push(String(event.reason)), { once: true });
      document.querySelector('#copy-status').textContent = '';
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
        writeText(value) {
          window.copyCalls.push({ value, active: navigator.userActivation.isActive });
          if ('${mode}' === 'throw') throw new Error('SecurityError');
          if ('${mode}' === 'reject') return Promise.reject(new Error('NotAllowedError'));
          return Promise.resolve();
        }
      }});
      const box = document.querySelector('button').getBoundingClientRect();
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    })()`);
    await send('Input.dispatchMouseEvent', { type: 'mousePressed', button: 'left', clickCount: 1, ...rect });
    await send('Input.dispatchMouseEvent', { type: 'mouseReleased', button: 'left', clickCount: 1, ...rect });
    const result = await evaluate(`(async () => {
      await new Promise((resolve) => setTimeout(resolve, 30));
      const input = document.querySelector('#new-api-key');
      return {
        calls: window.copyCalls,
        errors: window.copyErrors,
        status: document.querySelector('#copy-status').textContent,
        selected: input.selectionStart === 0 && input.selectionEnd === input.value.length,
      };
    })()`);
    assert.deepEqual(result.calls, [{ value: 'pm_test_key', active: true }], `${mode}: writeText must run in the activated click`);
    assert.deepEqual(result.errors, [], `${mode}: unhandled rejection`);
    assert.equal(result.status, mode === 'success' ? 'API key copied to clipboard.' : 'Copy failed. API key selected for manual copying.', `${mode}: status`);
    if (mode !== 'success') assert.equal(result.selected, true, `${mode}: manual copy selection`);
  }
  console.log('ok');
} finally {
  socket?.close();
  server.close();
  await new Promise((resolve) => {
    if (browser.exitCode !== null || browser.signalCode !== null) {
      resolve();
      return;
    }
    browser.once('exit', resolve);
    browser.kill();
  });
  await rm(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
