// Runs named steps against the bridge and exits non-zero if any of them is not what it should be.
import assert from 'node:assert/strict';

const failures = [];

export async function step(name, expected, fn) {
  try {
    assert.deepEqual(await fn(), expected);
  } catch (error) {
    failures.push(`${name}: ${String(error.message).replace(/\n+/g, ' ')}`);
  }
}

export const thrown = (promise) => promise.then(() => 'did not throw', (error) => /boom/.test(error.message) && 'boom');

export const otherSite = (url) => (url.includes('example.org') ? 'https://example.com/' : 'https://example.org/');

export const FORM = `document.body.innerHTML = '<input id="q"><button id="b" onclick="window.clicked = document.getElementById(\\'q\\').value">go</button>'`;

export function finish() {
  for (const failure of failures) console.log(failure);
  process.exit(failures.length ? 1 : 0);
}
