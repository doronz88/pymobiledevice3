import puppeteer from 'puppeteer-core';
import { FORM, finish, otherSite, step, thrown } from './check.mjs';

// defaultViewport: null - the bridge has no Emulation domain to set one with.
const browser = await puppeteer.connect({ browserURL: `http://127.0.0.1:${process.argv[2]}`, protocolTimeout: 20000, defaultViewport: null });
const page = (await browser.pages())[0];
page.setDefaultTimeout(20000);
const url = otherSite(page.url());

await step('goto another site answers with its response', 200, async () => (await page.goto(url)).status());
// A string is sent as Runtime.evaluate with awaitPromise (#2248); a function as callFunctionOn.
await step('a string expression is awaited', 7, () => page.evaluate('new Promise(r => setTimeout(() => r(7), 50))'));
await step('a string rejection throws', 'boom', () => thrown(page.evaluate('Promise.reject(new Error("boom"))')));
await step('an async function is awaited', 42, () => page.evaluate(async () => (await Promise.resolve(41)) + 1));
await step('a rejection throws', 'boom', () => thrown(page.evaluate(() => Promise.reject(new Error('boom')))));
await step('a handle is usable', 'BODY', async () => (await page.evaluateHandle(() => document.body)).evaluate((b) => b.tagName));
await step('type and click reach the page', 'hello', async () => {
  await page.evaluate(FORM);
  await page.type('#q', 'hello');
  await page.click('#b');
  return page.evaluate(() => window.clicked);
});
await step('reload answers with its response', 200, async () => (await page.reload()).status());
await browser.disconnect();
finish();
