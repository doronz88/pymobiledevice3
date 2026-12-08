import { chromium } from 'playwright-core';
import { FORM, finish, otherSite, step, thrown } from './check.mjs';

const browser = await chromium.connectOverCDP(`http://127.0.0.1:${process.argv[2]}`, { timeout: 30000 });
const page = browser.contexts()[0].pages()[0];
page.setDefaultTimeout(20000);
const url = otherSite(page.url());

await step('goto another site answers with its response', url, async () => (await page.goto(url)).url());
await step('the page is the one navigated to', url, () => page.url());
await step('an async function is awaited', 42, () => page.evaluate(async () => (await Promise.resolve(41)) + 1));
await step('a promise settles to its value', { a: [1, 2] }, () => page.evaluate(() => new Promise((r) => setTimeout(() => r({ a: [1, 2] }), 50))));
await step('a rejection throws', 'boom', () => thrown(page.evaluate(() => Promise.reject(new Error('boom')))));
await step('a throw throws', 'boom', () => thrown(page.evaluate(() => { throw new Error('boom'); })));
await step('a handle is usable', 'BODY', async () => (await page.evaluateHandle(() => document.body)).evaluate((b) => b.tagName));
await step('fill and click reach the page', 'hello', async () => {
  await page.evaluate(FORM);
  await page.locator('#q').fill('hello');
  await page.locator('#b').click();
  return page.evaluate(() => window.clicked);
});
await step('reload answers with its response', url, async () => (await page.reload()).url());
await step('goto back answers with its response', otherSite(url), async () => (await page.goto(otherSite(url))).url());
await step('the new document is evaluated', new URL(otherSite(url)).host, () => page.evaluate(() => location.host));
await browser.close();
finish();
