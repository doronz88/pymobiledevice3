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
await step('hover and double click reach the page', [1, 1], async () => {
  await page.evaluate(() => { document.body.innerHTML = '<div id="t" onmouseover="window.over = 1" ondblclick="window.twice = 1" style="width:80px;height:40px">t</div>'; });
  await page.locator('#t').hover();
  await page.locator('#t').dblclick();
  return page.evaluate(() => [window.over, window.twice]);
});
await step('a cookie is set and read back', 'v1', async () => {
  await page.context().addCookies([{ name: 'pmd3', value: 'v1', url }]);
  return (await page.context().cookies(url)).find((cookie) => cookie.name === 'pmd3')?.value;
});
await step('reload answers with its response', url, async () => (await page.reload()).url());
await step('goto back answers with its response', otherSite(url), async () => (await page.goto(otherSite(url))).url());
await step('the new document is evaluated', new URL(otherSite(url)).host, () => page.evaluate(() => location.host));
await step('a goto to an unreachable host rejects', true, async () => /net::ERR/.test(await page.goto('https://unreachable.invalid/').then(() => '', (error) => error.message)));
await step('an init script and an exposed function survive a navigation', [1, 5], async () => {
  await page.addInitScript(() => { window.early = 1; });
  await page.exposeFunction('add', (a, b) => a + b);
  await page.goto(url);
  return page.evaluate(async () => [window.early, await window.add(2, 3)]);
});
await step('a locator works after a goto to the same site', 'again', async () => {
  await page.goto(url);
  await page.setContent('<form onsubmit="window.sent = this.q.value; return false"><input name="q"></form>');
  await page.locator('input').fill('again');
  await page.locator('input').press('Enter');
  return page.evaluate(() => window.sent);
});
await step('a pushState is seen as a navigation', new URL('/pushed', url).href, async () => {
  await page.goto(url);
  await page.evaluate(() => history.pushState({}, '', '/pushed'));
  await page.waitForURL('**/pushed', { timeout: 5000 });
  return page.url();
});
await step('a new tab opens, works and closes', [new URL(otherSite(url)).host, 1], async () => {
  const tab = await page.context().newPage();
  await tab.goto(otherSite(url));
  const host = await tab.evaluate(() => location.host);
  await tab.close();
  return [host, page.context().pages().length];
});
await step('going back restores the previous page', url, async () => {
  await page.goto(url);
  await page.goto(otherSite(url));
  await page.goBack();
  return page.evaluate(() => location.href);
});
await step('a routed goto to another site is served by the route', 'mocked', async () => {
  const target = otherSite(page.url());
  await page.route(target, (route) => route.fulfill({ contentType: 'text/html', body: '<title>mocked</title>' }));
  await page.goto(target);
  await page.unroute(target);
  return page.title();
});
await browser.close();
finish();
