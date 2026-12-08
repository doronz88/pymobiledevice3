import CDP from 'chrome-remote-interface';
import { finish, step } from './check.mjs';

// The per-page endpoint, the way a hand-written client uses it: only Runtime enabled (#2249).
const port = Number(process.argv[2]);
const target = (await CDP.List({ port })).find((entry) => entry.type === 'page');
// local: true - the bridge does not serve /json/protocol.
const client = await CDP({ port, target, local: true });
const contexts = [];
client.Runtime.executionContextCreated(({ context }) => contexts.push(context));
await client.Runtime.enable();
for (let waited = 0; !contexts.length && waited < 5000; waited += 100) await new Promise((r) => setTimeout(r, 100));

const evaluate = (expression, contextId) => client.Runtime.evaluate({ expression, awaitPromise: true, returnByValue: true, contextId });
await step('Runtime.enable alone announces the default context', true, () => contexts.some((context) => context.auxData?.isDefault));
await step('evaluate awaits a promise', { n: 42 }, async () => (await evaluate('new Promise(r => setTimeout(() => r({ n: 42 }), 50))')).result.value);
await step('evaluate runs in the announced context', 2, async () => (await evaluate('Promise.resolve(2)', contexts[0]?.id)).result.value);
await step('a rejection carries exceptionDetails', 'Error: boom', async () => (await evaluate('Promise.reject(new Error("boom"))')).exceptionDetails?.exception.description);
await client.close();
finish();
