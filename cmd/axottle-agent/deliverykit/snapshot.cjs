// Executed on stdin by Node inside Remnawave Subscription Page. The container's
// existing read token, page contents and page IDs never enter the host journal.
const { createHash } = require('node:crypto');
const { SubscriptionPageRawConfigSchema } = require('./dist/node_modules/@remnawave/subscription-page-types');

async function load(path) {
  const panel = process.env.REMNAWAVE_PANEL_URL.replace(/\/+$/, '').replace(/\/api$/, '');
  const response = await fetch(panel + '/api/subscription-page-configs' + path, {
    headers: {
      Authorization: 'Bearer ' + process.env.REMNAWAVE_API_TOKEN,
      'X-Forwarded-Proto': 'https',
      'X-Forwarded-For': '127.0.0.1',
    },
    signal: AbortSignal.timeout(6000),
    redirect: 'error',
  });
  if (!response.ok) throw Error();
  return (await response.json()).response;
}

async function snapshot() {
  const ids = (await load('')).configs.map((page) => page.uuid).sort();
  if (!ids.length || new Set(ids).size !== ids.length) throw Error();

  // The list endpoint omits config. Validate each full page with the same
  // schema as the running worker before considering a graceful reload.
  const hash = createHash('sha256');
  for (const id of ids) {
    if (!/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(id)) throw Error();
    const page = await load('/' + id);
    if (page.uuid !== id) throw Error();
    const parsed = await SubscriptionPageRawConfigSchema.safeParseAsync(page.config);
    if (!parsed.success || !parsed.data.platforms ||
        typeof parsed.data.baseSettings?.hideGetLinkButton !== 'boolean') throw Error();
    hash.update(JSON.stringify([id, parsed.data]));
  }
  console.log(JSON.stringify({ size: ids.length, digest: hash.digest('hex') }));
}
snapshot().catch(() => {
  console.error('Subscription page validation failed');
  process.exitCode = 1;
});
