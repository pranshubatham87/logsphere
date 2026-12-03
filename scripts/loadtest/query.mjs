// Query service: POST /v1/logs/search, /v1/logs/aggregate, /v1/logs/fields (authorized with a personal access token).
// Run ingest.mjs first so there is data to search.
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, bearer, pick } from './lib.mjs';

const args = parseArgs(process.argv.slice(2));
if (args.help) helpAndExit(`Usage: node query.mjs [options]
A mix of search (text, level and attribute filters), aggregate and field discovery. Default connections: 16
(the plan limits concurrent queries per organization; enterprise allows 25, so 429 means the limit works).`);

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);

function timeRange() {
  const now = Date.now();
  return { from: new Date(now - 3_600_000).toISOString(), to: new Date(now + 60_000).toISOString() };
}

const requests = tenants.flatMap((tenant) => {
  const base = { method: 'POST', headers: { 'content-type': 'application/json', ...bearer(tenant.pat) } };
  const search = (filters, text) => ({ ...base, path: '/v1/logs/search',
    setupRequest(req) { req.body = JSON.stringify({ project_id: tenant.project_id, time_range: timeRange(), filters: filters(), search_text: text?.(), limit: 50 }); return req; } });
  return [
    search(() => [], undefined),
    search(() => [{ field: 'level', operator: 'equals', value: pick(['ERROR', 'WARN', 'INFO']) }]),
    search(() => [{ field: 'service', operator: 'equals', value: pick(['checkout', 'payments', 'gateway']) }], () => pick(['payment', 'order', 'cache'])),
    search(() => [{ field: 'attributes.amount', operator: 'gt', value: Math.floor(Math.random() * 900) }]),
    { ...base, path: '/v1/logs/aggregate', setupRequest(req) {
      req.body = JSON.stringify({ project_id: tenant.project_id, time_range: timeRange(), interval_seconds: 60, group_by: 'level' }); return req; } },
    { ...base, path: '/v1/logs/fields', setupRequest(req) {
      req.body = JSON.stringify({ project_id: tenant.project_id, time_range: timeRange() }); return req; } },
  ];
});

await run('query', args, { url: state.urls.query, connections: 16, requests });
