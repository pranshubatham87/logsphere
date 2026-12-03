// Query service, usage API: GET /v1/projects/{id}/usage.
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, bearer, pick } from './lib.mjs';

const args = parseArgs(process.argv.slice(2));
if (args.help) helpAndExit('Usage: node usage.mjs [options]\nRead-only usage queries (hour and day intervals). Default connections: 16.');

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);

const requests = tenants.map((tenant) => ({
  method: 'GET',
  headers: bearer(tenant.pat),
  setupRequest(req) {
    const to = new Date(Date.now() + 3_600_000).toISOString();
    const days = pick([1, 2, 7]);
    const from = new Date(Date.now() - days * 86_400_000).toISOString();
    req.path = `/v1/projects/${tenant.project_id}/usage?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&interval=${days > 2 ? 'day' : 'hour'}`;
    return req;
  },
}));

await run('usage', args, { url: state.urls.query, connections: 16, requests });
