// Concurrent-user simulation across services at the same time.
//   writers (ingest) + searchers (query) + dashboard users (control) + usage/alert viewers
// Each group is its own autocannon run; all run together. Use --duration for a time-boxed test.
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, makeEvent, rid, bearer, login, pick, classify } from './lib.mjs';

const args = parseArgs(process.argv.slice(2), { profile: 'smoke' });
if (args.help) helpAndExit(`Usage: node users.mjs [--users N] [options]
Simulates N concurrent virtual users (default 60) split into:
  ~20% writers (capped at 30 connections: the server allows 32 per client address), ~45% log searchers,
  ~20% dashboard users, ~15% usage/alert viewers.
--amount / --profile are per whole simulation (split by group size); --duration S runs every group for S seconds.`);

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);
const users = args.users ?? 60;
const share = (f, min = 1) => Math.max(min, Math.round(users * f));
const groups = {
  writers: Math.min(30, share(0.2)),
  searchers: share(0.45),
  dashboard: share(0.2),
  viewers: share(0.15),
};
const totalUsers = Object.values(groups).reduce((a, b) => a + b, 0);
const amountFor = (n) => (args.amount === undefined ? undefined : Math.max(100, Math.round((args.amount * n) / totalUsers)));
const groupArgs = (n) => ({ ...args, connections: n, amount: amountFor(n) });

const sessions = new Map();
const range = () => ({ from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date(Date.now() + 60_000).toISOString() });

const writerRequests = tenants.map((t) => ({
  method: 'POST', path: '/v1/ingest/logs',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${t.ingest_key}` },
  setupRequest(req) {
    req.body = JSON.stringify({ environment: 'production', events: Array.from({ length: args.batch }, makeEvent) });
    req.headers = { ...req.headers, 'idempotency-key': `lt-${rid()}` };
    return req;
  },
}));

const searcherRequests = tenants.map((t) => ({
  method: 'POST', path: '/v1/logs/search', headers: { 'content-type': 'application/json', ...bearer(t.pat) },
  setupRequest(req) {
    req.body = JSON.stringify({ project_id: t.project_id, time_range: range(), limit: 50,
      filters: Math.random() < 0.5 ? [] : [{ field: 'level', operator: 'equals', value: pick(['ERROR', 'WARN', 'INFO']) }] });
    return req;
  },
}));

const dashboardRequests = () => tenants.flatMap((t) => {
  const get = (path) => ({ method: 'GET', path, setupRequest(req) { req.headers = bearer(sessions.get(t.email)); return req; } });
  return [get('/v1/users/me'), get('/v1/organizations'), get('/v1/projects'), get(`/v1/projects/${t.project_id}/api-keys`)];
});

const viewerRequests = tenants.flatMap((t) => [
  { method: 'GET', headers: bearer(t.pat), setupRequest(req) {
    const to = new Date(Date.now() + 3_600_000).toISOString(); const from = new Date(Date.now() - 86_400_000).toISOString();
    req.path = `/v1/projects/${t.project_id}/usage?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&interval=hour`; return req; } },
]);
const alertViewerRequests = tenants.map((t) => ({ method: 'GET', path: `/v1/projects/${t.project_id}/alerts`, headers: bearer(t.pat) }));

console.log(`simulating ${totalUsers} concurrent users: ${JSON.stringify(groups)} across ${tenants.length} tenant(s)`);
for (const t of tenants) sessions.set(t.email, await login(state, t));

const results = await Promise.all([
  run('users-writers', groupArgs(groups.writers), { url: state.urls.ingestion, connections: groups.writers, requests: writerRequests }),
  run('users-searchers', groupArgs(groups.searchers), { url: state.urls.query, connections: groups.searchers, requests: searcherRequests }),
  run('users-dashboard', groupArgs(groups.dashboard), { url: state.urls.control, connections: groups.dashboard, requests: dashboardRequests,
    chunkRequests: 50_000, refresh: async () => { for (const t of tenants) sessions.set(t.email, await login(state, t)); } }),
  run('users-usage-viewers', groupArgs(Math.ceil(groups.viewers / 2)), { url: state.urls.query, connections: Math.ceil(groups.viewers / 2), requests: viewerRequests }),
  run('users-alert-viewers', groupArgs(Math.floor(groups.viewers / 2) || 1), { url: state.urls.alerting, connections: Math.floor(groups.viewers / 2) || 1, requests: alertViewerRequests }),
]);

const all = {};
for (const r of results) for (const [code, n] of Object.entries(r.statusCodes)) all[code] = (all[code] ?? 0) + n;
const c = classify(all);
const failures = c.clientErrors + c.serverErrors + c.other + results.reduce((a, r) => a + r.connectionErrors + r.timeouts, 0);
console.log(`\n== ALL GROUPS == requests ${results.reduce((a, r) => a + r.requests, 0).toLocaleString()}, success ${c.ok.toLocaleString()}, 429 ${c.rateLimited.toLocaleString()}, 503 ${c.overloaded.toLocaleString()}, FAILURES ${failures.toLocaleString()}`);
process.exitCode = failures ? 1 : 0;
