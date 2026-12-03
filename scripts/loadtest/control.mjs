// Control-plane service: authenticated read traffic (the dashboard's calls), with a fresh session token per chunk.
// Login is deliberately not hammered: argon2 hashing is expensive by design and logins are throttled per address.
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, bearer, login } from './lib.mjs';

const args = parseArgs(process.argv.slice(2));
if (args.help) helpAndExit('Usage: node control.mjs [options]\nGET me, organizations, projects, members, keys, environments, mappings, audit events. Default connections: 16.');

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);
const sessions = new Map(); // tenant email -> access token (15 minute lifetime, refreshed per chunk)

const requests = () => tenants.flatMap((tenant) => {
  const headers = () => bearer(sessions.get(tenant.email));
  const get = (path) => ({ method: 'GET', path, setupRequest(req) { req.headers = headers(); return req; } });
  return [
    get('/v1/users/me'),
    get('/v1/organizations'),
    get('/v1/projects'),
    get(`/v1/organizations/${tenant.org_id}`),
    get(`/v1/organizations/${tenant.org_id}/members`),
    get(`/v1/organizations/${tenant.org_id}/audit-events`),
    get(`/v1/projects/${tenant.project_id}`),
    get(`/v1/projects/${tenant.project_id}/api-keys`),
    get(`/v1/projects/${tenant.project_id}/environments`),
    get(`/v1/projects/${tenant.project_id}/field-mappings`),
  ];
});

await run('control', args, {
  url: state.urls.control, connections: 16, requests, chunkRequests: 50_000,
  refresh: async () => { for (const t of tenants) sessions.set(t.email, await login(state, t)); },
});
