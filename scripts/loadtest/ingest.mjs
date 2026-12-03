// Ingestion service: POST /v1/ingest/logs (native JSON batches).
// After the run it waits for the worker to finish and checks that every accepted event was counted.
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, makeEvent, rid, usageEvents, settle } from './lib.mjs';

const args = parseArgs(process.argv.slice(2), { connections: undefined });
if (args.help) helpAndExit(`Usage: node ingest.mjs [options]
Sends batches of --batch events (default 10) with a unique Idempotency-Key per request, spread over all tenants.
Default connections: 24 (the server allows 32 concurrent requests per client address).
  --batch N               events per request (default 10)
  --no-verify             skip the post-run accepted-versus-counted check`);
const noVerify = args.noVerify === true;

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);

const requests = tenants.map((tenant) => ({
  method: 'POST',
  path: '/v1/ingest/logs',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${tenant.ingest_key}` },
  setupRequest(req) {
    req.body = JSON.stringify({ environment: 'production', events: Array.from({ length: args.batch }, makeEvent) });
    req.headers = { ...req.headers, 'idempotency-key': `lt-${rid()}` };
    return req;
  },
}));

const before = noVerify ? 0 : (await Promise.all(tenants.map((t) => usageEvents(state, t)))).reduce((a, b) => a + b, 0);
const summary = await run('ingest', args, { url: state.urls.ingestion, connections: 24, requests });

if (!noVerify) {
  const accepted = (summary.statusCodes['202'] ?? 0) * args.batch;
  console.log(`\nwaiting for the worker to finish (up to 10 minutes); accepted events: ${accepted.toLocaleString()}`);
  const total = async () => (await Promise.all(tenants.map((t) => usageEvents(state, t)))).reduce((a, b) => a + b, 0);
  const { value, settled } = await settle(total, { quietSeconds: 10, maxSeconds: 600 });
  const counted = value - before;
  console.log(`counted by the platform: ${counted.toLocaleString()} (${settled ? 'settled' : 'NOT settled: still changing'})`);
  if (counted === accepted) console.log('RESULT: every accepted event was processed exactly once.');
  else if (counted < accepted) console.log(`RESULT: ${(accepted - counted).toLocaleString()} accepted events not (yet) counted: loss or backlog still draining.`);
  else console.log(`RESULT: ${(counted - accepted).toLocaleString()} MORE events counted than accepted: duplicates or other traffic.`);
}
