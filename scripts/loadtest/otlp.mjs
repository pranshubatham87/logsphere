// Ingestion service: OpenTelemetry logs, POST /v1/ingest/otlp/v1/logs (OTLP/HTTP, JSON encoding).
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, rid, pick, usageEvents, settle } from './lib.mjs';
import { randomBytes } from 'node:crypto';

const args = parseArgs(process.argv.slice(2));
if (args.help) helpAndExit(`Usage: node otlp.mjs [options]
Sends OTLP JSON requests with --batch log records (default 10). Default connections: 24.
  --no-verify             skip the post-run accepted-versus-counted check`);
const noVerify = args.noVerify === true;

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);
const severities = [['INFO', 9], ['INFO', 9], ['WARN', 13], ['ERROR', 17], ['DEBUG', 5]];

function record() {
  const [text, number] = pick(severities);
  return {
    timeUnixNano: String(BigInt(Date.now()) * 1_000_000n),
    severityText: text, severityNumber: number,
    body: { stringValue: `otlp message ${rid()}` },
    traceId: randomBytes(16).toString('hex'), spanId: randomBytes(8).toString('hex'),
    attributes: [{ key: 'order_id', value: { stringValue: `ORD-${Math.floor(Math.random() * 1e6)}` } },
                 { key: 'amount', value: { intValue: String(Math.floor(Math.random() * 1000)) } }],
  };
}

const requests = tenants.map((tenant) => ({
  method: 'POST',
  path: '/v1/ingest/otlp/v1/logs',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${tenant.ingest_key}`, 'x-logsphere-environment': 'production' },
  setupRequest(req) {
    req.body = JSON.stringify({ resourceLogs: [{
      resource: { attributes: [{ key: 'service.name', value: { stringValue: pick(['checkout', 'payments', 'gateway']) } }] },
      scopeLogs: [{ scope: { name: 'loadtest' }, logRecords: Array.from({ length: args.batch }, record) }],
    }] });
    return req;
  },
}));

const total = async () => (await Promise.all(tenants.map((t) => usageEvents(state, t)))).reduce((a, b) => a + b, 0);
const before = noVerify ? 0 : await total();
const summary = await run('otlp', args, { url: state.urls.ingestion, connections: 24, requests });

if (!noVerify) {
  const accepted = (summary.statusCodes['200'] ?? 0) * args.batch;
  console.log(`\nwaiting for the worker to finish; accepted events (HTTP 200): ${accepted.toLocaleString()}`);
  const { value, settled } = await settle(total, { quietSeconds: 10, maxSeconds: 600 });
  const counted = value - before;
  console.log(`counted by the platform: ${counted.toLocaleString()} (${settled ? 'settled' : 'NOT settled'})`);
  console.log(counted === accepted ? 'RESULT: every accepted record was processed exactly once.'
    : `RESULT: accepted ${accepted.toLocaleString()} vs counted ${counted.toLocaleString()}: difference ${(counted - accepted).toLocaleString()}`);
}
