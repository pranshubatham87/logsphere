// Shared helpers for the LogSphere autocannon load tests.
// Local use only: every script refuses a non-loopback target unless --allow-remote is given.

import autocannon from 'autocannon';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';

const HERE = dirname(fileURLToPath(import.meta.url));
export const STATE_FILE = join(HERE, '.state', 'state.json');
const RESULTS_DIR = join(HERE, 'results');
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

// Request counts. "millions" and "stress" are the large presets.
export const PROFILES = { smoke: 2_000, load: 100_000, million: 1_000_000, stress: 5_000_000 };
// A user access token lives 15 minutes; long runs are split into chunks of this many requests.
const CHUNK_REQUESTS = 200_000;

export function parseArgs(argv = process.argv.slice(2), defaults = {}) {
  const out = { profile: 'smoke', connections: undefined, duration: undefined, amount: undefined,
    batch: 10, tenants: undefined, rate: undefined, pipelining: 1, timeout: 30,
    allowRemote: false, help: false, ...defaults };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => argv[++i];
    switch (arg) {
      case '--profile': out.profile = next(); break;
      case '--amount': case '-a': out.amount = Number(next()); break;
      case '--duration': case '-d': out.duration = Number(next()); break;
      case '--connections': case '-c': out.connections = Number(next()); break;
      case '--batch': out.batch = Number(next()); break;
      case '--tenants': out.tenants = Number(next()); break;
      case '--rate': out.rate = Number(next()); break;
      case '--pipelining': out.pipelining = Number(next()); break;
      case '--timeout': out.timeout = Number(next()); break;
      case '--users': out.users = Number(next()); break;
      case '--allow-remote': out.allowRemote = true; break;
      case '--no-verify': out.noVerify = true; break;
      case '--help': case '-h': out.help = true; break;
      default: console.error(`unknown option ${arg}`); process.exit(2);
    }
  }
  if (out.amount === undefined && out.duration === undefined) {
    if (!(out.profile in PROFILES)) { console.error(`unknown profile ${out.profile}; use ${Object.keys(PROFILES).join(', ')}`); process.exit(2); }
    out.amount = PROFILES[out.profile];
  }
  for (const key of ['amount', 'duration', 'connections', 'batch', 'tenants', 'rate', 'pipelining', 'timeout', 'users']) {
    if (out[key] !== undefined && (!Number.isFinite(out[key]) || out[key] <= 0)) { console.error(`--${key} must be a positive number`); process.exit(2); }
  }
  return out;
}

export const COMMON_HELP = `
Options:
  --profile smoke|load|million|stress   requests: 2,000 | 100,000 | 1,000,000 | 5,000,000   (default smoke)
  --amount N, -a N        exact number of requests (overrides --profile)
  --duration S, -d S      run for S seconds instead of a request count
  --connections N, -c N   concurrent connections (default depends on the service)
  --tenants N             use only the first N tenants from setup (default all)
  --rate N                cap on requests per second for the whole run
  --timeout S             per-request timeout in seconds (default 30)
  --allow-remote          allow a non-local target (a test system you own; never production)
`;

export function loadState() {
  if (!existsSync(STATE_FILE)) {
    console.error('No .state/state.json. Create test tenants first:\n  uv run --no-sync python scripts/loadtest/setup_accounts.py --tenants 4');
    process.exit(2);
  }
  return JSON.parse(readFileSync(STATE_FILE, 'utf8'));
}

export function tenantsFor(state, args) {
  const count = args.tenants ?? state.tenants.length;
  return state.tenants.slice(0, Math.min(count, state.tenants.length));
}

export function assertLocal(state, args) {
  if (args.allowRemote) return;
  for (const [name, url] of Object.entries(state.urls)) {
    if (!LOOPBACK.has(new URL(url).hostname)) {
      console.error(`${name} target ${url} is not local. Refusing. Use --allow-remote only for a system you own.`);
      process.exit(2);
    }
  }
}

export function rid() { return randomBytes(8).toString('hex'); }
export function pick(list) { return list[Math.floor(Math.random() * list.length)]; }

const LEVELS = ['INFO', 'INFO', 'INFO', 'INFO', 'DEBUG', 'WARN', 'ERROR'];
const SERVICES = ['checkout', 'payments', 'inventory', 'gateway', 'search'];
const MESSAGES = ['order created', 'payment authorized', 'cache miss', 'request completed', 'retrying upstream call', 'payment failed'];

export function makeEvent() {
  return {
    event_id: `lt-${rid()}`,
    timestamp: new Date().toISOString(),
    level: pick(LEVELS),
    service: pick(SERVICES),
    message: `${pick(MESSAGES)} ${rid()}`,
    trace_id: randomBytes(16).toString('hex'),
    attributes: { order_id: `ORD-${Math.floor(Math.random() * 1e6)}`, amount: Math.floor(Math.random() * 1000), region: pick(['eu', 'us', 'ap']), duration_ms: Math.floor(Math.random() * 900) },
  };
}

export const bearer = (token) => ({ authorization: `Bearer ${token}` });

export async function api(base, path, { method = 'GET', headers = {}, body } = {}) {
  const response = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(30_000),
  });
  const text = await response.text();
  let json; try { json = text ? JSON.parse(text) : undefined; } catch { json = undefined; }
  return { status: response.status, json };
}

export async function login(state, tenant) {
  const { status, json } = await api(state.urls.control, '/v1/auth/login', {
    method: 'POST', body: { email: tenant.email, password: tenant.password } });
  if (status !== 200 || !json?.access_token) throw new Error(`login failed (HTTP ${status})`);
  return json.access_token;
}

export async function usageEvents(state, tenant) {
  const to = new Date(Date.now() + 3_600_000).toISOString();
  const from = new Date(Date.now() - 48 * 3_600_000).toISOString();
  const { status, json } = await api(state.urls.query,
    `/v1/projects/${tenant.project_id}/usage?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&interval=hour`,
    { headers: bearer(tenant.pat) });
  if (status !== 200) throw new Error(`usage query failed (HTTP ${status})`);
  return json.totals.events;
}

const emptyTotals = () => ({ requests: 0, byStatus: {}, errors: 0, timeouts: 0, bytes: 0, seconds: 0,
  latencyAvgWeighted: 0, p50: 0, p90: 0, p99: 0, p999: 0, max: 0, rpsMax: 0, chunks: 0 });

// Status classes. 2xx is success; 429 and 503 are the platform protecting itself (expected
// under overload); anything else is reported as a failure.
export function classify(byStatus) {
  const c = { ok: 0, rateLimited: 0, overloaded: 0, clientErrors: 0, serverErrors: 0, other: 0 };
  for (const [code, count] of Object.entries(byStatus)) {
    const n = Number(code);
    if (n >= 200 && n < 300) c.ok += count;
    else if (n === 429) c.rateLimited += count;
    else if (n === 503) c.overloaded += count;
    else if (n >= 400 && n < 500) c.clientErrors += count;
    else if (n >= 500) c.serverErrors += count;
    else c.other += count;
  }
  return c;
}

/** Run autocannon, in chunks when large, and print one combined summary. */
export async function run(name, args, { url, connections, requests, refresh, onChunk, chunkRequests = CHUNK_REQUESTS }) {
  const totals = emptyTotals();
  const total = args.amount;
  let remaining = total;
  const started = Date.now();
  let progressTimer;
  do {
    const chunk = total === undefined ? undefined : Math.min(remaining, chunkRequests);
    if (refresh) await refresh();
    const options = {
      url, connections: args.connections ?? connections, pipelining: args.pipelining,
      timeout: args.timeout, requests: typeof requests === 'function' ? requests() : requests,
      ...(chunk !== undefined ? { amount: chunk } : { duration: args.duration }),
      ...(args.rate ? { overallRate: args.rate } : {}),
    };
    const instance = autocannon(options);
    let done = 0;
    instance.on('tick', (tick) => { done += typeof tick === 'object' ? (tick.counter ?? 0) : Number(tick) || 0; });
    // One short progress line every 15 seconds, not a flood.
    progressTimer = setInterval(() => console.log(`  ${name}: ${done.toLocaleString()} requests so far in this chunk, ${Math.round((Date.now() - started) / 1000)}s elapsed`), 15_000);
    let result;
    try { result = await instance; } finally { clearInterval(progressTimer); }
    totals.chunks++;
    totals.requests += result.requests.total;
    totals.errors += result.errors; totals.timeouts += result.timeouts;
    totals.bytes += result.throughput.total;
    totals.seconds += result.duration;
    totals.latencyAvgWeighted += result.latency.average * result.requests.total;
    for (const key of ['p50', 'p90', 'p99', 'max']) totals[key] = Math.max(totals[key], result.latency[key]);
    totals.p999 = Math.max(totals.p999, result.latency.p99_9 ?? 0);
    totals.rpsMax = Math.max(totals.rpsMax, result.requests.max);
    for (const [code, stat] of Object.entries(result.statusCodeStats ?? {})) {
      totals.byStatus[code] = (totals.byStatus[code] ?? 0) + stat.count;
    }
    if (onChunk) await onChunk(result);
    if (chunk !== undefined) remaining -= chunk;
  } while (remaining > 0);
  const classes = classify(totals.byStatus);
  const summary = {
    name, finishedAt: new Date().toISOString(), wallSeconds: (Date.now() - started) / 1000,
    requests: totals.requests, requestsPerSecond: Math.round(totals.requests / Math.max(totals.seconds, 0.001)),
    peakRequestsPerSecond: totals.rpsMax,
    latencyMs: { average: +(totals.latencyAvgWeighted / Math.max(totals.requests, 1)).toFixed(2),
      p50: totals.p50, p90: totals.p90, p99: totals.p99, p99_9: totals.p999, max: totals.max,
      note: 'percentiles are the worst chunk, not exact over the whole run' },
    statusCodes: totals.byStatus, classes, connectionErrors: totals.errors, timeouts: totals.timeouts,
    megabytes: +(totals.bytes / 1e6).toFixed(1), chunks: totals.chunks,
  };
  printSummary(summary);
  saveResult(summary);
  return summary;
}

export function printSummary(s) {
  const c = s.classes;
  console.log(`\n== ${s.name} ==`);
  console.log(`requests: ${s.requests.toLocaleString()} in ${s.wallSeconds.toFixed(1)}s  (${s.requestsPerSecond.toLocaleString()} req/s average, peak ${s.peakRequestsPerSecond})`);
  console.log(`latency ms: avg ${s.latencyMs.average}  p50 ${s.latencyMs.p50}  p90 ${s.latencyMs.p90}  p99 ${s.latencyMs.p99}  p99.9 ${s.latencyMs.p99_9}  max ${s.latencyMs.max}   (${s.latencyMs.note})`);
  console.log(`status: ${JSON.stringify(s.statusCodes)}`);
  console.log(`  success ${c.ok.toLocaleString()} | rate-limited 429 ${c.rateLimited.toLocaleString()} (expected under overload) | overloaded 503 ${c.overloaded.toLocaleString()} (expected under overload)`);
  const bad = c.clientErrors + c.serverErrors + c.other + s.connectionErrors + s.timeouts;
  console.log(`  FAILURES (unexpected 4xx, 5xx, connection errors, timeouts): ${bad.toLocaleString()}${bad ? '   <-- investigate' : ''}`);
}

export function saveResult(summary) {
  mkdirSync(RESULTS_DIR, { recursive: true });
  const file = join(RESULTS_DIR, `${summary.name.replace(/[^a-z0-9-]/gi, '_')}-${Date.now()}.json`);
  writeFileSync(file, JSON.stringify(summary, null, 2));
}

export function helpAndExit(text) { console.log(text + COMMON_HELP); process.exit(0); }

/** Wait until a counter stops changing (used to let the worker finish after ingestion). */
export async function settle(read, { quietSeconds = 10, maxSeconds = 600, intervalMs = 2000 } = {}) {
  let last = await read(); let since = Date.now(); const start = Date.now();
  while (Date.now() - start < maxSeconds * 1000) {
    await new Promise((r) => setTimeout(r, intervalMs));
    const now = await read();
    if (now !== last) { last = now; since = Date.now(); }
    else if (Date.now() - since >= quietSeconds * 1000) return { value: last, settled: true };
  }
  return { value: last, settled: false };
}
