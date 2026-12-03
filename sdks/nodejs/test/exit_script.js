// Run by client.test.js: logs and lets the event loop run empty.
import { LogSphereClient } from '../src/index.js';

const client = new LogSphereClient({
  apiKey: 'ls_ingest_abc_secret',
  endpoint: process.argv[2],
  flushIntervalMs: 60_000,
  shutdownTimeoutMs: Number(process.argv[3] ?? 3000),
  backoffBaseMs: 50,
  warn: () => {},
});
client.info('bye 1');
client.info('bye 2');
