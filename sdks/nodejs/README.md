# LogSphere SDK for Node.js

Zero runtime dependencies, Node 20 or newer (tested on 26), ES modules with `.d.ts` types.

```js
import { LogSphereClient, captureConsole } from '@logsphere/sdk';

const logs = new LogSphereClient({
  apiKey: process.env.LOGSPHERE_KEY,
  endpoint: 'https://ingest.example.com',
  service: 'checkout',
  environment: 'production',
});
logs.info('order placed', { orderId: 42 });
captureConsole(logs);            // optional: also ship console.log/warn/error
process.on('SIGTERM', async () => { await logs.close(3000); process.exit(0); });
```

Also: `logs.child({ request_id })`, `pinoDestination(logs)` for pino, `logs.stats()`.

## What is guaranteed

- Logging calls never block on the network and never throw. They return `false` when the event was dropped (and count it by reason in `stats().dropped`).
- The queue is bounded by count and bytes. Overflow drops the newest (default) or oldest event.
- Batches are cut by count (500), bytes (about 1 MB) and time (2 s). One request is in flight at a time over a keep-alive connection.
- Each event has a stable `event_id`; each batch has one `Idempotency-Key` that is the same across its retries, so the server deduplicates resends.
- Only HTTP 202 is an acknowledgement. 408, 425, 429 and 5xx (except 501, 505) and network errors are retried with exponential backoff and jitter; `Retry-After` is honoured and also pauses later batches. 413 splits the batch. Other 4xx, 200 and redirects are permanent: the events are dropped and counted, never retried, redirects are never followed.
- `flush(ms)` and `close(ms)` always resolve within their deadline; they resolve `true` only if everything was delivered and nothing was lost since the last report.
- Pending events get one bounded flush when the event loop empties (`beforeExit`).
- Events are repaired to meet the server's rules (NUL, key length and characters, field count, depth, number range, lone surrogates, repeated ids), so one odd event cannot make the server refuse a whole batch.
- Plain `http` to a non-local host is refused unless `allowInsecureHttp: true`. The key is held in a private field and never appears in inspection, JSON, warnings or error text.

## What is NOT guaranteed (data can be lost)

- Delivery is at-least-once only while the process lives. The queue is memory only: a crash, `process.exit()`, `SIGKILL` or an uncaught exception loses what is queued. `beforeExit` does not run for `process.exit()`; call `await logs.close()` yourself in signal handlers.
- If the server stays unavailable longer than the retry budget (`maxAttempts` 8, `maxRetryMs` 60 s) the batch is dropped (`retry_exhausted`). If the process is stopped before the close deadline, the rest is dropped (`shutdown`).
- A request cut by the close deadline may or may not have reached the server; the events are counted as dropped although the server might have stored them.
- Oversize events are shortened to identity fields and the start of the message (`logsphere_truncated`); if still too big they are dropped.
- Large integers beyond 2^53 and all `BigInt`s outside the safe range are sent as strings. `NaN` and infinities are sent as strings.
- Environment proxy variables are not used. No compression is sent.
- Tested against a local HTTP server. Not tested against a real LogSphere deployment, real pino, or in `worker_threads` or cluster setups (each thread needs its own client).

Run the tests: `node --test test/*.test.js` in this directory.
