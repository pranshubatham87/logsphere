import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { inspect } from 'node:util';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { KEY, destroy, hang, make, status, withServer } from './helpers.js';
import { LogSphereClient } from '../src/index.js';

const ID = /^[A-Za-z0-9._:-]{1,128}$/;

test('delivers a batch with the protocol headers and keeps the connection alive', () =>
  withServer(async (server) => {
    const client = make(server, { project: '123e4567-e89b-42d3-a456-426614174000', service: 'api' });
    for (let i = 0; i < 5; i++) assert.equal(client.info(`m${i}`, { n: i }), true);
    assert.equal(await client.flush(), true);
    client.info('later');
    assert.equal(await client.flush(), true);
    const [first, second] = server.requests;
    assert.equal(first.url, '/v1/ingest/logs');
    assert.equal(first.headers.authorization, `Bearer ${KEY}`);
    assert.equal(first.headers['content-type'], 'application/json');
    assert.match(first.headers['idempotency-key'], ID);
    assert.equal(first.json.environment, 'production');
    assert.equal(first.json.project, '123e4567-e89b-42d3-a456-426614174000');
    assert.deepEqual(first.json.events.map((e) => e.message), ['m0', 'm1', 'm2', 'm3', 'm4']);
    const e = first.json.events[0];
    assert.equal(e.level, 'INFO');
    assert.equal(e.service, 'api');
    assert.deepEqual(e.attributes, { n: 0 });
    assert.match(e.event_id, ID);
    assert.ok(!Number.isNaN(Date.parse(e.timestamp)));
    assert.equal(server.connections, 1, 'keep-alive reuses the socket');
    assert.equal(first.socket, second.socket);
    assert.notEqual(first.headers['idempotency-key'], second.headers['idempotency-key']);
    const stats = client.stats();
    assert.equal(stats.sent, 6);
    assert.equal(stats.batchesSent, 2);
    assert.equal(await client.close(), true);
  }));

test('logging never blocks and never throws, whatever it is given', () =>
  withServer(async (server) => {
    const client = make(server);
    const circular = { name: 'c' };
    circular.self = circular;
    const evil = {
      get boom() {
        throw new Error('getter');
      },
    };
    const proxy = new Proxy({}, { ownKeys() { throw new Error('proxy'); } });
    const hostile = [null, undefined, 5, 'str', [], circular, evil, proxy, Symbol('s'), () => 1, 10n ** 5000n, new Date(NaN)];
    for (const value of hostile) {
      assert.doesNotThrow(() => client.emit(value));
      assert.doesNotThrow(() => client.info('x', value));
      assert.doesNotThrow(() => client.log('INFO', value, value));
    }
    assert.equal(await client.close(), true);
    const stats = client.stats();
    assert.ok(stats.dropped.invalid >= 4);
    assert.ok(server.events.length > 0);
  }));

test('server rules: NUL, keys, field count, depth, numbers, lone surrogates, duplicate ids', () =>
  withServer(async (server) => {
    const client = make(server);
    const many = Object.fromEntries(Array.from({ length: 3000 }, (_, i) => [`k${i}`, i]));
    let deep = 'leaf';
    for (let i = 0; i < 40; i++) deep = [deep];
    client.emit({ message: 'a\x00b\ud800c', 'bad\x01key': 1, '': 2, ['k'.repeat(400)]: 3, deep, many });
    client.emit({ message: 'n', big: 1e20, huge: 10n ** 30n, nan: NaN, inf: -Infinity, neg0: -0, ok: 2 ** 53 });
    client.emit({ event_id: 'dup-1', message: 'one' });
    client.emit({ event_id: 'dup-1', message: 'two' });
    client.emit({ event_id: 'has space', message: 'three' });
    client.emit({ message: 'x'.repeat(200_000) });
    assert.equal(await client.flush(), true);
    assert.ok(server.requests.length >= 2, 'the repeated id went into a later batch');
    for (const request of server.requests) {
      const ids = request.json.events.map((e) => e.event_id);
      assert.equal(new Set(ids).size, ids.length);
    }
    const events = server.events;
    const first = events[0];
    assert.equal(first.message, 'a�b�c');
    assert.ok(!JSON.stringify(first).includes('\\u0000'));
    assert.ok('_empty' in first && 'bad_key' in first);
    assert.ok(Object.keys(first).every((k) => k.length <= 256 && !/[\x00-\x1f\x7f]/.test(k)));
    let depth = 0;
    for (let v = first.deep; Array.isArray(v); v = v[0]) depth++;
    assert.ok(depth <= 12);
    // all objects in one event count towards the 1000 field limit
    const count = (v) =>
      Array.isArray(v) ? v.reduce((a, c) => a + count(c), 0) : v && typeof v === 'object' ? Object.keys(v).length + Object.values(v).reduce((a, c) => a + count(c), 0) : 0;
    assert.ok(count(first) <= 1000);
    assert.equal(first.logsphere_truncated, true);
    const numbers = events.find((e) => e.message === 'n');
    assert.equal(numbers.big, '100000000000000000000');
    assert.equal(numbers.huge, '1000000000000000000000000000000');
    assert.equal(numbers.nan, 'NaN');
    assert.equal(numbers.inf, '-Infinity');
    assert.equal(numbers.neg0, 0);
    assert.equal(numbers.ok, 2 ** 53);
    const named = events.filter((e) => e.event_id === 'dup-1').map((e) => e.message);
    assert.deepEqual(named.sort(), ['one', 'two']);
    const spaced = events.find((e) => e.message === 'three');
    assert.equal(spaced.original_event_id, 'has space');
    assert.match(spaced.event_id, ID);
    const big = events.find((e) => e.logsphere_truncated && e.message?.startsWith('xxx'));
    assert.ok(big);
    for (const request of server.requests) {
      for (const e of request.json.events) assert.ok(Buffer.byteLength(JSON.stringify(e)) <= 65_536);
    }
    await client.close();
  }));

test('events are copied at emit time: later mutation has no effect', () =>
  withServer(async (server) => {
    const client = make(server, { flushIntervalMs: 50 });
    const attrs = { a: 1 };
    client.info('x', attrs);
    attrs.a = 2;
    await client.flush();
    assert.equal(server.events[0].attributes.a, 1);
    await client.close();
  }));

test('bounded queue: drop_newest and drop_oldest count their drops', () =>
  withServer(async (server) => {
    server.script.push(hang);
    const newest = make(server, { maxQueueEvents: 3, maxBatchEvents: 1, requestTimeoutMs: 100, maxAttempts: 1 });
    const results = [];
    for (let i = 0; i < 10; i++) results.push(newest.info(`n${i}`));
    assert.ok(results.includes(false));
    const stats = newest.stats();
    assert.equal(stats.dropped.queue_full, results.filter((r) => !r).length);
    assert.ok(stats.queued <= 3);
    await newest.close(1000);

    const oldest = make(server, { maxQueueEvents: 3, overflow: 'drop_oldest', flushIntervalMs: 10_000 });
    for (let i = 0; i < 6; i++) assert.equal(oldest.info(`o${i}`), true);
    assert.equal(oldest.stats().dropped.queue_full, 3);
    assert.equal(await oldest.flush(), false, 'flush reports the loss once');
    assert.equal(await oldest.flush(), true);
    assert.deepEqual(server.events.filter((e) => e.message.startsWith('o')).map((e) => e.message), ['o3', 'o4', 'o5']);
    await oldest.close();
  }));

test('queue is also bounded by bytes', () =>
  withServer(async (server) => {
    const client = make(server, { maxQueueBytes: 3000, maxEventBytes: 1024, flushIntervalMs: 60_000 });
    let accepted = 0;
    for (let i = 0; i < 20; i++) if (client.info('y'.repeat(500))) accepted++;
    assert.ok(accepted < 10 && client.stats().queuedBytes <= 3000);
    await client.close(100);
  }));

test('batching by count, bytes and time', () =>
  withServer(async (server) => {
    const byCount = make(server, { maxBatchEvents: 3, flushIntervalMs: 60_000 });
    for (let i = 0; i < 7; i++) byCount.info(`c${i}`);
    await delay(150);
    assert.deepEqual(server.requests.map((r) => r.json.events.length), [3, 3]);
    assert.equal(await byCount.flush(), true);
    assert.deepEqual(server.requests.map((r) => r.json.events.length), [3, 3, 1]);

    server.requests.length = 0;
    const byBytes = make(server, { maxBatchBytes: 2500, maxEventBytes: 1024, flushIntervalMs: 60_000 });
    for (let i = 0; i < 6; i++) byBytes.info('b'.repeat(600));
    assert.equal(await byBytes.flush(), true);
    assert.ok(server.requests.length >= 2 && server.requests.every((r) => r.json.events.length < 6));
    assert.ok(server.requests.every((r) => r.raw.length <= 2500));

    server.requests.length = 0;
    const byTime = make(server, { flushIntervalMs: 80 });
    byTime.info('t');
    assert.equal(server.requests.length, 0);
    await delay(400);
    assert.equal(server.events.length, 1);
    await Promise.all([byCount.close(), byBytes.close(), byTime.close()]);
  }));

test('retries keep event ids and the Idempotency-Key; only 202 is success', () =>
  withServer(async (server) => {
    server.script.push(status(503), destroy, status(500), status(429));
    const client = make(server);
    client.info('r1');
    client.info('r2');
    assert.equal(await client.flush(), true);
    assert.equal(server.requests.length, 5);
    const keys = new Set(server.requests.map((r) => r.headers['idempotency-key']));
    assert.equal(keys.size, 1);
    const bodies = new Set(server.requests.map((r) => r.raw.toString()));
    assert.equal(bodies.size, 1, 'identical body, so identical event ids');
    assert.equal(client.stats().retries, 4);
    await client.close();
  }));

test('200 and 3xx are not acknowledgements and are not retried', () =>
  withServer(async (server) => {
    server.script.push(status(200), status(301, { location: 'http://evil.invalid/' }));
    const client = make(server);
    client.info('a');
    assert.equal(await client.flush(), false);
    client.info('b');
    assert.equal(await client.flush(), false);
    assert.equal(server.requests.length, 2);
    assert.equal(client.stats().dropped.rejected, 2);
    assert.equal(client.stats().retries, 0);
    await client.close();
  }));

test('permanent 4xx is not retried; 422 names the invalid events and the rest are resent', () =>
  withServer(async (server) => {
    server.script.push(status(401), status(422, {}, JSON.stringify({ error: { details: [{ index: 1, reason: 'null_byte' }] } })));
    const client = make(server);
    client.info('x');
    assert.equal(await client.flush(), false);
    assert.equal(server.requests.length, 1);
    for (const m of ['a', 'bad', 'c']) client.info(m);
    assert.equal(await client.flush(), false);
    assert.deepEqual(server.requests.at(-1).json.events.map((e) => e.message), ['a', 'c']);
    assert.equal(client.stats().dropped.rejected, 2);
    await client.close();
  }));

test('413 splits the batch until it fits or a single event is refused', () =>
  withServer(async (server) => {
    let big = 0;
    server.script.push(status(413), status(413));
    const client = make(server);
    for (let i = 0; i < 4; i++) client.info(`s${i}`);
    assert.equal(await client.flush(), true);
    assert.equal(client.stats().sent, 4);
    assert.deepEqual(server.requests.map((r) => r.json.events.length), [4, 2, 1, 1, 2].slice(0, 5));
    const ids = server.requests.flatMap((r) => r.json.events.map((e) => e.event_id));
    assert.equal(new Set(ids).size, 4);
    void big;
    server.script.push(status(413));
    client.info('single');
    assert.equal(await client.flush(), false);
    assert.equal(client.stats().dropped.oversize, 1);
    await client.close();
  }));

test('backoff is exponential with jitter and honours Retry-After; later batches wait too', async () => {
  await withServer(async (server) => {
    const delays = [];
    server.script.push(status(503), status(503), status(503), status(429, { 'retry-after': '7' }));
    const client = make(server, {
      backoffBaseMs: 100,
      backoffMaxMs: 10_000,
      random: () => 0.5,
      sleep: async (ms) => void delays.push(ms),
    });
    client.info('x');
    assert.equal(await client.flush(), true);
    // ceiling 100, 200, 400 -> ceiling/2 + 0.5*ceiling/2 = 75, 150, 300; 4th has Retry-After 7s
    assert.deepEqual(delays.slice(0, 3), [75, 150, 300]);
    assert.equal(delays.length, 4);
    assert.equal(delays[3], 7000, 'Retry-After wins when longer');
    await client.close();
  });
});

test('retry budget: gives up after maxAttempts and cools down after a long Retry-After', () =>
  withServer(async (server) => {
    server.script.push(status(503), status(503), status(503));
    const client = make(server, { maxAttempts: 3 });
    client.info('x');
    assert.equal(await client.flush(), false);
    assert.equal(server.requests.length, 3);
    assert.equal(client.stats().dropped.retry_exhausted, 1);

    server.script.push(status(429, { 'retry-after': '30' }));
    const slow = make(server, { maxAttempts: 1, flushIntervalMs: 5 });
    slow.info('first');
    assert.equal(await slow.flush(), false);
    const before = server.requests.length;
    slow.info('second');
    assert.equal(await slow.flush(200), false, 'bounded flush while cooling down');
    assert.equal(server.requests.length, before, 'nothing sent during the server-requested pause');
    await Promise.all([client.close(), slow.close(100)]);
  }));

test('request timeout is retried', () =>
  withServer(async (server) => {
    server.script.push(hang);
    const client = make(server, { requestTimeoutMs: 100 });
    client.info('x');
    assert.equal(await client.flush(), true);
    assert.equal(server.requests.length, 2);
    await client.close();
  }));

test('flush and close are bounded by their deadline, even with a hung server', () =>
  withServer(async (server) => {
    server.script.push(hang, hang, hang);
    const client = make(server, { requestTimeoutMs: 30_000 });
    client.info('x');
    const t0 = Date.now();
    assert.equal(await client.flush(150), false);
    assert.ok(Date.now() - t0 < 1000);
    const t1 = Date.now();
    assert.equal(await client.close(200), false);
    assert.ok(Date.now() - t1 < 1500);
    assert.equal(client.stats().dropped.shutdown, 1);
    assert.equal(client.info('late'), false);
    assert.equal(client.stats().dropped.closed, 1);
    assert.equal(await client.close(), false, 'second close is safe and keeps its answer');
  }));

test('close delivers what is queued and is true when nothing was lost', () =>
  withServer(async (server) => {
    const client = make(server, { flushIntervalMs: 60_000 });
    for (let i = 0; i < 20; i++) client.info(`q${i}`);
    assert.equal(await client.close(), true);
    assert.equal(server.events.length, 20);
  }));

test('plain http to a non-local host is refused; local hosts and https are fine', () => {
  const ok = (endpoint, extra) => new LogSphereClient({ apiKey: KEY, endpoint, flushOnExit: false, ...extra }).close();
  assert.throws(() => new LogSphereClient({ apiKey: KEY, endpoint: 'http://logs.example.com' }), /plain http/);
  assert.throws(() => new LogSphereClient({ apiKey: KEY, endpoint: 'http://10.0.0.5:8001' }), /plain http/);
  assert.throws(() => new LogSphereClient({ apiKey: KEY, endpoint: 'http://127.0.0.1.evil.com' }), /plain http/);
  return Promise.all([
    ok('http://localhost:8001'),
    ok('http://127.0.0.1:8001'),
    ok('http://[::1]:8001'),
    ok('https://logs.example.com'),
    ok('http://logs.example.com', { allowInsecureHttp: true }),
  ]);
});

test('configuration errors throw from the constructor and never repeat the key', () => {
  const bad = [
    { apiKey: '', endpoint: 'https://x.io' },
    { apiKey: 'has space', endpoint: 'https://x.io' },
    { apiKey: KEY, endpoint: 'ftp://x.io' },
    { apiKey: KEY, endpoint: 'not a url' },
    { apiKey: KEY, endpoint: 'https://user:pw@x.io' },
    { apiKey: KEY, endpoint: 'https://x.io?a=1' },
    { apiKey: KEY, endpoint: 'https://x.io', environment: 'bad env' },
    { apiKey: KEY, endpoint: 'https://x.io', project: 'nope' },
    { apiKey: KEY, endpoint: 'https://x.io', overflow: 'x' },
    { apiKey: KEY, endpoint: 'https://x.io', maxBatchEvents: 501 },
    { apiKey: KEY, endpoint: 'https://x.io', maxAttempts: 0 },
    { apiKey: KEY, endpoint: 'https://x.io', flushIntervalMs: -1 },
    { apiKey: KEY, endpoint: 'https://x.io', maxQueueBytes: 10 },
  ];
  for (const options of bad) {
    assert.throws(() => new LogSphereClient(options), (error) => !String(error.message).includes(KEY));
  }
});

test('the API key never appears in inspection, JSON, warnings or error text', () =>
  withServer(async (server) => {
    const warnings = [];
    server.script.push(status(401), status(503), status(503));
    const client = make(server, { maxAttempts: 2, warn: (m) => warnings.push(m) });
    assert.ok(!inspect(client, { depth: 5, showHidden: true }).includes('s3cret'));
    assert.ok(!JSON.stringify(client).includes('s3cret'));
    assert.ok(!String(client).includes('s3cret'));
    client.info('a');
    await client.flush();
    client.info('b');
    await client.flush();
    assert.ok(warnings.length >= 2);
    assert.ok(!warnings.join('\n').includes('s3cret'));
    await client.close();
  }));

test('the key is not sent to a redirect target', () =>
  withServer(async (target) =>
    withServer(async (server) => {
      server.script.push(status(307, { location: `${target.endpoint}/v1/ingest/logs` }));
      const client = make(server);
      client.info('x');
      await client.flush();
      assert.equal(target.requests.length, 0);
      await client.close();
    })));

test('concurrent emitters lose nothing and use one request at a time', () =>
  withServer(async (server) => {
    const client = make(server, { maxBatchEvents: 50 });
    await Promise.all(Array.from({ length: 20 }, async (_, w) => {
      for (let i = 0; i < 100; i++) {
        client.info(`w${w}-${i}`);
        if (i % 25 === 0) await delay(1);
      }
    }));
    assert.equal(await client.close(), true);
    const messages = server.events.map((e) => e.message);
    assert.equal(messages.length, 2000);
    assert.equal(new Set(messages).size, 2000);
    assert.equal(server.connections, 1);
  }));

test('a flush at beforeExit delivers events that were still queued', () =>
  withServer(async (server) => {
    const script = fileURLToPath(new URL('./exit_script.js', import.meta.url));
    const result = await new Promise((resolve) => {
      import('node:child_process').then(({ spawn }) => {
        const child = spawn(process.execPath, [script, server.endpoint], { stdio: 'pipe' });
        let out = '';
        child.stdout.on('data', (d) => (out += d));
        child.stderr.on('data', (d) => (out += d));
        child.on('exit', (code) => resolve({ code, out }));
      });
    });
    assert.equal(result.code, 0, result.out);
    assert.deepEqual(server.events.map((e) => e.message), ['bye 1', 'bye 2']);
  }));

test('a process whose server is down still exits after one bounded attempt', () => {
  const script = fileURLToPath(new URL('./exit_script.js', import.meta.url));
  const t0 = Date.now();
  const result = spawnSync(process.execPath, [script, 'http://127.0.0.1:1', '800'], { timeout: 15_000, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(Date.now() - t0 < 10_000);
});
