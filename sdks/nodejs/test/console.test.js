import assert from 'node:assert/strict';
import { test } from 'node:test';
import { captureConsole, pinoDestination } from '../src/index.js';
import { make, withServer } from './helpers.js';

function fakeConsole() {
  const calls = [];
  const target = {};
  for (const m of ['debug', 'log', 'info', 'warn', 'error']) target[m] = (...a) => calls.push([m, a]);
  return { target, calls };
}

test('console capture forwards to the original, maps levels and restores', () =>
  withServer(async (server) => {
    const client = make(server);
    const { target, calls } = fakeConsole();
    const original = target.log;
    const restore = captureConsole(client, { console: target });
    target.log('hello %s', 'world', 3);
    target.warn('careful');
    target.error(new Error('kaput'));
    target.debug('d');
    assert.equal(calls.length, 4, 'the original always runs');
    restore();
    assert.equal(target.log, original);
    target.log('after restore');
    assert.equal(await client.flush(), true);
    const events = server.events;
    assert.deepEqual(events.map((e) => [e.level, e.message.split('\n')[0]]), [
      ['INFO', 'hello world 3'],
      ['WARN', 'careful'],
      ['ERROR', 'Error: kaput'],
      ['DEBUG', 'd'],
    ]);
    assert.equal(events[2].attributes.error.message, 'kaput');
    await client.close();
  }));

test('a broken client cannot break console.log, and SDK warnings do not loop', () =>
  withServer(async (server) => {
    const { target, calls } = fakeConsole();
    const client = make(server, { warn: (m) => target.warn(m) });
    captureConsole(client, { console: target });
    client.log = () => {
      throw new Error('broken');
    };
    assert.doesNotThrow(() => target.info('still works'));
    assert.equal(calls.length, 1);
    await client.close();

    // SDK warnings written through a captured console are not captured again
    const second = make(server, { maxQueueEvents: 1, flushIntervalMs: 60_000, warn: (m) => target.warn(m) });
    captureConsole(second, { console: target });
    second.info('fill');
    second.info('overflow');
    await second.flush(100);
    const before = second.stats().enqueued;
    await second.close(100);
    assert.equal(before, 1);
  }));

test('pino destination maps numeric levels, msg and time', () =>
  withServer(async (server) => {
    const client = make(server);
    const stream = pinoDestination(client);
    stream.write('{"level":50,"time":1767268800000,"msg":"db down","pid":1,"host":"h"}\n{"level":30,"msg":"ok"}\nnot json\n');
    assert.doesNotThrow(() => stream.write(undefined));
    assert.equal(await client.flush(), true);
    const [a, b, c] = server.events;
    assert.equal(a.level, 'ERROR');
    assert.equal(a.message, 'db down');
    assert.equal(a.timestamp, '2026-01-01T12:00:00.000Z');
    assert.deepEqual(a.attributes, { pid: 1, host: 'h' });
    assert.equal(b.level, 'INFO');
    assert.equal(c.message, 'not json');
    await client.close();
  }));

test('child loggers add fixed fields', () =>
  withServer(async (server) => {
    const client = make(server);
    const log = client.child({ request_id: 'r1', attributes: { region: 'eu' } });
    log.child({ attributes: { user: 5 } }).warn('hi', { n: 1 });
    await client.flush();
    const e = server.events[0];
    assert.equal(e.request_id, 'r1');
    assert.equal(e.level, 'WARN');
    assert.deepEqual(e.attributes, { region: 'eu', user: 5, n: 1 });
    await client.close();
  }));
