// Prints the batches the SDK sends for hostile events. Used by tests/sdk/test_node_sdk_contract.py.
import { Server, make } from './helpers.js';

const server = await new Server().start();
const client = make(server);
const many = Object.fromEntries(Array.from({ length: 3000 }, (_, i) => [`k${i}`, i]));
let deep = 'leaf';
for (let i = 0; i < 40; i++) deep = [{ x: deep }];
const circular = { a: 1 };
circular.self = circular;
const events = [
  { message: 'a\x00b\ud800c\u{1F600}', 'bad\x01key': 1, '': 2, ['k'.repeat(400)]: 3, deep, many },
  { message: 'n', big: 1e20, huge: 10n ** 30n, nan: NaN, inf: -Infinity, ok: 2 ** 53, neg: -(2 ** 63) },
  { event_id: 'dup', message: 'one' },
  { event_id: 'dup', message: 'two' },
  { event_id: 'bad id!', message: 'three', circular },
  { message: 'x'.repeat(300_000) },
  { message: 'é'.repeat(40_000) },
  { ['__proto__']: 1, constructor: 2, date: new Date(0), err: new RangeError('boom'), buf: Buffer.from('hi') },
];
for (const e of events) client.emit(e);
await client.close();
process.stdout.write(JSON.stringify(server.requests.map((r) => ({ raw: r.raw.toString('utf8'), key: r.headers['idempotency-key'] }))));
await server.stop();
