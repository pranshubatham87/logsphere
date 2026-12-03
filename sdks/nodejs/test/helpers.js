import http from 'node:http';
import { LogSphereClient } from '../src/index.js';

export const KEY = 'ls_ingest_abc_canary-s3cret-value';

/** A local ingestion server. script: functions (req, body, res) => handled? run in order; then 202. */
export class Server {
  constructor() {
    this.requests = [];
    this.script = [];
    this.connections = 0;
    this.server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const raw = Buffer.concat(chunks);
        let json = null;
        try {
          json = JSON.parse(raw.toString('utf8'));
        } catch {}
        const record = { headers: req.headers, url: req.url, raw, json, socket: req.socket };
        this.requests.push(record);
        const step = this.script.shift();
        if (step) return step(record, res);
        res.writeHead(202, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ accepted: true }));
      });
    });
    this.server.on('connection', () => (this.connections += 1));
  }
  async start() {
    await new Promise((r) => this.server.listen(0, '127.0.0.1', r));
    this.endpoint = `http://127.0.0.1:${this.server.address().port}`;
    return this;
  }
  async stop() {
    this.server.closeAllConnections();
    await new Promise((r) => this.server.close(r));
  }
  get events() {
    return this.requests.flatMap((r) => r.json?.events ?? []);
  }
}

export const status = (code, headers = {}, body = '{}') => (_r, res) => {
  res.writeHead(code, { 'content-type': 'application/json', ...headers });
  res.end(body);
};
export const destroy = (_r, res) => res.socket.destroy();
export const hang = () => {};

export async function withServer(fn) {
  const server = await new Server().start();
  try {
    await fn(server);
  } finally {
    await server.stop();
  }
}

export function make(server, options = {}) {
  return new LogSphereClient({
    apiKey: KEY,
    endpoint: server.endpoint,
    flushIntervalMs: 20,
    backoffBaseMs: 5,
    backoffMaxMs: 20,
    shutdownTimeoutMs: 2000,
    warn: () => {},
    flushOnExit: false,
    ...options,
  });
}
