// Buffered, non-blocking log shipping to the LogSphere ingestion API.
//
// Delivery is at-least-once while the process lives and within the retry budget. It is
// not durable: queued events are in memory only. See README.md for every way data can
// be lost.

import { randomUUID } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import { EVENT_ID_RE, cleanText, encode, toJsonObject } from './serialize.js';

// Server limits the SDK stays within.
export const SERVER_MAX_EVENTS_PER_BATCH = 500;
export const SERVER_MAX_REQUEST_BYTES = 1_048_576;
export const SERVER_MAX_EVENT_BYTES = 65_536;

export const DROP_REASONS = Object.freeze([
  'queue_full', // the bounded queue was full
  'oversize', // one event is too large even after truncation
  'invalid', // not an object, or it could not be serialized
  'rejected', // the server refused it permanently
  'retry_exhausted', // retry budget used up
  'shutdown', // not delivered before the close deadline
  'closed', // logged after close()
  'internal', // unexpected SDK failure
]);

const ENVIRONMENT_RE = /^[A-Za-z0-9._-]{1,64}$/;
const API_KEY_RE = /^[\x21-\x7e]{1,512}$/;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const WARNING_INTERVAL_MS = 30_000;
// How often one batch may be resent after the server names invalid events in it.
const MAX_REJECTION_ROUNDS = 8;
const MAX_COOLDOWN_MS = 300_000;
const MAX_RESPONSE_BYTES = 65_536;
const SHORT_FIELDS = ['event_id', 'timestamp', 'level', 'service', 'trace_id', 'span_id', 'request_id'];

// Warnings must not travel through a patched console (see console.js): keep the real one.
const realWarn = console.warn.bind(console);
/** True while the SDK itself runs synchronous code that might log. */
export const sdkState = { inside: false };

/** @typedef {import('./index.js').ClientOptions} ClientOptions */

function isLoopback(host) {
  const bare = host.startsWith('[') ? host.slice(1, -1) : host;
  if (bare.toLowerCase() === 'localhost') return true;
  if (isIP(bare) === 4) return bare.startsWith('127.');
  if (isIP(bare) === 6) return bare === '::1' || /^::ffff:127\./i.test(bare);
  return false;
}

function ingestUrl(endpoint, allowInsecureHttp) {
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw new TypeError('endpoint is not a valid URL');
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || !url.hostname) {
    throw new TypeError('endpoint must be an http or https URL');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new TypeError('endpoint must not contain credentials, a query or a fragment');
  }
  if (url.protocol === 'http:' && !isLoopback(url.hostname) && !allowInsecureHttp) {
    throw new TypeError(
      'refusing to send the API key over plain http to a non-local host; ' +
        'use https or set allowInsecureHttp: true',
    );
  }
  url.pathname = `${url.pathname.replace(/\/+$/, '')}/v1/ingest/logs`;
  return url;
}

function invalidIndexes(body, count) {
  /** Batch positions that a 422 answer names. Empty if the answer is not usable. */
  try {
    const details = JSON.parse(body.toString('utf8')).error.details;
    if (!Array.isArray(details)) return new Set();
    const indexes = details.map((entry) => entry.index);
    if (!indexes.every((i) => Number.isInteger(i) && i >= 0 && i < count)) return new Set();
    return new Set(indexes);
  } catch {
    return new Set();
  }
}

/** Retry-After in milliseconds, or null. */
export function retryAfterMs(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const text = value.trim();
  let seconds;
  if (/^\d+(\.\d+)?$/.test(text)) {
    seconds = Number(text);
  } else {
    const date = Date.parse(text);
    if (Number.isNaN(date)) return null;
    seconds = (date - Date.now()) / 1000;
  }
  return Number.isFinite(seconds) ? Math.max(0, seconds * 1000) : null;
}

class Deque {
  constructor() {
    this.items = [];
    this.head = 0;
  }
  get length() {
    return this.items.length - this.head;
  }
  peek() {
    return this.items[this.head];
  }
  push(item) {
    this.items.push(item);
  }
  shift() {
    const item = this.items[this.head];
    this.items[this.head] = undefined;
    this.head += 1;
    if (this.head > 1024 && this.head * 2 > this.items.length) {
      this.items = this.items.slice(this.head);
      this.head = 0;
    }
    return item;
  }
  clear() {
    this.items = [];
    this.head = 0;
  }
}

const requireNumber = (name, value, { min = 0, exclusive = true } = {}) => {
  if (!(Number.isFinite(value) && (exclusive ? value > min : value >= min))) {
    throw new RangeError(`${name} must be ${exclusive ? 'a positive' : 'a non-negative'} number`);
  }
};

// Clients with pending events when the event loop runs empty are flushed once.
const registry = new Set();
let exitHookInstalled = false;

function installExitHook() {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  process.on('beforeExit', () => {
    for (const ref of registry) {
      const client = ref.deref();
      if (client === undefined) registry.delete(ref);
      else client._flushForExit();
    }
  });
}

export class LogSphereClient {
  #apiKey;

  /**
   * Logging calls never block on the network and never throw. The constructor throws
   * TypeError or RangeError for unusable configuration.
   * @param {ClientOptions} options
   */
  constructor(options) {
    const {
      apiKey,
      endpoint,
      environment = 'production',
      project,
      service,
      maxQueueEvents = 10_000,
      maxQueueBytes = 8 * 1024 * 1024,
      overflow = 'drop_newest',
      maxBatchEvents = SERVER_MAX_EVENTS_PER_BATCH,
      maxBatchBytes = 1_000_000,
      maxEventBytes = SERVER_MAX_EVENT_BYTES,
      flushIntervalMs = 2_000,
      requestTimeoutMs = 10_000,
      maxAttempts = 8,
      maxRetryMs = 60_000,
      backoffBaseMs = 500,
      backoffMaxMs = 20_000,
      shutdownTimeoutMs = 5_000,
      allowInsecureHttp = false,
      flushOnExit = true,
      warn = realWarn,
      clock = () => performance.now(),
      sleep,
      random = Math.random,
    } = options ?? {};
    if (typeof apiKey !== 'string' || !API_KEY_RE.test(apiKey)) {
      throw new TypeError('apiKey must be a non-empty string of printable ASCII characters');
    }
    if (typeof environment !== 'string' || !ENVIRONMENT_RE.test(environment)) {
      throw new TypeError('environment must match [A-Za-z0-9._-]{1,64}');
    }
    if (overflow !== 'drop_newest' && overflow !== 'drop_oldest') {
      throw new RangeError('overflow must be drop_newest or drop_oldest');
    }
    if (!Number.isInteger(maxBatchEvents) || maxBatchEvents < 1 || maxBatchEvents > SERVER_MAX_EVENTS_PER_BATCH) {
      throw new RangeError(`maxBatchEvents must be 1..${SERVER_MAX_EVENTS_PER_BATCH}`);
    }
    if (!Number.isInteger(maxEventBytes) || maxEventBytes < 512 || maxEventBytes > SERVER_MAX_EVENT_BYTES) {
      throw new RangeError(`maxEventBytes must be 512..${SERVER_MAX_EVENT_BYTES}`);
    }
    if (!Number.isInteger(maxBatchBytes) || maxBatchBytes > SERVER_MAX_REQUEST_BYTES) {
      throw new RangeError(`maxBatchBytes must be at most ${SERVER_MAX_REQUEST_BYTES}`);
    }
    if (!Number.isInteger(maxQueueEvents) || maxQueueEvents < 1 || maxQueueBytes < maxEventBytes) {
      throw new RangeError('the queue must hold at least one event of the maximum size');
    }
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1) {
      throw new RangeError('maxAttempts must be at least 1');
    }
    requireNumber('flushIntervalMs', flushIntervalMs);
    requireNumber('requestTimeoutMs', requestTimeoutMs);
    requireNumber('maxRetryMs', maxRetryMs);
    requireNumber('backoffBaseMs', backoffBaseMs);
    requireNumber('backoffMaxMs', backoffMaxMs);
    requireNumber('shutdownTimeoutMs', shutdownTimeoutMs, { min: 0, exclusive: false });

    const head = { environment };
    if (project !== undefined && project !== null) {
      if (typeof project !== 'string' || !UUID_RE.test(project)) {
        throw new TypeError('project must be a UUID');
      }
      head.project = project.toLowerCase();
    }
    this._prefix = Buffer.from(`${encode(head).slice(0, -1)},"events":[`);
    this._suffix = Buffer.from(']}');
    this._overhead = this._prefix.length + this._suffix.length;
    if (maxBatchBytes < this._overhead + maxEventBytes) {
      throw new RangeError('maxBatchBytes is too small to hold one event of the maximum size');
    }

    this._url = ingestUrl(endpoint, allowInsecureHttp);
    this.#apiKey = apiKey;
    this.environment = environment;
    this.service = service === undefined || service === null ? undefined : cleanText(String(service), 256);
    Object.assign(this, {
      maxQueueEvents,
      maxQueueBytes,
      overflow,
      maxBatchEvents,
      maxBatchBytes,
      maxEventBytes,
      flushIntervalMs,
      requestTimeoutMs,
      maxAttempts,
      maxRetryMs,
      backoffBaseMs,
      backoffMaxMs,
      shutdownTimeoutMs,
    });
    this._warnFn = warn;
    this._clock = clock;
    this._sleepFn = sleep;
    this._random = random;
    const lib = this._url.protocol === 'https:' ? https : http;
    this._lib = lib;
    this._agent = new lib.Agent({ keepAlive: true, maxSockets: 1, maxFreeSockets: 1 });

    this._queue = new Deque();
    this._queueBytes = 0;
    this._nextSeq = 0;
    this._flushSeq = 0;
    this._inFlight = 0;
    this._inFlightFirst = 0;
    this._notBefore = 0;
    this._deadline = 0;
    this._pumping = false;
    this._pumpDone = Promise.resolve();
    this._timer = null;
    this._timers = new Set();
    this._pauseCheck = null;
    this._request = null;
    this._keepAlive = 0; // flushes and closes in progress keep the process alive
    this._abort = false;
    this._closing = false;
    this._closed = false;
    this._closePromise = null;
    this._waiters = new Set();
    this._enqueued = 0;
    this._sent = 0;
    this._batchesSent = 0;
    this._retries = 0;
    this._truncated = 0;
    this._lost = 0; // accepted into the queue and later dropped
    this._lostReported = 0; // losses already told to a flush() caller
    this._lostAtClose = 0;
    this._dropped = Object.fromEntries(DROP_REASONS.map((r) => [r, 0]));
    this._reported = Object.fromEntries(DROP_REASONS.map((r) => [r, 0]));
    this._warnedAt = new Map();
    this._exitFlushed = false;
    if (flushOnExit) {
      this._ref = new WeakRef(this);
      registry.add(this._ref);
      installExitHook();
    }
  }

  // Never includes the key, however the object is printed.
  toString() {
    return `[LogSphereClient environment=${this.environment}]`;
  }
  toJSON() {
    return { environment: this.environment, service: this.service };
  }
  [Symbol.for('nodejs.util.inspect.custom')]() {
    return this.toString();
  }

  // --- logging calls -------------------------------------------------------

  /** Queue one free-form event. false means it was dropped and counted. */
  emit(event) {
    try {
      if (this._closing) return this._refuse('closed');
      const [data, detail] = this._prepare(event);
      if (data === null) return this._refuse(detail);
      return this._enqueue(detail, data);
    } catch {
      try {
        return this._refuse('internal');
      } catch {
        return false;
      }
    }
  }

  /**
   * Fields such as service, trace_id or timestamp are top level event fields;
   * attributes is a free-form object.
   */
  log(level, message, extra) {
    try {
      const { attributes, ...fields } = extra ?? {};
      const event = { ...fields, level, message };
      if (attributes && typeof attributes === 'object') event.attributes = attributes;
      return this.emit(event);
    } catch {
      return this._refuseSafely('invalid');
    }
  }
  debug(message, attributes) {
    return this.log('DEBUG', message, { attributes });
  }
  info(message, attributes) {
    return this.log('INFO', message, { attributes });
  }
  warn(message, attributes) {
    return this.log('WARN', message, { attributes });
  }
  error(message, attributes) {
    return this.log('ERROR', message, { attributes });
  }
  fatal(message, attributes) {
    return this.log('FATAL', message, { attributes });
  }

  /** A logger that adds fixed fields (for example service or request_id) to every event. */
  child(fields) {
    const bound = { ...fields };
    const client = this;
    const make = (level) => (message, attributes) =>
      client.log(level, message, { ...bound, attributes: { ...bound.attributes, ...attributes } });
    return {
      debug: make('DEBUG'),
      info: make('INFO'),
      warn: make('WARN'),
      error: make('ERROR'),
      fatal: make('FATAL'),
      child: (more) => client.child({ ...bound, ...more, attributes: { ...bound.attributes, ...more?.attributes } }),
    };
  }

  _refuseSafely(reason) {
    try {
      return this._refuse(reason);
    } catch {
      return false;
    }
  }

  _refuse(reason) {
    this._dropped[reason] += 1;
    return false;
  }

  /** Copy and serialize now, so later mutation of the event has no effect. */
  _prepare(event) {
    if (event === null || typeof event !== 'object' || Array.isArray(event)) return [null, 'invalid'];
    let data;
    let eventId;
    try {
      const body = toJsonObject(event, this.maxEventBytes);
      const given = body.event_id;
      if (!(typeof given === 'string' && EVENT_ID_RE.test(given))) {
        if (given !== undefined && given !== null) body.original_event_id = given;
        body.event_id = randomUUID().replaceAll('-', '');
      }
      if (body.timestamp === undefined || body.timestamp === null) body.timestamp = new Date().toISOString();
      if (this.service !== undefined && (body.service === undefined || body.service === null)) {
        body.service = this.service;
      }
      eventId = body.event_id;
      data = encode(body);
      if (Buffer.byteLength(data) <= this.maxEventBytes) return [data, eventId];
      data = encode(this._shrink(body));
    } catch {
      return [null, 'invalid'];
    }
    if (Buffer.byteLength(data) > this.maxEventBytes) return [null, 'oversize'];
    this._truncated += 1;
    return [data, eventId];
  }

  /** Keep identity, routing fields and the start of the message. */
  _shrink(body) {
    const small = { logsphere_truncated: true };
    for (const name of SHORT_FIELDS) {
      const value = body[name];
      if (typeof value === 'string') small[name] = name === 'event_id' ? value : cleanText(value, 128);
    }
    if (typeof body.message === 'string') {
      small.message = cleanText(body.message, Math.floor(this.maxEventBytes / 16));
    }
    return small;
  }

  _enqueue(eventId, data) {
    const bytes = Buffer.byteLength(data);
    while (this._queue.length >= this.maxQueueEvents || this._queueBytes + bytes > this.maxQueueBytes) {
      this._dropped.queue_full += 1;
      if (this.overflow === 'drop_newest') return false;
      const oldest = this._queue.shift();
      this._queueBytes -= oldest.bytes;
      this._lost += 1;
    }
    this._nextSeq += 1;
    this._queue.push({ seq: this._nextSeq, eventId, data, bytes, queuedAt: this._clock() });
    this._queueBytes += bytes;
    this._enqueued += 1;
    this._exitFlushed = false;
    // The pump only needs waking to start its timer or to send a full batch.
    if (!this._pumping && (this._queue.length === 1 || this._batchIsFull())) this._kick();
    return true;
  }

  _batchIsFull() {
    const count = this._queue.length;
    return (
      count >= this.maxBatchEvents || this._overhead + this._queueBytes + count - 1 >= this.maxBatchBytes
    );
  }

  // --- the sender ----------------------------------------------------------

  _kick() {
    if (this._pumping || this._closed) return;
    this._pumping = true;
    this._pumpDone = this._run().finally(() => this._notify());
  }

  async _run() {
    try {
      for (;;) {
        const step = this._nextStep();
        if (step.idle) return;
        if (step.wait !== undefined) {
          this._arm(step.wait);
          return;
        }
        await this._deliver(this._takeBatch());
        this._reportDrops();
        this._notify();
      }
    } catch (error) {
      this._warn('internal', `unexpected SDK failure (${error?.name ?? 'Error'})`);
    } finally {
      // Synchronously, so that an emit right after sees the pump as stopped and wakes it.
      this._pumping = false;
    }
  }

  _nextStep() {
    if (this._abort || this._closed) return { idle: true };
    const now = this._clock();
    if (this._closing && now >= this._deadline) {
      this._dropQueue();
      return { idle: true };
    }
    if (this._queue.length === 0) return { idle: true };
    if (this._closing) return {};
    const age = now - this._queue.peek().queuedAt;
    if (this._notBefore > now) return { wait: this._notBefore - now };
    if (this._batchIsFull() || this._queue.peek().seq <= this._flushSeq || age >= this.flushIntervalMs) return {};
    return { wait: this.flushIntervalMs - age };
  }

  _takeBatch() {
    const batch = [];
    let size = this._overhead;
    const ids = new Set();
    while (this._queue.length > 0 && batch.length < this.maxBatchEvents) {
      const head = this._queue.peek();
      const added = head.bytes + (batch.length ? 1 : 0);
      if (batch.length && size + added > this.maxBatchBytes) break;
      // The server refuses a repeated id within a batch: send it in the next.
      if (ids.has(head.eventId)) break;
      ids.add(head.eventId);
      this._queue.shift();
      this._queueBytes -= head.bytes;
      size += added;
      batch.push(head);
    }
    this._inFlight = batch.length;
    this._inFlightFirst = batch[0].seq;
    return batch;
  }

  _dropQueue() {
    const count = this._queue.length;
    this._dropped.shutdown += count;
    this._lost += count;
    this._queue.clear();
    this._queueBytes = 0;
    this._notify();
  }

  _arm(ms) {
    if (this._timer) this._clearTimer(this._timer);
    this._timer = this._timeout(() => {
      this._timer = null;
      this._kick();
    }, ms);
  }

  _timeout(callback, ms) {
    const timer = setTimeout(() => {
      this._timers.delete(timer);
      callback();
    }, ms);
    if (!this._keepAlive) timer.unref();
    this._timers.add(timer);
    return timer;
  }

  _clearTimer(timer) {
    clearTimeout(timer);
    this._timers.delete(timer);
  }

  /** While anything waits for delivery at exit, flush or close, timers keep the process alive. */
  _holdProcess(on) {
    this._keepAlive += on ? 1 : -1;
    for (const timer of this._timers) {
      if (this._keepAlive > 0) timer.ref();
      else timer.unref();
    }
  }

  async _deliver(batch) {
    const parts = [batch];
    let rejectionRounds = 0;
    while (parts.length) {
      let part = parts.shift();
      let outcome;
      let invalid = new Set();
      try {
        [outcome, invalid] = await this._send(part);
      } catch (error) {
        this._warn('internal', `unexpected SDK failure (${error?.name ?? 'Error'})`);
        outcome = 'internal';
      }
      if (outcome === 'split') {
        const middle = Math.floor(part.length / 2);
        parts.unshift(part.slice(0, middle), part.slice(middle));
        continue;
      }
      let nextUnresolved = part[part.length - 1].seq + 1;
      if (invalid.size && rejectionRounds < MAX_REJECTION_ROUNDS) {
        // Drop only the events the server named and send the others again.
        rejectionRounds += 1;
        const kept = part.filter((_, i) => !invalid.has(i));
        part = part.filter((_, i) => invalid.has(i));
        if (kept.length) {
          parts.unshift(kept);
          nextUnresolved = kept[0].seq;
        }
      }
      this._inFlight -= part.length;
      this._inFlightFirst = nextUnresolved;
      if (outcome === 'sent') {
        this._sent += part.length;
        this._batchesSent += 1;
      } else {
        this._dropped[outcome] += part.length;
        this._lost += part.length;
      }
      this._notify();
    }
  }

  /**
   * Send one batch with retries. Returns ["sent" | "split" | a drop reason, invalid
   * positions named by a 422 answer].
   */
  async _send(part) {
    const nothing = new Set();
    const body = Buffer.concat([this._prefix, Buffer.from(part.map((item) => item.data).join(',')), this._suffix]);
    // One key per distinct batch, unchanged across its retries.
    const idempotencyKey = randomUUID().replaceAll('-', '');
    const giveUpAt = this._clock() + this.maxRetryMs;
    let attempt = 0;
    for (;;) {
      if (this._abort) return ['shutdown', nothing];
      const now = this._clock();
      let remaining = giveUpAt - now;
      if (this._closing) {
        if (now >= this._deadline) return ['shutdown', nothing];
        remaining = Math.min(remaining, this._deadline - now);
      }
      attempt += 1;
      let serverDelay = null;
      let failure;
      try {
        const response = await this._post(
          body,
          idempotencyKey,
          Math.max(50, Math.min(this.requestTimeoutMs, remaining)),
        );
        const status = response.status;
        if (status === 202) return ['sent', nothing];
        if (status === 413) {
          if (part.length > 1) return ['split', nothing];
          this._warn('oversize', 'the server refused an event as too large');
          return ['oversize', nothing];
        }
        if (!(status === 408 || status === 425 || status === 429 || (status >= 500 && status !== 501 && status !== 505))) {
          // Everything else, including 200 and redirects, is not an acknowledgement.
          this._warn('rejected', `the server rejected events: HTTP ${status}`);
          return ['rejected', status === 422 ? invalidIndexes(response.body, part.length) : nothing];
        }
        serverDelay = retryAfterMs(response.headers['retry-after']);
        failure = `HTTP ${status}`;
      } catch (error) {
        if (this._abort) return ['shutdown', nothing];
        // Only a code: transport messages can quote the URL.
        failure = error?.code ?? error?.name ?? 'Error';
      }
      const ceiling = Math.min(this.backoffMaxMs, this.backoffBaseMs * 2 ** Math.min(attempt - 1, 30));
      let delay = ceiling / 2 + this._random() * (ceiling / 2);
      if (serverDelay !== null) delay = Math.max(delay, serverDelay);
      if (attempt >= this.maxAttempts || this._clock() + delay >= giveUpAt) {
        if (serverDelay !== null) {
          // Later batches must also leave the server alone.
          this._notBefore = this._clock() + Math.min(serverDelay, MAX_COOLDOWN_MS);
        }
        this._warn('retry_exhausted', `giving up after ${attempt} attempts (${failure})`);
        return [this._closing ? 'shutdown' : 'retry_exhausted', nothing];
      }
      if (!(await this._pause(delay))) return ['shutdown', nothing];
      this._retries += 1;
    }
  }

  /** Wait before a retry. false if closing leaves no time for it. */
  _pause(ms) {
    return new Promise((resolve) => {
      const end = this._clock() + ms;
      const cannot = () => this._abort || (this._closing && end >= this._deadline);
      if (cannot()) {
        resolve(false);
        return;
      }
      let timer = null;
      const finish = (value) => {
        if (timer) this._clearTimer(timer);
        this._pauseCheck = null;
        resolve(value);
      };
      this._pauseCheck = () => {
        if (cannot()) finish(false);
      };
      if (this._sleepFn) {
        Promise.resolve(this._sleepFn(ms)).then(() => finish(!cannot()), () => finish(false));
      } else {
        timer = this._timeout(() => finish(!cannot()), ms);
      }
    });
  }

  _post(body, idempotencyKey, timeoutMs) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let timer = null;
      const done = (fn, value) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        this._request = null;
        fn(value);
      };
      const options = {
        method: 'POST',
        hostname: this._url.hostname.replace(/^\[|\]$/g, ''),
        port: this._url.port || undefined,
        path: this._url.pathname,
        agent: this._agent,
        headers: {
          Authorization: `Bearer ${this.#apiKey}`,
          'Content-Type': 'application/json',
          'Content-Length': body.length,
          'Idempotency-Key': idempotencyKey,
          'User-Agent': 'logsphere-nodejs-sdk',
        },
      };
      const request = this._lib.request(options, (response) => {
        const chunks = [];
        let size = 0;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size <= MAX_RESPONSE_BYTES) chunks.push(chunk);
        });
        response.on('end', () =>
          done(resolve, { status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }),
        );
        response.on('error', (error) => done(reject, error));
        response.on('aborted', () => done(reject, Object.assign(new Error('aborted'), { code: 'ECONNRESET' })));
      });
      request.on('error', (error) => done(reject, error));
      // A total deadline for the attempt, not only socket inactivity.
      timer = setTimeout(() => request.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), timeoutMs);
      this._request = request;
      request.end(body);
    });
  }

  _warn(key, message) {
    // Rate limited. Only fixed text, status codes and error codes: never the key or data.
    const now = this._clock();
    const last = this._warnedAt.get(key);
    if (last === undefined || now - last >= WARNING_INTERVAL_MS) {
      this._warnedAt.set(key, now);
      sdkState.inside = true;
      try {
        this._warnFn(`[logsphere] ${message}`);
      } catch {
        // a broken application handler must not stop delivery
      } finally {
        sdkState.inside = false;
      }
    }
  }

  _reportDrops() {
    for (const reason of ['queue_full', 'shutdown']) {
      const count = this._dropped[reason];
      if (count > this._reported[reason]) {
        this._reported[reason] = count;
        this._warn(`drops_${reason}`, `${count} events dropped so far (${reason})`);
      }
    }
  }

  // --- flush, close, statistics --------------------------------------------

  /** Every event up to sequence number target was delivered or dropped. */
  _resolved(target) {
    if (this._inFlight && this._inFlightFirst <= target) return false;
    return this._queue.length === 0 || this._queue.peek().seq > target;
  }

  _notify() {
    for (const waiter of [...this._waiters]) {
      if (waiter.ready()) waiter.finish(true);
    }
  }

  /**
   * Send what is queued now and wait, at most timeoutMs. Resolves true only if all of it
   * was handled in time and no accepted event has been lost since the previous flush()
   * resolved. Never rejects.
   */
  flush(timeoutMs) {
    return new Promise((resolve) => {
      try {
        const timeout = timeoutMs === undefined ? this.shutdownTimeoutMs : Math.max(0, Number(timeoutMs) || 0);
        const target = this._nextSeq;
        const lostBefore = this._lostReported;
        this._flushSeq = Math.max(this._flushSeq, target);
        this._holdProcess(true);
        const waiter = {
          ready: () => this._resolved(target),
          timer: null,
          finish: (done) => {
            if (!this._waiters.delete(waiter)) return;
            clearTimeout(waiter.timer);
            const nothingLost = this._lost === lostBefore;
            this._lostReported = this._lost;
            this._holdProcess(false);
            resolve(done && nothingLost);
          },
        };
        this._waiters.add(waiter);
        waiter.timer = setTimeout(() => waiter.finish(false), timeout);
        if (this._queue.length && !this._closing) this._kick();
        this._notify();
      } catch {
        resolve(false);
      }
    });
  }

  /**
   * Flush within the deadline, then stop. Later log calls are dropped. Resolves true only
   * if everything pending was delivered and no loss is left unreported by flush().
   * Safe to call twice. Never rejects.
   */
  close(timeoutMs) {
    if (!this._closePromise) {
      this._closePromise = this._close(timeoutMs === undefined ? this.shutdownTimeoutMs : Math.max(0, Number(timeoutMs) || 0)).catch(
        () => false,
      );
    }
    return this._closePromise;
  }

  async _close(timeout) {
    this._lostAtClose = this._lostReported;
    this._deadline = this._clock() + timeout;
    this._closing = true;
    this._holdProcess(true);
    try {
      this._pauseCheck?.();
      this._kick();
      let timer;
      const expired = new Promise((resolve) => {
        timer = setTimeout(resolve, timeout);
      });
      const idle = new Promise((resolve) => {
        const waiter = { ready: () => !this._pumping && this._resolved(this._nextSeq), timer: null, finish: () => {
          this._waiters.delete(waiter);
          resolve();
        } };
        this._waiters.add(waiter);
        this._notify();
        this._pumpDone.then(() => this._notify());
      });
      await Promise.race([idle, expired]);
      clearTimeout(timer);
      if (this._pumping) {
        // No further attempts; the request on the wire is cut and its events are counted.
        this._abort = true;
        this._request?.destroy(Object.assign(new Error('closed'), { code: 'ECONNABORTED' }));
        this._pauseCheck?.();
        await Promise.race([this._pumpDone, new Promise((r) => setTimeout(r, 200).unref())]);
      }
      this._dropQueue();
      this._closed = true;
      this._abort = true;
      for (const timer of this._timers) clearTimeout(timer);
      this._timers.clear();
      this._agent.destroy();
      if (this._ref) registry.delete(this._ref);
      for (const waiter of [...this._waiters]) waiter.finish(true);
      return this._inFlight === 0 && this._lost === this._lostAtClose;
    } finally {
      this._holdProcess(false);
    }
  }

  /** Called when the event loop is empty: give pending events one bounded chance. */
  _flushForExit() {
    if (this._closed || this._exitFlushed) return;
    if (this._queue.length === 0 && this._inFlight === 0) return;
    this._exitFlushed = true;
    void this.flush(this.shutdownTimeoutMs);
  }

  stats() {
    return {
      enqueued: this._enqueued,
      sent: this._sent,
      batchesSent: this._batchesSent,
      retries: this._retries,
      truncated: this._truncated,
      dropped: { ...this._dropped },
      droppedTotal: Object.values(this._dropped).reduce((a, b) => a + b, 0),
      queued: this._queue.length,
      queuedBytes: this._queueBytes,
      inFlight: this._inFlight,
    };
  }
}
