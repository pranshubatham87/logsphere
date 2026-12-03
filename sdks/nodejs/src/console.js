// Logger integrations: console capture and a pino-compatible destination.

import { formatWithOptions } from 'node:util';
import { sdkState } from './client.js';

const CONSOLE_LEVELS = { debug: 'DEBUG', log: 'INFO', info: 'INFO', warn: 'WARN', error: 'ERROR' };
const PINO_LEVELS = { 10: 'TRACE', 20: 'DEBUG', 30: 'INFO', 40: 'WARN', 50: 'ERROR', 60: 'FATAL' };

/**
 * Also send console.debug/log/info/warn/error to LogSphere. The original method always
 * runs first and its result is returned; a failure in the SDK is swallowed. Messages
 * the SDK itself writes are ignored, so there is no feedback loop.
 * @returns {() => void} restores the console.
 */
export function captureConsole(client, { console: target = globalThis.console, levels = Object.keys(CONSOLE_LEVELS) } = {}) {
  const originals = new Map();
  for (const method of levels) {
    const level = CONSOLE_LEVELS[method];
    const original = target[method];
    if (!level || typeof original !== 'function') continue;
    originals.set(method, original);
    const wrapper = function (...args) {
      try {
        return original.apply(this, args);
      } finally {
        if (!sdkState.inside) {
          try {
            const error = args.find((a) => a instanceof Error);
            const attributes = { 'console.method': method };
            if (error) attributes.error = { name: error.name, message: error.message, stack: error.stack };
            client.log(level, formatWithOptions({ colors: false }, ...args), { attributes });
          } catch {
            // never throw into the application
          }
        }
      }
    };
    target[method] = wrapper;
  }
  return () => {
    for (const [method, original] of originals) {
      if (target[method] !== original) target[method] = original;
    }
  };
}

/**
 * A destination for pino: pino(client_destination). Lines are JSON objects with
 * numeric levels; msg becomes the message, time the timestamp, the rest attributes.
 */
export function pinoDestination(client) {
  return {
    write(chunk) {
      try {
        for (const line of String(chunk).split('\n')) {
          if (!line.trim()) continue;
          let record;
          try {
            record = JSON.parse(line);
          } catch {
            client.log('INFO', line);
            continue;
          }
          if (record === null || typeof record !== 'object' || Array.isArray(record)) continue;
          const { level, time, msg, trace_id: traceId, span_id: spanId, ...attributes } = record;
          const fields = {};
          if (typeof time === 'number') fields.timestamp = new Date(time).toISOString();
          if (typeof traceId === 'string') fields.trace_id = traceId;
          if (typeof spanId === 'string') fields.span_id = spanId;
          client.log(PINO_LEVELS[level] ?? 'INFO', typeof msg === 'string' ? msg : '', { ...fields, attributes });
        }
      } catch {
        // never throw into the application
      }
    },
  };
}
