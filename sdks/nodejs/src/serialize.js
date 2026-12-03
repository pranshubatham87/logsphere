// Turn arbitrary application values into events the ingestion API accepts.
//
// The server validates a batch all-or-nothing, so one unacceptable event would cost
// every event sent with it. Its rules (object keys, field count, depth, text, numbers)
// are therefore enforced here, on each event, before it is queued. Mirrors
// sdks/python/logsphere_sdk/_serialize.py and logsphere/ingestion/validation.py.

// The event object is depth 1. Kept below the server limit (16), which also counts the
// request wrapper around each event.
export const MAX_DEPTH = 12;
export const MAX_NODES = 5000;
// Server limits on object keys, and on keys counted over all objects of one event.
export const MAX_KEY_LENGTH = 256;
export const MAX_FIELDS = 1000;
// Fields the SDK itself may add: event_id, timestamp, service, original_event_id and
// logsphere_truncated.
export const RESERVED_FIELDS = 8;
export const TRUNCATED = '[TRUNCATED]';
export const CIRCULAR = '[CIRCULAR]';

// Identity and routing fields: large values listed earlier must not crowd them out.
export const PRIORITY_KEYS = [
  'event_id',
  'timestamp',
  'level',
  'message',
  'service',
  'trace_id',
  'span_id',
  'request_id',
];

export const EVENT_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

const CONTROL_CHARACTERS = /[\x00-\x1f\x7f]/g;
const INT64_LIMIT = 2 ** 63; // numbers at or beyond this would not fit the server's integers

/** A well-formed string of at most maxLength UTF-16 units, without NUL characters. */
export function cleanText(value, maxLength) {
  let text = String.prototype.toString.call(value);
  if (text.length > maxLength) {
    text = text.slice(0, maxLength) + TRUNCATED;
  }
  // The server refuses NUL, and lone surrogates (a cut can create one) are not valid UTF-8.
  return text.replaceAll('\x00', '�').toWellFormed();
}

function fit(name, suffix) {
  return name.slice(0, MAX_KEY_LENGTH - suffix.length) + suffix;
}

/** A key that is not empty, not too long and has no control characters. */
export function cleanKey(key) {
  const text = String.prototype.toString.call(key);
  const tooLong = text.length > MAX_KEY_LENGTH;
  const cleaned = text.slice(0, MAX_KEY_LENGTH).replace(CONTROL_CHARACTERS, '_').toWellFormed();
  if (tooLong) return fit(cleaned, TRUNCATED);
  return cleaned || '_empty';
}

function typeName(value) {
  try {
    return value === null ? 'null' : typeof value === 'object' ? value.constructor?.name || 'Object' : typeof value;
  } catch {
    return 'object';
  }
}

function describe(value, maxLength) {
  try {
    return cleanText(String(value), maxLength);
  } catch {
    return `<unserializable ${typeName(value)}>`;
  }
}

class Converter {
  constructor(maxString) {
    this.maxString = maxString;
    this.fields = MAX_FIELDS - RESERVED_FIELDS;
    this.truncated = false; // object members were left out
    this.active = new Set();
    this.refill();
  }

  /** Reset the work budgets. The field budget is for the whole event. */
  refill() {
    this.nodes = MAX_NODES;
    this.characters = this.maxString * 2;
  }

  text(value) {
    if (this.characters <= 0) return TRUNCATED;
    const result = cleanText(value, Math.min(this.maxString, this.characters));
    this.characters -= result.length;
    return result;
  }

  convert(value, depth) {
    this.nodes -= 1;
    if (this.nodes < 0) return TRUNCATED;
    try {
      return this.#convert(value, depth);
    } catch {
      return `<unserializable ${typeName(value)}>`;
    }
  }

  #convert(value, depth) {
    if (value === null || value === undefined) return null;
    switch (typeof value) {
      case 'boolean':
        return value;
      case 'string':
        return this.text(value);
      case 'number':
        if (!Number.isFinite(value)) return String(value); // "NaN", "Infinity"
        if (Number.isInteger(value) && Math.abs(value) >= INT64_LIMIT) return String(value);
        return value === 0 ? 0 : value; // -0 as 0
      case 'bigint':
        if (value >= -BigInt(Number.MAX_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER)) {
          return Number(value);
        }
        // Beyond exact double precision; very large ones cannot even be formatted cheaply.
        if (value.toString(16).length > 1100) return '<huge integer>';
        return this.text(value.toString());
      case 'symbol':
        return this.text(describe(value, this.maxString));
      case 'function':
        return this.text(`[Function ${typeof value.name === 'string' ? value.name : ''}]`);
      default:
    }
    if (value instanceof Date) {
      return Number.isNaN(value.getTime()) ? 'Invalid Date' : this.text(value.toISOString());
    }
    if (value instanceof Error) {
      const name = typeof value.name === 'string' ? value.name : 'Error';
      return this.text(`${name}: ${describe(value.message, this.maxString)}`);
    }
    if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
      const bytes =
        value instanceof ArrayBuffer
          ? new Uint8Array(value, 0, Math.min(value.byteLength, this.maxString))
          : new Uint8Array(value.buffer, value.byteOffset, Math.min(value.byteLength, this.maxString));
      return this.text(Buffer.from(bytes).toString('utf8'));
    }
    if (value instanceof RegExp || (typeof URL !== 'undefined' && value instanceof URL)) {
      return this.text(describe(value, this.maxString));
    }
    if (depth > MAX_DEPTH) return TRUNCATED;
    if (this.active.has(value)) return CIRCULAR;
    this.active.add(value);
    try {
      if (value instanceof Map) return this.object(value.entries(), depth);
      if (Array.isArray(value) || value instanceof Set) return this.array(value, depth);
      return this.object(Object.entries(value), depth);
    } finally {
      this.active.delete(value);
    }
  }

  object(members, depth) {
    const result = Object.create(null); // "__proto__" must be an ordinary key
    this.addMembers(result, members, depth);
    return result;
  }

  addMembers(result, members, depth) {
    const repeats = new Map();
    for (const [key, item] of members) {
      if (item === undefined) continue; // JSON has no undefined
      if (this.nodes <= 0 || this.fields <= 0) {
        this.truncated = true;
        break;
      }
      this.fields -= 1;
      let name = cleanKey(typeof key === 'string' ? key : describe(key, MAX_KEY_LENGTH + 1));
      if (name in result) {
        // two keys became the same: keep both values
        const base = name;
        let number = repeats.get(base) ?? 1;
        while (name in result) {
          number += 1;
          name = fit(base, `~${number}`);
        }
        repeats.set(base, number);
      }
      result[name] = this.convert(item, depth + 1);
    }
  }

  array(value, depth) {
    const result = [];
    for (const item of value) {
      if (this.nodes <= 0) {
        result.push(TRUNCATED);
        break;
      }
      result.push(this.convert(item, depth + 1));
    }
    return result;
  }
}

/** A deep, bounded copy of the event that satisfies the server's content rules. */
export function toJsonObject(event, maxString) {
  const converter = new Converter(maxString);
  converter.active.add(event);
  const entries = event instanceof Map ? [...event.entries()] : Object.entries(event);
  const present = new Map(entries.map(([k, v]) => [k, v]));
  const first = PRIORITY_KEYS.filter((name) => present.get(name) !== undefined);
  converter.fields -= first.length;
  const result = Object.create(null);
  for (const name of first) {
    converter.refill();
    result[name] = converter.convert(present.get(name), 2);
  }
  converter.refill();
  const firstSet = new Set(first);
  converter.addMembers(
    result,
    entries.filter(([key]) => !(typeof key === 'string' && firstSet.has(key))),
    1,
  );
  if (converter.truncated) result.logsphere_truncated = true;
  return result;
}

export function encode(value) {
  return JSON.stringify(value);
}
