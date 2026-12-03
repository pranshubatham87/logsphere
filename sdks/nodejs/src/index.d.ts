export type DropReason =
  | 'queue_full' | 'oversize' | 'invalid' | 'rejected' | 'retry_exhausted' | 'shutdown' | 'closed' | 'internal';

export interface ClientOptions {
  apiKey: string;
  endpoint: string;
  environment?: string;
  project?: string;
  service?: string;
  maxQueueEvents?: number;
  maxQueueBytes?: number;
  overflow?: 'drop_newest' | 'drop_oldest';
  maxBatchEvents?: number;
  maxBatchBytes?: number;
  maxEventBytes?: number;
  flushIntervalMs?: number;
  requestTimeoutMs?: number;
  maxAttempts?: number;
  maxRetryMs?: number;
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  shutdownTimeoutMs?: number;
  allowInsecureHttp?: boolean;
  flushOnExit?: boolean;
  warn?: (message: string) => void;
  /** Test hooks. */
  clock?: () => number;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

export interface ClientStats {
  enqueued: number;
  sent: number;
  batchesSent: number;
  retries: number;
  truncated: number;
  dropped: Record<DropReason, number>;
  droppedTotal: number;
  queued: number;
  queuedBytes: number;
  inFlight: number;
}

export interface LogFields {
  attributes?: Record<string, unknown>;
  [field: string]: unknown;
}

export interface Logger {
  debug(message: string, attributes?: Record<string, unknown>): boolean;
  info(message: string, attributes?: Record<string, unknown>): boolean;
  warn(message: string, attributes?: Record<string, unknown>): boolean;
  error(message: string, attributes?: Record<string, unknown>): boolean;
  fatal(message: string, attributes?: Record<string, unknown>): boolean;
  child(fields: LogFields): Logger;
}

export class LogSphereClient implements Logger {
  constructor(options: ClientOptions);
  emit(event: Record<string, unknown>): boolean;
  log(level: string, message: string, fields?: LogFields): boolean;
  debug(message: string, attributes?: Record<string, unknown>): boolean;
  info(message: string, attributes?: Record<string, unknown>): boolean;
  warn(message: string, attributes?: Record<string, unknown>): boolean;
  error(message: string, attributes?: Record<string, unknown>): boolean;
  fatal(message: string, attributes?: Record<string, unknown>): boolean;
  child(fields: LogFields): Logger;
  flush(timeoutMs?: number): Promise<boolean>;
  close(timeoutMs?: number): Promise<boolean>;
  stats(): ClientStats;
}

export const DROP_REASONS: readonly DropReason[];
export function captureConsole(client: LogSphereClient, options?: { console?: Console; levels?: string[] }): () => void;
export function pinoDestination(client: LogSphereClient): { write(chunk: string): void };
