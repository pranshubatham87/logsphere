// Shapes of the LogSphere APIs, taken from the routers in logsphere/control_plane,
// logsphere/query and logsphere/usage (read-only) and docs/team-plan.md (alerts).
// Every string in these types is untrusted and must only be rendered as text.

export type Role = "owner" | "admin" | "member" | "viewer";
export const ROLES: Role[] = ["owner", "admin", "member", "viewer"];

export interface Page<T> {
  data: T[];
}

export interface TokenResponse {
  token_type: string;
  access_token: string;
  refresh_token: string;
  expires_in: number;
}

export interface Me {
  id: string;
  email: string;
  created_at: string;
  email_verified: boolean;
  mfa_enabled: boolean;
  organizations: { id: string; name: string; role: Role }[];
}

export interface Organization {
  id: string;
  name: string;
  plan_id: string;
  status: string;
  created_at: string;
  role: Role;
}

export interface Member {
  user_id: string;
  email: string;
  role: Role;
  joined_at: string;
}

export interface Invitation {
  id: string;
  email: string;
  role: Role;
  invited_by: string;
  created_at: string;
  expires_at: string;
}

export interface Project {
  id: string;
  organization_id: string;
  name: string;
  status: string;
  retention_days: number;
  created_at: string;
  deletion_requested_at: string | null;
}

export interface Environment {
  name: string;
  created_at: string;
}

export interface ApiKeyMeta {
  id: string;
  project_id: string;
  name: string;
  prefix: string;
  scopes: string[];
  created_by: string | null;
  created_at: string;
  revoked_at: string | null;
}

/** Only the create response carries `key`; it is never shown again. */
export interface CreatedApiKey extends ApiKeyMeta {
  key: string;
}

export interface FieldMapping {
  version: number;
  fields: Record<string, string>;
  defaults: Record<string, string>;
  redact_fields: string[];
  keep_raw: boolean;
  created_by?: string | null;
  created_at?: string;
}

export interface SavedQuerySpec {
  range_seconds: number | null;
  filters: Filter[];
  search_text: string | null;
  sort: SortOrder;
  limit: number;
}

export interface SavedQuery {
  id: string;
  project_id: string;
  owner_id: string;
  name: string;
  query: SavedQuerySpec;
  created_at: string;
}

export interface AuditEvent {
  id: number;
  action: string;
  actor_id: string | null;
  project_id: string | null;
  target_type: string;
  target_id: string;
  details: Record<string, unknown>;
  request_id: string;
  created_at: string;
}

// ---- query API ----------------------------------------------------------------

export type Operator =
  | "equals"
  | "not_equals"
  | "contains"
  | "in"
  | "gt"
  | "gte"
  | "lt"
  | "lte"
  | "exists";
export type Scalar = string | number | boolean;
export type SortOrder = "timestamp_desc" | "timestamp_asc";

export interface Filter {
  field: string;
  operator: Operator;
  value?: Scalar | Scalar[] | null;
}

export interface TimeRangeBody {
  from: string;
  to: string;
}

export interface LogEvent {
  event_id: string;
  batch_id: string;
  environment: string;
  timestamp: string;
  received_at: string;
  ingested_at: string;
  level: string;
  level_original: string | null;
  service: string | null;
  message: string | null;
  trace_id: string | null;
  span_id: string | null;
  request_id: string | null;
  attributes: Record<string, unknown>;
  /** Only on the single-event endpoint. */
  raw_event?: unknown;
}

export interface SearchResponse {
  data: LogEvent[];
  pagination: { next_cursor: string | null; has_more: boolean };
  query: { duration_ms: number; time_range: { from: string; to: string } };
}

export interface DiscoveredField {
  name: string;
  types: string[];
  count: number;
}

export interface AggregateBucket {
  bucket_start: string;
  group: string | null;
  count: number;
}

export interface AggregateResponse {
  data: AggregateBucket[];
  interval_seconds: number;
}

// ---- usage ----------------------------------------------------------------------

export interface UsageResponse {
  data: { period_start: string; events: number; bytes: number }[];
  totals: { events: number; bytes: number };
  plan: { retention_days: number; max_query_range_hours?: number; max_concurrent_queries?: number };
}

// ---- alerts (docs/team-plan.md; the service had no router yet when written) -------

export type AlertState = "NORMAL" | "PENDING" | "FIRING" | "RESOLVED";

export type ThresholdOperator =
  | "greater_than"
  | "greater_than_or_equal"
  | "less_than"
  | "less_than_or_equal"
  | "equals";

/** Mirrors logsphere/alerting/main.py rule_body. */
export interface AlertRule {
  id: string;
  project_id: string;
  name: string;
  kind: "threshold" | "no_logs";
  enabled: boolean;
  window_seconds: number;
  condition: Filter | null;
  threshold: { operator: ThresholdOperator; value: number } | null;
  /** The watched service of a no_logs rule. */
  service: string | null;
  severity: "warning" | "critical";
  cooldown_seconds: number;
  for_seconds: number;
  destination_ids: string[];
  state: {
    state: AlertState;
    since: string;
    last_value: number | null;
    last_evaluated_at: string | null;
    last_error: string | null;
  } | null;
  created_at: string;
  updated_at: string;
}

/** Mirrors logsphere/alerting/schemas.py RuleCreate. */
export interface AlertRuleInput {
  name: string;
  kind: "threshold" | "no_logs";
  enabled: boolean;
  window_seconds: number;
  condition?: Filter;
  threshold?: { operator: ThresholdOperator; value: number };
  service?: string;
  severity: "warning" | "critical";
  cooldown_seconds: number;
  for_seconds: number;
  destination_ids: string[];
}

export interface AlertHistoryEntry {
  id: number;
  at: string;
  kind: string;
  from_state: AlertState | null;
  to_state: AlertState | null;
  value: number | null;
  incident_id: string | null;
  actor_user_id: string | null;
  detail: Record<string, unknown>;
}

export interface AlertHistoryPage {
  data: AlertHistoryEntry[];
  next_cursor: number | null;
}

/** Secrets are write-only: a webhook only reports `has_secret`. */
export interface Destination {
  id: string;
  project_id: string;
  type: "email" | "webhook";
  name: string;
  config: { to: string[] } | { url: string; has_secret: boolean };
  created_at: string;
}

export type DestinationInput =
  | { type: "email"; name: string; config: { to: string[] } }
  | { type: "webhook"; name: string; config: { url: string; secret: string } };

// ---- account security (control plane: identity, mfa, personal_tokens, audit) ------

export interface MfaStatus {
  enabled: boolean;
  enrollment_pending: boolean;
  recovery_codes_remaining: number;
  required: boolean;
}
export interface MfaEnrollment {
  secret: string;
  otpauth_uri: string;
  digits: number;
  period_seconds: number;
}
export interface PersonalToken {
  id: string;
  name: string;
  organization_id: string;
  role_cap: Role;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}
export interface CreatedPersonalToken extends PersonalToken {
  token: string;
}
export interface SecurityEvent {
  id: number;
  action: string;
  details: Record<string, unknown>;
  request_id: string;
  created_at: string;
}
