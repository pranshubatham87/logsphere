import { api } from "./client";
import type {
  AggregateResponse,
  AlertHistoryPage,
  CreatedPersonalToken,
  MfaEnrollment,
  MfaStatus,
  PersonalToken,
  SecurityEvent,
  AlertRule,
  AlertRuleInput,
  ApiKeyMeta,
  AuditEvent,
  CreatedApiKey,
  DestinationInput,
  Destination,
  DiscoveredField,
  Environment,
  FieldMapping,
  Filter,
  Invitation,
  Me,
  Member,
  Organization,
  Page,
  Project,
  Role,
  SavedQuery,
  SavedQuerySpec,
  SearchResponse,
  SortOrder,
  TimeRangeBody,
  TokenResponse,
  UsageResponse,
} from "./types";

/** Path segment for an id or name. Every dynamic value goes through this. */
export const seg = (value: string): string => encodeURIComponent(value);

type Sig = AbortSignal | undefined;

// ---- auth ----------------------------------------------------------------------
export const register = (email: string, password: string) =>
  api.post<{ status: string; message: string }>("control", "/v1/auth/register", { email, password }, { auth: false });

export type LoginResult = { mfaChallenge: null } | { mfaChallenge: string };

/** Step one. A user with MFA gets a short-lived challenge instead of tokens. */
export async function login(email: string, password: string): Promise<LoginResult> {
  const r = await api.post<TokenResponse | { mfa_required: true; challenge_token: string; expires_in: number }>(
    "control",
    "/v1/auth/login",
    { email, password },
    { auth: false },
  );
  if ("mfa_required" in r && r.mfa_required) return { mfaChallenge: r.challenge_token };
  api.setTokens(r as TokenResponse);
  return { mfaChallenge: null };
}

/** Step two: the challenge plus an authenticator code (or a recovery code). */
export async function verifyMfa(challengeToken: string, code: string): Promise<void> {
  const tokens = await api.post<TokenResponse>(
    "control",
    "/v1/auth/mfa/verify",
    { challenge_token: challengeToken, code },
    { auth: false },
  );
  api.setTokens(tokens);
}

/** Ends the session on the server (best effort) and always drops it locally. */
export async function logout(): Promise<void> {
  const refresh = api.refreshTokenForLogout();
  api.endSession(false);
  if (refresh) {
    try {
      await api.post<void>("control", "/v1/auth/logout", { refresh_token: refresh }, { auth: false });
    } catch {
      // The local session is already gone; the server expires the rest.
    }
  }
}

export const forgotPassword = (email: string) =>
  api.post<{ status: string; message: string }>("control", "/v1/auth/forgot-password", { email }, { auth: false });

export const resetPassword = (token: string, password: string) =>
  api.post<void>("control", "/v1/auth/reset-password", { token, password }, { auth: false });

export const getMe = (signal?: Sig) => api.get<Me>("control", "/v1/users/me", { signal });

// ---- organizations ---------------------------------------------------------------
export const listOrganizations = (signal?: Sig) =>
  api.get<Page<Organization>>("control", "/v1/organizations", { signal });
export const createOrganization = (name: string) => api.post<Organization>("control", "/v1/organizations", { name });
export const listMembers = (orgId: string, signal?: Sig) =>
  api.get<Page<Member>>("control", `/v1/organizations/${seg(orgId)}/members`, { signal });
export const changeRole = (orgId: string, userId: string, role: Role) =>
  api.patch<unknown>("control", `/v1/organizations/${seg(orgId)}/members/${seg(userId)}`, { role });
export const removeMember = (orgId: string, userId: string) =>
  api.delete<void>("control", `/v1/organizations/${seg(orgId)}/members/${seg(userId)}`);
export const listInvitations = (orgId: string, signal?: Sig) =>
  api.get<Page<Invitation>>("control", `/v1/organizations/${seg(orgId)}/invitations`, { signal });
export const createInvitation = (orgId: string, email: string, role: Role) =>
  api.post<Invitation>("control", `/v1/organizations/${seg(orgId)}/invitations`, { email, role });
export const revokeInvitation = (orgId: string, id: string) =>
  api.delete<void>("control", `/v1/organizations/${seg(orgId)}/invitations/${seg(id)}`);
export const acceptInvitation = (token: string) =>
  api.post<Organization>("control", "/v1/invitations/accept", { token });
export const listAuditEvents = (orgId: string, before: number | undefined, signal?: Sig) =>
  api.get<{ data: AuditEvent[]; next_before: number | null }>(
    "control",
    `/v1/organizations/${seg(orgId)}/audit-events`,
    { query: { limit: 50, before }, signal },
  );

// ---- projects --------------------------------------------------------------------
export const listProjects = (orgId: string, signal?: Sig) =>
  api.get<Page<Project>>("control", "/v1/projects", { query: { organization_id: orgId }, signal });
export const createProject = (organizationId: string, name: string) =>
  api.post<Project>("control", "/v1/projects", { organization_id: organizationId, name });
export const getProject = (id: string, signal?: Sig) =>
  api.get<Project>("control", `/v1/projects/${seg(id)}`, { signal });
export const renameProject = (id: string, name: string) =>
  api.patch<Project>("control", `/v1/projects/${seg(id)}`, { name });
export const deleteProject = (id: string) => api.delete<Project>("control", `/v1/projects/${seg(id)}`);
export const listEnvironments = (id: string, signal?: Sig) =>
  api.get<Page<Environment>>("control", `/v1/projects/${seg(id)}/environments`, { signal });
export const createEnvironment = (id: string, name: string) =>
  api.post<Environment>("control", `/v1/projects/${seg(id)}/environments`, { name });
export const deleteEnvironment = (id: string, name: string) =>
  api.delete<void>("control", `/v1/projects/${seg(id)}/environments/${seg(name)}`);

// ---- api keys --------------------------------------------------------------------
export const listApiKeys = (id: string, signal?: Sig) =>
  api.get<Page<ApiKeyMeta>>("control", `/v1/projects/${seg(id)}/api-keys`, { signal });
export const createApiKey = (id: string, name: string) =>
  api.post<CreatedApiKey>("control", `/v1/projects/${seg(id)}/api-keys`, { name, scopes: ["logs:ingest"] });
export const revokeApiKey = (keyId: string) => api.delete<void>("control", `/v1/api-keys/${seg(keyId)}`);

// ---- configuration -----------------------------------------------------------------
export const listMappings = (id: string, signal?: Sig) =>
  api.get<Page<FieldMapping>>("control", `/v1/projects/${seg(id)}/field-mappings`, { signal });
export const createMapping = (id: string, mapping: Omit<FieldMapping, "version" | "created_by" | "created_at">) =>
  api.post<FieldMapping>("control", `/v1/projects/${seg(id)}/field-mappings`, mapping);
export const setRetention = (id: string, retention_days: number) =>
  api.put<{ project_id: string; retention_days: number }>("control", `/v1/projects/${seg(id)}/retention`, {
    retention_days,
  });

// ---- saved searches ----------------------------------------------------------------
export const listSavedQueries = (projectId: string, signal?: Sig) =>
  api.get<Page<SavedQuery>>("control", "/v1/queries", { query: { project_id: projectId }, signal });
export const saveQuery = (projectId: string, name: string, query: SavedQuerySpec) =>
  api.post<SavedQuery>("control", "/v1/queries", { project_id: projectId, name, query });
export const deleteSavedQuery = (id: string) => api.delete<void>("control", `/v1/queries/${seg(id)}`);

// ---- query service -----------------------------------------------------------------
export interface SearchParams {
  projectId: string;
  range: TimeRangeBody;
  filters: Filter[];
  searchText: string;
  sort: SortOrder;
  limit: number;
  cursor?: string | null;
}

export const searchLogs = (p: SearchParams, signal?: Sig) =>
  api.post<SearchResponse>(
    "query",
    "/v1/logs/search",
    {
      project_id: p.projectId,
      time_range: p.range,
      filters: p.filters,
      search_text: p.searchText || null,
      sort: p.sort,
      limit: p.limit,
      cursor: p.cursor ?? null,
    },
    { signal },
  );

export const getEvent = (projectId: string, eventId: string, signal?: Sig) =>
  api.get<{ data: import("./types").LogEvent }>("query", `/v1/logs/${seg(eventId)}`, {
    query: { project_id: projectId },
    signal,
  });

export const discoverFields = (projectId: string, range: TimeRangeBody, signal?: Sig) =>
  api.post<{ data: DiscoveredField[] }>(
    "query",
    "/v1/logs/fields",
    { project_id: projectId, time_range: range, limit: 200 },
    { signal },
  );

export const aggregateLogs = (
  p: Pick<SearchParams, "projectId" | "range" | "filters" | "searchText">,
  intervalSeconds: number,
  signal?: Sig,
) =>
  api.post<AggregateResponse>(
    "query",
    "/v1/logs/aggregate",
    {
      project_id: p.projectId,
      time_range: p.range,
      filters: p.filters,
      search_text: p.searchText || null,
      interval_seconds: intervalSeconds,
    },
    { signal },
  );

export const getUsage = (projectId: string, from: string, to: string, signal?: Sig) =>
  api.get<UsageResponse>("query", `/v1/projects/${seg(projectId)}/usage`, {
    query: { from, to, interval: "day" },
    signal,
  });

// ---- alerts -------------------------------------------------------------------------
export const listAlerts = (projectId: string, signal?: Sig) =>
  api.get<Page<AlertRule>>("alerts", `/v1/projects/${seg(projectId)}/alerts`, { signal });
export const createAlert = (projectId: string, rule: AlertRuleInput) =>
  api.post<AlertRule>("alerts", `/v1/projects/${seg(projectId)}/alerts`, rule);
export const updateAlert = (id: string, patch: Partial<AlertRuleInput>) =>
  api.patch<AlertRule>("alerts", `/v1/alerts/${seg(id)}`, patch);
export const deleteAlert = (id: string) => api.delete<void>("alerts", `/v1/alerts/${seg(id)}`);
export const alertHistory = (id: string, cursor: number | undefined, signal?: Sig) =>
  api.get<AlertHistoryPage>("alerts", `/v1/alerts/${seg(id)}/history`, { query: { limit: 50, cursor }, signal });
export const listDestinations = (projectId: string, signal?: Sig) =>
  api.get<Page<Destination>>("alerts", `/v1/projects/${seg(projectId)}/destinations`, { signal });
export const createDestination = (projectId: string, d: DestinationInput) =>
  api.post<Destination>("alerts", `/v1/projects/${seg(projectId)}/destinations`, d);
export const deleteDestination = (id: string) => api.delete<void>("alerts", `/v1/destinations/${seg(id)}`);
export const testDestination = (id: string) => api.post<{ delivered: boolean }>("alerts", `/v1/destinations/${seg(id)}/test`);

// ---- account security ------------------------------------------------------------------
export const requestEmailVerification = () =>
  api.post<{ status: string; verified: boolean }>("control", "/v1/auth/verify-email/request");
export const verifyEmail = (token: string) =>
  api.post<void>("control", "/v1/auth/verify-email", { token }, { auth: false });

export const mfaStatus = (signal?: Sig) => api.get<MfaStatus>("control", "/v1/auth/mfa", { signal });
export const mfaEnroll = () => api.post<MfaEnrollment>("control", "/v1/auth/mfa/enroll");
export const mfaConfirm = (code: string) =>
  api.post<{ enabled: boolean; recovery_codes: string[] }>("control", "/v1/auth/mfa/confirm", { code });
export const mfaDisable = (code: string) => api.post<void>("control", "/v1/auth/mfa/disable", { code });
export const mfaNewRecoveryCodes = (code: string) =>
  api.post<{ recovery_codes: string[] }>("control", "/v1/auth/mfa/recovery-codes", { code });

export const listPersonalTokens = (signal?: Sig) =>
  api.get<Page<PersonalToken>>("control", "/v1/personal-access-tokens", { signal });
export const createPersonalToken = (body: {
  name: string;
  organization_id: string;
  role_cap: Role;
  expires_in_days: number | null;
}) => api.post<CreatedPersonalToken>("control", "/v1/personal-access-tokens", body);
export const revokePersonalToken = (id: string) =>
  api.delete<void>("control", `/v1/personal-access-tokens/${seg(id)}`);

export const listSecurityEvents = (before: number | undefined, signal?: Sig) =>
  api.get<{ data: SecurityEvent[]; next_before: number | null }>("control", "/v1/users/me/security-events", {
    query: { limit: 50, before },
    signal,
  });
