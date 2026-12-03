import type { Filter, Operator, Scalar, SavedQuerySpec, SortOrder, TimeRangeBody } from "../api/types";
import { TOP_LEVEL_FIELDS, toFilterField } from "./safe";

export const PRESETS = [
  { id: "15m", label: "Last 15 minutes", seconds: 900 },
  { id: "1h", label: "Last hour", seconds: 3600 },
  { id: "24h", label: "Last 24 hours", seconds: 86_400 },
  { id: "7d", label: "Last 7 days", seconds: 604_800 },
  { id: "custom", label: "Custom range", seconds: 0 },
] as const;

export const OPERATORS: Operator[] = ["equals", "not_equals", "contains", "in", "gt", "gte", "lt", "lte", "exists"];
export const LEVELS = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"];
export const MAX_FILTERS = 20;

export type ValueType = "string" | "number" | "boolean";
export interface FilterRow {
  id: number;
  field: string;
  operator: Operator;
  valueType: ValueType;
  value: string;
}

export interface ExplorerForm {
  preset: string;
  customFrom: string;
  customTo: string;
  level: string;
  service: string;
  text: string;
  rows: FilterRow[];
  sort: SortOrder;
}

export interface Applied {
  range: TimeRangeBody;
  presetSeconds: number | null;
  filters: Filter[];
  searchText: string;
  sort: SortOrder;
  limit: number;
}

function convert(raw: string, type: ValueType): Scalar | null {
  if (type === "number") {
    if (raw.trim() === "") return null;
    const n = Number(raw);
    return Number.isFinite(n) ? n : null;
  }
  if (type === "boolean") {
    const t = raw.trim().toLowerCase();
    return t === "true" ? true : t === "false" ? false : null;
  }
  return raw;
}

const RANGE_OPS: Operator[] = ["gt", "gte", "lt", "lte"];

export function rowToFilter(row: FilterRow): { filter?: Filter; error?: string } {
  const field = toFilterField(row.field);
  if (field === null) return { error: `"${row.field.slice(0, 40)}" is not a valid field name.` };
  const top = TOP_LEVEL_FIELDS.includes(field);
  if (row.operator === "exists") return { filter: { field, operator: "exists" } };
  if (top && RANGE_OPS.includes(row.operator)) return { error: `${field} cannot be compared with ${row.operator}.` };
  const type: ValueType = top ? "string" : RANGE_OPS.includes(row.operator) ? "number" : row.valueType;
  if (row.operator === "in") {
    const parts = row.value.split(",").map((p) => p.trim()).filter((p) => p !== "");
    const values = parts.map((p) => convert(p, type));
    if (parts.length === 0 || parts.length > 100 || values.some((v) => v === null)) {
      return { error: `Enter 1 to 100 comma separated ${type} values for ${field}.` };
    }
    return { filter: { field, operator: "in", value: values as Scalar[] } };
  }
  const value = convert(row.value, type);
  if (value === null || (typeof value === "string" && (value === "" || value.length > 1024))) {
    return { error: `Enter a valid ${type} value for ${field}.` };
  }
  if (row.operator === "contains" && typeof value !== "string") return { error: "contains needs text." };
  return { filter: { field, operator: row.operator, value } };
}

export function buildApplied(form: ExplorerForm, now: Date = new Date()): { applied?: Applied; error?: string } {
  let from: Date;
  let to: Date;
  let presetSeconds: number | null = null;
  if (form.preset === "custom") {
    from = new Date(form.customFrom);
    to = new Date(form.customTo);
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) return { error: "Choose a start and an end time." };
    if (to <= from) return { error: "The end time must be after the start time." };
  } else {
    const preset = PRESETS.find((p) => p.id === form.preset) ?? PRESETS[1];
    presetSeconds = preset.seconds;
    to = now;
    from = new Date(now.getTime() - preset.seconds * 1000);
  }
  const filters: Filter[] = [];
  if (form.level) filters.push({ field: "level", operator: "equals", value: form.level });
  if (form.service.trim()) filters.push({ field: "service", operator: "equals", value: form.service.trim() });
  for (const row of form.rows) {
    const { filter, error } = rowToFilter(row);
    if (error) return { error };
    if (filter) filters.push(filter);
  }
  if (filters.length > MAX_FILTERS) return { error: `At most ${MAX_FILTERS} filters.` };
  if (form.text.length > 1024) return { error: "The search text is too long (1024 characters at most)." };
  return {
    applied: {
      range: { from: from.toISOString(), to: to.toISOString() },
      presetSeconds,
      filters,
      searchText: form.text,
      sort: form.sort,
      limit: 100,
    },
  };
}

const INTERVALS = [10, 30, 60, 300, 900, 1800, 3600, 10_800, 21_600, 43_200, 86_400];

/** The smallest interval that keeps the chart under about 60 columns. */
export function chartInterval(range: TimeRangeBody): number {
  const span = (Date.parse(range.to) - Date.parse(range.from)) / 1000;
  return INTERVALS.find((i) => span / i <= 60) ?? INTERVALS[INTERVALS.length - 1]!;
}

/** Epoch-aligned buckets covering the range, with zeros where the server sent nothing. */
export function fillBuckets(
  range: TimeRangeBody,
  intervalSeconds: number,
  data: { bucket_start: string; count: number }[],
): { label: string; value: number }[] {
  const step = intervalSeconds * 1000;
  const counts = new Map<number, number>();
  for (const d of data) {
    const t = Date.parse(d.bucket_start);
    if (!Number.isNaN(t)) counts.set(t, (counts.get(t) ?? 0) + (Number.isFinite(d.count) ? d.count : 0));
  }
  const start = Math.floor(Date.parse(range.from) / step) * step;
  const end = Date.parse(range.to);
  const points: { label: string; value: number }[] = [];
  for (let t = start; t < end && points.length < 2000; t += step) {
    const iso = new Date(t).toISOString();
    points.push({ label: step >= 86_400_000 ? iso.slice(0, 10) : iso.slice(5, 16).replace("T", " "), value: counts.get(t) ?? 0 });
  }
  return points;
}

export function toSavedSpec(applied: Applied): SavedQuerySpec {
  return {
    range_seconds: applied.presetSeconds,
    filters: applied.filters,
    search_text: applied.searchText || null,
    sort: applied.sort,
    limit: applied.limit,
  };
}

let nextId = 1;
export const newRowId = (): number => nextId++;

/** Turns a stored (untrusted) spec back into form state. Unknown shapes are skipped. */
export function formFromSpec(spec: SavedQuerySpec): Partial<ExplorerForm> {
  const rows: FilterRow[] = [];
  let level = "";
  let service = "";
  for (const f of Array.isArray(spec.filters) ? spec.filters : []) {
    if (typeof f?.field !== "string" || !OPERATORS.includes(f.operator)) continue;
    if (f.field === "level" && f.operator === "equals" && typeof f.value === "string") {
      level = f.value;
      continue;
    }
    if (f.field === "service" && f.operator === "equals" && typeof f.value === "string") {
      service = f.value;
      continue;
    }
    const first = Array.isArray(f.value) ? f.value[0] : f.value;
    rows.push({
      id: newRowId(),
      field: f.field,
      operator: f.operator,
      valueType: typeof first === "number" ? "number" : typeof first === "boolean" ? "boolean" : "string",
      value: Array.isArray(f.value) ? f.value.join(", ") : f.value === null || f.value === undefined ? "" : String(f.value),
    });
  }
  const preset = PRESETS.find((p) => p.seconds === spec.range_seconds && p.id !== "custom");
  return {
    preset: preset?.id ?? "1h",
    level,
    service,
    text: typeof spec.search_text === "string" ? spec.search_text : "",
    rows: rows.slice(0, MAX_FILTERS),
    sort: spec.sort === "timestamp_asc" ? "timestamp_asc" : "timestamp_desc",
  };
}
