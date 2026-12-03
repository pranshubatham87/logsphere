import { describe, expect, it } from "vitest";
import { buildApplied, chartInterval, fillBuckets, rowToFilter, formFromSpec, type ExplorerForm } from "./explorerLogic";
import { safeNext, takeTokenFromUrl, toFilterField } from "./safe";

describe("safeNext (open redirect)", () => {
  it.each([
    "//evil.com",
    "///evil.com",
    "/\\evil.com",
    "\\\\evil.com",
    "https://evil.com",
    "http://evil.com/x",
    "javascript:alert(1)",
    "data:text/html,x",
    "evil.com",
    "/\t/evil.com",
    "/%0d%0a/evil",
    "/ok\nnext",
    " //evil.com",
    "",
    "/" + "a".repeat(600),
  ])("rejects %j", (raw) => {
    expect(safeNext(raw)).toBe("/");
  });
  it("accepts same-origin paths", () => {
    expect(safeNext("/o/1/projects")).toBe("/o/1/projects");
    expect(safeNext("/o/1/p/2/explorer?x=1")).toBe("/o/1/p/2/explorer?x=1");
    expect(safeNext(null)).toBe("/");
  });
});

describe("takeTokenFromUrl", () => {
  it("reads the token and removes it from the address bar", () => {
    window.history.replaceState(null, "", "/reset-password?token=abc123&x=1");
    expect(takeTokenFromUrl()).toBe("abc123");
    expect(window.location.search).toBe("?x=1");
    expect(window.location.href).not.toContain("abc123");
  });
  it("supports the fragment form", () => {
    window.history.replaceState(null, "", "/accept-invitation#token=zzz");
    expect(takeTokenFromUrl()).toBe("zzz");
    expect(window.location.hash).toBe("");
  });
});

describe("field names", () => {
  it("accepts only allowed filter fields", () => {
    expect(toFilterField("level")).toBe("level");
    expect(toFilterField("user.id")).toBe("attributes.user.id");
    expect(toFilterField("attributes.a-b")).toBe("attributes.a-b");
    for (const bad of ["<script>", "a b", "a..b", "javascript:1", "", "a'; DROP", "x".repeat(70)]) {
      expect(toFilterField(bad)).toBeNull();
    }
  });
});

const form = (over: Partial<ExplorerForm> = {}): ExplorerForm => ({
  preset: "1h", customFrom: "", customTo: "", level: "", service: "", text: "", rows: [], sort: "timestamp_desc", ...over,
});

describe("explorer logic", () => {
  it("builds the request from presets and filters", () => {
    const now = new Date("2026-01-01T12:00:00Z");
    const { applied } = buildApplied(form({ level: "ERROR", service: " api " }), now);
    expect(applied!.range).toEqual({ from: "2026-01-01T11:00:00.000Z", to: "2026-01-01T12:00:00.000Z" });
    expect(applied!.filters).toEqual([
      { field: "level", operator: "equals", value: "ERROR" },
      { field: "service", operator: "equals", value: "api" },
    ]);
  });
  it("validates custom ranges and rows", () => {
    expect(buildApplied(form({ preset: "custom" })).error).toMatch(/start/);
    expect(buildApplied(form({ preset: "custom", customFrom: "2026-01-02T00:00", customTo: "2026-01-01T00:00" })).error).toMatch(/after/);
    expect(rowToFilter({ id: 1, field: "<b>", operator: "equals", valueType: "string", value: "x" }).error).toBeTruthy();
    expect(rowToFilter({ id: 1, field: "latency", operator: "gt", valueType: "string", value: "abc" }).error).toBeTruthy();
    expect(rowToFilter({ id: 1, field: "level", operator: "gt", valueType: "string", value: "1" }).error).toBeTruthy();
    expect(rowToFilter({ id: 1, field: "latency", operator: "gt", valueType: "string", value: "5" }).filter).toEqual({
      field: "attributes.latency", operator: "gt", value: 5,
    });
    expect(rowToFilter({ id: 1, field: "tag", operator: "in", valueType: "string", value: "a, b" }).filter!.value).toEqual(["a", "b"]);
  });
  it("chooses an interval that bounds the bucket count and fills gaps", () => {
    const range = { from: "2026-01-01T00:00:00Z", to: "2026-01-02T00:00:00Z" };
    expect(86_400 / chartInterval(range)).toBeLessThanOrEqual(60);
    const pts = fillBuckets({ from: "2026-01-01T00:00:00Z", to: "2026-01-01T00:03:00Z" }, 60, [
      { bucket_start: "2026-01-01T00:01:00+00:00", count: 4 },
    ]);
    expect(pts.map((p) => p.value)).toEqual([0, 4, 0]);
  });
  it("turns an untrusted saved spec into safe form state", () => {
    const f = formFromSpec({
      range_seconds: 86400, search_text: "x", sort: "timestamp_asc", limit: 100,
      filters: [{ field: "level", operator: "equals", value: "ERROR" }, { field: "a", operator: "bogus" as never }, null as never],
    });
    expect(f.level).toBe("ERROR");
    expect(f.preset).toBe("24h");
    expect(f.rows).toEqual([]);
  });
});
