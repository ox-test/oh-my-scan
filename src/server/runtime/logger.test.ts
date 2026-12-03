import { describe, expect, it } from "vitest";
import { createStructuredLogger } from "./logger.js";

const FIXED_TIME = new Date("2026-12-02T12:00:00.000Z");

function captureLogger(now: () => Date = () => FIXED_TIME) {
  const lines: string[] = [];
  return {
    lines,
    logger: createStructuredLogger((line) => lines.push(line), now),
  };
}

describe("structured runtime logger", () => {
  it("emits a bounded single-line JSON envelope and only explicit field values", () => {
    const { logger, lines } = captureLogger();
    logger.log("info", "runtime.started", {
      port: 3_000,
      status: "running",
      reason: "requested",
      count: 2,
      detail: "authorization=secret-token",
      source: "hostile repository source",
      prompt: "developer prompt",
      sarif: { runs: [{ secret: true }] },
      diff: "/private/checkout/patch",
      message: "do not leak me",
    });

    expect(lines).toHaveLength(1);
    expect(lines[0]?.endsWith("\n")).toBe(true);
    expect(lines[0]?.slice(0, -1)).not.toContain("\n");
    expect(Buffer.byteLength(lines[0]!, "utf8")).toBeLessThanOrEqual(4_096);
    expect(JSON.parse(lines[0]!)).toEqual({
      time: FIXED_TIME.toISOString(),
      level: "info",
      event: "runtime.started",
      port: 3_000,
      status: "running",
      reason: "requested",
      count: 2,
      detail: "[REDACTED]",
      source: "[REDACTED]",
      prompt: "[REDACTED]",
      sarif: "[REDACTED]",
      diff: "[REDACTED]",
      message: "[REDACTED]",
    });
    expect(lines[0]).not.toContain("secret-token");
    expect(lines[0]).not.toContain("private/checkout");
    expect(lines[0]).not.toContain("developer prompt");
  });

  it("does not allow fields to replace the canonical envelope", () => {
    const { logger, lines } = captureLogger();
    logger.log("warn", "runtime.stopped", {
      time: "attacker time",
      level: "attacker level",
      event: "attacker.event",
      truncated: false,
      code: "deadline_forced",
    });

    expect(JSON.parse(lines[0]!)).toEqual({
      time: FIXED_TIME.toISOString(),
      level: "warn",
      event: "runtime.stopped",
      code: "deadline_forced",
    });
  });

  it("redacts hostile circular and huge values under otherwise benign keys", () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    const huge = "super-secret".repeat(100_000);
    const hostile = new Error("credential at /private/worktree");
    const { logger, lines } = captureLogger();

    expect(() => logger.log("error", "runtime.startup_failed", {
      detail: circular,
      content: huge,
      error: hostile,
      credential: "bearer-value",
      command: ["tool", "--token", "value"],
      argv: { nested: huge },
      stdin: "repository source",
      stdout: "model output",
      stack: hostile.stack,
    })).not.toThrow();

    expect(Buffer.byteLength(lines[0]!, "utf8")).toBeLessThanOrEqual(4_096);
    expect(lines[0]).not.toContain("super-secret");
    expect(lines[0]).not.toContain("private/worktree");
    expect(Object.values(JSON.parse(lines[0]!)).filter((value) => value === "[REDACTED]")).toHaveLength(9);
  });

  it("fails closed for invalid event, level, allowed-field values, and clocks", () => {
    const { logger, lines } = captureLogger(() => {
      throw new Error("clock secret");
    });
    expect(() => logger.log("debug" as never, "BAD EVENT\nsecret", {
      port: -1,
      durationMs: Number.NaN,
      status: "secret",
      signal: "SIGHUP",
      undefinedField: undefined,
      "bad-key": "secret",
    })).not.toThrow();

    expect(JSON.parse(lines[0]!)).toEqual({
      time: "1970-01-01T00:00:00.000Z",
      level: "error",
      event: "invalid_event",
      port: "[REDACTED]",
      durationMs: "[REDACTED]",
      status: "[REDACTED]",
      signal: "[REDACTED]",
    });
    expect(lines[0]).not.toContain("clock secret");
  });

  it("isolates a throwing sink from runtime control flow", () => {
    const logger = createStructuredLogger(() => {
      throw new Error("sink unavailable");
    });
    expect(() => logger.log("info", "runtime.started", { port: 3_000 })).not.toThrow();
  });

  it("contains hostile field enumeration and non-string event values", () => {
    const fields = new Proxy({}, {
      ownKeys() {
        throw new Error("secret from hostile proxy");
      },
    });
    const { logger, lines } = captureLogger();
    expect(() => logger.log("info", Symbol("secret event") as never, fields)).not.toThrow();
    expect(JSON.parse(lines[0]!)).toEqual({
      time: FIXED_TIME.toISOString(),
      level: "info",
      event: "invalid_event",
    });
    expect(lines[0]).not.toContain("secret");
  });

  it("bounds arbitrarily large field collections", () => {
    const fields = Object.fromEntries(Array.from({ length: 10_000 }, (_, index) => [
      `field${index}`,
      `secret-${index}`.repeat(1_000),
    ]));
    const { logger, lines } = captureLogger();
    logger.log("info", "runtime.started", fields);

    expect(Buffer.byteLength(lines[0]!, "utf8")).toBeLessThanOrEqual(4_096);
    expect(Object.keys(JSON.parse(lines[0]!)).length).toBeLessThanOrEqual(35);
    expect(lines[0]).not.toContain("secret-0");
  });
});
