const MAX_LOG_BYTES = 4_096;
const MAX_FIELD_COUNT = 32;
const MAX_FIELD_BYTES = 256;
const SAFE_EVENT = /^[a-z][a-z0-9_.-]{0,63}$/u;
const ALLOWED_NUMBER_FIELDS = new Set(["count", "durationMs", "port"]);
const ALLOWED_STRING_FIELDS: Readonly<Record<string, ReadonlySet<string>>> = {
  code: new Set(["startup_failed", "shutdown_failed", "deadline_forced", "graceful"]),
  reason: new Set(["requested", "sigint", "sigterm"]),
  signal: new Set(["SIGINT", "SIGTERM"]),
  stage: new Set(["assets", "database", "onboarding", "scanning", "http"]),
  status: new Set(["starting", "running", "stopping", "stopped"]),
};
const RESERVED_FIELDS = new Set(["time", "level", "event", "truncated"]);

export type LogLevel = "info" | "warn" | "error";
export type LogFields = Readonly<Record<string, unknown>>;

export interface RuntimeLogger {
  log(level: LogLevel, event: string, fields?: LogFields): void;
}

function sanitizeValue(key: string, value: unknown): string | number | boolean | null | undefined {
  if (value === undefined) return undefined;
  if (ALLOWED_NUMBER_FIELDS.has(key)) {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : "[REDACTED]";
  }
  const allowedStrings = ALLOWED_STRING_FIELDS[key];
  if (allowedStrings !== undefined) {
    return typeof value === "string"
      && Buffer.byteLength(value, "utf8") <= MAX_FIELD_BYTES
      && allowedStrings.has(value)
      ? value
      : "[REDACTED]";
  }
  return "[REDACTED]";
}

export function createStructuredLogger(
  write: (line: string) => void = (line) => process.stdout.write(line),
  now: () => Date = () => new Date(),
): RuntimeLogger {
  return {
    log(level, event, fields = {}) {
      const safeLevel: LogLevel = level === "info" || level === "warn" || level === "error" ? level : "error";
      const safeEvent = typeof event === "string" && SAFE_EVENT.test(event) ? event : "invalid_event";
      const safeFields: Record<string, string | number | boolean | null> = {};
      try {
        let count = 0;
        for (const key in fields) {
          if (!Object.prototype.hasOwnProperty.call(fields, key)) continue;
          if (count >= MAX_FIELD_COUNT) break;
          count += 1;
          if (RESERVED_FIELDS.has(key)) continue;
          if (!/^[a-z][a-zA-Z0-9]{0,63}$/u.test(key)) continue;
          let value: unknown;
          try {
            value = Reflect.get(fields, key);
          } catch {
            value = null;
          }
          const sanitized = sanitizeValue(key, value);
          if (sanitized !== undefined) safeFields[key] = sanitized;
        }
      } catch {
        // Hostile proxies and getters cannot destabilize runtime control flow.
      }
      let timestamp = "1970-01-01T00:00:00.000Z";
      try {
        const candidate = now();
        if (!Number.isNaN(candidate.getTime())) timestamp = candidate.toISOString();
      } catch {
        // Logging must never destabilize runtime control flow.
      }
      let record: Record<string, unknown> = {
        time: timestamp,
        level: safeLevel,
        event: safeEvent,
        ...safeFields,
      };
      let line = `${JSON.stringify(record)}\n`;
      if (Buffer.byteLength(line, "utf8") > MAX_LOG_BYTES) {
        record = { time: timestamp, level: safeLevel, event: safeEvent, truncated: true };
        line = `${JSON.stringify(record)}\n`;
      }
      try {
        write(line);
      } catch {
        // Logging failure is intentionally isolated from application state.
      }
    },
  };
}
