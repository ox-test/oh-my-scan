import { describe, expect, expectTypeOf, it } from "vitest";
import type { PersistencePort } from "./ports.js";
import { SqliteStateRepository } from "./store/state-repository.js";

describe("persistence identity boundary", () => {
  it("is implemented by the SQLite repository without caller-proposed IDs", () => {
    expectTypeOf<SqliteStateRepository>().toMatchTypeOf<PersistencePort>();
    expect(typeof SqliteStateRepository.prototype.createProject).toBe("function");
    expect(typeof SqliteStateRepository.prototype.createScan).toBe("function");
  });
});
