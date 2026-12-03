import { describe, expect, it } from "vitest";
import { createApp } from "./app.js";
import { startServer } from "./index.js";

describe("greenfield application skeleton", () => {
  it("imports construction and startup functions without side effects", () => {
    expect(typeof createApp).toBe("function");
    expect(typeof startServer).toBe("function");
    expect(createApp().listen).toBeTypeOf("function");
  });
});
