import { EventEmitter } from "node:events";
import { describe, expect, it } from "vitest";
import { installRuntimeSignalHandlers } from "./index.js";

class SignalSource extends EventEmitter {
  override once(event: "SIGINT" | "SIGTERM", listener: () => void): this {
    return super.once(event, listener);
  }

  override off(event: "SIGINT" | "SIGTERM", listener: () => void): this {
    return super.off(event, listener);
  }
}

const tick = () => new Promise<void>((resolve) => setImmediate(resolve));

describe("runtime signal handling", () => {
  it("uses one shutdown for repeated signals and removes both listeners", async () => {
    const source = new SignalSource();
    const reasons: string[] = [];
    let release!: () => void;
    const stopped = new Promise<void>((resolve) => { release = resolve; });
    installRuntimeSignalHandlers({
      stop: (reason?: string) => {
        reasons.push(reason ?? "missing");
        return stopped;
      },
    }, source);

    source.emit("SIGTERM");
    source.emit("SIGINT");
    expect(reasons).toEqual(["sigterm"]);
    release();
    await tick();
    expect(source.listenerCount("SIGTERM")).toBe(0);
    expect(source.listenerCount("SIGINT")).toBe(0);
  });

  it("contains shutdown rejection and still disposes listeners", async () => {
    const source = new SignalSource();
    installRuntimeSignalHandlers({ stop: () => Promise.reject(new Error("hostile failure")) }, source);
    source.emit("SIGINT");
    await tick();
    expect(source.listenerCount("SIGTERM")).toBe(0);
    expect(source.listenerCount("SIGINT")).toBe(0);
  });
});
