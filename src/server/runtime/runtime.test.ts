import express, { type Express } from "express";
import { describe, expect, it } from "vitest";
import type { ApiDependencies } from "../http/api.js";
import type { AppConfig } from "../config.js";
import type { ClientAssetBundle } from "./static-assets.js";
import {
  listenLoopback,
  ProductionRuntime,
  RuntimeError,
  type RuntimeComponents,
  type RuntimeHttpServer,
  type RuntimeWorker,
} from "./runtime.js";

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((onResolve, onReject) => {
    resolve = onResolve;
    reject = onReject;
  });
  return { promise, resolve, reject };
}

const tick = () => new Promise<void>((resolve) => setImmediate(resolve));
const assets = { index: Buffer.from("index"), assets: new Map() } as ClientAssetBundle;

function config(shutdownTimeoutMs = 100): AppConfig {
  return {
    nodeEnv: "test",
    host: "127.0.0.1",
    port: 0,
    databasePath: "/redacted/database",
    gitExecutable: "git",
    opengrepExecutable: "opengrep",
    codexExecutable: "codex",
    codexHome: "/redacted/codex",
    codexModel: "gpt-6-luna",
    codexInitialEffort: "medium",
    codexRetryEffort: "low",
    jobTimeoutMs: 10,
    gitCommandTimeoutMs: 5,
    opengrepCommandTimeoutMs: 5,
    codexCommandTimeoutMs: 5,
    maxProcessInputBytes: 1_000,
    maxProcessOutputBytes: 1_000,
    maxGitObjectDatabaseBytes: 1_000,
    maxPromptBytes: 1_000,
    maxModelOutputBytes: 1_000,
    maxSourceContextBytes: 1_000,
    maxRepositoryBytes: 1_000,
    maxRepositoryFiles: 10,
    maxFindings: 10,
    jsonBodyLimitBytes: 1_000,
    shutdownTimeoutMs,
    clientDistPath: "/redacted/client",
  };
}

class FakeWorker implements RuntimeWorker {
  readonly readiness = deferred();
  stopImplementation: () => Promise<void> = async () => undefined;
  forceImplementation: () => void = () => undefined;

  constructor(private readonly name: string, private readonly events: string[]) {}

  start(): void {
    this.events.push(`${this.name}.start`);
  }

  ready(): Promise<void> {
    this.events.push(`${this.name}.ready`);
    return this.readiness.promise;
  }

  async stop(): Promise<void> {
    this.events.push(`${this.name}.stop`);
    await this.stopImplementation();
  }

  forceStop(): void {
    this.events.push(`${this.name}.force`);
    this.forceImplementation();
  }
}

function harness(shutdownTimeoutMs = 100) {
  const events: string[] = [];
  const onboarding = new FakeWorker("onboarding", events);
  const scan = new FakeWorker("scan", events);
  let closeCount = 0;
  const components: RuntimeComponents = {
    repository: {
      open: async () => { events.push("database.open"); },
      close: async () => { closeCount += 1; events.push("database.close"); },
    },
    onboardingWorker: onboarding,
    scanWorker: scan,
    api: {} as ApiDependencies,
  };
  const server: RuntimeHttpServer = {
    host: "127.0.0.1",
    port: 4321,
    close: async () => { events.push("http.close"); },
    forceClose: () => { events.push("http.force"); },
  };
  const runtime = new ProductionRuntime({
    config: config(shutdownTimeoutMs),
    loadAssets: async () => { events.push("assets"); return assets; },
    createComponents: async () => { events.push("components"); return components; },
    buildApp: () => { events.push("app"); return express(); },
    listen: async (_app, _host, _port, signal) => {
      events.push(`listen:${signal.aborted ? "aborted" : "active"}`);
      return server;
    },
    logger: { log: () => undefined },
  });
  return { runtime, events, onboarding, scan, components, server, getCloseCount: () => closeCount };
}

describe("production runtime lifecycle", () => {
  it.each([
    ["assets", []],
    ["components", []],
    ["database", ["database.close"]],
    ["onboarding.start", ["onboarding.stop", "database.close"]],
    ["onboarding.ready", ["onboarding.stop", "database.close"]],
    ["scan.start", ["scan.stop", "onboarding.stop", "database.close"]],
    ["scan.ready", ["scan.stop", "onboarding.stop", "database.close"]],
    ["app", ["scan.stop", "onboarding.stop", "database.close"]],
    ["listen", ["scan.stop", "onboarding.stop", "database.close"]],
  ] as const)("rolls back exactly the resources acquired when %s fails", async (failure, expectedCleanup) => {
    const events: string[] = [];
    const worker = (name: "onboarding" | "scan"): RuntimeWorker => ({
      start() {
        events.push(`${name}.start`);
        if (failure === `${name}.start`) throw new Error("hostile startup failure");
      },
      async ready() {
        events.push(`${name}.ready`);
        if (failure === `${name}.ready`) throw new Error("hostile readiness failure");
      },
      async stop() { events.push(`${name}.stop`); },
      forceStop() { events.push(`${name}.force`); },
    });
    const components: RuntimeComponents = {
      repository: {
        async open() {
          events.push("database.open");
          if (failure === "database") throw new Error("hostile database failure");
        },
        async close() { events.push("database.close"); },
      },
      onboardingWorker: worker("onboarding"),
      scanWorker: worker("scan"),
      api: {} as ApiDependencies,
    };
    const runtime = new ProductionRuntime({
      config: config(),
      loadAssets: async () => {
        events.push("assets");
        if (failure === "assets") throw new Error("hostile asset failure");
        return assets;
      },
      createComponents: async () => {
        events.push("components");
        if (failure === "components") throw new Error("hostile composition failure");
        return components;
      },
      buildApp: () => {
        events.push("app");
        if (failure === "app") throw new Error("hostile app failure");
        return express();
      },
      listen: async () => {
        events.push("listen");
        if (failure === "listen") throw new Error("hostile listen failure");
        throw new Error("test matrix requires a failing stage");
      },
      logger: { log: () => undefined },
    });
    await expect(runtime.start()).rejects.toBeInstanceOf(RuntimeError);
    expect(events.filter((event) => event.endsWith(".stop") || event === "database.close"))
      .toEqual(expectedCleanup);
  });

  it("does not listen until both durable recovery barriers are ready", async () => {
    const subject = harness();
    const started = subject.runtime.start();
    await tick();
    expect(subject.events).toEqual(["assets", "components", "database.open", "onboarding.start", "onboarding.ready"]);

    subject.onboarding.readiness.resolve();
    await tick();
    expect(subject.events.at(-2)).toBe("scan.start");
    expect(subject.events.at(-1)).toBe("scan.ready");
    expect(subject.events).not.toContain("listen:active");

    subject.scan.readiness.resolve();
    await started;
    expect(subject.events.slice(-2)).toEqual(["app", "listen:active"]);
    expect(subject.runtime.address).toEqual({ host: "127.0.0.1", port: 4321 });
    await subject.runtime.stop();
  });

  it("rolls an HTTP startup failure back in strict reverse order and closes once", async () => {
    const subject = harness();
    subject.runtime = new ProductionRuntime({
      config: config(),
      loadAssets: async () => assets,
      createComponents: async () => subject.components,
      buildApp: () => express(),
      listen: async () => { subject.events.push("listen.fail"); throw new Error("hostile /private/path"); },
      logger: { log: () => undefined },
    });
    const started = subject.runtime.start();
    await tick();
    subject.onboarding.readiness.resolve();
    await tick();
    subject.scan.readiness.resolve();
    await expect(started).rejects.toBeInstanceOf(RuntimeError);
    expect(subject.events.slice(-4)).toEqual(["listen.fail", "scan.stop", "onboarding.stop", "database.close"]);
    await subject.runtime.stop();
    expect(subject.getCloseCount()).toBe(1);
  });

  it("attempts rollback for a partially failed database open", async () => {
    const subject = harness();
    subject.components.repository.open = async () => { subject.events.push("database.open.fail"); throw new Error("raw"); };
    await expect(subject.runtime.start()).rejects.toBeInstanceOf(RuntimeError);
    expect(subject.events).toContain("database.close");
    expect(subject.getCloseCount()).toBe(1);
  });

  it("drains HTTP, then scan, then onboarding, then closes the database exactly once", async () => {
    const subject = harness();
    const started = subject.runtime.start();
    await tick();
    subject.onboarding.readiness.resolve();
    await tick();
    subject.scan.readiness.resolve();
    await started;

    const first = subject.runtime.stop("sigterm");
    const second = subject.runtime.stop("sigint");
    expect(first).toBe(second);
    await first;
    expect(subject.events.slice(-4)).toEqual(["http.close", "scan.stop", "onboarding.stop", "database.close"]);
    expect(subject.getCloseCount()).toBe(1);
  });

  it("hard-completes at one deadline when graceful stops and database close never settle", async () => {
    const subject = harness(25);
    const never = new Promise<void>(() => undefined);
    subject.scan.stopImplementation = () => never;
    subject.components.repository.close = () => {
      subject.events.push("database.close");
      return never;
    };
    subject.scan.forceImplementation = () => { throw new Error("force failure"); };
    const started = subject.runtime.start();
    await tick();
    subject.onboarding.readiness.resolve();
    await tick();
    subject.scan.readiness.resolve();
    await started;

    const before = Date.now();
    await subject.runtime.stop();
    expect(Date.now() - before).toBeLessThan(250);
    expect(subject.events).toContain("http.force");
    expect(subject.events).toContain("scan.force");
    expect(subject.events).toContain("onboarding.force");
    expect(subject.events.filter((event) => event === "database.close")).toHaveLength(1);
    expect(subject.events.filter((event) => ["http.force", "scan.force", "onboarding.force", "database.close"].includes(event)))
      .toEqual(["http.force", "scan.force", "onboarding.force", "database.close"]);
  });

  it("cancels pending startup/listen and returns by the same deadline", async () => {
    const subject = harness(25);
    const listenEntered = deferred();
    const listenRelease = deferred<RuntimeHttpServer>();
    subject.onboarding.readiness.resolve();
    subject.scan.readiness.resolve();
    const lateServer: RuntimeHttpServer = {
      host: "127.0.0.1",
      port: 9999,
      close: async () => { subject.events.push("late.close"); },
      forceClose: () => { subject.events.push("late.force"); },
    };
    subject.runtime = new ProductionRuntime({
      config: config(25),
      loadAssets: async () => assets,
      createComponents: async () => subject.components,
      buildApp: () => express(),
      listen: async (_app, _host, _port, signal) => {
        subject.events.push("listen.pending");
        signal.addEventListener("abort", () => subject.events.push("listen.aborted"), { once: true });
        listenEntered.resolve();
        return listenRelease.promise;
      },
      logger: { log: () => undefined },
    });
    const start = subject.runtime.start();
    await listenEntered.promise;
    const before = Date.now();
    await subject.runtime.stop();
    expect(Date.now() - before).toBeLessThan(250);
    expect(subject.events).toContain("listen.aborted");
    expect(subject.getCloseCount()).toBe(1);

    listenRelease.resolve(lateServer);
    await expect(start).rejects.toBeInstanceOf(RuntimeError);
    expect(subject.events).toContain("late.force");
  });
});

describe("loopback listener", () => {
  it("binds an actual ephemeral loopback socket and can be closed", async () => {
    const app: Express = express();
    app.get("/probe", (_request, response) => response.json({ ok: true }));
    const server = await listenLoopback(app, "127.0.0.1", 0);
    expect(server.host).toBe("127.0.0.1");
    expect(server.port).toBeGreaterThan(0);
    const response = await fetch(`http://${server.host}:${server.port}/probe`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true });
    await server.close();
  });

  it("never binds when startup was already cancelled", async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(listenLoopback(express(), "127.0.0.1", 0, controller.signal)).rejects.toBeInstanceOf(RuntimeError);
  });

  it("drains an accepted HTTP request before stopping workers", async () => {
    const subject = harness(500);
    const requestEntered = deferred();
    const releaseResponse = deferred();
    subject.runtime = new ProductionRuntime({
      config: config(500),
      loadAssets: async () => assets,
      createComponents: async () => subject.components,
      buildApp: () => {
        const app = express();
        app.get("/slow", async (_request, response) => {
          requestEntered.resolve();
          await releaseResponse.promise;
          response.json({ ok: true });
        });
        return app;
      },
      logger: { log: () => undefined },
    });
    subject.onboarding.readiness.resolve();
    subject.scan.readiness.resolve();
    await subject.runtime.start();
    const address = subject.runtime.address;
    if (address === null) throw new Error("runtime did not bind");
    const response = fetch(`http://${address.host}:${address.port}/slow`);
    await requestEntered.promise;
    const stopped = subject.runtime.stop();
    await tick();
    expect(subject.events).not.toContain("scan.stop");
    releaseResponse.resolve();
    const completedResponse = await response;
    expect(completedResponse.status).toBe(200);
    expect(await completedResponse.json()).toEqual({ ok: true });
    await stopped;
    expect(subject.events.slice(-3)).toEqual(["scan.stop", "onboarding.stop", "database.close"]);
  });
});
