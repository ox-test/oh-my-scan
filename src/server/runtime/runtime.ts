import { createServer, type Server, type ServerResponse } from "node:http";
import { isIP } from "node:net";
import type { AddressInfo } from "node:net";
import type { Express } from "express";
import type { AppConfig } from "../config.js";
import { createApp } from "../app.js";
import type { ApiDependencies } from "../http/api.js";
import type { PersistencePort } from "../ports.js";
import { installClientAssetRoutes, loadClientAssetBundle, type ClientAssetBundle } from "./static-assets.js";
import { createStructuredLogger, type RuntimeLogger } from "./logger.js";

export interface RuntimeWorker {
  start(): void;
  ready(): Promise<void>;
  stop(): Promise<void>;
  forceStop(): void;
}

export interface RuntimeComponents {
  repository: Pick<PersistencePort, "open" | "close">;
  onboardingWorker: RuntimeWorker;
  scanWorker: RuntimeWorker;
  api: ApiDependencies;
}

export interface RuntimeHttpServer {
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
  forceClose(): void;
}

export interface RuntimeOptions {
  config: AppConfig;
  createComponents(config: AppConfig): Promise<RuntimeComponents>;
  loadAssets?: (path: string) => Promise<ClientAssetBundle>;
  buildApp?: (api: ApiDependencies, assets: ClientAssetBundle) => Express;
  listen?: (app: Express, host: string, port: number, signal: AbortSignal) => Promise<RuntimeHttpServer>;
  logger?: RuntimeLogger;
}

export class RuntimeError extends Error {
  constructor() {
    super("Application runtime operation failed.");
    this.name = "RuntimeError";
    this.stack = `${this.name}: ${this.message}`;
  }
}

function isLoopback(address: string): boolean {
  if (address === "::1") return true;
  if (address.startsWith("::ffff:")) return isLoopback(address.slice(7));
  if (isIP(address) !== 4) return false;
  const first = Number(address.split(".")[0]);
  return first === 127;
}

class NodeRuntimeHttpServer implements RuntimeHttpServer {
  private closePromise: Promise<void> | undefined;

  constructor(
    private readonly server: Server,
    private readonly responses: Set<ServerResponse>,
    private readonly closing: { value: boolean },
    readonly host: string,
    readonly port: number,
  ) {}

  close(): Promise<void> {
    this.closing.value = true;
    for (const response of this.responses) {
      if (!response.headersSent) response.setHeader("Connection", "close");
    }
    this.closePromise ??= new Promise<void>((resolve, reject) => {
      this.server.close((error) => error === undefined ? resolve() : reject(error));
      this.server.closeIdleConnections();
    });
    return this.closePromise;
  }

  forceClose(): void {
    this.server.closeAllConnections();
    this.server.closeIdleConnections();
    void this.close();
  }
}

export async function listenLoopback(
  app: Express,
  host: string,
  port: number,
  signal: AbortSignal = new AbortController().signal,
): Promise<RuntimeHttpServer> {
  const server = createServer(app);
  const responses = new Set<ServerResponse>();
  const closing = { value: false };
  server.on("request", (_request, response) => {
    responses.add(response);
    const settled = (): void => {
      responses.delete(response);
      if (closing.value) server.closeIdleConnections();
    };
    response.once("finish", settled);
    response.once("close", settled);
  });
  server.on("clientError", (_error, socket) => socket.destroy());
  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const finish = (error?: RuntimeError): void => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      server.off("error", onError);
      if (error === undefined) resolve();
      else reject(error);
    };
    const onError = (): void => finish(new RuntimeError());
    const onAbort = (): void => {
      server.closeAllConnections();
      server.closeIdleConnections();
      void new Promise<void>((closed) => server.close(() => closed()));
      finish(new RuntimeError());
    };
    server.once("error", onError);
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) {
      onAbort();
      return;
    }
    server.listen(port, host, () => {
      if (signal.aborted) onAbort();
      else finish();
    });
  }).catch((error: unknown) => {
    server.closeAllConnections();
    throw error;
  });
  const address = server.address();
  if (address === null || typeof address === "string" || !isLoopback(address.address)) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw new RuntimeError();
  }
  const info = address as AddressInfo;
  return new NodeRuntimeHttpServer(server, responses, closing, info.address, info.port);
}

function defaultBuildApp(api: ApiDependencies, assets: ClientAssetBundle): Express {
  const app = createApp(api);
  installClientAssetRoutes(app, assets);
  return app;
}

async function ignoreFailure(operation: (() => Promise<void>) | undefined): Promise<void> {
  if (operation === undefined) return;
  try {
    await operation();
  } catch {
    // Rollback and shutdown continue through every acquired resource.
  }
}

function ignoreSyncFailure(operation: (() => void) | undefined): void {
  if (operation === undefined) return;
  try {
    operation();
  } catch {
    // Forced cleanup continues through every acquired resource.
  }
}

export class ProductionRuntime {
  private readonly logger: RuntimeLogger;
  private state: "new" | "starting" | "running" | "stopping" | "stopped" = "new";
  private components: RuntimeComponents | undefined;
  private server: RuntimeHttpServer | undefined;
  private repositoryOpened = false;
  private onboardingStarted = false;
  private scanStarted = false;
  private startPromise: Promise<void> | undefined;
  private closePromise: Promise<void> | undefined;
  private readonly startupController = new AbortController();
  private forced = false;

  constructor(private readonly options: RuntimeOptions) {
    this.logger = options.logger ?? createStructuredLogger();
  }

  get address(): { host: string; port: number } | null {
    return this.server === undefined ? null : { host: this.server.host, port: this.server.port };
  }

  start(): Promise<void> {
    if (this.state !== "new") return Promise.reject(new RuntimeError());
    this.state = "starting";
    this.startPromise = this.startOnce();
    return this.startPromise;
  }

  private async startOnce(): Promise<void> {
    try {
      const assets = await (this.options.loadAssets ?? loadClientAssetBundle)(this.options.config.clientDistPath);
      this.requireStarting();
      const components = await this.options.createComponents(this.options.config);
      this.requireStarting();
      this.components = components;
      this.repositoryOpened = true;
      await components.repository.open();
      this.requireStarting();

      this.onboardingStarted = true;
      components.onboardingWorker.start();
      await components.onboardingWorker.ready();
      this.requireStarting();

      this.scanStarted = true;
      components.scanWorker.start();
      await components.scanWorker.ready();
      this.requireStarting();

      const app = (this.options.buildApp ?? defaultBuildApp)(components.api, assets);
      this.requireStarting();
      this.server = await (this.options.listen ?? listenLoopback)(
        app,
        this.options.config.host,
        this.options.config.port,
        this.startupController.signal,
      );
      this.requireStarting();
      this.state = "running";
      this.logger.log("info", "runtime.started", { port: this.server.port });
    } catch {
      await this.rollbackStartup();
      this.state = "stopped";
      this.logger.log("error", "runtime.startup_failed", { code: "startup_failed" });
      throw new RuntimeError();
    }
  }

  stop(reason = "requested"): Promise<void> {
    this.closePromise ??= this.stopOnce(reason);
    return this.closePromise;
  }

  private async rollbackStartup(): Promise<void> {
    const force = this.startupController.signal.aborted;
    if (force) ignoreSyncFailure(this.server === undefined ? undefined : () => this.server!.forceClose());
    else await ignoreFailure(this.server === undefined ? undefined : () => this.server!.close());
    if (this.scanStarted) {
      if (force) ignoreSyncFailure(() => this.components!.scanWorker.forceStop());
      else await ignoreFailure(() => this.components!.scanWorker.stop());
    }
    if (this.onboardingStarted) {
      if (force) ignoreSyncFailure(() => this.components!.onboardingWorker.forceStop());
      else await ignoreFailure(() => this.components!.onboardingWorker.stop());
    }
    await this.closeRepository();
  }

  private async stopOnce(reason: string): Promise<void> {
    if (this.state === "new" || this.state === "stopped") {
      this.state = "stopped";
      return;
    }
    const starting = this.state === "starting";
    this.state = "stopping";
    this.logger.log("info", "runtime.stopping", { reason });
    if (starting) {
      this.startupController.abort();
      this.forceCleanup();
    }
    let deadlineReached = false;
    let releaseDeadline = (): void => undefined;
    const deadline = new Promise<void>((resolve) => { releaseDeadline = resolve; });
    const timer = setTimeout(() => {
      deadlineReached = true;
      this.forceCleanup();
      releaseDeadline();
    }, this.options.config.shutdownTimeoutMs);

    const graceful = (async () => {
      if (starting) {
        await this.startPromise?.catch(() => undefined);
      } else {
        await ignoreFailure(this.server === undefined ? undefined : () => this.server!.close());
        if (this.forced) return;
        if (this.scanStarted) await ignoreFailure(() => this.components!.scanWorker.stop());
        if (this.forced) return;
        if (this.onboardingStarted) await ignoreFailure(() => this.components!.onboardingWorker.stop());
      }
      if (this.forced) return;
      await this.closeRepository();
    })();
    await Promise.race([graceful, deadline]);
    if (deadlineReached) {
      void this.closeRepository();
    } else {
      clearTimeout(timer);
      releaseDeadline();
      await graceful;
    }
    this.state = "stopped";
    this.logger.log(deadlineReached ? "warn" : "info", "runtime.stopped", {
      code: deadlineReached ? "deadline_forced" : "graceful",
    });
  }

  private forceCleanup(): void {
    if (this.forced) return;
    this.forced = true;
    ignoreSyncFailure(this.server === undefined ? undefined : () => this.server!.forceClose());
    if (this.scanStarted) ignoreSyncFailure(() => this.components!.scanWorker.forceStop());
    if (this.onboardingStarted) ignoreSyncFailure(() => this.components!.onboardingWorker.forceStop());
  }

  private async closeRepository(): Promise<void> {
    if (!this.repositoryOpened || this.components === undefined) return;
    this.repositoryOpened = false;
    await ignoreFailure(() => this.components!.repository.close());
  }

  private requireStarting(): void {
    if (this.state !== "starting") throw new RuntimeError();
  }
}
