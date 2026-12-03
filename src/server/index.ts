import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "./config.js";
import { createProductionComponents } from "./runtime/composition.js";
import { createStructuredLogger } from "./runtime/logger.js";
import { ProductionRuntime } from "./runtime/runtime.js";

interface SignalSource {
  once(event: "SIGINT" | "SIGTERM", listener: () => void): unknown;
  off(event: "SIGINT" | "SIGTERM", listener: () => void): unknown;
}

export function installRuntimeSignalHandlers(
  runtime: Pick<ProductionRuntime, "stop">,
  source: SignalSource = process,
): () => void {
  let disposed = false;
  let stopping = false;
  const dispose = (): void => {
    if (disposed) return;
    disposed = true;
    source.off("SIGINT", onSigint);
    source.off("SIGTERM", onSigterm);
  };
  const stop = (reason: "sigint" | "sigterm"): void => {
    if (stopping) return;
    stopping = true;
    void runtime.stop(reason).catch(() => undefined).finally(dispose);
  };
  const onSigint = (): void => stop("sigint");
  const onSigterm = (): void => stop("sigterm");
  source.once("SIGINT", onSigint);
  source.once("SIGTERM", onSigterm);
  return dispose;
}

export async function startServer(environment: NodeJS.ProcessEnv = process.env): Promise<ProductionRuntime> {
  const runtime = createProductionRuntime(environment);
  await runtime.start();
  return runtime;
}

export function createProductionRuntime(environment: NodeJS.ProcessEnv = process.env): ProductionRuntime {
  const config = loadConfig(environment);
  return new ProductionRuntime({ config, createComponents: createProductionComponents });
}

async function runMain(): Promise<void> {
  const logger = createStructuredLogger();
  let disposeSignals: (() => void) | undefined;
  try {
    const runtime = createProductionRuntime();
    disposeSignals = installRuntimeSignalHandlers(runtime);
    await runtime.start();
  } catch {
    disposeSignals?.();
    logger.log("error", "runtime.main_failed", { code: "startup_failed" });
    process.exitCode = 1;
  }
}

const isMainModule = process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isMainModule) {
  await runMain();
}
