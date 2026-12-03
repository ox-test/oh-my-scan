import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../dist/server/server/config.js";
import { createProductionComponents } from "../dist/server/server/runtime/composition.js";
import { ProductionRuntime } from "../dist/server/server/runtime/runtime.js";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const temporaryRoot = await mkdtemp(join(tmpdir(), "oh-my-scan-production-smoke-"));
const config = {
  ...loadConfig({
    NODE_ENV: "production",
    HOST: "127.0.0.1",
    DATABASE_PATH: join(temporaryRoot, "state.sqlite"),
    CODEX_HOME: temporaryRoot,
  }, repositoryRoot, temporaryRoot),
  port: 0,
};
const runtime = new ProductionRuntime({ config, createComponents: createProductionComponents });

try {
  await runtime.start();
  const address = runtime.address;
  if (address === null) throw new Error("Production runtime did not bind");
  const origin = `http://${address.host}:${address.port}`;
  const [health, document, missing] = await Promise.all([
    globalThis.fetch(`${origin}/api/health`, { headers: { Accept: "application/json" } }),
    globalThis.fetch(`${origin}/projects`, { headers: { Accept: "text/html" } }),
    globalThis.fetch(`${origin}/assets/missing.js`, { headers: { Accept: "text/html" } }),
  ]);
  if (health.status !== 200 || JSON.stringify(await health.json()) !== '{"status":"ok"}') {
    throw new Error("Production health response is invalid");
  }
  if (document.status !== 200 || !(await document.text()).includes('<div id="root"></div>')) {
    throw new Error("Production client document is invalid");
  }
  if (
    missing.status !== 404
    || (missing.headers.get("content-type") ?? "").startsWith("text/html")
    || await missing.text() !== "Not found."
  ) {
    throw new Error("Production missing-asset boundary is invalid");
  }
} finally {
  await runtime.stop();
  await rm(temporaryRoot, { recursive: true, force: true });
}
