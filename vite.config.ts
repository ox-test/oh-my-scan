import { isIP } from "node:net";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export function resolveApiTarget(environment: Record<string, string | undefined>): string {
  if (environment.VITE_API_TARGET) return environment.VITE_API_TARGET;
  const host = environment.HOST && !["0.0.0.0", "::"].includes(environment.HOST)
    ? environment.HOST
    : "127.0.0.1";
  const proxyHost = isIP(host) === 6 ? `[${host}]` : host;
  return `http://${proxyHost}:${environment.PORT || "3000"}`;
}

export default defineConfig(({ mode }) => {
  const environment = loadEnv(mode, process.cwd(), "");
  return {
    plugins: [react()],
    server: {
      proxy: { "/api": { target: resolveApiTarget(environment) } },
    },
    build: {
      outDir: "dist/client",
      emptyOutDir: true,
    },
  };
});
