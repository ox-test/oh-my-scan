import { mkdtemp, mkdir, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import express from "express";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import type { ApiDependencies } from "../http/api.js";
import { createApp } from "../app.js";
import { installClientAssetRoutes, loadClientAssetBundle } from "./static-assets.js";

const roots: string[] = [];
const INDEX = '<!doctype html><html><body><div id="root"></div><link rel="stylesheet" href="/assets/app.css"><script type="module" src="/assets/app.js"></script></body></html>';

async function fixture(index = INDEX): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "oh-my-scan-client-"));
  roots.push(root);
  await mkdir(join(root, "assets"));
  await writeFile(join(root, "index.html"), index);
  await writeFile(join(root, "assets/app.js"), "console.log('app');");
  await writeFile(join(root, "assets/app.css"), "body{color:#123}");
  return root;
}

afterEach(async () => {
  const { rm } = await import("node:fs/promises");
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe("production client asset boundary", () => {
  it("validates index references and serves only exact assets and declared HTML routes", async () => {
    const bundle = await loadClientAssetBundle(await fixture());
    const app = createApp({} as ApiDependencies);
    installClientAssetRoutes(app, bundle);

    const document = await request(app).get("/projects/1/scans/2/issues/3").set("Accept", "text/html");
    expect(document.status).toBe(200);
    expect(document.headers["content-type"]).toMatch(/^text\/html/u);
    expect(document.headers["cache-control"]).toBe("no-store");
    expect(document.text).toContain('<div id="root"></div>');

    const asset = await request(app).get("/assets/app.js");
    expect(asset.status).toBe(200);
    expect(asset.headers["content-type"]).toMatch(/^text\/javascript/u);
    expect(asset.headers["cache-control"]).toContain("immutable");
    expect(asset.headers["x-content-type-options"]).toBe("nosniff");

    const head = await request(app).head("/").set("Accept", "text/html");
    expect(head.status).toBe(200);
    expect(head.text).toBeUndefined();
  });

  it.each([
    ["missing accept", "/projects/1/scans", undefined],
    ["non-html accept", "/projects/1/scans", "application/json"],
    ["missing route", "/missing", "text/html"],
    ["dotted path", "/missing.js", "text/html"],
    ["encoded segment", "/projects/%31/scans", "text/html"],
    ["encoded traversal", "/projects/%2e%2e/scans", "text/html"],
    ["double slash", "/projects//scans", "text/html"],
    ["encoded API", "/api%2fhealth", "text/html"],
  ] as const)("rejects %s without returning the SPA", async (_name, path, accept) => {
    const bundle = await loadClientAssetBundle(await fixture());
    const app = express();
    installClientAssetRoutes(app, bundle);
    const call = request(app).get(path);
    if (accept !== undefined) call.set("Accept", accept);
    const response = await call;
    expect(response.status).toBe(404);
    expect(response.headers["content-type"]).toMatch(/^text\/plain/u);
    expect(response.text).toBe("Not found.");
  });

  it("preserves bounded JSON API errors ahead of the SPA fallback", async () => {
    const bundle = await loadClientAssetBundle(await fixture());
    const app = createApp({} as ApiDependencies);
    installClientAssetRoutes(app, bundle);
    const response = await request(app).get("/api/missing").set("Accept", "text/html");
    expect(response.status).toBe(404);
    expect(response.headers["content-type"]).toMatch(/^application\/json/u);
    expect(response.body).toMatchObject({ error: { code: "not_found" } });
  });

  it.each([
    ["missing reference", INDEX.replace("/assets/app.js", "/assets/missing.js")],
    ["remote reference", INDEX.replace("/assets/app.js", "https://evil.invalid/app.js")],
    ["encoded reference", INDEX.replace("/assets/app.js", "/assets/%61pp.js")],
    ["traversal reference", INDEX.replace("/assets/app.js", "/assets/../app.js")],
    ["unquoted reference", INDEX.replace('src="/assets/app.js"', "src=/assets/app.js")],
  ] as const)("rejects an index with %s", async (_name, index) => {
    await expect(loadClientAssetBundle(await fixture(index))).rejects.toThrow();
  });

  it("rejects a symlinked asset before listen", async () => {
    const root = await fixture();
    await writeFile(join(root, "outside.js"), "outside");
    await symlink(join(root, "outside.js"), join(root, "assets/link.js"));
    await expect(loadClientAssetBundle(root)).rejects.toThrow();
  });
});
