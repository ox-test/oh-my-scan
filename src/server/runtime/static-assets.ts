import { lstat, opendir, readFile, realpath } from "node:fs/promises";
import { extname, relative, resolve, sep } from "node:path";
import type { Express, Request, Response } from "express";

const MAX_CLIENT_FILES = 1_000;
const MAX_CLIENT_FILE_BYTES = 5_000_000;
const MAX_CLIENT_TOTAL_BYTES = 20_000_000;
const MAX_REQUEST_PATH_BYTES = 4_096;
const SAFE_ASSET_PATH = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/u;
const ENTITY_ID = "[1-9]\\d{0,15}";

const SPA_ROUTES = [
  /^\/$/u,
  /^\/projects$/u,
  /^\/projects\/new$/u,
  new RegExp(`^/projects/${ENTITY_ID}/scans$`, "u"),
  new RegExp(`^/projects/${ENTITY_ID}/scans/${ENTITY_ID}/issues$`, "u"),
  new RegExp(`^/projects/${ENTITY_ID}/scans/${ENTITY_ID}/issues/${ENTITY_ID}$`, "u"),
];

const CONTENT_TYPES: Readonly<Record<string, string>> = {
  ".css": "text/css; charset=utf-8",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".jpeg": "image/jpeg",
  ".jpg": "image/jpeg",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

interface ClientAsset {
  bytes: Buffer;
  contentType: string;
}

export interface ClientAssetBundle {
  readonly index: Buffer;
  readonly assets: ReadonlyMap<string, ClientAsset>;
}

function validateIndexReferences(index: Buffer, assets: ReadonlyMap<string, ClientAsset>): void {
  let html: string;
  try {
    html = new TextDecoder("utf-8", { fatal: true }).decode(index);
  } catch {
    throw new Error("Client index encoding is invalid");
  }
  if (/https?:\/\/|(?:src|href)\s*=\s*["']?\/\//iu.test(html)) {
    throw new Error("Remote client assets are forbidden");
  }
  const declarations = html.match(/\b(?:src|href)\s*=/giu)?.length ?? 0;
  const references = [...html.matchAll(/\b(?:src|href)\s*=\s*(["'])([^"']+)\1/giu)].map((match) => match[2]!);
  if (declarations !== references.length || references.length === 0) {
    throw new Error("Client index asset references are invalid");
  }
  for (const reference of references) {
    if (
      !reference.startsWith("/")
      || reference.includes("%")
      || reference.includes("\\")
      || reference.includes("?")
      || reference.includes("#")
      || reference.includes("//")
      || reference.split("/").some((segment) => segment === "." || segment === "..")
      || !assets.has(reference)
    ) throw new Error("Client index references an invalid asset");
  }
}

function safeRelativePath(path: string): boolean {
  return path.length > 0
    && path.length <= 1_024
    && SAFE_ASSET_PATH.test(path)
    && !path.includes("//")
    && path.split("/").every((segment) => segment !== "." && segment !== "..");
}

export async function loadClientAssetBundle(inputRoot: string): Promise<ClientAssetBundle> {
  const root = resolve(inputRoot);
  const rootInfo = await lstat(root);
  const canonicalRoot = await realpath(root);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink() || canonicalRoot !== root) {
    throw new Error("Client asset root is invalid");
  }

  const assets = new Map<string, ClientAsset>();
  let index: Buffer | undefined;
  let fileCount = 0;
  let totalBytes = 0;
  const pending = [root];
  while (pending.length > 0) {
    const directory = pending.pop()!;
    const handle = await opendir(directory);
    for await (const entry of handle) {
      const absolute = resolve(directory, entry.name);
      const path = relative(root, absolute).split(sep).join("/");
      if (!safeRelativePath(path) || entry.isSymbolicLink()) throw new Error("Client asset path is invalid");
      if (entry.isDirectory()) {
        pending.push(absolute);
        continue;
      }
      if (!entry.isFile()) throw new Error("Client asset is not a regular file");
      fileCount += 1;
      if (fileCount > MAX_CLIENT_FILES) throw new Error("Client asset count exceeds limit");
      const info = await lstat(absolute);
      const canonical = await realpath(absolute);
      if (
        !info.isFile()
        || info.isSymbolicLink()
        || canonical !== absolute
        || info.size <= 0
        || info.size > MAX_CLIENT_FILE_BYTES
      ) throw new Error("Client asset file is invalid");
      totalBytes += info.size;
      if (!Number.isSafeInteger(totalBytes) || totalBytes > MAX_CLIENT_TOTAL_BYTES) {
        throw new Error("Client assets exceed byte limit");
      }
      const bytes = await readFile(absolute);
      if (bytes.byteLength !== info.size) throw new Error("Client asset changed during validation");
      if (path === "index.html") {
        index = bytes;
        continue;
      }
      const contentType = CONTENT_TYPES[extname(path).toLowerCase()];
      if (contentType === undefined) throw new Error("Client asset type is unsupported");
      assets.set(`/${path}`, { bytes, contentType });
    }
  }
  if (index === undefined || !index.includes(Buffer.from('<div id="root"></div>', "utf8"))) {
    throw new Error("Client index is invalid");
  }
  validateIndexReferences(index, assets);
  return { index, assets };
}

function requestPath(request: Request): string | null {
  const raw = request.originalUrl.split("?", 1)[0] ?? "";
  if (
    raw.length === 0
    || Buffer.byteLength(raw, "utf8") > MAX_REQUEST_PATH_BYTES
    || !raw.startsWith("/")
    || raw.includes("%")
    || raw.includes("\\")
    || raw.includes("//")
    || raw.split("/").some((segment) => segment === "." || segment === "..")
  ) return null;
  return raw;
}

function notFound(response: Response): void {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.status(404).type("text/plain").send("Not found.");
}

export function installClientAssetRoutes(app: Express, bundle: ClientAssetBundle): void {
  app.use((request, response) => {
    if (request.method !== "GET" && request.method !== "HEAD") {
      notFound(response);
      return;
    }
    const path = requestPath(request);
    if (path === null || path.startsWith("/api")) {
      notFound(response);
      return;
    }
    const asset = bundle.assets.get(path);
    if (asset !== undefined) {
      response.setHeader("Cache-Control", "public, max-age=31536000, immutable");
      response.setHeader("X-Content-Type-Options", "nosniff");
      response.type(asset.contentType);
      response.status(200).send(request.method === "HEAD" ? undefined : asset.bytes);
      return;
    }
    const accept = request.headers.accept;
    const acceptsHtml = typeof accept === "string"
      && /(?:^|,)\s*(?:text\/html|application\/xhtml\+xml)(?:\s*;[^,]*)?(?:,|$)/iu.test(accept)
      && request.accepts("html") !== false;
    if (!acceptsHtml || extname(path) !== "" || !SPA_ROUTES.some((route) => route.test(path))) {
      notFound(response);
      return;
    }
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.type("text/html; charset=utf-8").status(200).send(request.method === "HEAD" ? undefined : bundle.index);
  });
}
