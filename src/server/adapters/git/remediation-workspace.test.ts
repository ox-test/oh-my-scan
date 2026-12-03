import { createHash } from "node:crypto";
import {
  access,
  chmod,
  link,
  mkdir,
  mkdtemp,
  readFile,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { SourceCheckout, SourceCheckoutFile } from "../../ports.js";
import { NodeProcessRunner } from "../../process/process-runner.js";
import { GitRemediationWorkspaceFactory } from "./remediation-workspace.js";

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

async function fixture(
  files: Readonly<Record<string, string | Buffer>>,
  executablePaths: readonly string[] = [],
): Promise<{
  checkout: SourceCheckout;
  factory: GitRemediationWorkspaceFactory;
  root: string;
}> {
  const root = await mkdtemp(join(tmpdir(), "oms-remediation-workspace-test-"));
  roots.push(root);
  const checkoutRoot = join(root, "checkout");
  const temporaryRoot = join(root, "temporary");
  await mkdir(checkoutRoot);
  await mkdir(temporaryRoot);
  const remediationFiles: SourceCheckoutFile[] = [];
  for (const [path, content] of Object.entries(files)) {
    const segments = path.split("/");
    if (segments.length > 1) {
      await mkdir(join(checkoutRoot, ...segments.slice(0, -1)), { recursive: true });
    }
    const value = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
    const executable = executablePaths.includes(path);
    await writeFile(join(checkoutRoot, path), value, { mode: executable ? 0o755 : 0o644 });
    let text = true;
    try {
      if (value.includes(0)) text = false;
      else new TextDecoder("utf-8", { fatal: true }).decode(value);
    } catch {
      text = false;
    }
    remediationFiles.push({
      path,
      mode: executable ? "100755" : "100644",
      size: value.byteLength,
      sha256: createHash("sha256").update(value).digest("hex"),
      text,
    });
  }
  return {
    root,
    checkout: {
      rootPath: checkoutRoot,
      commitSha: "a".repeat(40),
      remediationFiles,
      cleanup: async () => undefined,
    },
    factory: new GitRemediationWorkspaceFactory({
      processRunner: new NodeProcessRunner(),
      gitExecutable: "git",
      commandTimeoutMs: 10_000,
      maxProcessInputBytes: 1_000_000,
      maxProcessOutputBytes: 1_000_000,
      maxRepositoryBytes: 1_000_000,
      maxRepositoryFiles: 100,
      temporaryRoot,
    }),
  };
}

describe("GitRemediationWorkspaceFactory", () => {
  it("uses a bare git executable, reports no baseline change, and removes the disposable workspace", async () => {
    const { checkout, factory } = await fixture({ "src/app.js": "const safe = true;\n" });
    const workspace = await factory.create(checkout);
    await expect(workspace.capture()).resolves.toBeNull();
    expect(await readFile(join(workspace.rootPath, "src/app.js"), "utf8")).toBe("const safe = true;\n");
    await workspace.cleanup();
    await expect(access(workspace.rootPath)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("best-effort scavenges an intact marker-owned orphan before the next serial workspace", async () => {
    const { checkout, factory } = await fixture({ "src/app.js": "const safe = true;\n" });
    const orphan = await factory.create(checkout);
    const replacement = await factory.create(checkout);
    await expect(access(orphan.rootPath)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(replacement.capture()).resolves.toBeNull();
    await replacement.cleanup();
  });

  it("captures modified and inserted text without touching checkout", async () => {
    const original = Array.from({ length: 24 }, (_, index) => `line ${String(index + 1)}`).join("\n") + "\n";
    const { checkout, factory } = await fixture({ "src/app.js": original });
    const workspace = await factory.create(checkout);
    const changed = original
      .replace("line 2\n", "line two changed\n")
      .replace("line 20\n", "inserted before twenty\nline 20\n");
    await writeFile(join(workspace.rootPath, "src/app.js"), changed);

    const capture = await workspace.capture();
    expect(capture?.proposedDiff).toContain("-line 2");
    expect(capture?.proposedDiff).toContain("+line two changed");
    expect(capture?.proposedDiff).toContain("+inserted before twenty");
    expect(await readFile(checkout.rootPath + "/src/app.js", "utf8")).toBe(original);
    await workspace.cleanup();
  });

  it("captures a pure deletion", async () => {
    const { checkout, factory } = await fixture({
      "src/delete.js": "first\nsecond\nthird\n",
      "src/keep.js": "keep\n",
    });
    const workspace = await factory.create(checkout);
    await rm(join(workspace.rootPath, "src/delete.js"));
    const capture = await workspace.capture();
    expect(capture?.proposedDiff).toContain("deleted file mode");
    await workspace.cleanup();
  });

  it("captures a safe new regular text file", async () => {
    const { checkout, factory } = await fixture({ "src/existing.js": "existing\n" });
    const workspace = await factory.create(checkout);
    await writeFile(join(workspace.rootPath, "src/new.js"), "new first\nnew second\n");
    const capture = await workspace.capture();
    expect(capture?.proposedDiff).toContain("new file mode");
    await workspace.cleanup();
  });

  it.each([
    ["binary", Buffer.from([0, 1, 2])],
    ["non-UTF-8", Buffer.from([0xff, 0xfe, 0xfd])],
  ])("rejects recreating an excluded baseline %s path as text", async (_name, excludedContent) => {
    const { checkout, factory } = await fixture({
      "assets/excluded.dat": excludedContent,
      "src/app.js": "app\n",
    });
    const workspace = await factory.create(checkout);
    await expect(access(join(workspace.rootPath, "assets/excluded.dat"))).rejects.toMatchObject({ code: "ENOENT" });
    await writeFile(join(workspace.rootPath, "assets/excluded.dat"), "replacement text\n");
    await expect(workspace.capture()).rejects.toMatchObject({ code: "analysis_failed" });
    await workspace.cleanup();
  });

  it("preserves a baseline executable mode when its text content changes", async () => {
    const { checkout, factory } = await fixture({
      "scripts/tool.sh": "#!/bin/sh\nprintf original\\n\n",
    }, ["scripts/tool.sh"]);
    await chmod(join(checkout.rootPath, "scripts/tool.sh"), 0o444);
    const workspace = await factory.create(checkout);
    await writeFile(join(workspace.rootPath, "scripts/tool.sh"), "#!/bin/sh\nprintf changed\\n\n");
    const capture = await workspace.capture();
    expect(capture?.proposedDiff).toMatch(/^index [0-9a-f]+\.\.[0-9a-f]+ 100755$/mu);
    expect(capture?.proposedDiff).not.toContain("new file mode");
    expect(capture?.proposedDiff).not.toContain("deleted file mode");
    expect(capture?.proposedDiff).not.toContain("100644");
    await workspace.cleanup();
  });

  it("captures raw text changes despite hostile in-tree Git attributes", async () => {
    const { checkout, factory } = await fixture({
      ".gitattributes": "*.txt ident text eol=crlf working-tree-encoding=UTF-8\n",
      "note.txt": "$Id: ORIGINAL $\n",
    });
    const workspace = await factory.create(checkout);
    await writeFile(join(workspace.rootPath, "note.txt"), "$Id: ATTACK $\n", "utf8");
    const capture = await workspace.capture();
    expect(capture?.proposedDiff).toContain("-$Id: ORIGINAL $");
    expect(capture?.proposedDiff).toContain("+$Id: ATTACK $");
    await workspace.cleanup();
  });

  it("rejects a captured change that exposes its disposable local path", async () => {
    const { checkout, factory } = await fixture({ "src/app.js": "export const safe = true;\n" });
    const workspace = await factory.create(checkout);
    await writeFile(join(workspace.rootPath, "src/app.js"), `export const leaked = ${JSON.stringify(workspace.rootPath)};\n`, "utf8");
    const failure = await workspace.capture().catch((error: unknown) => error);
    expect(failure).toMatchObject({ code: "analysis_failed" });
    expect(String(failure)).not.toContain(workspace.rootPath);
    await workspace.cleanup();
  });

  it("rejects a source checkout containing symlinks or hardlinked regular files", async () => {
    const symlinkFixture = await fixture({ "src/target.js": "target\n" });
    await symlink("target.js", join(symlinkFixture.checkout.rootPath, "src/link.js"));
    await expect(symlinkFixture.factory.create(symlinkFixture.checkout)).rejects.toMatchObject({ code: "analysis_failed" });

    const hardlinkFixture = await fixture({ "src/target.js": "target\n" });
    await link(
      join(hardlinkFixture.checkout.rootPath, "src/target.js"),
      join(hardlinkFixture.checkout.rootPath, "src/hard.js"),
    );
    await expect(hardlinkFixture.factory.create(hardlinkFixture.checkout)).rejects.toMatchObject({ code: "analysis_failed" });
  });

  it.each([
    ["symlink", async (root: string) => symlink("app.js", join(root, "src/link.js"))],
    ["hardlink", async (root: string) => link(join(root, "src/app.js"), join(root, "src/hard.js"))],
    ["binary", async (root: string) => writeFile(join(root, "src/binary.bin"), Buffer.from([0, 1, 2]))],
    ["protected metadata", async (root: string) => {
      await mkdir(join(root, ".git"));
      await writeFile(join(root, ".git/config"), "malicious\n");
    }],
  ])("rejects a model-created %s escape or unsupported file", async (_name, mutate) => {
    const { checkout, factory } = await fixture({ "src/app.js": "app\n" });
    const workspace = await factory.create(checkout);
    await mutate(workspace.rootPath);
    await expect(workspace.capture()).rejects.toMatchObject({ code: "analysis_failed" });
    await workspace.cleanup();
  });

  it("represents even a low-similarity rename as a bounded delete plus add", async () => {
    const { checkout, factory } = await fixture({
      "src/original.js": "one\ntwo\nthree\nfour\nfive\n",
    });
    const workspace = await factory.create(checkout);
    await rename(join(workspace.rootPath, "src/original.js"), join(workspace.rootPath, "src/renamed.js"));
    await writeFile(join(workspace.rootPath, "src/renamed.js"), "entirely\ndifferent\ncontent\n", "utf8");
    const capture = await workspace.capture();
    expect(capture?.proposedDiff).toContain("deleted file mode 100644");
    expect(capture?.proposedDiff).toContain("new file mode 100644");
    expect(capture?.proposedDiff).not.toContain("similarity index");
    expect(capture?.proposedDiff).not.toContain("rename from");
    await workspace.cleanup();
  });

  it("rejects an executable mode-only change", async () => {
    const { checkout, factory } = await fixture({ "src/app.js": "app\n" });
    const workspace = await factory.create(checkout);
    await chmod(join(workspace.rootPath, "src/app.js"), 0o700);
    await expect(workspace.capture()).rejects.toMatchObject({ code: "analysis_failed" });
    await workspace.cleanup();
  });
});
