import { getEventListeners } from "node:events";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { ProcessRequest } from "../ports.js";
import { ProcessRunError } from "./errors.js";
import { NodeProcessRunner } from "./process-runner.js";

const fixturePath = fileURLToPath(new URL("./fixtures/process-fixture.mjs", import.meta.url));
const runner = new NodeProcessRunner();
const temporaryDirectories: string[] = [];
const FIXTURE_READY_TIMEOUT_MS = 5_000;

function request(overrides: Partial<ProcessRequest> = {}): ProcessRequest {
  return {
    executable: process.execPath,
    args: [fixturePath, "output", "ok", "", "0"],
    cwd: process.cwd(),
    environment: {},
    timeoutMs: 2_000,
    maxInputBytes: 1_000_000,
    maxOutputBytes: 1_000_000,
    ...overrides,
  };
}

async function makeTemporaryDirectory(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "oh-my-scan-process-"));
  temporaryDirectories.push(directory);
  return directory;
}

function processExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

interface ProcessObservation {
  pid: number;
  linuxStartTime?: string;
}

type CapturedOutcome<T> =
  | { status: "fulfilled"; value: T }
  | { reason: unknown; status: "rejected" };

function captureOutcome<T>(promise: Promise<T>): Promise<CapturedOutcome<T>> {
  return promise.then(
    (value) => ({ status: "fulfilled", value }),
    (reason: unknown) => ({ reason, status: "rejected" }),
  );
}

function rejectionReason<T>(outcome: CapturedOutcome<T>): unknown {
  if (outcome.status !== "rejected") {
    throw new Error("fixture process unexpectedly completed successfully");
  }
  return outcome.reason;
}

function parseProcessMarker(serialized: string): ProcessObservation {
  const marker = JSON.parse(serialized) as unknown;
  if (typeof marker !== "object" || marker === null) {
    throw new Error("invalid fixture process marker");
  }
  const candidate = marker as { linuxStartTime?: unknown; pid?: unknown };
  if (!Number.isSafeInteger(candidate.pid) || (candidate.pid as number) <= 0) {
    throw new Error("invalid fixture process ID");
  }
  if (
    process.platform === "linux"
    && (typeof candidate.linuxStartTime !== "string" || !/^\d+$/u.test(candidate.linuxStartTime))
  ) {
    throw new Error("invalid fixture Linux process start time");
  }
  return {
    pid: candidate.pid as number,
    linuxStartTime: typeof candidate.linuxStartTime === "string" ? candidate.linuxStartTime : undefined,
  };
}

async function waitForObservedProcess(path: string): Promise<ProcessObservation> {
  const deadline = Date.now() + FIXTURE_READY_TIMEOUT_MS;
  while (Date.now() < deadline) {
    try {
      return parseProcessMarker(await readFile(path, "utf8"));
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") {
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }
  throw new Error("fixture process did not publish a valid PID marker before the readiness deadline");
}

async function readLinuxProcessStartTime(pid: number): Promise<string | null> {
  try {
    const processStat = await readFile(`/proc/${pid}/stat`, "utf8");
    const commandEnd = processStat.lastIndexOf(")");
    if (commandEnd < 0) {
      throw new Error("invalid Linux process stat");
    }
    // After the final `)` the zero-based token 19 is field 22, starttime.
    // Splitting there is robust when the parenthesized command contains spaces
    // or closing parentheses.
    const remainingFields = processStat.slice(commandEnd + 1).trim().split(/\s+/u);
    const startTime = remainingFields[19];
    if (startTime === undefined || !/^\d+$/u.test(startTime)) {
      throw new Error("invalid Linux process start time");
    }
    return startTime;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ESRCH") {
      return null;
    }
    throw error;
  }
}

async function observeProcess(pid: number): Promise<ProcessObservation> {
  if (!Number.isSafeInteger(pid) || pid <= 0) {
    throw new Error("invalid fixture process ID");
  }
  if (process.platform !== "linux") {
    return { pid };
  }
  const linuxStartTime = await readLinuxProcessStartTime(pid);
  if (linuxStartTime === null) {
    throw new Error("fixture process exited before identity observation");
  }
  return { pid, linuxStartTime };
}

async function observedProcessExists(observation: ProcessObservation): Promise<boolean> {
  if (observation.linuxStartTime === undefined) {
    return processExists(observation.pid);
  }
  const currentStartTime = await readLinuxProcessStartTime(observation.pid);
  return currentStartTime === observation.linuxStartTime;
}

async function waitForProcessExit(observation: ProcessObservation): Promise<void> {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (!await observedProcessExists(observation)) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("fixture descendant remained alive");
}

function expectSafeError(error: unknown, code: ProcessRunError["code"]): void {
  expect(error).toBeInstanceOf(ProcessRunError);
  expect(error).toMatchObject({ code });
  expect(Object.keys(error as object).sort()).toEqual(["code", "name"]);
}

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map(async (directory) => {
    await rm(directory, { force: true, recursive: true });
  }));
});

describe("NodeProcessRunner", () => {
  it.runIf(process.platform === "linux")("distinguishes a reused Linux PID by process start time", async () => {
    const currentProcess = await observeProcess(process.pid);
    expect(currentProcess.linuxStartTime).toBeDefined();
    expect(await observedProcessExists(currentProcess)).toBe(true);

    const differentIncarnation = {
      ...currentProcess,
      linuxStartTime: String(BigInt(currentProcess.linuxStartTime ?? "0") + 1n),
    };
    expect(await observedProcessExists(differentIncarnation)).toBe(false);
  });

  it("passes stdin and captures bounded stdout and stderr", async () => {
    const result = await runner.run(request({
      args: [fixturePath, "inspect", "alpha"],
      stdin: "hello €",
    }));

    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe("fixture-stderr");
    expect(JSON.parse(result.stdout)).toMatchObject({
      args: ["alpha"],
      stdin: "hello €",
      stdinBytes: 9,
    });
  });

  it("returns ordinary nonzero exits for adapter-level interpretation", async () => {
    const result = await runner.run(request({
      args: [fixturePath, "output", "bounded-out", "bounded-error", "23"],
    }));

    expect(result).toEqual({
      exitCode: 23,
      stdout: "bounded-out",
      stderr: "bounded-error",
    });
  });

  it("enforces input limits using UTF-8 bytes and accepts the exact boundary", async () => {
    const exact = await runner.run(request({
      args: [fixturePath, "stdin-size"],
      stdin: "€",
      maxInputBytes: 3,
    }));
    expect(exact.stdout).toBe("3");

    await expect(runner.run(request({
      args: [fixturePath, "stdin-size"],
      stdin: "€",
      maxInputBytes: 2,
    }))).rejects.toMatchObject({ code: "invalid_request" });
  });

  it("counts stdout and stderr together as raw UTF-8 bytes", async () => {
    const exact = await runner.run(request({
      args: [fixturePath, "output", "€", "é", "0"],
      maxOutputBytes: 5,
    }));
    expect(exact.stdout).toBe("€");
    expect(exact.stderr).toBe("é");

    await expect(runner.run(request({
      args: [fixturePath, "output", "€", "é", "0"],
      maxOutputBytes: 4,
    }))).rejects.toMatchObject({ code: "output_limit" });
  });

  it("stops and reports output overflow without exposing captured output", async () => {
    const secretOutput = "scanner-secret-output";
    let caught: unknown;
    try {
      await runner.run(request({
        args: [fixturePath, "output", secretOutput, "", "0"],
        maxOutputBytes: 4,
      }));
    } catch (error) {
      caught = error;
    }

    expectSafeError(caught, "output_limit");
    expect((caught as Error).message).not.toContain(secretOutput);
  });

  it("handles stdin backpressure and an early child exit without EPIPE leakage", async () => {
    const result = await runner.run(request({
      args: [fixturePath, "exit-without-input"],
      stdin: "x".repeat(512_000),
      maxInputBytes: 512_000,
    }));
    expect(result).toEqual({ exitCode: 0, stderr: "", stdout: "" });
  });

  it("reports a sanitized unavailable error when the executable cannot start", async () => {
    const directory = await makeTemporaryDirectory();
    const secretExecutable = join(directory, "credential-secret-executable");
    let caught: unknown;
    try {
      await runner.run(request({ executable: secretExecutable }));
    } catch (error) {
      caught = error;
    }

    expectSafeError(caught, "unavailable");
    expect((caught as Error).message).not.toContain(secretExecutable);
  });

  it("rejects a pre-aborted signal without starting the child", async () => {
    const controller = new AbortController();
    controller.abort("private abort reason");

    await expect(runner.run(request({
      executable: join(process.cwd(), "secret-missing-executable"),
      signal: controller.signal,
    }))).rejects.toMatchObject({ code: "aborted" });
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it("uses the AbortSignal brand getter and never invokes a hostile aborted override", async () => {
    const directory = await makeTemporaryDirectory();
    const marker = join(directory, "must-not-start.pid");
    const controller = new AbortController();
    controller.abort("private abort reason");
    const secret = "throwing-aborted-getter-secret";
    let getterCalls = 0;
    Object.defineProperty(controller.signal, "aborted", {
      configurable: true,
      get: () => {
        getterCalls += 1;
        if (getterCalls === 1) {
          return false;
        }
        throw new Error(secret);
      },
    });

    let caught: unknown;
    try {
      await runner.run(request({
        args: [fixturePath, "mark-and-sleep", marker],
        signal: controller.signal,
      }));
    } catch (error) {
      caught = error;
    }

    expectSafeError(caught, "aborted");
    expect(getterCalls).toBe(0);
    expect(`${(caught as Error).message}\n${(caught as Error).stack}`).not.toContain(secret);
    await expect(stat(marker)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("uses intrinsic listener registration and reaps the child despite a hostile override", async () => {
    const directory = await makeTemporaryDirectory();
    const marker = join(directory, "hostile-add-listener.pid");
    const controller = new AbortController();
    const secret = "throwing-add-listener-secret";
    Object.defineProperty(controller.signal, "addEventListener", {
      configurable: true,
      value: () => {
        throw new Error(secret);
      },
    });
    const outcome = captureOutcome(runner.run(request({
      args: [fixturePath, "mark-and-sleep", marker],
      signal: controller.signal,
      timeoutMs: 10_000,
    })));
    const childProcess = await waitForObservedProcess(marker);
    controller.abort("private abort reason");

    const caught = rejectionReason(await outcome);
    expectSafeError(caught, "aborted");
    expect(`${(caught as Error).message}\n${(caught as Error).stack}`).not.toContain(secret);
    await waitForProcessExit(childProcess);
  });

  it("uses intrinsic listener cleanup and reaps the child despite a hostile override", async () => {
    const directory = await makeTemporaryDirectory();
    const marker = join(directory, "hostile-remove-listener.pid");
    const controller = new AbortController();
    const secret = "throwing-remove-listener-secret";
    Object.defineProperty(controller.signal, "removeEventListener", {
      configurable: true,
      value: () => {
        throw new Error(secret);
      },
    });
    const outcome = captureOutcome(runner.run(request({
      args: [fixturePath, "mark-and-sleep", marker],
      signal: controller.signal,
      timeoutMs: 10_000,
    })));
    const childProcess = await waitForObservedProcess(marker);
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(1);
    controller.abort("private abort reason");

    const caught = rejectionReason(await outcome);
    expectSafeError(caught, "aborted");
    expect(`${(caught as Error).message}\n${(caught as Error).stack}`).not.toContain(secret);
    await waitForProcessExit(childProcess);
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it("aborts a running process and removes its signal listener", async () => {
    const controller = new AbortController();
    const run = runner.run(request({
      args: [fixturePath, "sleep"],
      signal: controller.signal,
      timeoutMs: 5_000,
    }));
    setTimeout(() => controller.abort(), 30);

    await expect(run).rejects.toMatchObject({ code: "aborted" });
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it("times out a running process", async () => {
    await expect(runner.run(request({
      args: [fixturePath, "sleep"],
      timeoutMs: 30,
    }))).rejects.toMatchObject({ code: "timed_out" });
  });

  it("settles once when timeout wins a later abort race", async () => {
    const controller = new AbortController();
    const run = runner.run(request({
      args: [fixturePath, "sleep"],
      signal: controller.signal,
      timeoutMs: 30,
    }));
    setTimeout(() => controller.abort(), 60);

    await expect(run).rejects.toMatchObject({ code: "timed_out" });
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it("removes the abort listener when normal completion wins the race", async () => {
    const controller = new AbortController();
    const result = await runner.run(request({ signal: controller.signal }));
    expect(result.exitCode).toBe(0);

    controller.abort();
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it.runIf(process.platform !== "win32")("keeps the first output-limit failure when abort races with shutdown", async () => {
    const directory = await makeTemporaryDirectory();
    const terminationMarker = join(directory, "overflow-termination.pid");
    const controller = new AbortController();
    const outcome = captureOutcome(runner.run(request({
      args: [fixturePath, "overflow-race", "4096", terminationMarker],
      maxOutputBytes: 64,
      signal: controller.signal,
      timeoutMs: 5_000,
    })));
    const childProcess = await waitForObservedProcess(terminationMarker);
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(1);
    controller.abort();

    expectSafeError(rejectionReason(await outcome), "output_limit");
    await waitForProcessExit(childProcess);
    expect(getEventListeners(controller.signal, "abort")).toHaveLength(0);
  });

  it.runIf(process.platform !== "win32")("turns external signal completion into a typed failure", async () => {
    await expect(runner.run(request({
      args: [fixturePath, "signal-self"],
    }))).rejects.toMatchObject({ code: "terminated" });
  });

  it("does not inherit host environment and passes the explicit environment", async () => {
    const previous = process.env.PROCESS_RUNNER_HOST_SECRET;
    process.env.PROCESS_RUNNER_HOST_SECRET = "must-not-reach-child";
    try {
      const result = await runner.run(request({
        args: [fixturePath, "inspect"],
        environment: {
          FIXTURE_VISIBLE: "explicit-value",
          PATH: dirname(process.execPath),
        },
      }));
      expect(JSON.parse(result.stdout)).toMatchObject({
        explicitEnvironment: "explicit-value",
        hostileHostEnvironment: null,
      });
    } finally {
      if (previous === undefined) {
        delete process.env.PROCESS_RUNNER_HOST_SECRET;
      } else {
        process.env.PROCESS_RUNNER_HOST_SECRET = previous;
      }
    }
  });

  it("passes shell metacharacters as literal argv and never interprets them", async () => {
    const directory = await makeTemporaryDirectory();
    const marker = join(directory, "must-not-exist");
    const literalArguments = [
      `;touch ${marker}`,
      `$(touch ${marker})`,
      `\`touch ${marker}\``,
      "&&",
      "|",
      "*.ts",
    ];
    const result = await runner.run(request({
      args: [fixturePath, "inspect", ...literalArguments],
    }));

    expect(JSON.parse(result.stdout).args).toEqual(literalArguments);
    await expect(stat(marker)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("uses the requested absolute working directory", async () => {
    const directory = await makeTemporaryDirectory();
    const result = await runner.run(request({
      args: [fixturePath, "inspect"],
      cwd: directory,
    }));
    expect(JSON.parse(result.stdout).cwd).toBe(directory);
  });

  it.runIf(process.platform !== "win32")("terminates an entire process group, including TERM-resistant descendants", async () => {
    const directory = await makeTemporaryDirectory();
    const marker = join(directory, "grandchild.pid");
    const controller = new AbortController();
    const outcome = captureOutcome(runner.run(request({
      args: [fixturePath, "tree", marker],
      signal: controller.signal,
      timeoutMs: 10_000,
    })));
    const grandchildProcess = await waitForObservedProcess(marker);
    expect(await observedProcessExists(grandchildProcess)).toBe(true);
    controller.abort();

    expectSafeError(rejectionReason(await outcome), "aborted");
    await waitForProcessExit(grandchildProcess);
  });

  it.each([
    ["executable control", { executable: `${process.execPath}\0secret` }],
    ["argument control", { args: [fixturePath, "output", "bad\nargument"] }],
    ["relative cwd", { cwd: "." }],
    ["environment key", { environment: { "BAD-KEY": "value" } }],
    ["environment value", { environment: { SAFE_KEY: "bad\nvalue" } }],
    ["zero timeout", { timeoutMs: 0 }],
    ["zero input limit", { maxInputBytes: 0 }],
    ["zero output limit", { maxOutputBytes: 0 }],
  ])("rejects invalid %s with one sanitized contract", async (_name, overrides) => {
    let caught: unknown;
    try {
      await runner.run(request(overrides));
    } catch (error) {
      caught = error;
    }
    expectSafeError(caught, "invalid_request");
  });

  it("never leaks argv, cwd, stdin, environment, or raw child details in failures", async () => {
    const directory = await makeTemporaryDirectory();
    const secrets = {
      arg: "secret-argv-value",
      environment: "secret-environment-value",
      input: "secret-prompt-value",
    };
    let caught: unknown;
    try {
      await runner.run(request({
        args: [fixturePath, "sleep", secrets.arg],
        cwd: directory,
        environment: { SECRET_VALUE: secrets.environment },
        stdin: secrets.input,
        timeoutMs: 30,
      }));
    } catch (error) {
      caught = error;
    }

    expectSafeError(caught, "timed_out");
    const serialized = JSON.stringify(caught);
    expect(serialized).not.toContain(directory);
    expect(serialized).not.toContain(secrets.arg);
    expect(serialized).not.toContain(secrets.environment);
    expect(serialized).not.toContain(secrets.input);
  });
});
