import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { isAbsolute, join } from "node:path";
import type { ProcessRequest, ProcessResult, ProcessRunnerPort } from "../ports.js";
import { ProcessRunError, type ProcessRunErrorCode } from "./errors.js";

const MAX_ARGUMENTS = 4_096;
const MAX_ARGUMENT_BYTES = 131_072;
const MAX_ARGUMENT_VECTOR_BYTES = 1_000_000;
const MAX_ENVIRONMENT_ENTRIES = 512;
const MAX_ENVIRONMENT_VALUE_BYTES = 131_072;
const MAX_PATH_BYTES = 16_384;
const MAX_TIMER_MS = 2_147_483_647;
const TERMINATION_GRACE_MS = 100;
const WINDOWS_HELPER_TIMEOUT_MS = 1_000;
const abortSignalAbortedGetter = Object.getOwnPropertyDescriptor(AbortSignal.prototype, "aborted")?.get;
const addEventListenerIntrinsic = EventTarget.prototype.addEventListener;
const removeEventListenerIntrinsic = EventTarget.prototype.removeEventListener;

interface ValidatedProcessRequest {
  executable: string;
  args: string[];
  cwd: string;
  stdin: Buffer;
  environment: NodeJS.ProcessEnv;
  timeoutMs: number;
  maxOutputBytes: number;
  signal?: AbortSignal;
}

const hasAsciiControl = (value: string): boolean => [...value].some((character) => {
  const codePoint = character.codePointAt(0) ?? 0;
  return codePoint <= 31 || codePoint === 127;
});

const isPositiveSafeInteger = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0;

function readAbortSignalAborted(signal: AbortSignal): boolean {
  if (abortSignalAbortedGetter === undefined) {
    throw new TypeError("AbortSignal is unavailable");
  }
  return Reflect.apply(abortSignalAbortedGetter, signal, []) as boolean;
}

function addAbortListener(signal: AbortSignal, listener: () => void): void {
  Reflect.apply(addEventListenerIntrinsic, signal, ["abort", listener, { once: true }]);
}

function removeAbortListener(signal: AbortSignal, listener: () => void): void {
  Reflect.apply(removeEventListenerIntrinsic, signal, ["abort", listener]);
}

const isAbortSignal = (value: unknown): value is AbortSignal => {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  try {
    return typeof readAbortSignalAborted(value as AbortSignal) === "boolean";
  } catch {
    return false;
  }
};

function validateTextBoundary(value: unknown, maximumBytes: number, allowEmpty = false): value is string {
  return typeof value === "string"
    && (allowEmpty || value.length > 0)
    && Buffer.byteLength(value, "utf8") <= maximumBytes
    && !hasAsciiControl(value);
}

function validateRequest(request: ProcessRequest): ValidatedProcessRequest {
  if (typeof request !== "object" || request === null) {
    throw new Error("invalid request");
  }

  const executableIsBareName = typeof request.executable === "string"
    && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(request.executable);
  if (
    !validateTextBoundary(request.executable, MAX_PATH_BYTES)
    || request.executable.startsWith("-")
    || (!executableIsBareName && !isAbsolute(request.executable))
  ) {
    throw new Error("invalid executable");
  }

  if (!Array.isArray(request.args) || request.args.length > MAX_ARGUMENTS) {
    throw new Error("invalid arguments");
  }
  let argumentVectorBytes = 0;
  const args = request.args.map((argument) => {
    if (!validateTextBoundary(argument, MAX_ARGUMENT_BYTES, true)) {
      throw new Error("invalid argument");
    }
    argumentVectorBytes += Buffer.byteLength(argument, "utf8");
    if (argumentVectorBytes > MAX_ARGUMENT_VECTOR_BYTES) {
      throw new Error("argument vector exceeds limit");
    }
    return argument;
  });

  if (!validateTextBoundary(request.cwd, MAX_PATH_BYTES) || !isAbsolute(request.cwd)) {
    throw new Error("invalid working directory");
  }

  if (
    typeof request.environment !== "object"
    || request.environment === null
    || Array.isArray(request.environment)
  ) {
    throw new Error("invalid environment");
  }
  const environmentEntries = Object.entries(request.environment);
  if (environmentEntries.length > MAX_ENVIRONMENT_ENTRIES) {
    throw new Error("invalid environment");
  }
  const environment: NodeJS.ProcessEnv = Object.create(null) as NodeJS.ProcessEnv;
  for (const [key, value] of environmentEntries) {
    if (
      !/^[A-Za-z_][A-Za-z0-9_]*$/u.test(key)
      || !validateTextBoundary(value, MAX_ENVIRONMENT_VALUE_BYTES, true)
    ) {
      throw new Error("invalid environment entry");
    }
    environment[key] = value;
  }

  if (
    !isPositiveSafeInteger(request.timeoutMs)
    || request.timeoutMs > MAX_TIMER_MS
    || !isPositiveSafeInteger(request.maxInputBytes)
    || !isPositiveSafeInteger(request.maxOutputBytes)
  ) {
    throw new Error("invalid process limit");
  }
  if (request.signal !== undefined && !isAbortSignal(request.signal)) {
    throw new Error("invalid abort signal");
  }
  if (typeof request.stdin !== "string" && request.stdin !== undefined) {
    throw new Error("invalid input");
  }

  const inputBytes = request.stdin === undefined ? 0 : Buffer.byteLength(request.stdin, "utf8");
  if (inputBytes > request.maxInputBytes) {
    throw new Error("input limit exceeded");
  }
  const input = request.stdin === undefined ? Buffer.alloc(0) : Buffer.from(request.stdin, "utf8");

  return {
    executable: request.executable,
    args,
    cwd: request.cwd,
    stdin: input,
    environment,
    timeoutMs: request.timeoutMs,
    maxOutputBytes: request.maxOutputBytes,
    signal: request.signal,
  };
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });
}

function signalPosixTree(child: ChildProcessWithoutNullStreams, signal: NodeJS.Signals): void {
  const pid = child.pid;
  if (pid === undefined) {
    return;
  }
  try {
    process.kill(-pid, signal);
  } catch {
    try {
      child.kill(signal);
    } catch {
      // The process tree already exited.
    }
  }
}

function runWindowsTaskkill(pid: number, force: boolean): Promise<void> {
  return new Promise((resolve) => {
    const systemRoot = process.env.SystemRoot ?? "C:\\Windows";
    let helper;
    try {
      helper = spawn(
        join(systemRoot, "System32", "taskkill.exe"),
        ["/pid", String(pid), "/t", ...(force ? ["/f"] : [])],
        {
          env: { SystemRoot: systemRoot },
          shell: false,
          stdio: "ignore",
          windowsHide: true,
        },
      );
    } catch {
      resolve();
      return;
    }

    let settled = false;
    const finish = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      try {
        helper.kill("SIGKILL");
      } catch {
        // The helper already exited.
      }
      finish();
    }, WINDOWS_HELPER_TIMEOUT_MS);
    helper.once("error", finish);
    helper.once("close", finish);
  });
}

async function terminateProcessTree(child: ChildProcessWithoutNullStreams): Promise<void> {
  const pid = child.pid;
  if (pid === undefined) {
    return;
  }

  if (process.platform === "win32") {
    await runWindowsTaskkill(pid, false);
    await delay(TERMINATION_GRACE_MS);
    await runWindowsTaskkill(pid, true);
    try {
      child.kill("SIGKILL");
    } catch {
      // The direct child already exited.
    }
    return;
  }

  signalPosixTree(child, "SIGTERM");
  await delay(TERMINATION_GRACE_MS);
  signalPosixTree(child, "SIGKILL");
}

/**
 * Generic, shell-free child-process boundary. Tool-specific environment
 * allowlists belong to the adapters; this runner passes only the explicit
 * environment supplied by its caller and never merges in the host environment.
 */
export class NodeProcessRunner implements ProcessRunnerPort {
  run(request: ProcessRequest): Promise<ProcessResult> {
    let validated: ValidatedProcessRequest;
    try {
      validated = validateRequest(request);
    } catch {
      return Promise.reject(new ProcessRunError("invalid_request"));
    }

    if (validated.signal !== undefined) {
      try {
        if (readAbortSignalAborted(validated.signal)) {
          return Promise.reject(new ProcessRunError("aborted"));
        }
      } catch {
        return Promise.reject(new ProcessRunError("invalid_request"));
      }
    }

    return this.runValidated(validated);
  }

  private runValidated(validated: ValidatedProcessRequest): Promise<ProcessResult> {
    return new Promise((resolve, reject) => {
      let child: ChildProcessWithoutNullStreams;
      try {
        child = spawn(validated.executable, validated.args, {
          cwd: validated.cwd,
          detached: process.platform !== "win32",
          env: validated.environment,
          shell: false,
          stdio: ["pipe", "pipe", "pipe"],
          windowsHide: true,
        });
      } catch {
        reject(new ProcessRunError("unavailable"));
        return;
      }

      this.observeChild(child, validated, resolve, reject);
    });
  }

  private observeChild(
    child: ChildProcessWithoutNullStreams,
    validated: ValidatedProcessRequest,
    resolve: (result: ProcessResult) => void,
    reject: (error: ProcessRunError) => void,
  ): void {
    // State and listeners are deliberately scoped to exactly one child.
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let retainedOutputBytes = 0;
    let failure: ProcessRunError | undefined;
    let childClosed = false;
    let terminationFinished = true;
    let exitCode: number | null = null;
    let exitSignal: NodeJS.Signals | null = null;
    let settled = false;

    const onStdinError = (): void => {
      // EPIPE is expected when a child exits without consuming all input.
    };

    const cleanup = (): void => {
      clearTimeout(timeout);
      if (validated.signal !== undefined) {
        try {
          removeAbortListener(validated.signal, onAbort);
        } catch {
          // The child is already reaped; signal cleanup must never escape.
        }
      }
      child.removeListener("error", onStartError);
      child.removeListener("close", onClose);
      child.stdout.removeListener("data", onStdout);
      child.stderr.removeListener("data", onStderr);
      child.stdin.removeListener("error", onStdinError);
    };

    const maybeSettle = (): void => {
      if (settled || !childClosed || !terminationFinished) {
        return;
      }
      settled = true;
      cleanup();
      if (failure !== undefined) {
        reject(failure);
        return;
      }
      if (exitSignal !== null || exitCode === null) {
        reject(new ProcessRunError("terminated"));
        return;
      }
      resolve({
        exitCode,
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
      });
    };

    const fail = (code: ProcessRunErrorCode, terminate: boolean): void => {
      if (failure !== undefined || settled) {
        return;
      }
      failure = new ProcessRunError(code);
      child.stdin.destroy();
      if (terminate && child.pid !== undefined) {
        terminationFinished = false;
        void terminateProcessTree(child).then(
          () => {
            terminationFinished = true;
            maybeSettle();
          },
          () => {
            terminationFinished = true;
            maybeSettle();
          },
        );
      }
      maybeSettle();
    };

    const retainOutput = (target: Buffer[], chunk: Buffer | Uint8Array): void => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (buffer.byteLength > validated.maxOutputBytes - retainedOutputBytes) {
        fail("output_limit", true);
        return;
      }
      retainedOutputBytes += buffer.byteLength;
      target.push(buffer);
    };
    const onStdout = (chunk: Buffer | Uint8Array): void => {
      retainOutput(stdoutChunks, chunk);
    };
    const onStderr = (chunk: Buffer | Uint8Array): void => {
      retainOutput(stderrChunks, chunk);
    };
    const onAbort = (): void => {
      fail("aborted", true);
    };
    const onStartError = (): void => {
      fail("unavailable", child.pid !== undefined);
    };
    const onClose = (code: number | null, signal: NodeJS.Signals | null): void => {
      childClosed = true;
      exitCode = code;
      exitSignal = signal;
      if (failure === undefined && (signal !== null || code === null)) {
        fail("terminated", true);
      }
      maybeSettle();
    };

    child.stdin.on("error", onStdinError);
    child.stdout.on("data", onStdout);
    child.stderr.on("data", onStderr);
    child.once("error", onStartError);
    child.once("close", onClose);
    const timeout = setTimeout(() => {
      fail("timed_out", true);
    }, validated.timeoutMs);
    if (validated.signal !== undefined) {
      try {
        addAbortListener(validated.signal, onAbort);
      } catch {
        fail("invalid_request", true);
      }
    }

    // Close the check/listener race without inspecting the potentially
    // sensitive AbortSignal reason.
    if (failure === undefined && validated.signal !== undefined) {
      try {
        if (readAbortSignalAborted(validated.signal)) {
          onAbort();
        }
      } catch {
        fail("invalid_request", true);
      }
    }

    if (failure === undefined) {
      child.stdin.end(validated.stdin);
    }
  }
}
