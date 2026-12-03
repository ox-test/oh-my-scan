/* global Buffer, process, setInterval */
import { spawn } from "node:child_process";
import { readFileSync, renameSync, writeFileSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";

const fixturePath = fileURLToPath(import.meta.url);
const [mode, ...parameters] = process.argv.slice(2);

function readInput() {
  return readFileSync(0);
}

function write(fileDescriptor, value) {
  writeSync(fileDescriptor, value);
}

function linuxStartTime() {
  if (process.platform !== "linux") {
    return undefined;
  }
  const processStat = readFileSync("/proc/self/stat", "utf8");
  const commandEnd = processStat.lastIndexOf(")");
  const remainingFields = processStat.slice(commandEnd + 1).trim().split(/\s+/u);
  return remainingFields[19];
}

function writeProcessMarker(markerPath) {
  const temporaryPath = `${markerPath}.${process.pid}.tmp`;
  writeFileSync(temporaryPath, JSON.stringify({
    pid: process.pid,
    linuxStartTime: linuxStartTime(),
  }), { encoding: "utf8", flag: "wx" });
  renameSync(temporaryPath, markerPath);
}

switch (mode) {
  case "inspect": {
    const input = await readInput();
    write(1, JSON.stringify({
      args: parameters,
      cwd: process.cwd(),
      explicitEnvironment: process.env.FIXTURE_VISIBLE ?? null,
      hostileHostEnvironment: process.env.PROCESS_RUNNER_HOST_SECRET ?? null,
      stdin: input.toString("utf8"),
      stdinBytes: input.byteLength,
    }));
    write(2, "fixture-stderr");
    break;
  }
  case "output": {
    write(1, parameters[0] ?? "");
    write(2, parameters[1] ?? "");
    process.exitCode = Number(parameters[2] ?? "0");
    break;
  }
  case "stdin-size": {
    const input = await readInput();
    write(1, String(input.byteLength));
    break;
  }
  case "exit-without-input": {
    break;
  }
  case "overflow-race": {
    const bytes = Number(parameters[0] ?? "0");
    const markerPath = parameters[1];
    if (markerPath === undefined || markerPath.length === 0) {
      process.exitCode = 2;
      break;
    }
    process.on("SIGTERM", () => {
      writeProcessMarker(markerPath);
    });
    write(1, Buffer.alloc(bytes, 120));
    setInterval(() => undefined, 1_000);
    break;
  }
  case "sleep": {
    setInterval(() => undefined, 1_000);
    break;
  }
  case "mark-and-sleep": {
    const markerPath = parameters[0];
    if (markerPath === undefined || markerPath.length === 0) {
      process.exitCode = 2;
      break;
    }
    writeProcessMarker(markerPath);
    setInterval(() => undefined, 1_000);
    break;
  }
  case "signal-self": {
    process.kill(process.pid, "SIGTERM");
    break;
  }
  case "tree": {
    const markerPath = parameters[0];
    const grandchild = spawn(
      process.execPath,
      [fixturePath, "grandchild", markerPath ?? "", "ignore-term"],
      { detached: false, stdio: "ignore", shell: false },
    );
    grandchild.unref();
    setInterval(() => undefined, 1_000);
    break;
  }
  case "grandchild": {
    const markerPath = parameters[0];
    if (parameters[1] === "ignore-term") {
      process.on("SIGTERM", () => undefined);
    }
    if (markerPath === undefined || markerPath.length === 0) {
      process.exitCode = 2;
      break;
    }
    writeProcessMarker(markerPath);
    setInterval(() => undefined, 1_000);
    break;
  }
  default: {
    process.exitCode = 64;
  }
}
