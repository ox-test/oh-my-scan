export class ScanWorkerError extends Error {
  constructor() {
    super("Scan worker is unavailable.");
    this.name = "ScanWorkerError";
    this.stack = `${this.name}: ${this.message}`;
  }
}
