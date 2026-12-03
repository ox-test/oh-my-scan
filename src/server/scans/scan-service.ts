import { entityIdSchema } from "../../shared/domain.js";
import type { ScanResource } from "../../shared/api-contracts.js";
import type { ClockPort, CreateScanInput, PersistencePort } from "../ports.js";
import { StateRepositoryError } from "../store/errors.js";
import { ScanServiceError } from "./errors.js";

export interface ScanQueuePort {
  notify(): void;
}

export type ScanServicePersistence = Pick<
  PersistencePort,
  "createScan" | "getProjectResource" | "getScanResource" | "listScanResources"
>;

function parseId(value: unknown): number {
  const parsed = entityIdSchema.safeParse(value);
  if (!parsed.success) throw new ScanServiceError("invalid_request");
  return parsed.data;
}

function unavailable(): ScanServiceError {
  return new ScanServiceError("unavailable");
}

export class ScanService {
  constructor(
    private readonly persistence: ScanServicePersistence,
    private readonly queue: ScanQueuePort,
    private readonly clock: ClockPort,
  ) {}

  async create(projectIdInput: unknown): Promise<ScanResource> {
    const projectId = parseId(projectIdInput);
    let created: Awaited<ReturnType<ScanServicePersistence["createScan"]>>;
    try {
      const input: CreateScanInput = { projectId, createdAt: this.clock.now().toISOString() };
      created = await this.persistence.createScan(input);
    } catch (error) {
      if (error instanceof StateRepositoryError) {
        if (error.code === "not_found") throw new ScanServiceError("not_found");
        if (error.code === "invalid_state" || error.code === "conflict") {
          throw new ScanServiceError("invalid_state");
        }
      }
      throw unavailable();
    }

    try {
      this.queue.notify();
    } catch {
      // SQLite owns the durable queue item. A missed in-memory wake is recovered
      // when the worker starts or is next notified.
    }
    try {
      const resource = this.persistence.getScanResource(projectId, created.id);
      if (resource === null) throw unavailable();
      return resource;
    } catch (error) {
      if (error instanceof ScanServiceError) throw error;
      throw unavailable();
    }
  }

  get(projectIdInput: unknown, scanIdInput: unknown): ScanResource | null {
    const projectId = parseId(projectIdInput);
    const scanId = parseId(scanIdInput);
    try {
      return this.persistence.getScanResource(projectId, scanId);
    } catch {
      throw unavailable();
    }
  }

  list(projectIdInput: unknown): ScanResource[] {
    const projectId = parseId(projectIdInput);
    try {
      if (this.persistence.getProjectResource(projectId) === null) {
        throw new ScanServiceError("not_found");
      }
      return this.persistence.listScanResources(projectId);
    } catch (error) {
      if (error instanceof ScanServiceError) throw error;
      throw unavailable();
    }
  }
}
