import { registerProjectRequestSchema, type ProjectResource } from "../../shared/api-contracts.js";
import type { ClockPort, CreateProjectInput, PersistencePort } from "../ports.js";
import { StateRepositoryError } from "../store/errors.js";
import { ProjectServiceError } from "./errors.js";

export interface ProjectOnboardingQueuePort {
  notify(): void;
}

export type ProjectServicePersistence = Pick<
  PersistencePort,
  "createProject" | "getProjectResource" | "listProjectResources" | "retryProjectOnboarding"
>;

function unavailable(): ProjectServiceError {
  return new ProjectServiceError("unavailable");
}

export class ProjectService {
  constructor(
    private readonly persistence: ProjectServicePersistence,
    private readonly queue: ProjectOnboardingQueuePort,
    private readonly clock: ClockPort,
  ) {}

  async register(input: unknown): Promise<ProjectResource> {
    const request = registerProjectRequestSchema.safeParse(input);
    if (!request.success) {
      throw new ProjectServiceError("invalid_request");
    }
    let created: Awaited<ReturnType<ProjectServicePersistence["createProject"]>>;
    try {
      const createInput: CreateProjectInput = {
        name: request.data.name,
        repositoryUrl: request.data.repositoryUrl,
        createdAt: this.clock.now().toISOString(),
      };
      created = await this.persistence.createProject(createInput);
    } catch (error) {
      if (error instanceof StateRepositoryError && error.code === "conflict") {
        throw new ProjectServiceError("conflict");
      }
      throw unavailable();
    }

    // The durable row is the queue item. Notification is deliberately after
    // persistence so immediate polling and crash recovery never depend on RAM.
    try {
      this.queue.notify();
    } catch {
      // The queued row remains authoritative and will be recovered on worker
      // start. Never turn a durable accepted registration into an ambiguous
      // client failure merely because an in-memory wake-up failed.
    }
    try {
      const resource = this.persistence.getProjectResource(created.id);
      if (resource === null) throw unavailable();
      return resource;
    } catch (error) {
      if (error instanceof ProjectServiceError) throw error;
      throw unavailable();
    }
  }

  async retryOnboarding(projectId: number): Promise<ProjectResource> {
    if (!Number.isSafeInteger(projectId) || projectId <= 0) {
      throw new ProjectServiceError("invalid_request");
    }
    try {
      this.persistence.retryProjectOnboarding(projectId);
    } catch (error) {
      if (error instanceof StateRepositoryError && error.code === "not_found") {
        throw new ProjectServiceError("not_found");
      }
      if (error instanceof StateRepositoryError && error.code === "invalid_state") {
        throw new ProjectServiceError("invalid_state");
      }
      throw unavailable();
    }
    try {
      this.queue.notify();
    } catch {
      // The queued row remains durable and restart recovery will discover it.
    }
    try {
      const resource = this.persistence.getProjectResource(projectId);
      if (resource === null) throw unavailable();
      return resource;
    } catch (error) {
      if (error instanceof ProjectServiceError) throw error;
      throw unavailable();
    }
  }

  get(projectId: number): ProjectResource | null {
    if (!Number.isSafeInteger(projectId) || projectId <= 0) {
      throw new ProjectServiceError("invalid_request");
    }
    try {
      return this.persistence.getProjectResource(projectId);
    } catch {
      throw unavailable();
    }
  }

  list(): ProjectResource[] {
    try {
      return this.persistence.listProjectResources();
    } catch {
      throw unavailable();
    }
  }
}
