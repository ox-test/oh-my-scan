import type { ErrorRequestHandler, Express, NextFunction, Request, Response } from "express";
import express from "express";
import {
  apiErrorResponseSchema,
  createScanRequestSchema,
  emptyQuerySchema,
  findingSourceResponseSchema,
  findingSourceRouteParamsSchema,
  healthResponseSchema,
  issueDetailQuerySchema,
  issueDetailResponseSchema,
  issueListQuerySchema,
  issueRouteParamsSchema,
  issuesResponseSchema,
  projectResourceSchema,
  projectRouteParamsSchema,
  projectsResponseSchema,
  registerProjectRequestSchema,
  retryProjectOnboardingRequestSchema,
  scanResourceSchema,
  scanRouteParamsSchema,
  scansResponseSchema,
} from "../../shared/api-contracts.js";
import { IssueServiceError } from "../issues/errors.js";
import type { IssueService } from "../issues/issue-service.js";
import type { FindingSourceService } from "../issues/source-service.js";
import { ProjectServiceError } from "../projects/errors.js";
import type { ProjectService } from "../projects/project-service.js";
import { ScanServiceError } from "../scans/errors.js";
import type { ScanService } from "../scans/scan-service.js";

const DEFAULT_JSON_BODY_LIMIT_BYTES = 65_536;

export interface ApiDependencies {
  projects: ProjectService;
  scans: ScanService;
  issues: IssueService;
  sources: FindingSourceService;
  jsonBodyLimitBytes?: number;
}

type ApiFailure = { status: number; code: string; message: string };

function failure(error: unknown): ApiFailure {
  if (error instanceof ProjectServiceError) {
    if (error.code === "conflict") return { status: 409, code: "project_conflict", message: error.message };
    if (error.code === "invalid_request") return { status: 400, code: "invalid_request", message: error.message };
    if (error.code === "invalid_state") return { status: 409, code: "project_not_failed", message: error.message };
    if (error.code === "not_found") return { status: 404, code: "not_found", message: error.message };
    return { status: 503, code: "service_unavailable", message: error.message };
  }
  if (error instanceof ScanServiceError) {
    if (error.code === "not_found") return { status: 404, code: "not_found", message: error.message };
    if (error.code === "invalid_request") return { status: 400, code: "invalid_request", message: error.message };
    if (error.code === "invalid_state") return { status: 409, code: "project_not_ready", message: error.message };
    return { status: 503, code: "service_unavailable", message: error.message };
  }
  if (error instanceof IssueServiceError) {
    if (error.code === "not_found") return { status: 404, code: "not_found", message: error.message };
    if (error.code === "invalid_request") return { status: 400, code: "invalid_request", message: error.message };
    if (error.code === "scan_not_completed") return { status: 409, code: "scan_not_completed", message: error.message };
    if (error.code === "source_unavailable") return { status: 503, code: "source_unavailable", message: error.message };
    return { status: 503, code: "service_unavailable", message: error.message };
  }
  return { status: 500, code: "internal_error", message: "The request could not be completed." };
}

function sendError(response: Response, value: ApiFailure): void {
  response.status(value.status).json(apiErrorResponseSchema.parse({
    error: { code: value.code, message: value.message },
  }));
}

function asyncRoute(
  handler: (request: Request, response: Response) => Promise<void> | void,
) {
  return (request: Request, response: Response, next: NextFunction): void => {
    Promise.resolve(handler(request, response)).catch(next);
  };
}

function requireJson(request: Request, response: Response, next: NextFunction): void {
  const contentType = request.headers["content-type"];
  if (
    typeof contentType !== "string"
    || !/^application\/json(?:\s*;\s*charset=(?:utf-8|"utf-8"))?$/iu.test(contentType.trim())
  ) {
    sendError(response, {
      status: 415,
      code: "unsupported_media_type",
      message: "Content-Type must be application/json with UTF-8 charset.",
    });
    return;
  }
  next();
}

function parseOrInvalid<T>(schema: { safeParse(value: unknown): { success: true; data: T } | { success: false } }, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new IssueServiceError("invalid_request");
  return parsed.data;
}

export function installApi(app: Express, dependencies?: ApiDependencies): void {
  app.set("query parser", "simple");
  app.use("/api", (_request, response, next) => {
    response.setHeader("Cache-Control", "no-store");
    next();
  });

  app.use("/api", (request, response, next) => {
    if (
      request.method === "GET"
      && (request.headers["transfer-encoding"] !== undefined || Number(request.headers["content-length"] ?? "0") > 0)
    ) {
      sendError(response, { status: 400, code: "invalid_request", message: "GET requests must not include a body." });
      return;
    }
    next();
  });

  app.get("/api/health", (request, response) => {
    if (!emptyQuerySchema.safeParse(request.query).success) {
      sendError(response, { status: 400, code: "invalid_request", message: "Health request is invalid." });
      return;
    }
    response.json(healthResponseSchema.parse({ status: "ok" }));
  });
  if (dependencies === undefined) return;

  const bodyLimit = dependencies.jsonBodyLimitBytes ?? DEFAULT_JSON_BODY_LIMIT_BYTES;
  if (!Number.isSafeInteger(bodyLimit) || bodyLimit <= 0) {
    throw new TypeError("Invalid JSON body limit");
  }
  app.use("/api", (request, response, next) => {
    if (request.method === "POST") requireJson(request, response, next);
    else next();
  });
  app.use("/api", express.json({ limit: bodyLimit, strict: true, type: "application/json" }));

  app.get("/api/projects", asyncRoute((request, response) => {
    parseOrInvalid(emptyQuerySchema, request.query);
    response.json(projectsResponseSchema.parse({ items: dependencies.projects.list() }));
  }));
  app.post("/api/projects", asyncRoute(async (request, response) => {
    parseOrInvalid(emptyQuerySchema, request.query);
    const body = parseOrInvalid(registerProjectRequestSchema, request.body);
    response.status(202).json(projectResourceSchema.parse(await dependencies.projects.register(body)));
  }));
  app.get("/api/projects/:projectId", asyncRoute((request, response) => {
    const { projectId } = parseOrInvalid(projectRouteParamsSchema, request.params);
    parseOrInvalid(emptyQuerySchema, request.query);
    const resource = dependencies.projects.get(projectId);
    if (resource === null) throw new IssueServiceError("not_found");
    response.json(projectResourceSchema.parse(resource));
  }));
  app.post("/api/projects/:projectId/retry-onboarding", asyncRoute(async (request, response) => {
    const { projectId } = parseOrInvalid(projectRouteParamsSchema, request.params);
    parseOrInvalid(emptyQuerySchema, request.query);
    parseOrInvalid(retryProjectOnboardingRequestSchema, request.body);
    response.status(202).json(projectResourceSchema.parse(await dependencies.projects.retryOnboarding(projectId)));
  }));

  app.get("/api/projects/:projectId/scans", asyncRoute((request, response) => {
    const { projectId } = parseOrInvalid(projectRouteParamsSchema, request.params);
    parseOrInvalid(emptyQuerySchema, request.query);
    response.json(scansResponseSchema.parse({ projectId, items: dependencies.scans.list(projectId) }));
  }));
  app.post("/api/projects/:projectId/scans", asyncRoute(async (request, response) => {
    const { projectId } = parseOrInvalid(projectRouteParamsSchema, request.params);
    parseOrInvalid(emptyQuerySchema, request.query);
    parseOrInvalid(createScanRequestSchema, request.body);
    response.status(202).json(scanResourceSchema.parse(await dependencies.scans.create(projectId)));
  }));
  app.get("/api/projects/:projectId/scans/:scanId", asyncRoute((request, response) => {
    const { projectId, scanId } = parseOrInvalid(scanRouteParamsSchema, request.params);
    parseOrInvalid(emptyQuerySchema, request.query);
    const resource = dependencies.scans.get(projectId, scanId);
    if (resource === null) throw new IssueServiceError("not_found");
    response.json(scanResourceSchema.parse(resource));
  }));

  app.get("/api/projects/:projectId/scans/:scanId/issues", asyncRoute((request, response) => {
    const { projectId, scanId } = parseOrInvalid(scanRouteParamsSchema, request.params);
    const filters = parseOrInvalid(issueListQuerySchema, request.query);
    response.json(issuesResponseSchema.parse(dependencies.issues.list(projectId, scanId, filters)));
  }));
  app.get("/api/projects/:projectId/scans/:scanId/issues/:issueId", asyncRoute((request, response) => {
    const { projectId, scanId, issueId } = parseOrInvalid(issueRouteParamsSchema, request.params);
    const { findingId } = parseOrInvalid(issueDetailQuerySchema, request.query);
    response.json(issueDetailResponseSchema.parse(
      dependencies.issues.detail(projectId, scanId, issueId, findingId),
    ));
  }));
  app.get(
    "/api/projects/:projectId/scans/:scanId/issues/:issueId/findings/:findingId/source",
    asyncRoute(async (request, response) => {
      const { projectId, scanId, issueId, findingId } = parseOrInvalid(
        findingSourceRouteParamsSchema,
        request.params,
      );
      parseOrInvalid(emptyQuerySchema, request.query);
      const controller = new AbortController();
      const onAbort = (): void => controller.abort();
      const onResponseClose = (): void => {
        if (!response.writableEnded) controller.abort();
      };
      request.once("aborted", onAbort);
      response.once("close", onResponseClose);
      try {
        response.json(findingSourceResponseSchema.parse(
          await dependencies.sources.load(projectId, scanId, issueId, findingId, controller.signal),
        ));
      } finally {
        request.off("aborted", onAbort);
        response.off("close", onResponseClose);
      }
    }),
  );

  app.use("/api", (_request, response) => {
    sendError(response, { status: 404, code: "not_found", message: "The requested API resource was not found." });
  });

  const errorHandler: ErrorRequestHandler = (error, _request, response, _next) => {
    void _next;
    if (response.headersSent) return;
    const bodyError = error as { type?: unknown; status?: unknown };
    if (bodyError.type === "entity.too.large" || bodyError.status === 413) {
      sendError(response, { status: 413, code: "request_too_large", message: "JSON request body is too large." });
      return;
    }
    if (bodyError.type === "entity.parse.failed") {
      sendError(response, { status: 400, code: "invalid_json", message: "Request body is not valid JSON." });
      return;
    }
    sendError(response, failure(error));
  };
  app.use(errorHandler);
}
