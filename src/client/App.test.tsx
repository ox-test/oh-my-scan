// @vitest-environment jsdom
import "@testing-library/jest-dom/vitest";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter, useLocation, useNavigate } from "react-router-dom";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { App } from "./App";
import { createQueryClient } from "./query-client";

const createdAt = "2026-01-01T00:00:00.000Z";
const commitSha = "a".repeat(40);
const repositoryUrl = "https://github.com/example/project";
const project = (stage: "queued" | "completed" | "failed" = "completed") => ({
  project: { id: 1, name: "Example project", repositoryUrl, stage, error: stage === "failed" ? "Analysis returned invalid output." : null, createdAt },
  latestCompletedScanId: stage === "completed" ? 2 : null,
  counts: { newCount: 0, openCount: 0 },
});
const queuedScan = { scan: { id: 3, projectId: 1, stage: "queued" as const, commitSha: null, error: null, createdAt }, newCount: null, openCount: null };
const completedScan = { scan: { id: 2, projectId: 1, stage: "completed" as const, commitSha, error: null, createdAt }, newCount: 1, openCount: 2 };
const issue = {
  id: 7,
  ruleId: "javascript.lang.security.eval",
  cwe: "CWE-95",
  title: "Dynamic evaluation",
  description: "Untrusted data reaches dynamic evaluation.",
  status: "new" as const,
  severity: "high" as const,
  severityConfidence: "high" as const,
  impactTags: ["runtime", "integrity"],
  primaryLocation: { file: "src/app.ts", line: 2, column: 1 },
};
const triage = {
  reachability: {
    confidence: "high" as const,
    rationale: "The request value reaches the sink.",
    evidence: [{ file: "src/app.ts", line: 2, explanation: "Direct call." }],
    relevantCodeLocations: [{ file: "src/router.ts", line: 8, explanation: "Input origin." }],
    prerequisites: ["Attacker controls the query value."],
  },
  severity: {
    level: "high" as const,
    confidence: "high" as const,
    rationale: "Execution occurs in the service process.",
    impact: "Arbitrary server-side code execution.",
    impactTags: ["runtime", "integrity"],
  },
};
const generated = {
  outcome: "generated" as const,
  remediationConfidence: "high" as const,
  remediationExplanation: "Replace dynamic execution.",
  proposedDiff: "--- a/src/app.ts\n+++ b/src/app.ts\n@@ -2 +2 @@\n-eval(input)\n+safe(input)",
  whatChanged: "Replaced the unsafe call.",
  howThisAddressesIssue: "The input is no longer evaluated.",
  validationRecommendations: ["Run the request integration test."],
  limitations: ["Review the allowed operation set."],
};
const uncertain = {
  ...generated,
  outcome: "uncertain" as const,
  remediationConfidence: "medium" as const,
  uncertaintyOrMissingContext: "The intended expression grammar is not documented.",
};
const manual = {
  outcome: "manual_required" as const,
  remediationConfidence: "low" as const,
  remediationExplanation: "A safe automated patch cannot be grounded.",
  limitations: ["Runtime grammar is unknown."],
  whyNotGenerated: "The replacement depends on product behavior.",
};

function detail(findingId = 4, outcome: typeof generated | typeof uncertain | typeof manual = generated) {
  const second = findingId === 5;
  const selectedRemediation = second && outcome.outcome === "generated"
    ? { ...outcome, remediationExplanation: "Second remediation.", whatChanged: "Updated the second sink.", proposedDiff: `${outcome.proposedDiff}\n+secondSink()` }
    : outcome;
  return {
    scanStage: "completed" as const,
    projectId: 1,
    scanId: 2,
    commitSha,
    issue,
    triage,
    selectedFinding: {
      id: findingId,
      sarifHash: (second ? "c" : "b").repeat(64),
      primaryLocation: { file: "src/app.ts", line: second ? 9 : 2, column: 1 },
      trace: second ? [{ kind: "sink" as const, location: { file: "src/app.ts", line: 9, column: 1 }, explanation: "Second sink." }] : [],
      remediation: selectedRemediation,
    },
    navigation: second
      ? { position: 2, count: 2, previousFindingId: 4, nextFindingId: null }
      : { position: 1, count: 2, previousFindingId: null, nextFindingId: 5 },
  };
}

function source(findingId = 4) {
  const line = findingId === 5 ? 9 : 2;
  const primary = { kind: "primary" as const, excerpt: { location: { file: "src/app.ts", line, column: 1 }, startLine: line, lines: [findingId === 5 ? "secondSink(input)" : "eval(input)"] } };
  return {
    scanStage: "completed" as const,
    projectId: 1,
    scanId: 2,
    issueId: 7,
    findingId,
    commitSha,
    excerpts: findingId === 5 ? [primary, { ...primary, kind: "sink" as const }] : [primary],
  };
}

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

function apiError(message = "Unavailable", status = 503): Response {
  return json({ error: { code: "service_unavailable", message } }, status);
}

function defaultFetch(input: RequestInfo | URL): Promise<Response> {
  const url = String(input);
  if (url === "/api/projects") return Promise.resolve(json({ items: [project()] }));
  if (url === "/api/projects/1") return Promise.resolve(json(project()));
  if (url === "/api/projects/1/scans") return Promise.resolve(json({ projectId: 1, items: [queuedScan, completedScan] }));
  if (url.includes("/issues/7/findings/")) return Promise.resolve(json(source(Number(/findings\/(\d+)/u.exec(url)?.[1] ?? 4))));
  if (url.includes("/issues/7")) return Promise.resolve(json(detail(Number(new URL(url, "http://local").searchParams.get("findingId") ?? 4))));
  if (url.includes("/issues")) return Promise.resolve(json({ scanStage: "completed", projectId: 1, scanId: 2, counts: { newCount: 1, openCount: 0 }, availableImpactTags: ["integrity", "runtime"], filteredCount: 1, items: [issue] }));
  return Promise.resolve(apiError("Missing fixture", 404));
}

function LocationProbe() {
  const location = useLocation();
  const navigate = useNavigate();
  return <><output aria-label="location">{`${location.pathname}${location.search}`}</output><button onClick={() => navigate(-1)}>Test history back</button></>;
}

function renderAt(path: string, withProbe = false) {
  const queryClient = createQueryClient();
  return render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[path]}><App />{withProbe ? <LocationProbe /> : null}</MemoryRouter></QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("Phase 7 project and scan workflow", () => {
  it("shows loading, 0/0 project counts, and stops polling once the project is terminal", async () => {
    let calls = 0;
    vi.stubGlobal("fetch", vi.fn(async () => {
      calls += 1;
      return json({ items: [project(calls === 1 ? "queued" : "completed")] });
    }));
    renderAt("/");
    expect(screen.getByRole("status")).toHaveTextContent("Loading projects");
    expect(await screen.findByText("Queued")).toBeInTheDocument();
    expect(await screen.findByText("Completed", {}, { timeout: 2_000 })).toBeInTheDocument();
    expect(screen.getAllByText("0")).toHaveLength(2);
    const terminalCalls = calls;
    await new Promise((resolve) => setTimeout(resolve, 1_150));
    expect(calls).toBe(terminalCalls);
  });

  it("renders scan null counts as em dashes and gates starts/issues by completion", async () => {
    vi.stubGlobal("fetch", vi.fn(defaultFetch));
    renderAt("/projects/1/scans");
    expect(await screen.findByRole("heading", { name: "Example project" })).toBeInTheDocument();
    const queued = screen.getByRole("row", { name: /#3 queued/i });
    expect(within(queued).getAllByText("—")).toHaveLength(2);
    expect(within(queued).getByText("Results pending")).toBeInTheDocument();
    const completed = screen.getByRole("row", { name: /#2 completed/i });
    expect(within(completed).getByText("2")).toBeInTheDocument();
    expect(within(completed).getByRole("link", { name: "View issues" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New scan" })).toBeEnabled();
  });

  it("disables scan creation during onboarding and stops scan polling after terminal data", async () => {
    let scanCalls = 0;
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/projects/1") return json(project("queued"));
      if (url === "/api/projects/1/scans") {
        scanCalls += 1;
        return json({ projectId: 1, items: scanCalls === 1 ? [queuedScan] : [completedScan] });
      }
      return defaultFetch(input);
    }));
    renderAt("/projects/1/scans");
    expect(await screen.findByText("New scans are available after project onboarding completes.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New scan" })).toBeDisabled();
    expect(await screen.findByRole("link", { name: "View issues" }, { timeout: 2_000 })).toBeInTheDocument();
    const terminalCalls = scanCalls;
    await new Promise((resolve) => setTimeout(resolve, 1_150));
    expect(scanCalls).toBe(terminalCalls);
  });

  it("durably registers once while pending and navigates to scans", async () => {
    let resolvePost!: (value: Response) => void;
    const post = new Promise<Response>((resolve) => { resolvePost = resolve; });
    let posts = 0;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "/api/projects" && init?.method === "POST") { posts += 1; return post; }
      return defaultFetch(input);
    }));
    const user = userEvent.setup();
    renderAt("/projects/new", true);
    await user.type(screen.getByLabelText("Project name"), "Example project");
    await user.type(screen.getByLabelText("Public GitHub repository URL"), repositoryUrl);
    await user.dblClick(screen.getByRole("button", { name: "Register project" }));
    expect(posts).toBe(1);
    expect(screen.getByRole("button", { name: "Registering…" })).toBeDisabled();
    resolvePost(json(project()));
    await waitFor(() => expect(screen.getByLabelText("location")).toHaveTextContent("/projects/1/scans"));
  });

  it("creates one durable scan while pending and invalidates the scan list", async () => {
    let resolvePost!: (value: Response) => void;
    const post = new Promise<Response>((resolve) => { resolvePost = resolve; });
    let posts = 0;
    let scanGets = 0;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/projects/1/scans" && init?.method === "POST") { posts += 1; return post; }
      if (url === "/api/projects/1/scans") { scanGets += 1; return Promise.resolve(json({ projectId: 1, items: [completedScan] })); }
      return defaultFetch(input);
    }));
    const user = userEvent.setup();
    renderAt("/projects/1/scans");
    const button = await screen.findByRole("button", { name: "New scan" });
    await user.dblClick(button);
    expect(posts).toBe(1);
    expect(screen.getByRole("button", { name: "Starting…" })).toBeDisabled();
    resolvePost(json(queuedScan));
    await waitFor(() => expect(scanGets).toBeGreaterThan(1));
  });

  it("retries failed onboarding once on the same project and resumes polling", async () => {
    let resolveRetry!: (value: Response) => void;
    const retryResponse = new Promise<Response>((resolve) => { resolveRetry = resolve; });
    let retryPosts = 0;
    let retried = false;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/api/projects/1/retry-onboarding" && init?.method === "POST") {
        retryPosts += 1;
        return retryResponse;
      }
      if (url === "/api/projects/1") return Promise.resolve(json(retried ? project("completed") : project("failed")));
      if (url === "/api/projects/1/scans") return Promise.resolve(json({ projectId: 1, items: [] }));
      return defaultFetch(input);
    }));
    const user = userEvent.setup();
    renderAt("/projects/1/scans");
    expect(await screen.findByText(/Analysis returned invalid output\./)).toBeInTheDocument();
    const retry = screen.getByRole("button", { name: "Retry onboarding" });
    await user.dblClick(retry);
    expect(retryPosts).toBe(1);
    expect(screen.getByRole("button", { name: "Retrying…" })).toBeDisabled();
    retried = true;
    resolveRetry(json(project("queued")));
    expect(await screen.findByRole("button", { name: "New scan" })).toBeDisabled();
    expect(await screen.findByText("Completed", {}, { timeout: 2_000 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "New scan" })).toBeEnabled();
  });

  it("shows bounded error and empty states", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => apiError("Local service unavailable")));
    const view = renderAt("/");
    expect(await screen.findByRole("alert")).toHaveTextContent("Local service unavailable");
    view.unmount();
    vi.stubGlobal("fetch", vi.fn(async () => json({ items: [] })));
    renderAt("/");
    expect(await screen.findByText(/No projects yet/u)).toBeInTheDocument();
  });

  it("covers scan error and empty states", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input).endsWith("/scans") ? apiError("Scans unavailable") : defaultFetch(input)));
    const failed = renderAt("/projects/1/scans");
    expect(await screen.findByRole("alert")).toHaveTextContent("Scans unavailable");
    failed.unmount();
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input).endsWith("/scans") ? json({ projectId: 1, items: [] }) : defaultFetch(input)));
    renderAt("/projects/1/scans");
    expect(await screen.findByText(/No scans yet/u)).toBeInTheDocument();
  });
});

describe("Phase 7 issue workflow", () => {
  it("keeps composed repeated filters in the URL and restores history", async () => {
    const requests: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => { requests.push(String(input)); return defaultFetch(input); }));
    const user = userEvent.setup();
    renderAt("/projects/1/scans/2/issues?status=new&severity=high&impactTag=runtime", true);
    expect(await screen.findByText("Dynamic evaluation")).toBeInTheDocument();
    expect(screen.getByLabelText("New")).toBeChecked();
    expect(screen.getByLabelText("High")).toBeChecked();
    expect(screen.getByLabelText("Runtime")).toBeChecked();
    expect(requests.some((url) => url.includes("status=new") && url.includes("severity=high") && url.includes("impactTag=runtime"))).toBe(true);
    await user.click(screen.getByLabelText("Open"));
    expect(screen.getByLabelText("location")).toHaveTextContent("status=new");
    expect(screen.getByLabelText("location")).toHaveTextContent("status=open");
    await user.click(screen.getByRole("button", { name: "Test history back" }));
    await waitFor(() => expect(screen.getByLabelText("Open")).not.toBeChecked());
  });

  it("canonicalizes default finding, retains detail while source loads, and refreshes the whole finding view", async () => {
    let resolveSource!: (value: Response) => void;
    const pendingSource = new Promise<Response>((resolve) => { resolveSource = resolve; });
    let firstSource = true;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      if (String(input).includes("/findings/4/source") && firstSource) { firstSource = false; return pendingSource; }
      return defaultFetch(input);
    }));
    const user = userEvent.setup();
    renderAt("/projects/1/scans/2/issues/7", true);
    expect(await screen.findByText("Finding 1 of 2")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("location")).toHaveTextContent("findingId=4"));
    expect(screen.getByText("No data-flow trace reported")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Data-flow trace" }).closest("section")).toHaveTextContent("src/app.ts:2:1");
    expect(screen.getByText("Arbitrary server-side code execution.")).toBeInTheDocument();
    expect(screen.getByText(/Loading exact-SHA source/u)).toBeInTheDocument();
    resolveSource(json(source(4)));
    expect(await screen.findByText("eval(input)")).toHaveClass("source-line", "highlighted");
    await user.click(screen.getByRole("button", { name: "Next finding" }));
    expect(await screen.findByText("Finding 2 of 2")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText("Finding 2 of 2").closest(".finding-header")).toHaveFocus());
    expect(screen.getByLabelText("location")).toHaveTextContent("findingId=5");
    expect(screen.queryByText("No data-flow trace reported")).not.toBeInTheDocument();
    expect(screen.getByText("Second sink.")).toBeInTheDocument();
    expect(await screen.findAllByText("secondSink(input)")).toHaveLength(2);
    const sourcePanel = screen.getByRole("heading", { name: "Source at scanned commit" }).closest("section")!;
    expect(within(sourcePanel).getAllByRole("heading", { level: 3 }).map((heading) => heading.textContent)).toEqual([
      "Primary · src/app.ts:9:1",
      "Sink · src/app.ts:9:1",
    ]);
    expect(screen.getByText("Second remediation.")).toBeInTheDocument();
    expect(screen.queryByText("Replace dynamic execution.")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/verdict|\bFP\b|Uncertain issue/u);
  });

  it("isolates source failure and rejects a mismatched source response without hiding persisted detail", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).includes("/source")) return json({ ...source(4), commitSha: "d".repeat(40) });
      return defaultFetch(input);
    }));
    renderAt("/projects/1/scans/2/issues/7?findingId=4");
    expect(await screen.findByText("Dynamic evaluation")).toBeInTheDocument();
    expect(await screen.findByText("Source unavailable.")).toBeInTheDocument();
    expect(screen.getByText("The request value reaches the sink.")).toBeInTheDocument();
    expect(screen.getByText("No data-flow trace reported")).toBeInTheDocument();
  });

  it("aborts old source on finding navigation and never renders late previous-finding source", async () => {
    let oldSignal: AbortSignal | undefined;
    let resolveOld!: (value: Response) => void;
    const oldSource = new Promise<Response>((resolve) => { resolveOld = resolve; });
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/findings/4/source")) { oldSignal = init?.signal as AbortSignal; return oldSource; }
      return defaultFetch(input);
    }));
    const user = userEvent.setup();
    renderAt("/projects/1/scans/2/issues/7?findingId=4", true);
    expect(await screen.findByText("Finding 1 of 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next finding" }));
    expect(await screen.findByText("Finding 2 of 2")).toBeInTheDocument();
    expect(oldSignal?.aborted).toBe(true);
    expect(await screen.findAllByText("secondSink(input)")).toHaveLength(2);
    resolveOld(json(source(4)));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(screen.queryByText("eval(input)")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Test history back" }));
    expect(await screen.findByText("Finding 1 of 2")).toBeInTheDocument();
  });

  it("fails closed on schema-invalid API success data", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json({ items: [{ raw: "provider output" }] })));
    renderAt("/");
    expect(await screen.findByRole("alert")).toHaveTextContent("failed validation");
    expect(document.body.textContent).not.toContain("provider output");
  });

  it("never renders schema-valid data owned by another requested resource", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      if (String(input) === "/api/projects/1") return json({ ...project(), project: { ...project().project, id: 2, name: "Cross-owner project" } });
      return defaultFetch(input);
    }));
    renderAt("/projects/1/scans");
    expect(await screen.findByRole("alert")).toHaveTextContent("different resource");
    expect(screen.queryByText("Cross-owner project")).not.toBeInTheDocument();
  });

  it("canonically replaces duplicate or invalid finding query state", async () => {
    vi.stubGlobal("fetch", vi.fn(defaultFetch));
    const duplicate = renderAt("/projects/1/scans/2/issues/7?findingId=4&findingId=5&unknown=x", true);
    expect(await screen.findByText("Finding 1 of 2")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("location")).toHaveTextContent("?findingId=4"));
    expect(screen.getByLabelText("location").textContent?.match(/findingId=/gu)).toHaveLength(1);
    duplicate.unmount();
    renderAt("/projects/1/scans/2/issues/7?findingId=not-a-number", true);
    expect(await screen.findByText("Finding 1 of 2")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("location")).toHaveTextContent("?findingId=4"));
  });

  it("covers issue/detail error and issue empty states", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input).includes("/issues") ? apiError("Issues unavailable") : defaultFetch(input)));
    const issueFailure = renderAt("/projects/1/scans/2/issues");
    expect(await screen.findByRole("alert")).toHaveTextContent("Issues unavailable");
    issueFailure.unmount();
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input).includes("/issues/7") ? apiError("Detail unavailable") : defaultFetch(input)));
    const detailFailure = renderAt("/projects/1/scans/2/issues/7?findingId=4");
    expect(await screen.findByRole("alert")).toHaveTextContent("Detail unavailable");
    detailFailure.unmount();
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input).includes("/issues") ? json({ scanStage: "completed", projectId: 1, scanId: 2, counts: { newCount: 0, openCount: 0 }, availableImpactTags: [], filteredCount: 0, items: [] }) : defaultFetch(input)));
    renderAt("/projects/1/scans/2/issues");
    expect(await screen.findByText("No issues match these filters.")).toBeInTheDocument();
  });

  it.each([
    ["uncertain", uncertain, "The intended expression grammar is not documented."],
    ["manual_required", manual, "The replacement depends on product behavior."],
  ] as const)("renders conditional %s remediation", async (_name, outcome, expected) => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => String(input).includes("/issues/7?") ? json(detail(4, outcome)) : defaultFetch(input)));
    renderAt("/projects/1/scans/2/issues/7?findingId=4");
    expect(await screen.findByText(expected)).toBeInTheDocument();
    if (outcome.outcome === "manual_required") expect(screen.queryByRole("button", { name: "View proposed diff" })).not.toBeInTheDocument();
    else expect(screen.getByRole("button", { name: "View proposed diff" })).toBeInTheDocument();
  });

  it("traps diff-dialog focus, closes on Escape, and restores the opener", async () => {
    vi.stubGlobal("fetch", vi.fn(defaultFetch));
    const user = userEvent.setup();
    renderAt("/projects/1/scans/2/issues/7?findingId=4");
    const opener = await screen.findByRole("button", { name: "View proposed diff" });
    await user.click(opener);
    const dialog = screen.getByRole("dialog", { name: /Proposed diff/u });
    const closeIcon = within(dialog).getByRole("button", { name: "Close proposed diff" });
    expect(closeIcon).toHaveFocus();
    await user.tab({ shift: true });
    expect(within(dialog).getByRole("button", { name: "Close" })).toHaveFocus();
    await user.tab();
    expect(closeIcon).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await waitFor(() => expect(opener).toHaveFocus());
  });

  it("keeps responsive logical DOM order and reduced-motion/overflow protections", async () => {
    vi.stubGlobal("fetch", vi.fn(defaultFetch));
    renderAt("/projects/1/scans/2/issues/7?findingId=4");
    const issuePanel = (await screen.findByRole("heading", { name: "Issue information" })).closest("section")!;
    const tracePanel = screen.getByRole("heading", { name: "Data-flow trace" }).closest("section")!;
    const sourcePanel = screen.getByRole("heading", { name: "Source at scanned commit" }).closest("section")!;
    const remediationPanel = screen.getByRole("heading", { name: "Remediation" }).closest("section")!;
    expect(issuePanel.compareDocumentPosition(tracePanel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(tracePanel.compareDocumentPosition(sourcePanel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(sourcePanel.compareDocumentPosition(remediationPanel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const css = await readFile(join(process.cwd(), "src/client/styles.css"), "utf8");
    expect(css).toMatch(/@media \(max-width:/u);
    expect(css).toMatch(/prefers-reduced-motion/u);
    expect(css).toMatch(/overflow(?:-x)?: auto/u);
    expect(css).toMatch(/:focus-visible/u);
  });
});
