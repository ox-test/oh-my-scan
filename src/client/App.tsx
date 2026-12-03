import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, Navigate, Route, Routes, useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";
import type { FindingSourceResponse, IssueDetailResponse, ProjectResource, ScanResource } from "../shared/api-contracts";
import type { RemediationOutput } from "../shared/provider-contracts";
import { api, ApiClientError } from "./api-client";

const PROJECT_TERMINAL = new Set(["completed", "failed"]);
const SCAN_TERMINAL = new Set(["completed", "failed"]);
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const STATUSES = ["new", "open"] as const;
const POLL_MS = 1_000;

function id(value: string | undefined): number | null {
  if (!/^[1-9]\d*$/u.test(value ?? "")) return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function words(value: string): string {
  return value.replaceAll("_", " ").replace(/^./u, (letter) => letter.toUpperCase());
}

function displayError(error: unknown): string {
  return error instanceof ApiClientError ? error.message : "The request could not be completed.";
}

function locationText(location: { file: string; line: number; column?: number }): string {
  return `${location.file}:${location.line}${location.column === undefined ? "" : `:${location.column}`}`;
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="empty-state">{children}</p>;
}

function ErrorState({ error }: { error: unknown }) {
  return <div className="notice notice-error" role="alert"><strong>Unable to load this view.</strong><span>{displayError(error)}</span></div>;
}

function Loading({ label = "Loading" }: { label?: string }) {
  return <p className="loading" role="status"><span aria-hidden="true" className="spinner" />{label}…</p>;
}

function Breadcrumbs({ children }: { children: ReactNode }) {
  return <nav className="breadcrumbs" aria-label="Breadcrumb">{children}</nav>;
}

function Stage({ value, error }: { value: string; error?: string | null }) {
  return <span className={`stage stage-${value}`}><span className="stage-dot" aria-hidden="true" /><span>{words(value)}</span>{error ? <span className="sr-only">: {error}</span> : null}</span>;
}

function AppShell({ children }: { children: ReactNode }) {
  return <div className="app-shell"><header className="topbar"><Link className="brand" to="/" aria-label="AI Scan Review home"><span aria-hidden="true">⌁</span> AI Scan Review</Link><span className="local-badge">Local review workspace</span></header><main>{children}</main></div>;
}

function ProjectsPage() {
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: ({ signal }) => api.projects(signal),
    refetchInterval: (query) => query.state.data?.some(({ project }) => !PROJECT_TERMINAL.has(project.stage)) ? POLL_MS : false,
  });
  return <Page title="Projects" action={<Link className="button button-primary" to="/projects/new">Add project</Link>}><p className="lede">Register a public GitHub repository, then review completed scan results.</p>{projects.isPending ? <Loading label="Loading projects" /> : projects.isError ? <ErrorState error={projects.error} /> : projects.data.length === 0 ? <Empty>No projects yet. Add a public GitHub repository to begin.</Empty> : <div className="card-list" aria-label="Projects">{projects.data.map((resource) => <ProjectCard key={resource.project.id} resource={resource} />)}</div>}</Page>;
}

function ProjectCard({ resource }: { resource: ProjectResource }) {
  const { project, counts } = resource;
  return <article className="resource-card"><div className="resource-main"><h2><Link to={`/projects/${project.id}/scans`}>{project.name}</Link></h2><p className="path" title={project.repositoryUrl}>{project.repositoryUrl}</p><Stage value={project.stage} error={project.error} />{project.error ? <p className="inline-error">{project.error}</p> : null}</div><dl className="count-pair" aria-label="Latest completed scan counts"><div><dt>Open</dt><dd>{counts.openCount}</dd></div><div><dt>New</dt><dd>{counts.newCount}</dd></div></dl></article>;
}

function RegisterProjectPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const registration = useMutation({ mutationFn: api.registerProject, onSuccess: async ({ project }) => { await queryClient.invalidateQueries({ queryKey: ["projects"] }); navigate(`/projects/${project.id}/scans`); } });
  const submit = (event: FormEvent) => { event.preventDefault(); if (!registration.isPending) registration.mutate({ name, repositoryUrl }); };
  return <Page title="Register project"><Breadcrumbs><Link to="/">Projects</Link><span aria-hidden="true">/</span><span aria-current="page">Register</span></Breadcrumbs><form className="form-card" onSubmit={submit}><label>Project name<input required maxLength={200} value={name} onChange={(event) => setName(event.target.value)} autoComplete="off" /></label><label>Public GitHub repository URL<input required type="url" placeholder="https://github.com/owner/repository" value={repositoryUrl} onChange={(event) => setRepositoryUrl(event.target.value)} autoComplete="url" /></label><p className="form-help">Only public GitHub HTTPS repositories are supported.</p>{registration.isError ? <ErrorState error={registration.error} /> : null}<div className="form-actions"><Link className="button" to="/">Cancel</Link><button className="button button-primary" disabled={registration.isPending}>{registration.isPending ? "Registering…" : "Register project"}</button></div></form></Page>;
}

function ScansPage() {
  const projectId = id(useParams().projectId);
  return projectId === null ? <NotFound /> : <ScansContent projectId={projectId} />;
}

function ScansContent({ projectId }: { projectId: number }) {
  const queryClient = useQueryClient();
  const project = useQuery({ queryKey: ["project", projectId], queryFn: ({ signal }) => api.project(projectId, signal), refetchInterval: (query) => query.state.data && !PROJECT_TERMINAL.has(query.state.data.project.stage) ? POLL_MS : false });
  const scans = useQuery({ queryKey: ["scans", projectId], queryFn: ({ signal }) => api.scans(projectId, signal), refetchInterval: (query) => query.state.data?.some(({ scan }) => !SCAN_TERMINAL.has(scan.stage)) ? POLL_MS : false });
  const create = useMutation({ mutationFn: () => api.createScan(projectId), onSuccess: async () => { await Promise.all([queryClient.invalidateQueries({ queryKey: ["scans", projectId] }), queryClient.invalidateQueries({ queryKey: ["project", projectId] })]); } });
  const retry = useMutation({ mutationFn: () => api.retryProjectOnboarding(projectId), onSuccess: async (resource) => { queryClient.setQueryData(["project", projectId], resource); await queryClient.invalidateQueries({ queryKey: ["projects"] }); } });
  if (project.isPending || scans.isPending) return <Page title="Project scans"><Loading label="Loading scans" /></Page>;
  if (project.isError) return <Page title="Project scans"><ErrorState error={project.error} /></Page>;
  if (scans.isError) return <Page title={project.data.project.name}><ErrorState error={scans.error} /></Page>;
  const ready = project.data.project.stage === "completed";
  const failed = project.data.project.stage === "failed";
  const action = failed
    ? <button className="button button-primary" disabled={retry.isPending} onClick={() => retry.mutate()}>{retry.isPending ? "Retrying…" : "Retry onboarding"}</button>
    : <button className="button button-primary" disabled={!ready || create.isPending} onClick={() => create.mutate()}>{create.isPending ? "Starting…" : "New scan"}</button>;
  return <Page title={project.data.project.name} action={action}><Breadcrumbs><Link to="/">Projects</Link><span aria-hidden="true">/</span><span aria-current="page">Scans</span></Breadcrumbs><div className="project-summary"><Stage value={project.data.project.stage} error={project.data.project.error} /><span className="path">{project.data.project.repositoryUrl}</span></div>{!ready ? <div className="notice">{failed ? "Onboarding failed. Retry onboarding to analyze this project again." : "New scans are available after project onboarding completes."}</div> : null}{create.isError ? <ErrorState error={create.error} /> : null}{retry.isError ? <ErrorState error={retry.error} /> : null}{scans.data.length === 0 ? <Empty>No scans yet. Start the first scan when this project is ready.</Empty> : <div className="table-wrap"><table><caption className="sr-only">Project scans</caption><thead><tr><th>Scan</th><th>Stage</th><th>Open</th><th>New</th><th>Created</th><th><span className="sr-only">Action</span></th></tr></thead><tbody>{scans.data.map((resource) => <ScanRow key={resource.scan.id} resource={resource} />)}</tbody></table></div>}</Page>;
}

function ScanRow({ resource }: { resource: ScanResource }) {
  const { scan } = resource;
  const completed = scan.stage === "completed";
  return <tr><th scope="row">#{scan.id}</th><td><Stage value={scan.stage} error={scan.error} />{scan.error ? <span className="row-error">{scan.error}</span> : null}</td><td>{resource.openCount ?? "—"}</td><td>{resource.newCount ?? "—"}</td><td><time dateTime={scan.createdAt}>{new Date(scan.createdAt).toLocaleString()}</time></td><td>{completed ? <Link className="text-link" to={`/projects/${scan.projectId}/scans/${scan.id}/issues`}>View issues</Link> : <span className="muted" title="Results are published only after the scan completes">Results pending</span>}</td></tr>;
}

function uniqueFilters(search: URLSearchParams): URLSearchParams {
  const canonical = new URLSearchParams();
  for (const name of ["status", "severity", "impactTag"]) for (const value of new Set(search.getAll(name))) canonical.append(name, value);
  return canonical;
}

function IssuesPage() {
  const params = useParams();
  const projectId = id(params.projectId);
  const scanId = id(params.scanId);
  return projectId === null || scanId === null ? <NotFound /> : <IssuesContent projectId={projectId} scanId={scanId} />;
}

function IssuesContent({ projectId, scanId }: { projectId: number; scanId: number }) {
  const [search, setSearch] = useSearchParams();
  const canonical = uniqueFilters(search);
  useEffect(() => { if (canonical.toString() !== search.toString()) setSearch(canonical, { replace: true }); }, [canonical, search, setSearch]);
  const issues = useQuery({ queryKey: ["issues", projectId, scanId, canonical.toString()], queryFn: ({ signal }) => api.issues(projectId, scanId, canonical, signal) });
  const toggle = (name: string, value: string, checked: boolean) => { const next = uniqueFilters(search); const values = next.getAll(name).filter((item) => item !== value); next.delete(name); for (const item of values) next.append(name, item); if (checked) next.append(name, value); setSearch(next); };
  return <Page title="Issues"><Breadcrumbs><Link to="/">Projects</Link><span aria-hidden="true">/</span><Link to={`/projects/${projectId}/scans`}>Scans</Link><span aria-hidden="true">/</span><span aria-current="page">Scan #{scanId}</span></Breadcrumbs>{issues.isPending ? <Loading label="Loading issues" /> : issues.isError ? <ErrorState error={issues.error} /> : <><section className="filters" aria-label="Issue filters"><FilterGroup label="Status" values={STATUSES} selected={canonical.getAll("status")} onToggle={(value, checked) => toggle("status", value, checked)} /><FilterGroup label="Severity" values={SEVERITIES} selected={canonical.getAll("severity")} onToggle={(value, checked) => toggle("severity", value, checked)} /><FilterGroup label="Impact tags" values={issues.data.availableImpactTags} selected={canonical.getAll("impactTag")} onToggle={(value, checked) => toggle("impactTag", value, checked)} />{canonical.size > 0 ? <button className="text-button" onClick={() => setSearch({})}>Clear filters</button> : null}</section><div className="results-summary"><strong>{issues.data.filteredCount}</strong> visible issue{issues.data.filteredCount === 1 ? "" : "s"}<span>{issues.data.counts.newCount} new · {issues.data.counts.openCount} open</span></div>{issues.data.items.length === 0 ? <Empty>No issues match these filters.</Empty> : <div className="issue-list">{issues.data.items.map((issue) => <article className="issue-card" key={issue.id}><div><div className="eyebrow"><span className={`severity severity-${issue.severity}`}>{issue.severity}</span><span>{issue.status}</span><span>{issue.cwe}</span></div><h2><Link to={`/projects/${projectId}/scans/${scanId}/issues/${issue.id}`}>{issue.title}</Link></h2><p>{issue.description}</p><code className="path">{locationText(issue.primaryLocation)}</code></div><ul className="tag-list" aria-label="Impact tags">{issue.impactTags.map((tag) => <li key={tag}>{tag}</li>)}</ul></article>)}</div>}</>}</Page>;
}

function FilterGroup({ label, values, selected, onToggle }: { label: string; values: readonly string[]; selected: string[]; onToggle: (value: string, checked: boolean) => void }) {
  return <fieldset><legend>{label}</legend><div className="filter-options">{values.map((value) => <label key={value}><input type="checkbox" checked={selected.includes(value)} onChange={(event) => onToggle(value, event.target.checked)} />{words(value)}</label>)}</div></fieldset>;
}

function IssueDetailPage() {
  const params = useParams();
  const projectId = id(params.projectId);
  const scanId = id(params.scanId);
  const issueId = id(params.issueId);
  return projectId === null || scanId === null || issueId === null ? <NotFound /> : <IssueDetailContent projectId={projectId} scanId={scanId} issueId={issueId} />;
}

function IssueDetailContent({ projectId, scanId, issueId }: { projectId: number; scanId: number; issueId: number }) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useSearchParams();
  const findingValues = search.getAll("findingId");
  const parsedFindingId = id(findingValues[0]);
  const malformedFindingQuery = findingValues.length > 1 || (findingValues.length === 1 && parsedFindingId === null) || [...search.keys()].some((key) => key !== "findingId");
  const findingId = findingValues.length === 1 && parsedFindingId !== null ? parsedFindingId : undefined;
  const findingHeading = useRef<HTMLDivElement>(null);
  const settledFinding = useRef<number | undefined>(undefined);
  useEffect(() => { if (malformedFindingQuery) setSearch({}, { replace: true }); }, [malformedFindingQuery, setSearch]);
  const detail = useQuery({
    queryKey: ["issue", projectId, scanId, issueId, findingId ?? "default"],
    queryFn: ({ signal }) => api.issue(projectId, scanId, issueId, findingId, signal),
    enabled: !malformedFindingQuery,
  });
  useEffect(() => {
    if (detail.data && findingId === undefined) {
      queryClient.setQueryData(["issue", projectId, scanId, issueId, detail.data.selectedFinding.id], detail.data);
      setSearch({ findingId: String(detail.data.selectedFinding.id) }, { replace: true });
    }
  }, [detail.data, findingId, issueId, projectId, queryClient, scanId, setSearch]);
  useEffect(() => {
    const selected = detail.data?.selectedFinding.id;
    if (selected === undefined) return;
    if (settledFinding.current !== undefined && settledFinding.current !== selected) findingHeading.current?.focus();
    settledFinding.current = selected;
  }, [detail.data?.selectedFinding.id]);
  const selectFinding = (selected: number | null) => { if (selected !== null) setSearch({ findingId: String(selected) }); };
  return <Page title={detail.data?.issue.title ?? "Issue detail"}><Breadcrumbs><Link to="/">Projects</Link><span aria-hidden="true">/</span><Link to={`/projects/${projectId}/scans`}>Scans</Link><span aria-hidden="true">/</span><Link to={`/projects/${projectId}/scans/${scanId}/issues`}>Issues</Link><span aria-hidden="true">/</span><span aria-current="page">Issue #{issueId}</span></Breadcrumbs>{detail.isPending ? <Loading label="Loading issue" /> : detail.isError ? <ErrorState error={detail.error} /> : <><div aria-live="polite" className="finding-header" ref={findingHeading} tabIndex={-1}><div><span className="eyebrow">Finding navigation</span><strong>Finding {detail.data.navigation.position} of {detail.data.navigation.count}</strong></div><div className="button-row"><button className="button" disabled={detail.data.navigation.previousFindingId === null} onClick={() => selectFinding(detail.data.navigation.previousFindingId)}>Previous finding</button><button className="button" disabled={detail.data.navigation.nextFindingId === null} onClick={() => selectFinding(detail.data.navigation.nextFindingId)}>Next finding</button></div></div><DetailBody key={detail.data.selectedFinding.id} detail={detail.data} /></>}</Page>;
}

function DetailBody({ detail }: { detail: IssueDetailResponse }) {
  const { issue, triage, selectedFinding } = detail;
  const source = useQuery({
    queryKey: ["source", detail.projectId, detail.scanId, issue.id, selectedFinding.id],
    queryFn: async ({ signal }) => {
      const result = await api.source(detail.projectId, detail.scanId, issue.id, selectedFinding.id, signal);
      if (result.projectId !== detail.projectId || result.scanId !== detail.scanId || result.issueId !== issue.id || result.findingId !== selectedFinding.id || result.commitSha !== detail.commitSha) throw new ApiClientError("invalid_response", "Source does not match the selected finding.", 200);
      return result;
    },
  });
  return <div className="detail-grid" data-finding-id={selectedFinding.id}><section className="panel issue-information"><h2>Issue information</h2><p>{issue.description}</p><DescriptionList rows={[["CWE", issue.cwe], ["Rule", issue.ruleId], ["Status", words(issue.status)], ["Severity", words(issue.severity)], ["Severity confidence", words(issue.severityConfidence)], ["Severity rationale", triage.severity.rationale], ["Impact", triage.severity.impact], ["Reachability confidence", words(triage.reachability.confidence)], ["Reachability rationale", triage.reachability.rationale]]} /><h3>Reachability evidence</h3><EvidenceList values={triage.reachability.evidence} /><h3>Relevant code locations</h3><EvidenceList values={triage.reachability.relevantCodeLocations} empty="None reported." /><h3>Prerequisites</h3><TextList values={triage.reachability.prerequisites} empty="None reported." /><h3>Impact tags</h3><ul className="tag-list">{triage.severity.impactTags.map((tag) => <li key={tag}>{tag}</li>)}</ul></section><section className="panel trace-panel"><h2>Data-flow trace</h2><p className="path"><strong>Primary:</strong> {locationText(selectedFinding.primaryLocation)}</p>{(selectedFinding.trace ?? []).length === 0 ? <Empty>No data-flow trace reported</Empty> : <ol className="trace-list">{selectedFinding.trace?.map((step, index) => <li key={`${step.kind}-${index}`}><strong>{words(step.kind)}</strong><code>{locationText(step.location)}</code>{step.explanation ? <p>{step.explanation}</p> : null}</li>)}</ol>}</section><section className="panel source-panel"><h2>Source at scanned commit</h2><p className="commit"><span>Commit</span><code>{detail.commitSha}</code></p>{source.isPending ? <Loading label="Loading exact-SHA source" /> : source.isError ? <div className="notice notice-error" role="alert"><strong>Source unavailable.</strong><span>{displayError(source.error)}</span><span>Persisted issue details remain available.</span></div> : <SourceExcerpts source={source.data} />}</section><section className="panel remediation-panel"><h2>Remediation</h2><Remediation value={selectedFinding.remediation} /></section></div>;
}

function DescriptionList({ rows }: { rows: Array<[string, string]> }) { return <dl className="description-list">{rows.map(([term, value]) => <div key={term}><dt>{term}</dt><dd>{value}</dd></div>)}</dl>; }
function EvidenceList({ values, empty }: { values: Array<{ file: string; line: number; explanation: string }>; empty?: string }) { return values.length === 0 ? <p className="muted">{empty}</p> : <ul className="evidence-list">{values.map((value, index) => <li key={`${value.file}-${value.line}-${index}`}><code>{value.file}:{value.line}</code><span>{value.explanation}</span></li>)}</ul>; }
function TextList({ values, empty }: { values: string[]; empty: string }) { return values.length === 0 ? <p className="muted">{empty}</p> : <ul>{values.map((value) => <li key={value}>{value}</li>)}</ul>; }

function SourceExcerpts({ source }: { source: FindingSourceResponse }) {
  return <div className="source-excerpts">{source.excerpts.map(({ kind, excerpt }, excerptIndex) => <article key={`${kind}-${excerpt.location.file}-${excerpt.location.line}-${excerptIndex}`}><h3>{words(kind)} · <span className="path">{locationText(excerpt.location)}</span></h3><pre aria-label={`${words(kind)} source excerpt`}><code>{excerpt.lines.map((line, index) => { const lineNumber = excerpt.startLine + index; return <span className={lineNumber === excerpt.location.line ? "source-line highlighted" : "source-line"} key={lineNumber}><span aria-hidden="true" className="line-number">{lineNumber}</span>{line || " "}{"\n"}</span>; })}</code></pre></article>)}</div>;
}

function Remediation({ value }: { value: RemediationOutput }) {
  return <><DescriptionList rows={[["Outcome", words(value.outcome)], ["Confidence", words(value.remediationConfidence)], ["Explanation", value.remediationExplanation]]} />{value.outcome === "manual_required" ? <div className="notice"><strong>Manual remediation required</strong><span>{value.whyNotGenerated}</span></div> : <><DescriptionList rows={[["What changed", value.whatChanged], ["How this addresses the issue", value.howThisAddressesIssue]]} /><h3>Validation recommendations</h3><TextList values={value.validationRecommendations} empty="None reported." />{value.outcome === "uncertain" ? <div className="notice"><strong>Uncertainty or missing context</strong><span>{value.uncertaintyOrMissingContext}</span></div> : null}<DiffDialog diff={value.proposedDiff} /></>}<h3>Limitations</h3><TextList values={value.limitations} empty="None reported." /></>;
}

function DiffDialog({ diff }: { diff: string }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const dialog = useRef<HTMLDivElement>(null);
  useEffect(() => { if (open) dialog.current?.querySelector<HTMLElement>("button")?.focus(); }, [open]);
  const close = () => { setOpen(false); queueMicrotask(() => trigger.current?.focus()); };
  const keydown = (event: KeyboardEvent<HTMLDivElement>) => { if (event.key === "Escape") { event.preventDefault(); close(); return; } if (event.key !== "Tab") return; const focusable = [...(dialog.current?.querySelectorAll<HTMLElement>("button,[href],[tabindex]:not([tabindex='-1'])") ?? [])]; if (focusable.length === 0) return; const first = focusable[0]!; const last = focusable.at(-1)!; if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); } else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); } };
  return <><button ref={trigger} className="button button-primary" onClick={() => setOpen(true)}>View proposed diff</button>{open ? <div className="dialog-backdrop"><div aria-labelledby="diff-title" aria-modal="true" className="dialog" onKeyDown={keydown} ref={dialog} role="dialog"><div className="dialog-header"><h2 id="diff-title">Proposed diff · review only</h2><button aria-label="Close proposed diff" className="icon-button" onClick={close}>×</button></div><p>This patch has not been applied or tested.</p><pre><code>{diff}</code></pre><div className="dialog-actions"><button className="button" onClick={close}>Close</button></div></div></div> : null}</>;
}

function Page({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) { return <section className="page"><div className="page-heading"><h1 tabIndex={-1}>{title}</h1>{action}</div>{children}</section>; }
function NotFound() { return <Page title="Page not found"><Empty>The requested page does not exist. <Link to="/">Return to projects</Link>.</Empty></Page>; }
function RouteReset() { const { pathname } = useLocation(); useEffect(() => { document.querySelector<HTMLElement>("main h1")?.focus(); }, [pathname]); return null; }

export function App() {
  return <AppShell><RouteReset /><Routes><Route path="/" element={<ProjectsPage />} /><Route path="/projects/new" element={<RegisterProjectPage />} /><Route path="/projects/:projectId/scans" element={<ScansPage />} /><Route path="/projects/:projectId/scans/:scanId/issues" element={<IssuesPage />} /><Route path="/projects/:projectId/scans/:scanId/issues/:issueId" element={<IssueDetailPage />} /><Route path="/projects" element={<Navigate replace to="/" />} /><Route path="*" element={<NotFound />} /></Routes></AppShell>;
}
