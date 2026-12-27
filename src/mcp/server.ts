/**
 * GuardLink MCP Server — Model Context Protocol integration (§8.2).
 *
 * Tools:
 *   guardlink_parse    — Parse annotations, return threat model
 *   guardlink_status   — Coverage stats, unmitigated exposures, confirmed count
 *   guardlink_validate — Syntax errors and dangling references
 *   guardlink_suggest  — Given a code diff or file, suggest annotations
 *   guardlink_lookup   — Query the threat model graph
 *   guardlink_threat_report — AI threat report generation (STRIDE, DREAD, etc.)
 *   guardlink_annotate — Build annotation prompt for the calling agent
 *   guardlink_translate — Return a generation-only template prompt for the calling agent
 *   guardlink_report   — Generate markdown report + JSON
 *   guardlink_dashboard — Generate HTML threat model dashboard
 *   guardlink_sarif    — Export SARIF 2.1.0
 *   guardlink_diff     — Compare threat model against a git ref
 *   guardlink_threat_reports — List saved AI threat report files
 *   guardlink_entitlement_propose — Propose an @entitles claim into the review artifact
 *   guardlink_entitlement_list — List entitlement proposals and their decisions
 *   guardlink_workspace_info — Workspace config, siblings, tag prefixes
 *   guardlink_blame    — Who introduced / declared / fixed each claim, and which AI co-authored it (read from git)
 *   guardlink_worklist — Entry points ranked by the sinks they reach, unannotated first (optional code graph)
 *   guardlink_reach    — What one function reaches, and which entry point reaches it (optional code graph)
 *
 * There is no entitlement *accept* tool. An entitlement's error mode is a silent
 * false negative, so acceptance stays a human decision recorded by name through
 * `guardlink entitle` (docs/prd/actor-entitlement-design.md §3.6).
 *
 * Resources:
 *   guardlink://model        — Full ThreatModel JSON
 *   guardlink://definitions  — Assets, threats, controls
 *   guardlink://unmitigated  — Unmitigated exposures list
 *
 * Transport: stdio (for Claude Code .mcp.json, Cursor, etc.)
 *
 * @exposes #mcp to #path-traversal [high] cwe:CWE-22 -- "Tool arguments include 'root' directory path from external client"
 * @mitigates #mcp against #path-traversal using #path-validation -- "Zod schema validates root; resolve() canonicalizes"
 * @exposes #mcp to #arbitrary-write [high] cwe:CWE-73 -- "report, dashboard, sarif tools write files"
 * @mitigates #mcp against #arbitrary-write using #path-validation -- "Output paths resolved relative to validated root"
 * @exposes #mcp to #prompt-injection [medium] cwe:CWE-77 -- "annotate and threat_report tools pass user prompts to LLM"
 * @audit #mcp -- "User prompts passed to LLM; model context is read-only"
 * @exposes #mcp to #api-key-exposure [medium] cwe:CWE-798 -- "threat_report tool uses API keys from environment"
 * @mitigates #mcp against #api-key-exposure using #key-redaction -- "Keys from env only; never logged or returned"
 * @exposes #mcp to #data-exposure [medium] cwe:CWE-200 -- "Resources expose full threat model to MCP clients"
 * @audit #mcp -- "Threat model data intentionally exposed to connected agents"
 * @exposes #mcp to #arbitrary-write [medium] cwe:CWE-73 -- "guardlink_entitlement_propose writes a client-supplied claim into .guardlink/entitlement-proposals.json"
 * @mitigates #mcp against #arbitrary-write using #path-validation -- "The proposal artifact path is fixed, and its target file must resolve inside the project root — a proposal never writes to source"
 * @comment -- "No guardlink_entitlement_accept tool exists on purpose: proposing is an agent's job, granting authority is not (actor-entitlement design §3.6)"
 * @flows MCPClient -> #mcp via tool_call -- "Tool invocation input"
 * @flows #mcp -> FileSystem via writeFile -- "Report/dashboard output"
 * @flows #mcp -> #llm-client via generateThreatReport -- "LLM API call path"
 * @flows #mcp -> MCPClient via resource -- "Threat model data output"
 * @flows #mcp -> #codegraph via guardlink_worklist -- "Ranked entry points for an annotating agent, when a code graph is installed"
 * @flows #mcp -> #codegraph via guardlink_reach -- "Client-supplied symbol address, passed to the graph as one argument"
 * @boundary #mcp and MCPClient (#mcp-tool-boundary) -- "Trust boundary at tool argument parsing"
 * @handles internal on #mcp -- "Processes project annotations and threat model data"
 * @feature "MCP Integration" -- "Model Context Protocol server for AI agent tooling"
 * @entitles #mcp-agent to read-threat-model on #mcp against #data-exposure -- "By design: guardlink mcp exists to hand a connected coding agent the threat model — that disclosure is the product, not a leak. No privilege gain either: the agent already reads the annotated source these records are parsed from, so the assembled model tells it nothing it could not derive itself. Authorization is the channel: the server is stdio-only with no network listener, so the only client is the process the operator launched, at src/mcp/index.ts:23"
 * @comment -- "Entitlement accepted by zippon on 2026-08-10 via guardlink entitle (proposal ent-mcp_agent.mcp.data_exposure)."
 */
import { readSecurityTestsDir } from '../parser/security-tests.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { collectApplicationView, discoverApplicationManifest, applicationViewCapabilities } from '../workspace/application.js';

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { resolve } from 'node:path';
import { z } from 'zod';
// MERGE: union of the two parser surfaces. Ours added `findTicketDiagnostics`
// (the @ticket verb); main added `buildAnnotationWorklist` (the annotation
// worklist, PR #83). Keep both — the rest of the list is shared.
import { parseProject, findDanglingRefs, findUnmitigatedExposures, findPartialMitigations, findUndeclaredActors, findAgentReachConflicts, findTicketDiagnostics, findAgentConfigDiagnostics, findInertEntitlements, findImpreciseEntitlements, findUnresolvedBoundarySides, clearAnnotations, applyAnnotations, findAnchorDrift, applyReanchor, withReachAnalysis, buildAnnotationWorklist } from '../parser/index.js';
import { fingerprintProject } from '../parser/fingerprint.js';
import { readAcceptancePolicy, acceptanceBlastRadius, formatBlastRadius, ACCEPTANCE_REGISTER_ID, ACCEPTANCE_REGISTER_NOTE } from '../parser/acceptance.js';
import { buildEnvelope, degradedEnvelope, envelopeBlock } from './freshness.js';
import { getReviewableExposures, applyReviewAction } from '../review/index.js';
import {
  proposeEntitlement, listProposals, checkEntitlementProvenance, PROPOSALS_FILE,
  type ProposalStatus,
} from '../review/entitlements.js';
import { generateSarif, SARIF_PROFILES } from '../analyzer/index.js';
import { readHypotheses } from '../hypothesis/index.js';
import { generateReport, generateAgentReachReport } from '../report/index.js';
import { generateDashboardHTML, generateThreatGraph } from '../dashboard/index.js';
import { diffModels, parseAtRef, getRenamedFiles } from '../diff/index.js';
import { findUnmitigatedPaths, classifyEndpoints } from '../paths/index.js';
import { pathsPayload } from '../paths/format.js';
import { lookup } from './lookup.js';
import { fileContext, normalizeContextPath } from './context.js';
import { selectSubgraph, traverseGraph, findPath, summariseGraphPayload, withoutFileInventory } from './subgraph.js';
import { buildServerInstructions, readConfiguredMode } from './instructions.js';
import { suggestAnnotations } from './suggest.js';
import { loadWorklist, reachFor, worklistSummaryLine, type Worklist } from '../codegraph/index.js';
import { checkBoundaries, boundaryCheckSummaryLine } from '../codegraph/boundary-check.js';
import { loadReachCheck, checkReach, reachCheckSummaryLine, type ReachCheck } from '../codegraph/reach-check.js';
import { generateThreatReport, listThreatReports, loadThreatReportsForDashboard, buildConfig, serializeModelCompact, FRAMEWORK_LABELS, FRAMEWORK_PROMPTS, buildUserMessage, type AnalysisFramework } from '../analyze/index.js';
import { buildTranslateContext, loadTranslateContext, selectTranslateThreats, type TranslateGraphStatus } from '../agents/translate-context.js';
import { loadTranslateSources, translateDraftOutput } from '../agents/translate-source.js';
import { filterByFeature } from '../parser/feature-filter.js';
import { buildAnnotatePrompt, buildTranslatePrompt } from '../agents/prompts.js';
import { detectAnnotationMode } from '../parser/annotation-mode.js';
import { syncAgentFiles } from '../init/index.js';
import { findPrePrDrift } from '../init/pre-pr.js';
import { loadWorkspaceConfig, readVersionControl } from '../workspace/index.js';
import { computeBlame, attachBlame, buildBlamePayload } from '../blame/index.js';
import { getPackageVersion } from '../version.js';
import type { ThreatModel } from '../types/index.js';

// ─── Per-server model cache ──────────────────────────────────────────

type TextBlock = { type: 'text'; text: string };

/**
 * The cache belongs to one server, not to the module.
 *
 * It used to be four module-level `let`s, so every server built in a process
 * shared one cached model and one `cachedRoot`. A stdio deployment runs one
 * server per process and never noticed, but the state is what the resources use
 * to decide *which repo they answer for* — sharing that across instances is the
 * same wrong-repo failure as D9, one level up. Scoping it per server also means
 * a second server in the same process starts genuinely cold.
 */
function createModelCache() {
  let cachedModel: ThreatModel | null = null;
  let cachedDiagnostics: any[] = [];
  let cachedRoot = '';
  let cachedFingerprint: string | null = null;
  // One read frame per request: concurrent clients must not exchange snapshots,
  // and an envelope must describe the model that produced its own payload.
  const frames = new AsyncLocalStorage<Map<string, { model: ThreatModel; diagnostics: any[] }>>();
  const withSnapshot = <T>(run: () => Promise<T>) => frames.run(new Map(), run);
  const remember = (root: string, value: { model: ThreatModel; diagnostics: any[] }) => { frames.getStore()?.set(root, value); return value; };

  /**
   * Return the parsed model, re-parsing when anything on disk has moved.
   *
   * The cache used to be keyed on `root` alone and never expired, so a session
   * that had called any tool once served that first answer for the rest of its
   * life — the agent edits a file, asks again, and is told the old thing. Only
   * five of the eighteen tools invalidated explicitly, which left the other
   * thirteen and all three resources stale.
   *
   * The fingerprint closes that without a watcher: it is directory metadata only
   * (path, size, mtime), so it costs a glob walk rather than a parse. It is also
   * the only mechanism that can catch an edit GuardLink did not make itself —
   * which is the common case, since `guardlink_annotate` hands a prompt to the
   * agent and the writes land afterwards, outside any tool call.
   */
  async function getModel(root: string): Promise<{ model: ThreatModel; diagnostics: any[] }> {
    const captured = frames.getStore()?.get(root);
    if (captured) return captured;
    // Application currency includes git refs and ledger bytes, not only file stat metadata. An
    // undecodable selection is parseProject's diagnostic to report; it is simply never cached.
    let application: unknown;
    try { application = discoverApplicationManifest(root); } catch { application = true; }
    const fingerprint = await fingerprintProject(root);
    if (!application && cachedModel && cachedRoot === root && cachedFingerprint === fingerprint) {
      return remember(root, { model: cachedModel, diagnostics: cachedDiagnostics });
    }
    const result = await parseProject({ root, project: 'unknown', application: true });
    cachedModel = result.model;
    cachedDiagnostics = result.diagnostics;
    cachedRoot = root;
    cachedFingerprint = fingerprint;
    return remember(root, result);
  }

  function invalidateCache(): void {
    frames.getStore()?.clear();
    cachedModel = null;
    cachedDiagnostics = [];
    cachedFingerprint = null;
  }

  /**
   * Which repo the resources answer for, and how confidently.
   *
   * The resources take no `root` argument and used to fall back to
   * `cachedRoot || '.'`. Two problems lived in that expression. `'.'` is the
   * *server's* cwd, which for a stdio server is wherever the client happened to
   * spawn it — an arbitrary directory, silently answered for. And once any tool
   * had run, `cachedRoot` pinned the resources to that repo with nothing in the
   * response saying so, which in a linked workspace means reading a sibling's
   * model believing it is yours.
   *
   * Behaviour is preserved — a resource read before any tool call still answers
   * for the working directory, because refusing would break the common case
   * where the server was spawned in the project root. What changes is that the
   * answer now says which root it used and whether it was established or assumed.
   */
  function resourceRoot(): { root: string; source: 'tool_call' | 'server_cwd' } {
    return cachedRoot
      ? { root: cachedRoot, source: 'tool_call' }
      : { root: process.cwd(), source: 'server_cwd' };
  }

  /** Envelope for `root`, degrading to a labelled stub if the model cannot be parsed. */
  async function envelopeFor(root: string) {
    try {
      const { model } = await getModel(root);
      return { ...buildEnvelope(root, model), ...(model.application ? { application_receipt: model.application.receipt } : {}) };
    } catch (err: any) {
      return degradedEnvelope(root, err?.message ?? 'model unavailable');
    }
  }

  return { getModel, invalidateCache, resourceRoot, envelopeFor, withSnapshot, remember };
}

type ModelCache = ReturnType<typeof createModelCache>;

// ─── Freshness envelope (GL-102) ─────────────────────────────────────

/**
 * Register a tool whose result always carries the envelope.
 *
 * Wrapping at registration rather than editing every return statement is what
 * makes "all 24 tools" true by construction instead of by inspection —
 * including the error branches inside handlers, which are the returns most
 * likely to be missed. The count is deliberately not restated per-tool below;
 * it was written as 18 and was 24 by the time anyone read it again.
 */
function registerTool(
  server: McpServer,
  cache: ModelCache,
  name: string,
  annotations: ToolAnnotations & { title: string; readOnlyHint: boolean; destructiveHint: boolean },
  description: string,
  schema: z.ZodRawShape,
  handler: (args: any) => Promise<{ content: TextBlock[]; isError?: boolean }>,
): void {
  server.tool(name, description, schema, annotations, ((args: any) => cache.withSnapshot(async () => {
    const result = await handler(args);
    const root = typeof args?.root === 'string' && args.root ? args.root : cache.resourceRoot().root;
    if (name === 'guardlink_application_view') {
      const payload = JSON.parse(result.content[0].text);
      const envelope = payload.receipt ? { ...buildEnvelope(root, payload.model), application_receipt: payload.receipt } : degradedEnvelope(root, 'Capability probe: no application snapshot was read.');
      return { ...result, content: [...result.content, envelopeBlock(envelope)] };
    }
    return { ...result, content: [...result.content, envelopeBlock(await cache.envelopeFor(root))] };
  })) as any);
}

/** Register a resource whose read always carries the envelope and names its root. */
function registerResource(
  server: McpServer,
  cache: ModelCache,
  name: string,
  uri: string,
  metadata: { description: string },
  handler: (root: string) => Promise<{ contents: any[] }>,
): void {
  server.resource(name, uri, metadata, (() => cache.withSnapshot(async () => {
    const { root, source } = cache.resourceRoot();
    const result = await handler(root);
    const envelope = { ...(await cache.envelopeFor(root)), root_source: source };
    return {
      contents: [
        ...result.contents,
        {
          uri: 'guardlink://freshness',
          mimeType: 'application/json',
          text: JSON.stringify({ guardlink: envelope }, null, 2),
        },
      ],
    };
  })) as any);
}

// ─── Server setup ────────────────────────────────────────────────────

export function createServer(): McpServer {
  // Instructions must be built before any tool is registered — the SDK stores
  // them privately at construction. See instructions.ts on how the tool names in
  // that text are kept honest.
  const cwd = process.cwd();
  const server = new McpServer(
    { name: 'guardlink', version: getPackageVersion() },
    {
      instructions: buildServerInstructions({
        mode: readConfiguredMode(cwd),
        definitionsPath: '.guardlink/definitions.*',
        securityTestsDir: readSecurityTestsDir(cwd),
      }),
    },
  );

  const cache = createModelCache();
  const { getModel, invalidateCache } = cache;

  // ── Tool: guardlink_parse ──
  /**
   * @agents #mcp-agent to guardlink_parse on #parser -- "Parses the project under the client-supplied root and returns the whole model"
   */
  registerTool(
    server, cache,
    'guardlink_parse',
    { title: 'Parse threat model', readOnlyHint: true, destructiveHint: false },
    'Parse GuardLink annotations and return the threat model as JSON, with the agent_config block and the reach rows generated from the repository\'s coding-agent configuration (origin "agent-config"). Omits unannotated_files by default — on a large repo that list is ~90% of the payload and carries no threat-model information; use guardlink_unannotated, which exists for exactly that data, or set include_unannotated. Prefer guardlink_context for a single file and guardlink_lookup for a specific question; this is the expensive call for when you genuinely need the whole model.',
    {
      root: z.string().describe('Project root directory').default('.'),
      compact: z.boolean().describe('Return the compact serialization: stats, assets, ALL unmitigated exposures, threat severity index, flows, boundaries and data classifications, with descriptions capped. Omits resolved mitigations, working controls, comments and validations.').default(false),
      include_unannotated: z.boolean().describe('Include the unannotated_files list. Off by default; guardlink_unannotated is the dedicated tool for it.').default(false),
    },
    async ({ root, compact, include_unannotated }) => {
      invalidateCache();
      const { model: parsed, diagnostics } = await getModel(root);
      // The derived reach_analysis block (SPEC §5.5), as `guardlink parse` writes it.
      const model = { ...withReachAnalysis(parsed), config: { security_tests_dir: readSecurityTestsDir(root) } };

      // A workspace manifest that could not be read fails the call, as it fails `guardlink parse`; the model read without it follows.
      const manifestErrors = diagnostics.filter(d => d.level === 'error' && d.code === 'workspace-config-invalid')
        .map(d => ({ file: d.file, line: d.line, message: d.message }));
      const incomplete = (!!model.application && model.application.receipt.completeness !== 'complete') || manifestErrors.length > 0;
      const applicationStatus = {
        ...(model.application && model.application.receipt.completeness !== 'complete' ? { application_status: 'Application incomplete; available member content follows with its partial receipt.' } : {}),
        ...(manifestErrors.length ? { workspace_errors: manifestErrors } : {}),
      };
      if (compact) {
        return { ...(incomplete ? { isError: true } : {}), content: [{ type: 'text', text: JSON.stringify({ ...JSON.parse(serializeModelCompact(model)), ...applicationStatus, config: model.config }) }] };
      }

      // The one non-additive change in this epic: the default payload drops a
      // key. Measured on specter-v1, unannotated_files alone was 646,200 B —
      // 90.1% of the dump — a flat path list with nothing about the threat
      // model in it. Model content does not scale with repo size; the file
      // inventory does.
      if (include_unannotated) {
        return { ...(incomplete ? { isError: true } : {}), content: [{ type: 'text', text: JSON.stringify({ ...model, ...applicationStatus }, null, 2) }] };
      }
      const { unannotated_files, annotation_scope, ...rest } = model;
      // Say the key was dropped. Absent-because-omitted and absent-because-empty
      // are different facts, and a consumer that cannot tell them apart will
      // read a large repo as fully annotated. `annotation_scope` is the same
      // kind of inventory — the scanned files left out of annotation work — and
      // goes with it.
      const payload = {
        ...rest,
        ...applicationStatus,
        unannotated_files_omitted: {
          count: unannotated_files.length,
          reason: 'Omitted by default — call guardlink_unannotated, or pass include_unannotated: true.',
        },
        ...(annotation_scope ? {
          annotation_scope_omitted: {
            count: annotation_scope.excluded.length,
            reason: 'Omitted with unannotated_files — guardlink_unannotated with format: "json" lists each excluded file and why.',
          },
        } : {}),
      };
      return { ...(incomplete ? { isError: true } : {}), content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }] };
    },
  );

  // ── Tool: guardlink_status ──
  /**
   * @agents #mcp-agent to guardlink_status on #parser -- "Coverage counts and the unmitigated list for the client-supplied root"
   */
  registerTool(
    server, cache,
    'guardlink_status',
    { title: 'Show model status', readOnlyHint: true, destructiveHint: false },
    'Return coverage statistics: asset/threat/control counts, unmitigated exposures, @confirmed count, coverage percentage',
    { root: z.string().describe('Project root directory').default('.') },
    async ({ root }) => {
      const { model } = await getModel(root);

      const unmitigated = findUnmitigatedExposures(model);

      const uniqueFeatures = new Set((model.features || []).map(f => f.feature));

      const status = {
        assets: model.assets.length,
        threats: model.threats.length,
        controls: model.controls.length,
        mitigations: model.mitigations.length,
        exposures: model.exposures.length,
        confirmed: (model.confirmed || []).length,
        verified: (model.verified || []).length,
        acceptances: model.acceptances.length,
        /** Which register that count came from. Always the annotations in this repo. */
        acceptance_register: ACCEPTANCE_REGISTER_ID,
        actors: (model.actors || []).length,
        entitlements: (model.entitlements || []).length,
        entitlements_inert: (model.entitlements || []).filter(e => e.inert).length,
        flows: model.flows.length,
        boundaries: model.boundaries.length,
        features: [...uniqueFeatures].sort(),
        unmitigated: unmitigated.map(e => ({
          asset: e.asset,
          threat: e.threat,
          severity: e.severity,
          file: e.location.file,
          line: e.location.line,
        })),
        coverage: model.application ? { ...model.coverage, coverage_percent: model.application.coverage.overallPercent, known: model.application.coverage.known } : model.coverage,
        ...(model.application ? { application_receipt: model.application.receipt } : {}),
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(status, null, 2) }],
      };
    },
  );

  // ── Tool: guardlink_validate ──
  /**
   * @agents #mcp-agent to guardlink_validate on #parser -- "Diagnostics for the client-supplied root"
   * @effects execute on #codegraph -- "With code_graph: true, loadWorklist spawns the installed graph binary through runChild (argv, no shell)"
   * @audit #codegraph -- "No confirmation step: the agent's own code_graph argument decides whether the graph binary runs"
   */
  registerTool(
    server, cache,
    'guardlink_validate',
    { title: 'Validate annotations', readOnlyHint: true, destructiveHint: false },
    'Check annotations for syntax errors, duplicate IDs, and dangling references. Returns structured error list. With code_graph: true, also checks each declared @boundary against an optional code graph — a boundary whose description says its inner side needs a login (or an admin check) while a route there is classified public (boundary-access-contradicted) or could not be classified (boundary-access-unknown), a route handler reaching a sink with no boundary to the outside (boundary-missing), a boundary no flow crosses and no entry point reaches (boundary-unused). It also measures the declared @agents/@reaches/@effects/@gates against the call graph: an effect the annotations call gated while the graph finds a route to it through no gate (gate-not-on-route), a declared mutating effect no agent reach leads to (effect-unreached-by-agent), a tool registration no @agents covers (agent-tool-undeclared). Those are warnings about claims to verify, never findings; boundary_checks says whether the graph was usable, and reach_checks (present only when the graph answered the reach query) says what it measured.',
    {
      root: z.string().describe('Project root directory').default('.'),
      workspace: z.boolean().default(false).describe('Require all linked sibling checkouts and check their references'),
      code_graph: z.boolean().default(false).describe('Also check declared boundaries against a code graph, when one is installed and built for this repository'),
    },
    async ({ root, code_graph, workspace }) => {
      invalidateCache();
      const { model, diagnostics } = workspace
        ? cache.remember(root, await parseProject({ root, requireSiblings: true }))
        : await getModel(root);

      // Compute dangling refs using shared validation
      const danglingDiags = findDanglingRefs(model);
      // A directed @boundary whose outer or inner side names nothing is an error.
      const boundarySideDiags = findUnresolvedBoundarySides(model);
      // Entitlement checks: undeclared actor is an error, an uncited (inert)
      // entitlement is a warning — it parses but can never demote a finding.
      const actorDiags = findUndeclaredActors(model);
      // One actor under both @agents and @reaches is an error.
      const agentReachDiags = findAgentReachConflicts(model);
      // @ticket: an impossible due date is an error, a ticket on a pair nothing exposes a warning.
      const ticketDiags = findTicketDiagnostics(model);
      const inertDiags = findInertEntitlements(model);
      const impreciseDiags = findImpreciseEntitlements(model);
      // A same-site @mitigates whose own text says it is partial: a warning, coverage unchanged.
      const partialDiags = findPartialMitigations(model);
      // §3.6: an @entitles no human accepted. Only checked where the project has
      // a proposal ledger, so it never fires on a repo not using the flow.
      const provenanceDiags = await checkEntitlementProvenance(root, model);
      // Only when asked: without code_graph the answer is exactly what it was.
      let boundaryChecks: { code_graph: string; warnings: { file: string; line: number; code?: string; message: string }[] } | undefined;
      let boundaryDiags: typeof diagnostics = [];
      let reachChecks: { code_graph: string; warnings: { file: string; line: number; code?: string; message: string }[] } | undefined;
      let reachDiags: typeof diagnostics = [];
      if (code_graph) {
        const worklist = await loadWorklist(resolve(root), model);
        boundaryDiags = checkBoundaries(model, worklist);
        boundaryChecks = {
          code_graph: boundaryCheckSummaryLine(worklist, boundaryDiags),
          warnings: boundaryDiags.map(d => ({ file: d.file, line: d.line, code: d.code, message: d.message })),
        };
        // The declared agent reach against the same graph. Reported only when the graph answered,
        // so a run without one returns exactly what it returned before.
        const reachCheck = await loadReachCheck(resolve(root));
        reachDiags = checkReach(reachCheck);
        const reachLine = reachCheckSummaryLine(reachCheck, reachDiags);
        if (reachLine) {
          reachChecks = {
            code_graph: reachLine,
            warnings: reachDiags.map(d => ({ file: d.file, line: d.line, code: d.code, message: d.message })),
          };
        }
      }
      // Agent configuration (SPEC §5.6): hidden Unicode, block stamps, unreadable files, hand-written coding-agent reach.
      const agentConfigDiags = findAgentConfigDiagnostics(model);
      const allDiags = [...diagnostics, ...danglingDiags, ...boundarySideDiags, ...actorDiags, ...agentReachDiags, ...ticketDiags, ...inertDiags, ...impreciseDiags, ...partialDiags, ...provenanceDiags, ...boundaryDiags, ...reachDiags, ...agentConfigDiags, ...findPrePrDrift(root)];

      const errors = allDiags.filter(d => d.level === 'error');
      const warnings = allDiags.filter(d => d.level === 'warning');

      const result = {
        valid: errors.length === 0,
        errors: errors.map(d => ({ file: d.file, line: d.line, message: d.message })),
        warnings: warnings.map(d => ({ file: d.file, line: d.line, message: d.message })),
        summary: `${errors.length} error(s), ${warnings.length} warning(s)`,
        ...(boundaryChecks ? { boundary_checks: boundaryChecks } : {}),
        ...(reachChecks ? { reach_checks: reachChecks } : {}),
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  // ── Tool: guardlink_suggest ──
  /**
   * @agents #mcp-agent to guardlink_suggest on #suggest -- "Reads a client-named file, or client-supplied diff text, and returns suggested annotations"
   */
  registerTool(
    server, cache,
    'guardlink_suggest',
    { title: 'Suggest annotations', readOnlyHint: true, destructiveHint: false },
    'Given a file path or code diff, suggest appropriate GuardLink annotations based on code patterns, imports, and function signatures',
    {
      root: z.string().describe('Project root directory').default('.'),
      file: z.string().describe('File path relative to root to analyze').optional(),
      diff: z.string().describe('Git diff text to analyze for new code needing annotations').optional(),
    },
    async ({ root, file, diff }) => {
      const { model } = await getModel(root);
      const suggestions = await suggestAnnotations({ root, model, file, diff });
      return {
        content: [{ type: 'text', text: JSON.stringify(suggestions, null, 2) }],
      };
    },
  );

  // ── Tool: guardlink_worklist ──
  /**
   * @agents #mcp-agent to guardlink_worklist on #codegraph -- "Ranked entry points from the installed code graph"
   * @effects execute on #codegraph -- "loadWorklist spawns the graph binary through runChild (argv, no shell) with the project root as one argument"
   * @audit #codegraph -- "No confirmation step before the graph binary runs; every call spawns it when one is installed"
   */
  registerTool(
    server, cache,
    'guardlink_worklist',
    { title: 'List annotation work', readOnlyHint: true, destructiveHint: false },
    'Which code to annotate first, ranked from the code itself. Needs an optional code graph (codegraph-mcp or bravos installed, and this repository indexed); nothing is installed or built for you. Returns every entry point the graph ranked — each route handler with its METHOD path, file:line and graph address, the sink classes it reaches through the call graph (data_layer, exec, template, network, filesystem, crypto_secrets) with an example sink, whether the threat model already covers it (none / file / handler), and — when the graph classifies route access — each route access level (public / authenticated / elevated / unknown, with basis and the guard it rests on) — handlers not yet annotated first, heaviest reach first. Access is carried only when code_graph.auth_verdict is classified; otherwise access_withheld_reason says why, and an unknown level is unknown, never public. READ code_graph.status FIRST: anything but available means there is no worklist, and note says why. withheld_reason means the graph judged its own call resolution too thin to rank, so the list is empty ON PURPOSE — never read that as a small attack surface. Pass a handler address to guardlink_reach before writing its @exposes or @flows.',
    {
      root: z.string().describe('Project root directory').default('.'),
      file: z.string().optional().describe('Keep only handlers whose file path contains this text'),
      limit: z.number().int().min(1).max(1000).default(25).describe('Entries to return (default 25); totals are counted before it'),
    },
    async ({ root, file, limit }) => {
      const absRoot = resolve(root);
      let model: ThreatModel | null = null;
      try { model = (await getModel(root)).model; } catch { /* no model — every handler reads as unannotated */ }
      const w = await loadWorklist(absRoot, model);
      // Agent tools no @agents covers, from the same graph; absent unless it answered the reach query.
      const reachCheck = w.status === 'available' ? await loadReachCheck(absRoot) : null;
      const matching = file ? w.entries.filter(e => e.file.includes(file)) : w.entries;
      const result = {
        code_graph: {
          status: w.status, via: w.via, note: w.note, verdict: w.verdict,
          withheld_reason: w.withheld_reason, message: w.message, entry_rule: w.entry_rule,
          currency_caveat: w.currency_caveat,
          auth_verdict: w.auth_verdict, access_withheld_reason: w.access_withheld_reason, resolver_density: w.resolver_density,
        },
        total: w.entries.length,
        matching: matching.length,
        entries: matching.slice(0, limit),
        routes_unbound: w.routes_unbound,
        unbound_examples: w.unbound_examples,
        routes_dynamic: w.routes_dynamic,
        coverage_note: w.status === 'available'
          ? 'Only entry points in frameworks the graph recognises are ranked; one it does not recognise (a CLI command, a message consumer, another framework) is absent, not safe.'
          : '',
        ...(reachCheck && reachCheck.status === 'available' ? {
          undeclared_agent_tools: {
            note: 'Tool registrations the graph finds that no @agents or @reaches covers, with the sink classes each handler reaches. A place to look, not a finding; effect_hints are candidates for a person, never declarations.',
            tools: reachCheck.undeclared,
          },
        } : {}),
      };
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    },
  );

  // ── Tool: guardlink_reach ──
  /**
   * @agents #mcp-agent to guardlink_reach on #codegraph -- "What one client-named function reaches, from the installed code graph"
   * @effects execute on #codegraph -- "reachFor spawns the graph binary through runChild (argv, no shell); the client's symbol is one argv element"
   * @audit #codegraph -- "No confirmation step before the graph binary runs; every call spawns it when one is installed"
   */
  registerTool(
    server, cache,
    'guardlink_reach',
    { title: 'Inspect symbol reach', readOnlyHint: true, destructiveHint: false },
    'Before writing an @exposes or @flows for a function: what it reaches and what reaches it, from an optional code graph (see guardlink_worklist). Returns the sink classes the function transitively reaches through the call graph, each with its shallowest depth, an example sink call and the path to it, plus liveness — live_via_route (a route handler reaches it; the entries carry the METHOD path), live_via_entry (only main does), not_reached, or unknown. READ unknown AS UNKNOWN, never as dead, and not_reached as "no RECOGNISED entry point", not as unreachable. sinks_withheld_reason means the graph judged its call resolution too thin: no sinks are listed on purpose. A name matching several functions is refused with candidates — re-ask with one.',
    {
      root: z.string().describe('Project root directory').default('.'),
      symbol: z.string().min(1).max(1000).describe('The function, addressed exactly: a graph address from guardlink_worklist (`api/users.py::delete_user`), a qualified name, or a bare name'),
    },
    async ({ root, symbol }) => {
      const r = await reachFor(resolve(root), symbol);
      return { content: [{ type: 'text', text: JSON.stringify(r, null, 2) }] };
    },
  );

  // ── Tool: guardlink_lookup ──
  /**
   * @agents #mcp-agent to guardlink_lookup on #mcp -- "Answers one supported query form against the parsed model"
   */
  registerTool(
    server, cache,
    'guardlink_lookup',
    { title: 'Look up security facts', readOnlyHint: true, destructiveHint: false },
    'Query the threat model graph. Reaches every relation type the model carries: assets, threats, controls, mitigations, exposures, confirmed, verified (@verified, a refuted test written back beside its claim), acceptances, transfers, flows, boundaries, validations, audits, ownership, data classification, assumptions, actors, entitlements, reaches (@agents/@reaches), effects, gates, tickets, shields, features, comments and cross-repo refs. Examples: "threats for #auth", "owner of #api", "handles pii", "assumptions for #api", "flows into Scanner", "unmitigated", "actors", "entitlements for #ns-admin", "unentitled reaches", "effects for #db", "agent config". The model also carries reach generated from the repository\'s coding-agent configuration (origin "agent-config", with the file and line that grants it): "agent config" lists what each coding agent may do and who approved it, "unentitled coding-agent reach" what nobody has, "what can claude-code run without asking" one agent\'s unprompted capabilities and automatic commands. A query that is not one of the supported forms returns no_match listing them — it is never answered by guesswork.',
    {
      root: z.string().describe('Project root directory').default('.'),
      query: z.string().describe('A supported query form: "unmitigated", "confirmed", "verified", "features", "asset <id>", "threat <id>", "control <id>", "threats for <asset>", "controls for <asset>", "exposures for <asset>", "mitigations for <asset>", "flows into <asset>", "flows from <asset>", "boundary for <asset>", "owner of <asset>", "handles <pii|phi|financial|secrets|internal|public>", "handles for <asset>", "assumptions for <asset>", "audits [for <asset>]", "validations for <asset-or-control>", "acceptances [for <asset>]", "transfers [for <threat-or-asset>]", "actors", "entitlements [for <actor>]", "reaches [for <actor>]", "agents [for <actor>]", "unentitled reaches [for <actor>]", "agent config", "unentitled coding-agent reach [for <actor>]", "what can <agent> run without asking", "effects [for <asset>]", "gates [for <asset>]", "tickets [for <threat|asset|ref|assignee>]", "ungated effects [for <asset>]", "comments [for <file-or-asset>]", "shields [for <file-or-asset>]", or a bare identifier. TWO DIFFERENT REF QUERIES, do not confuse them: "cwe:CWE-89" / "CWE-89" / "owasp:A03" asks about external identifiers declared on threats — the scanner bridge, and returns external_id.declared so you can tell \'never heard of this weakness\' from \'declared, nothing exposed\'; "cross-repo refs" asks about sibling-repo tags from workspace.yaml and is unrelated. Every entitlements row carries inert: an uncited claim is carried and visible but cannot demote a finding (actor-entitlement design §3.4). "unentitled reaches" is can minus may: each @agents/@reaches capability no cited @entitles for the same actor and capability (and the same asset, when the reach names one) covers, with near_misses saying why an entitlement that almost matched does not count. "ungated effects" is every write, delete, execute, spend or notify @effects no @gates covers, with gate_near_misses saying why a gate on the same asset does not count. @comment and @shield record no asset, so scoping them by an asset joins by co-location (same file) and the result says so. Free-form questions are not parsed.'),
    },
    async ({ root, query }) => {
      const { model } = await getModel(root);
      const result = lookup(model, query);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  // ── Tool: guardlink_context ──
  /**
   * @agents #mcp-agent to guardlink_context on #mcp -- "Annotations and neighbourhood for one file inside root; a path outside root is refused"
   */
  registerTool(
    server, cache,
    'guardlink_context',
    { title: 'Read file security context', readOnlyHint: true, destructiveHint: false },
    'Everything GuardLink knows about one file: the annotations declared there, the assets they name with each asset\'s depth-1 neighbourhood, open exposures and @confirmed findings, controls the file upholds, and its @assumes/@handles/@owns. Call this when you open or are about to edit a file. Accepts the source path or, in external mode, the .gal path that annotates it. An empty result is explicit about WHY: `scanned_without_annotations` means parsed with no annotations recorded, not a security conclusion, `not_scanned` means the parser never read it, `not_found` means nothing is there — do not read them as the same answer. Reports origin_file for annotations that already exist, not a destination for a new one. In external mode a new sidecar goes at `.guardlink/annotations/<source path>.gal` — the source path mirrored, with .gal appended.',
    {
      root: z.string().describe('Project root directory').default('.'),
      file: z.string().describe('File to describe. Absolute, relative or ./-prefixed; resolved against root. In external mode the .gal path resolves to the source file it annotates.'),
      line: z.number().describe('Optional line number. Narrows to the enclosing symbol where the annotation recorded one (@source symbol:). Reports symbol_scope.applied = "unavailable" when no annotation for the file records a symbol, rather than silently returning the whole file.').optional(),
    },
    async ({ root, file, line }) => {
      const { model } = await getModel(root);
      const rel = normalizeContextPath(root, file);

      if (rel === null) {
        return {
          content: [{ type: 'text', text: JSON.stringify({
            file, status: 'outside_root',
            hint: 'That path resolves outside the project root. Paths are interpreted relative to root; nothing outside it is read.',
          }, null, 2) }],
        };
      }

      const { existsSync } = await import('node:fs');
      const { resolve } = await import('node:path');
      const context = fileContext(model, { file: rel, exists: existsSync(resolve(root, rel)), line });

      return { content: [{ type: 'text', text: JSON.stringify(context, null, 2) }] };
    },
  );

  // ── Tool: guardlink_graph ──
  /**
   * @agents #mcp-agent to guardlink_graph on #mcp -- "Subgraph or path over the parsed model"
   */
  registerTool(
    server, cache,
    'guardlink_graph',
    { title: 'Explore threat graph', readOnlyHint: true, destructiveHint: false },
    'Blast radius: the neighbourhood around an asset, or the path between two. Traversal walks the ASSET plane only — @flows (directed), @boundary (undirected, crossable either way) and @transfers (directed). It does NOT hop through shared threats: #path-traversal alone is declared on 10 assets here, so crossing threats would make depth 2 reach most of the graph and depth would stop meaning anything. Threats and controls are still returned for every asset in the neighbourhood, they just are not transited through. Returns a filtered ThreatModel, so the result is a model like any other — minus unannotated_files, which is a whole-repo file inventory rather than subgraph data and is omitted here for the same reason guardlink_parse omits it; guardlink_unannotated owns that list. Use format: "mermaid" for a diagram, or path_to for a route between two assets.',
    {
      root: z.string().describe('Project root directory').default('.'),
      from: z.string().describe('Asset to start from. Resolved exactly as "asset X" is — same tiers, same ambiguity reporting. Later hops match canonical identity only, never fuzzily.'),
      path_to: z.string().describe('If set, return the shortest path from `from` to this asset instead of a neighbourhood. Directed edges are followed forwards; boundaries either way. An unresolvable endpoint and a genuinely disconnected pair are reported differently.').optional(),
      depth: z.number().describe('Hops from `from`. 0 is the asset alone, 1 matches what "asset X" reports. Clamped to 10. Check `traversal.completeness` on the result: "complete" means there is nothing more to find at any depth, "depth_limited" means raising this would return more (and `frontier_unexplored` names what is immediately beyond), "truncated" means the depth-10 ceiling cut it short and the result is INCOMPLETE.').default(2),
      direction: z.enum(['in', 'out', 'both']).describe('Which way directed edges are followed. Boundaries are undirected and are crossed in every direction regardless.').default('both'),
      kinds: z.array(z.string()).describe('Relation arrays to keep in the returned model. Filters the OUTPUT, not the traversal — excluding "flows" still walks flows, it just omits them from the result. Assets, threats and controls are always kept as the node vocabulary.').optional(),
      format: z.enum(['json', 'mermaid']).describe('json returns the filtered ThreatModel plus traversal detail; mermaid renders it with the same generator the dashboard uses.').default('json'),
      detail: z.enum(['summary', 'full']).describe('How much per-node detail to return. summary (default) drops `description` prose and compacts `location` to an `at: "file:line"` string — measured at roughly 40% of the payload, and the graph is the same graph either way: identical nodes, identical edges. full returns the complete records and is the only mode whose `model` is a valid ThreatModel.').default('summary'),
      feature: z.string().describe('Restrict to one feature before traversing.').optional(),
      file: z.string().describe('Restrict to annotations declared in one file before traversing.').optional(),
    },
    async ({ root, from, path_to, depth, direction, kinds, format, detail, feature, file }) => {
      const { model } = await getModel(root);

      if (path_to) {
        const path = findPath(model, from, path_to);
        return { content: [{ type: 'text', text: JSON.stringify(path, null, 2) }] };
      }

      const options = { from, depth, direction, kinds, feature, file };
      const traversal = traverseGraph(model, options);
      const sub = selectSubgraph(model, options);

      if (format === 'mermaid') {
        // showAll: the caller already scoped this graph. generateThreatGraph
        // otherwise drops everything below high severity once a model names more
        // than 12 distinct threats, which on a deliberately narrowed subgraph
        // would silently remove data that was explicitly asked for.
        return {
          content: [{ type: 'text', text: generateThreatGraph(sub, { showAll: true }) }],
        };
      }

      // detail is applied AFTER selection, so it cannot change which nodes or
      // edges came back — only how much is said about each.
      const payload = detail === 'full'
        ? { traversal, model: sub }
        : summariseGraphPayload({ traversal, model: sub });

      // D34. Both detail modes, because the leak was in the model the two share.
      return {
        content: [{ type: 'text', text: JSON.stringify(
          withoutFileInventory(payload, model.unannotated_files.length), null, 2) }],
      };
    },
  );

  // ── Tool: guardlink_annotate_apply ──
  /**
   * @agents #mcp-agent to guardlink_annotate_apply on #mcp -- "Writes a validated @source block into the annotation sidecar for a file"
   * @effects write on #mcp -- "applyAnnotations appends to .guardlink/annotations/<file>.gal unless dry_run; a line that does not parse, an undeclared reference, @accepts and @entitles are refused before anything is written"
   * @audit #mcp -- "No confirmation step: the write lands on the agent's call. The refusals are validation of the lines, not a human decision"
   */
  registerTool(
    server, cache,
    'guardlink_annotate_apply',
    { title: 'Apply annotations', readOnlyHint: false, destructiveHint: true },
    'Write a validated @source block into the annotation sidecar for a file. Unlike guardlink_annotate — which returns a prompt for you to act on — this writes the annotations itself, into .guardlink/annotations/, never into source. Use only for external projects; inline projects must edit source comments directly, and mixed placement needs resolution first. Rejected with the reason, before anything touches disk: a line the parser cannot read, a #reference that is not declared in .guardlink/definitions.*, a source file that does not exist, and @accepts or @entitles, which are human governance decisions — for an entitlement use guardlink_entitlement_propose, which files it for human acceptance instead of writing it. Idempotent: re-applying the same block is a no-op, not a duplicate. Definitions come first — if you need a new asset, threat or control, declare it before you reference it, or pass allow_undeclared_refs to write ahead of the definition and get a warning instead.',
    {
      root: z.string().describe('Project root directory').default('.'),
      file: z.string().describe('Source file the annotations describe. Must exist — the sidecar is named after it, and one for a missing file puts annotations into the model that describe nothing. The sidecar path is derived from it; you do not choose where it is written.'),
      line: z.number().describe('Line in that file the block anchors to'),
      symbol: z.string().describe('Enclosing symbol name. Strongly recommended — it is what lets guardlink_reanchor detect drift after a refactor.').optional(),
      annotations: z.array(z.string()).describe('Raw GAL lines with no comment prefix, e.g. [\'@exposes #api to #sqli [critical] -- "concatenated"\']. Do NOT include @source; the header is generated.'),
      dry_run: z.boolean().describe('Validate and return the diff without writing').default(false),
      allow_undeclared_refs: z.boolean().describe('Write even though a #reference is not declared yet, returning it in warnings. For a deliberate forward reference when the definition is coming; the default rejects, because an undeclared reference is usually a typo.').default(false),
    },
    async ({ root, file, line, symbol, annotations, dry_run, allow_undeclared_refs }) => {
      // D39: the write path holds no model, and the caller does. Pass the ids
      // rather than re-parsing the project inside an interactive write.
      const { model } = await getModel(root);
      const declaredIds = new Set<string>();
      for (const a of model.assets) if (a.id) declaredIds.add(a.id);
      for (const t of model.threats) if (t.id) declaredIds.add(t.id);
      for (const c of model.controls) if (c.id) declaredIds.add(c.id);
      for (const b of model.boundaries) if (b.id) declaredIds.add(b.id);

      const result = applyAnnotations({
        root, file, line, symbol, annotations, dryRun: dry_run,
        declaredIds, allowUndeclaredRefs: allow_undeclared_refs,
      });
      // Any tool that writes must invalidate — the D11/D5 lesson.
      if (result.status === 'written' && !dry_run) invalidateCache();
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    },
  );

  // ── Tool: guardlink_reanchor ──
  /**
   * @agents #mcp-agent to guardlink_reanchor on #mcp -- "Finds drifted @source anchors, and with apply: true moves them"
   * @effects write on #mcp -- "With apply: true, applyReanchor rewrites @source lines in annotation sidecars"
   * @audit #mcp -- "No confirmation step on this route: apply: true is the agent's own argument, so the confirmation applyReanchor expects of its caller is the agent's"
   */
  registerTool(
    server, cache,
    'guardlink_reanchor',
    { title: 'Repair annotation anchors', readOnlyHint: false, destructiveHint: true },
    'Find @source blocks whose recorded file:line no longer holds the symbol they name — the drift external annotations accumulate after a refactor. Reports and proposes; it does not rewrite anything unless you pass apply: true, and it never invents an anchor for a symbol that has disappeared.',
    {
      root: z.string().describe('Project root directory').default('.'),
      apply: z.boolean().describe('Rewrite @source lines to the proposed positions. Only blocks whose symbol was found elsewhere are moved; a vanished symbol is always left for a human.').default(false),
    },
    async ({ root, apply }) => {
      const { model } = await getModel(root);
      const drifts = findAnchorDrift(root, model);

      if (!apply) {
        return { content: [{ type: 'text', text: JSON.stringify({
          drifted: drifts.length,
          anchored_blocks_checked: model.exposures.filter(e => e.location.parent_symbol).length,
          drifts,
          ...(drifts.length > 0 ? { next: 'Review these, then call again with apply: true to move the ones marked "moved".' } : {}),
        }, null, 2) }] };
      }

      const { updated, skipped } = applyReanchor(root, drifts);
      if (updated.length > 0) invalidateCache();
      return { content: [{ type: 'text', text: JSON.stringify({
        updated, skipped,
        note: skipped.length > 0
          ? 'Skipped blocks need a human: their symbol was renamed or removed, so there is no correct line to move them to.'
          : undefined,
      }, null, 2) }] };
    },
  );

  // ── Tool: guardlink_threat_report ──
  /**
   * @agents #mcp-agent to guardlink_threat_report on #llm-client -- "Runs an AI threat report only with server opt-in and provider credentials, otherwise returns the prompt"
   * @effects spend on #llm-client -- "With GUARDLINK_MCP_ALLOW_MODEL_API=1 and a provider key set, generateThreatReport calls the provider API through chatCompletion, billed to that key; provider and model are client arguments"
   * @effects write on #llm-client -- "generateThreatReport saves the report under .guardlink/threat-reports/"
   * @gates #llm-client by #local-dev for guardlink_threat_report -- "The server operator must set GUARDLINK_MCP_ALLOW_MODEL_API=1 before provider configuration reads credentials or generation sends the threat model"
   * @audit #llm-client -- "Opt-in authorizes provider use across calls; no per-call confirmation or budget"
   */
  registerTool(
    server, cache,
    'guardlink_threat_report',
    { title: 'Generate AI threat report', readOnlyHint: false, destructiveHint: true },
    'Generate an AI threat report using a security framework (STRIDE, DREAD, PASTA, attacker, rapid, general). Only with GUARDLINK_MCP_ALLOW_MODEL_API=1 in the MCP server environment and a provider key, sends the threat model to the model provider using inherited credentials (may incur charges) and saves the result. Otherwise, returns the framework prompt and serialized threat model for the calling agent to analyze directly — write the result as markdown to .guardlink/threat-reports/.',
    {
      root: z.string().describe('Project root directory').default('.'),
      framework: z.enum(['stride', 'dread', 'pasta', 'attacker', 'rapid', 'general']).describe('Analysis framework').default('general'),
      provider: z.string().describe('LLM provider: anthropic, openai, google, openrouter, deepseek (auto-detected from env)').optional(),
      model: z.string().describe('Model name override').optional(),
      custom_prompt: z.string().describe('Custom analysis prompt to replace the framework header').optional(),
      web_search: z.boolean().describe('Enable web search grounding for real-time vulnerability intelligence (OpenAI)').optional(),
      thinking: z.boolean().describe('Enable extended thinking / reasoning mode (Anthropic, DeepSeek)').optional(),
    },
    async ({ root, framework, provider, model: modelName, custom_prompt, web_search, thinking }) => {
      const { model: threatModel } = await getModel(root);
      if (threatModel.annotations_parsed === 0) {
        return {
          content: [{ type: 'text', text: JSON.stringify({
            error: 'No annotations found. Add GuardLink annotations to your code first.',
          }) }],
        };
      }

      const fw = framework as AnalysisFramework;
      // Gate before buildConfig: even credential discovery requires operator opt-in.
      const modelApiAllowed = process.env.GUARDLINK_MCP_ALLOW_MODEL_API === '1';
      const consentMessage = 'Model API access is disabled for this MCP server. Set GUARDLINK_MCP_ALLOW_MODEL_API=1 in the server environment to allow inherited provider credentials to send the threat model and prompts to a model provider, incur API charges, and save reports locally.';
      if (!modelApiAllowed && provider) {
        return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: consentMessage }) }] };
      }
      const llmConfig = modelApiAllowed ? buildConfig({ provider, model: modelName }) : null;

      // Agent mode: API disabled or no API key — return prompt + compact model
      if (!llmConfig) {
        const serialized = serializeModelCompact(threatModel);
        const systemPrompt = FRAMEWORK_PROMPTS[fw] || FRAMEWORK_PROMPTS.general;
        const userMessage = buildUserMessage(serialized, fw, custom_prompt);

        return {
          content: [{ type: 'text', text: JSON.stringify({
            mode: 'agent',
            message: (modelApiAllowed ? 'No LLM API key found. ' : consentMessage + ' ') + 'Returning the threat report prompt and threat model for you to generate directly. Write the report as markdown and save it to .guardlink/threat-reports/. Call guardlink_parse or read guardlink://model for full detail if needed.',
            framework,
            label: FRAMEWORK_LABELS[fw],
            system_prompt: systemPrompt,
            user_prompt: userMessage,
            save_to: `.guardlink/threat-reports/${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}-${framework}.md`,
          }, null, 2) }],
        };
      }

      // API mode: call LLM internally
      try {
        const result = await generateThreatReport({
          root,
          model: threatModel,
          framework: fw,
          llmConfig,
          customPrompt: custom_prompt,
          stream: false,
          webSearch: web_search,
          extendedThinking: thinking,
        });

        return {
          content: [{ type: 'text', text: JSON.stringify({
            mode: 'api',
            framework: result.framework,
            label: result.label,
            model: result.model,
            savedTo: result.savedTo,
            inputTokens: result.inputTokens,
            outputTokens: result.outputTokens,
            content: result.content,
          }, null, 2) }],
        };
      } catch (err: any) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
        };
      }
    },
  );

  // ── Tool: guardlink_annotate ──
  /**
   * @agents #mcp-agent to guardlink_annotate on #mcp -- "Builds the annotation prompt preserving project placement; refuses conflicts and writes nothing itself"
   * @flows ConfigFile -> #mcp via readConfiguredMode -- "Project annotation placement governs the calling-agent prompt"
   * @effects execute on #codegraph -- "code_graph defaults to true, so loadWorklist spawns the graph binary through runChild when one is installed"
   * @audit #codegraph -- "No confirmation step before the graph binary runs; code_graph: false is the only way to skip it"
   */
  registerTool(
    server, cache,
    'guardlink_annotate',
    { title: 'Build annotation prompt', readOnlyHint: true, destructiveHint: false },
    'Build an annotation prompt with project context, GuardLink reference docs, and GAL syntax guidelines. The calling agent should use this prompt to read source files and add security annotations directly. Returns the prompt text — preserve the project annotation mode: inline uses source comments, external uses sidecars. Writes no annotations itself.',
    {
      root: z.string().describe('Project root directory').default('.'),
      prompt: z.string().describe('Annotation instructions (e.g., "annotate auth endpoints for OWASP Top 10")'),
      mode: z.enum(['inline', 'external']).optional().describe('Placement for an unconfigured project. Otherwise preserve the configured or observed mode; conflicts are refused. With no recorded or observed placement, use the labeled external init default.'),
      playbook: z.enum(['map', 'exploitable', 'chains', 'diff', 'coverage', 'verify', 'logic']).optional().describe('The method: map (architecture first, no exposures), exploitable (default: claim only what an attacker can reach), chains (follow flows from open exposures), diff (changed files only), coverage (unannotated files), verify (re-check existing claims), logic (business invariants along user journeys). Inferred from the prompt when omitted.'),
      code_graph: z.boolean().default(true).describe('Add a ranked entry-point worklist when a code graph is installed and built for this repository (false to leave it out). Without a graph the prompt is unchanged either way.'),
    },
    async ({ root, prompt, mode, playbook, code_graph }) => {
      let model: ThreatModel | null = null;
      let parsed: ThreatModel | null = null;
      try {
        const result = await getModel(root);
        parsed = result.model;
        if (result.model.annotations_parsed > 0) {
          model = result.model;
        }
      } catch { /* no model yet — fine */ }

      const observed = parsed ? detectAnnotationMode(parsed) : null;
      const configured = readConfiguredMode(resolve(root));
      const projectMode = configured
        ?? (observed && observed.inline + observed.external > 0 ? observed.mode : null);
      if (projectMode === 'mixed' || observed?.mode === 'mixed' || (mode && projectMode && mode !== projectMode)) {
        return { isError: true, content: [{ type: 'text', text: 'Resolve annotation placement first; the requested mode conflicts with the project mode.' }] };
      }
      // Match init's documented default only when no placement is recorded or observed.
      const placement = projectMode ?? mode ?? 'external';
      const worklist: Worklist = await loadWorklist(resolve(root), parsed, { enabled: code_graph !== false });
      const reachCheck: ReachCheck | null = worklist.status === 'available' ? await loadReachCheck(resolve(root)) : null;
      const annotatePrompt = buildAnnotatePrompt(prompt, root, model, placement, playbook, worklist, reachCheck);

      return {
        content: [{ type: 'text', text: JSON.stringify({
          mode: 'agent',
          annotation_mode: placement,
          annotation_mode_source: configured ? 'config' : projectMode ? 'observed' : mode ? 'argument' : 'default',
          message: `Annotation prompt built with project context. Read the source files in the project directory, then add GuardLink annotations using ${placement === 'external' ? 'associated .gal files' : 'inline source comments'} following the guidelines in the prompt. After annotating, call guardlink_parse to verify the annotations were parsed correctly.`,
          prompt: annotatePrompt,
          code_graph: worklistSummaryLine(worklist) || 'disabled',
          guidelines: [
            placement === 'external'
              ? 'Write externalized annotations into associated .gal files using @source blocks'
              : 'Add annotations as comments directly above security-relevant code',
            placement === 'external'
              ? 'Keep definitions in .guardlink/definitions.* and use raw GAL lines without comment prefixes'
              : 'Use the project\'s comment style (// for TS/JS/Rust/Go, # for Python/Ruby/Shell)',
            'After annotating, call guardlink_parse to verify results',
          ],
        }, null, 2) }],
      };
    },
  );

  /**
   * @agents #mcp-agent to guardlink_translate on #mcp -- "Returns a template-authoring prompt; never launches an author or executes templates"
   * @effects read on #agent-launcher -- "Reads client-selected context JSON, scanner conversion source files or directories, and the installed CXG guide"
   * @effects execute on #codegraph -- "Without explicit context, optional loadWorklist and reachFor may spawn the installed graph binary"
   * @audit #codegraph -- "No confirmation step before optional graph reads; code_graph false disables them"
   * @exposes #mcp to #prompt-injection [medium] -- "guardlink_translate carries caller context, scanner conversion sources and graph context into the returned prompt"
   * @audit #mcp -- "Schema-validated context remains untrusted evidence; the returned prompt cannot constrain the calling agent"
   * @flows #mcp -> #agent-launcher via guardlink_translate -- "Filtered threat model, context pack and requested output contract"
   */
  registerTool(
    server, cache,
    'guardlink_translate',
    { title: 'Build security test prompt', readOnlyHint: true, destructiveHint: false },
    'Build a generation-only template-authoring prompt from selected threats or convert scanner templates with from and contract probe. Returns prompt, output locations and a separate execution handoff; never launches an author, writes files or executes templates. Conversion writes are requested only under .guardlink/cxg-templates/ for review. Optional context is a path to a version 1 JSON context pack, relative to root. Without it, an available code graph supplies route/reach facts; code_graph false disables those optional graph-process reads.',
    {
      root: z.string().default('.'),
      prompt: z.string().default(''),
      context: z.string().optional().describe('Context-pack JSON file path, relative to root or absolute'),
      contract: z.enum(['scanner', 'probe']).optional().describe('Output contract; defaults to pack request or scanner'),
      from: z.array(z.string()).min(1).max(256).optional().describe('Scanner files or directories, relative to root or absolute; requires contract probe'),
      out: z.string().optional(),
      threat: z.array(z.string()).optional().describe('Threat ids or threat@file:line exposure ids'),
      feature: z.string().optional().describe('Comma-separated feature scope'),
      code_graph: z.boolean().default(true),
      code_graph_timeout_ms: z.number().int().min(1).max(2147483647).optional().describe('Timeout per graph query in milliseconds; default 300000, or GUARDLINK_CODEGRAPH_TIMEOUT_MS'),
    },
    async ({ root, prompt, context, contract, from, out, threat, feature, code_graph, code_graph_timeout_ms }) => {
      if (from && contract !== 'probe') throw new Error('from requires contract probe');
      const sources = from ? loadTranslateSources(from, resolve(root)) : undefined;
      if (sources?.failures.length) throw new Error(sources.failures.map(f => `${f.source}: ${f.error}`).join('\n'));
      let { model } = await getModel(root);
      if (feature) model = filterByFeature(model, feature.split(',').map((f: string) => f.trim()));
      model = selectTranslateThreats(model, threat);
      let contextGraph: TranslateGraphStatus = { status: 'not_requested', reason: 'Explicit context pack supplied' };
      const pack = context ? loadTranslateContext(context, resolve(root))
        : await buildTranslateContext(resolve(root), model, { enabled: code_graph, timeoutMs: code_graph_timeout_ms, onStatus: status => { contextGraph = status; } });
      const output = sources?.sources.length ? translateDraftOutput(resolve(root), out) : out || '.guardlink/cxg-templates/';
      const templates = output.endsWith('/') ? output : output + '/';
      const securityTestsDir = readSecurityTestsDir(resolve(root));
      return { content: [{ type: 'text', text: JSON.stringify({ mode: 'agent',
        context_graph: contextGraph, template_dir: resolve(root, output),
        generation_only: true,
        prompt: buildTranslatePrompt(prompt, resolve(root), model, { context: pack, sources: sources?.sources, contract, out, threats: threat }),
        outputs: { templates, index: templates + 'README.md', findings: '.guardlink/pentest-findings/' },
        next_step: `Author scoped templates and their index; preserve unrelated files. Review and validate them, then execute selected tests separately with the matching engine or configured runner. Keep durable regressions and run the entire configured ${securityTestsDir}/ suite before review; report execution and gaps separately from generation.`,
      }, null, 2) }] };
    },
  );

  // ── Tool: guardlink_report ──
  /**
   * @agents #mcp-agent to guardlink_report on #report -- "Generates the markdown report and its JSON"
   * @effects write on #report -- "writeFile at resolve(root, output), plus the .json beside it; root and output are both client arguments"
   * @audit #report -- "No confirmation step: the agent chooses the output path and the write lands on its call"
   */
  registerTool(
    server, cache,
    'guardlink_report',
    { title: 'Write threat model report', readOnlyHint: false, destructiveHint: true },
    'Generate a markdown threat model report with Mermaid diagram. Also writes threat-model.json alongside. With agents: true, writes only the agent threat model (reach map, unentitled reaches, ungated mutations, OWASP LLM mapping) and no JSON.',
    {
      root: z.string().describe('Project root directory').default('.'),
      output: z.string().describe('Output filename (default: threat-model.md, or threat-model-agents.md with agents)').optional(),
      agents: z.boolean().describe('Write only the agent threat model, the same section the full report carries').default(false),
    },
    async ({ root, output: requested, agents }) => {
      const output = requested ?? (agents ? 'threat-model-agents.md' : 'threat-model.md');
      const { model } = await getModel(root);
      if (model.annotations_parsed === 0) {
        return { content: [{ type: 'text', text: JSON.stringify({ error: 'No annotations found.' }) }] };
      }
      const { writeFile, readFile } = await import('node:fs/promises');
      const { resolve } = await import('node:path');

      // Load project description from .guardlink/prompt.md if it exists
      try {
        const promptContent = await readFile(resolve(root, '.guardlink', 'prompt.md'), 'utf-8');
        if (promptContent.trim()) model.prompt = promptContent.trim();
      } catch { /* no prompt file */ }

      if (agents) {
        await writeFile(resolve(root, output), generateAgentReachReport(model) + '\n');
        return { content: [{ type: 'text', text: JSON.stringify({ report: output, annotations: model.annotations_parsed, reaches: (model.reaches || []).length }) }] };
      }
      const report = generateReport(model);
      await writeFile(resolve(root, output), report + '\n');
      const jsonFile = output.replace(/\.md$/, '.json');
      await writeFile(resolve(root, jsonFile), JSON.stringify(withReachAnalysis(model), null, 2) + '\n');
      return {
        content: [{ type: 'text', text: JSON.stringify({
          report: output,
          json: jsonFile,
          annotations: model.annotations_parsed,
          exposures: model.exposures.length,
        }) }],
      };
    },
  );

  // ── Tool: guardlink_dashboard ──
  /**
   * @agents #mcp-agent to guardlink_dashboard on #dashboard -- "Generates the HTML dashboard"
   * @effects write on #dashboard -- "writeFile at resolve(root, output); root and output are both client arguments"
   * @audit #dashboard -- "No confirmation step: the agent chooses the output path and the write lands on its call"
   */
  registerTool(
    server, cache,
    'guardlink_dashboard',
    { title: 'Write threat dashboard', readOnlyHint: false, destructiveHint: true },
    'Generate an interactive, self-contained HTML threat model dashboard: overview, the asset × threat matrix, diagrams (threat graph, data-flow ribbons, attack surface, agent reach), assets, code annotations and reports.',
    {
      root: z.string().describe('Project root directory').default('.'),
      output: z.string().describe('Output filename (default: threat-dashboard.html)').default('threat-dashboard.html'),
    },
    async ({ root, output }) => {
      const { model } = await getModel(root);
      if (model.annotations_parsed === 0) {
        return { content: [{ type: 'text', text: JSON.stringify({ error: 'No annotations found.' }) }] };
      }
      const { writeFile } = await import('node:fs/promises');
      const { resolve } = await import('node:path');
      const analyses = loadThreatReportsForDashboard(root, model);
      const html = generateDashboardHTML(model, root, analyses);
      await writeFile(resolve(root, output), html);
      // `.html` is in the parser's DEFAULT_INCLUDE, so the file just written
      // joins the scan set. It carries no annotations, but it does change
      // source_files / unannotated_files — leaving the cache in place makes
      // guardlink_unannotated disagree with a fresh CLI run for the session.
      invalidateCache();
      return {
        content: [{ type: 'text', text: JSON.stringify({
          dashboard: output,
          annotations: model.annotations_parsed,
          exposures: model.exposures.length,
        }) }],
      };
    },
  );

  // ── Tool: guardlink_sarif ──
  /**
   * @agents #mcp-agent to guardlink_sarif on #sarif -- "Exports SARIF 2.1.0"
   * @effects write on #sarif -- "writeFile at resolve(root, output); root and output are both client arguments"
   * @audit #sarif -- "No confirmation step: the agent chooses the output path and the write lands on its call"
   */
  registerTool(
    server, cache,
    'guardlink_sarif',
    { title: 'Export SARIF findings', readOnlyHint: false, destructiveHint: true },
    'Export findings as SARIF 2.1.0 for GitHub Advanced Security, VS Code, and other SARIF consumers. profile "github" (default) is the code-scanning export; "pentest" also appends covered exposures, boundary claims and the hypothesis ledger\'s state, after the github results. For everyday developer testing, use guardlink_translate or the CLI guardlink translate --stdout "<changed paths and threats>" to build a scoped cxg template-authoring prompt; review/validate templates, then run selected tests separately. The returned workflow explains repeatable standalone checks and deep verification with bravos auto.',
    {
      root: z.string().describe('Project root directory').default('.'),
      output: z.string().describe('Output filename (default: guardlink.sarif.json)').default('guardlink.sarif.json'),
      profile: z.enum(SARIF_PROFILES).describe('github (default) or pentest').default('github'),
    },
    async ({ root, output, profile }) => {
      invalidateCache();
      const { model, diagnostics } = await getModel(root);
      const { writeFile } = await import('node:fs/promises');
      const { resolve } = await import('node:path');
      // Dangling refs computed exactly as `guardlink sarif` computes them: one
      // model must give one SARIF whichever front end exported it.
      const sarif = generateSarif(model, diagnostics, findDanglingRefs(model), {
        includeDiagnostics: true,
        includeDanglingRefs: true,
        versionControl: readVersionControl(root),
        ...(profile === 'pentest' ? { profile, hypotheses: readHypotheses(root) } : {}),
      });
      await writeFile(resolve(root, output), JSON.stringify(sarif, null, 2) + '\n');
      const resultCount = sarif.runs[0]?.results?.length ?? 0;
      return {
        content: [{ type: 'text', text: JSON.stringify({
          sarif: output,
          results: resultCount,
          ...(profile === 'pentest' ? { profile, hypothesis_ledger: sarif.runs[0]?.properties.hypothesis_ledger } : {}),
        }) }],
      };
    },
  );

  // ── Tool: guardlink_diff ──
  /**
   * @agents #mcp-agent to guardlink_diff on #diff -- "Compares the current model with the model at a client-supplied git ref"
   * @effects execute on #diff -- "parseAtRef runs git at the client-supplied ref and extracts that revision into a temp directory; getRenamedFiles runs git diff -M against the same ref"
   * @audit #diff -- "No confirmation step before git runs; the ref is the agent's argument"
   */
  registerTool(
    server, cache,
    'guardlink_diff',
    { title: 'Compare threat models', readOnlyHint: true, destructiveHint: false },
    'Compare the current threat model against a git ref (commit, branch, tag). Shows added/removed/changed annotations, new unmitigated exposures.',
    {
      root: z.string().describe('Project root directory').default('.'),
      ref: z.string().describe('Git ref to compare against (e.g. HEAD~1, main, v1.0)').default('HEAD~1'),
    },
    async ({ root, ref }) => {
      try {
        const { model: current } = await getModel(root);
        const previous = await parseAtRef(root, ref, 'unknown');
        // The renames `guardlink diff` reads, so the tool and the CI gate agree about a moved file.
        const diff = diffModels(previous, current, { renames: await getRenamedFiles(root, ref) });
        return {
          content: [{ type: 'text', text: JSON.stringify(diff, null, 2) }],
        };
      } catch (err: any) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
        };
      }
    },
  );

  // ── Tool: guardlink_paths ──
  /**
   * @agents #mcp-agent to guardlink_paths on #mcp -- "Unmitigated routes through the parsed flow graph"
   */
  registerTool(
    server, cache,
    'guardlink_paths',
    { title: 'Find unmitigated paths', readOnlyHint: true, destructiveHint: false },
    'Undefended routes through the flow graph: every path from a point where data enters the system to a point where it leaves, running through a declared asset with no control on it. Derived from @flows and @mitigates with no model in the loop, so every hop cites a real annotation location. Entry and exit are structural — an endpoint present in the graph but not declared as an @asset, with no inbound flow (entry) or no outbound flow (exit). When the graph has no entry or no exit, the response carries a `note` saying no route was evaluated, and its empty findings are not a clean result. Ask this instead of tracing reachability by reading source.',
    {
      root: z.string().describe('Project root directory').default('.'),
      include_mitigated: z.boolean().describe('Include routes a control already covers').default(false),
      boundary_only: z.boolean().describe('Only routes that cross a declared @boundary').default(false),
    },
    async ({ root, include_mitigated, boundary_only }) => {
      try {
        const { model } = await getModel(root);
        const endpoints = classifyEndpoints(model);
        let findings = findUnmitigatedPaths(model, { includeMitigated: include_mitigated });
        if (boundary_only) findings = findings.filter(f => f.crossesBoundary);
        return {
          content: [{ type: 'text', text: JSON.stringify(pathsPayload(endpoints, findings), null, 2) }],
        };
      } catch (err: any) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
        };
      }
    },
  );

  // ── Tool: guardlink_threat_reports ──
  /**
   * @agents #mcp-agent to guardlink_threat_reports on #mcp -- "Lists saved threat reports under .guardlink/"
   */
  registerTool(
    server, cache,
    'guardlink_threat_reports',
    { title: 'List saved threat reports', readOnlyHint: true, destructiveHint: false },
    'List saved AI threat reports from .guardlink/threat-reports/ (and legacy .guardlink/analyses/). Returns filename, framework, timestamp, and model used.',
    {
      root: z.string().describe('Project root directory').default('.'),
    },
    async ({ root }) => {
      const reports = listThreatReports(root);
      return {
        content: [{ type: 'text', text: JSON.stringify(reports, null, 2) }],
      };
    },
  );

  // ── Tool: guardlink_sync ──
  /**
   * @agents #mcp-agent to guardlink_sync on #init -- "Rewrites the GuardLink block in the agent instruction files under root"
   * @effects write on #init -- "syncAgentFiles rewrites the stamped block in every agent instruction file that exists; text outside the markers is kept"
   * @audit #init -- "No confirmation step: the agent instruction files other agents read are rewritten on this agent's call"
   */
  registerTool(
    server, cache,
    'guardlink_sync',
    { title: 'Sync agent instructions', readOnlyHint: false, destructiveHint: true },
    'Sync all agent instruction files (CLAUDE.md, .cursorrules, etc.) with the current threat model. Injects live asset/threat/control IDs, open exposures, and data flows so every coding agent knows the current security posture. Run after adding or changing annotations.',
    {
      root: z.string().describe('Project root directory').default('.'),
    },
    async ({ root }) => {
      const { model } = await getModel(root);
      const result = syncAgentFiles({ root, model });
      const summary = [
        `Synced ${result.updated.length} agent instruction file(s): ${result.updated.join(', ')}`,
        result.skipped.length > 0 ? `Skipped: ${result.skipped.join(', ')}` : '',
        `Model: ${model.assets.length} assets, ${model.threats.length} threats, ${model.controls.length} controls, ${model.exposures.length} exposures`,
      ].filter(Boolean).join('\n');
      return {
        content: [{ type: 'text', text: summary }],
      };
    },
  );

  // ── Tool: guardlink_clear ──
  /**
   * @agents #mcp-agent to guardlink_clear on #parser -- "Removes GuardLink annotations from source files"
   * @effects delete on #parser -- "With dry_run: false, clearAnnotations strips annotation lines from every scanned source file, and from definitions with include_definitions"
   * @audit #parser -- "No gate: dry_run defaults to true and the description asks the agent to get the user's confirmation, but the handler checks none, so dry_run: false from the agent is the whole of it"
   * @comment -- "A request written in a tool description is not a confirmation step, so no @gates is claimed here. The y/N prompt in guardlink clear guards the CLI route only; this handler never reaches it"
   */
  registerTool(
    server, cache,
    'guardlink_clear',
    { title: 'Clear annotations', readOnlyHint: false, destructiveHint: true },
    'Remove all GuardLink annotations from source files. Use --dry-run to preview without modifying files. WARNING: destructive operation — requires explicit user confirmation before calling without dry-run.',
    {
      root: z.string().describe('Project root directory').default('.'),
      dry_run: z.boolean().describe('If true, only show what would be removed').default(true),
      include_definitions: z.boolean().describe('Also clear .guardlink/definitions files').default(false),
    },
    async ({ root, dry_run, include_definitions }) => {
      const result = await clearAnnotations({
        root,
        dryRun: dry_run,
        includeDefinitions: include_definitions,
      });

      // A non-dry-run clear strips annotation lines from source files. Without
      // this the cached model keeps describing annotations that are no longer on
      // disk for the rest of the session — the one tool that knows the model
      // just changed was the only mutating tool not saying so.
      if (!dry_run) invalidateCache();

      if (result.totalRemoved === 0) {
        return { content: [{ type: 'text', text: 'No GuardLink annotations found in source files.' }] };
      }

      const fileList = Array.from(result.perFile.entries())
        .map(([file, count]) => `  ${file} (${count} line${count > 1 ? 's' : ''})`)
        .join('\n');

      const mode = dry_run ? '(DRY RUN) Would remove' : 'Removed';
      return {
        content: [{ type: 'text', text: `${mode} ${result.totalRemoved} annotation line(s) from ${result.modifiedFiles.length} file(s):\n${fileList}` }],
      };
    },
  );

  // ── Tool: guardlink_unannotated ──
  /**
   * @agents #mcp-agent to guardlink_unannotated on #parser -- "Lists scanned files with no annotations"
   */
  registerTool(
    server, cache,
    'guardlink_unannotated',
    { title: 'List unannotated files', readOnlyHint: true, destructiveHint: false },
    'The annotation worklist: source files in the annotation scope that have no GuardLink annotations. Useful for identifying coverage gaps. Files left out of annotation work — gitignored, .gitattributes linguist-generated or linguist-vendored, excluded or not included by .guardlink/config.json, minified bundles and Next.js build output, images and asset SVGs — are not listed; they are still parsed, so annotations already in them stay in the model. format "json" returns the whole worklist (guardlink.annotation-worklist/v1, as `guardlink unannotated --json` prints it): worklist, annotated and excluded files, each excluded file with its reason. Not all files need annotations — only those touching security boundaries (endpoints, auth, data access, I/O, crypto).',
    {
      root: z.string().describe('Project root directory').default('.'),
      format: z.enum(['text', 'json']).describe('text (default): the unannotated files and a count of exclusions by reason. json: the whole worklist with a reason for every file.').default('text'),
    },
    async ({ root, format }) => {
      const { model } = await getModel(root);
      if (format === 'json') {
        return { content: [{ type: 'text', text: JSON.stringify(buildAnnotationWorklist(resolve(root), model), null, 2) }] };
      }
      const unannotated = model.unannotated_files || [];
      const annotated = model.annotated_files || [];
      const total = model.source_files;
      const excluded = model.annotation_scope?.excluded ?? [];
      const counts = new Map<string, number>();
      for (const x of excluded) counts.set(x.reason, (counts.get(x.reason) ?? 0) + 1);
      const left = excluded.length === 0 ? ''
        : `\n\n${excluded.length} scanned file(s) left out of annotation work: ${[...counts].sort((a, b) => b[1] - a[1]).map(([r, n]) => `${n} ${r}`).join(', ')}. format: "json" lists each with its reason.`;

      if (unannotated.length === 0) {
        return { content: [{ type: 'text', text: `All ${total} source files in the annotation scope have GuardLink annotations.${left}` }] };
      }

      const fileList = unannotated.map(f => `  ${f}`).join('\n');
      return {
        content: [{ type: 'text', text: `${annotated.length} of ${total} files annotated. ${unannotated.length} file(s) with no annotations:\n${fileList}${left}\n\nNot all files need annotations — only those touching security boundaries.` }],
      };
    },
  );

  // ── Tool: guardlink_review_list ──
  /**
   * @agents #mcp-agent to guardlink_review_list on #mcp -- "Lists unmitigated exposures eligible for review"
   */
  registerTool(
    server, cache,
    'guardlink_review_list',
    { title: 'List reviewable exposures', readOnlyHint: true, destructiveHint: false },
    'List all unmitigated exposures eligible for governance review, sorted by severity. Returns exposure IDs, details, and severity. Use guardlink_review_accept to record decisions. IMPORTANT: Acceptance decisions require explicit human confirmation — do not accept exposures without asking the user first.',
    {
      root: z.string().describe('Project root directory').default('.'),
      severity: z.string().optional().describe('Filter by severity: "critical,high" etc.'),
    },
    async ({ root, severity }) => {
      invalidateCache();
      const { model } = await getModel(root);
      let exposures = getReviewableExposures(model, { policy: readAcceptancePolicy(root) });

      if (severity) {
        const allowed = new Set(severity.split(',').map((s: string) => s.trim().toLowerCase()));
        exposures = exposures.filter(e => allowed.has(e.exposure.severity || 'low'));
        exposures = exposures.map((e, i) => ({ ...e, index: i + 1 }));
      }

      if (exposures.length === 0) {
        return { content: [{ type: 'text', text: 'No unmitigated exposures to review.' }] };
      }

      const items = exposures.map(r => ({
        id: r.id,
        index: r.index,
        asset: r.exposure.asset,
        threat: r.exposure.threat,
        severity: r.exposure.severity,
        file: r.exposure.location.file,
        line: r.exposure.location.line,
        description: r.exposure.description,
      }));

      return { content: [{ type: 'text', text: JSON.stringify(items, null, 2) }] };
    },
  );

  // ── Tool: guardlink_review_accept ──
  /**
   * @agents #mcp-agent to guardlink_review_accept on #mcp -- "Records a review decision as @accepts or @audit lines in source"
   * @effects write on #mcp -- "applyReviewAction inserts @accepts + @audit, or @audit, into the source file of the exposure"
   * @effects write on #init -- "Then syncAgentFiles rewrites the agent instruction files"
   * @audit #mcp -- "No gate: an acceptance is refused without a human name in by and a date in until, but the agent supplies both, so that is a check on the arguments rather than a confirmation by the named human"
   * @comment -- "The description asks for explicit human confirmation first; nothing in the handler can observe whether it happened, so no @gates is claimed"
   */
  registerTool(
    server, cache,
    'guardlink_review_accept',
    { title: 'Record review decision', readOnlyHint: false, destructiveHint: true },
    'Record a governance decision for an unmitigated exposure. Writes @accepts + @audit (for accept) or @audit (for remediate) directly into the source file. IMPORTANT: This modifies source files, and an acceptance removes the exposure from the SARIF a pentest reads — so it stops the risk from ever being TESTED, not just reported. Only call after explicit human confirmation, and pass that human\'s name as `by`: an acceptance with nobody\'s name on it is refused, and nothing is defaulted — this tool will not read a name off the local git config on a human\'s behalf. What it writes is an @accepts annotation in this repository\'s code, which is the annotation register and not the server decision log. An acceptance also expires (`until`), and its justification must be a reason rather than a category — the rule is enforced by the writer, so a short one is an error and not a warning.',
    {
      root: z.string().describe('Project root directory').default('.'),
      exposure_id: z.string().describe('Exposure ID from guardlink_review_list'),
      decision: z.enum(['accept', 'remediate', 'skip']).describe('accept = risk acknowledged; remediate = planned fix; skip = no action'),
      justification: z.string().describe('Required explanation. For accept it must be a real reason (minimum length is enforced): what compensates for the risk, who is exposed, what would change the answer.'),
      by: z.string().optional().describe('REQUIRED for accept: the name of the HUMAN who made this decision. Never your own name — you are not the decider, and a decision recorded under an agent\'s name is worse than one recorded under none.'),
      until: z.string().optional().describe('REQUIRED for accept: the acceptance horizon as YYYY-MM-DD. Not defaulted — it used to fall back to the project CEILING, so the cheapest call took the longest lease available. Ask the human how long they are signing for. An acceptance stops covering anything after this date.'),
    },
    async ({ root, exposure_id, decision, justification, by, until }) => {
      if (decision !== 'skip' && !justification.trim()) {
        return { content: [{ type: 'text', text: 'Error: Justification is required for accept and remediate decisions.' }] };
      }

      invalidateCache();
      const { model } = await getModel(root);
      const exposures = getReviewableExposures(model, { policy: readAcceptancePolicy(root) });
      const target = exposures.find(e => e.id === exposure_id);

      if (!target) {
        return { content: [{ type: 'text', text: `Error: Exposure "${exposure_id}" not found. Use guardlink_review_list to get valid IDs.` }] };
      }

      const policy = readAcceptancePolicy(root);
      let result;
      try {
        result = await applyReviewAction(root, target, {
          decision, justification, by,
          // No default for either `by` or `until` on this path. An agent is the
          // least attended caller there is: a signer it did not have and a
          // horizon nobody chose would both be invented here and then read back
          // as a human's decision. applyReviewAction refuses without them.
          until: decision === 'accept' ? (until?.trim() || undefined) : undefined,
        }, { policy });
      } catch (err) {
        // The rule lives in applyReviewAction, so this path gets it too — which
        // is the whole reason it does not live in the CLI prompt.
        return { content: [{ type: 'text', text: `Refused: ${(err as Error).message}` }] };
      }
      invalidateCache();

      if (decision === 'skip') {
        return { content: [{ type: 'text', text: `Skipped: ${target.exposure.asset} → ${target.exposure.threat}` }] };
      }

      // Sync agent files after modification
      try {
        const { model: newModel } = await getModel(root);
        syncAgentFiles({ root, model: newModel });
      } catch {}

      const verb = decision === 'accept' ? 'Accepted' : 'Marked for remediation';
      const radius = decision === 'accept'
        ? `\nSilenced: ${formatBlastRadius(acceptanceBlastRadius(model, target.exposure.asset, target.exposure.threat, target.exposure.location.file))}`
        : '';
      return {
        content: [{ type: 'text', text: `${verb}: ${target.exposure.asset} → ${target.exposure.threat} [${target.exposure.severity}]\nJustification: ${justification}${decision === 'accept' ? `\nRecorded for: ${by}` : ''}${radius}\n${result.linesInserted} annotation line(s) written to ${result.targetFile}${decision === 'accept' ? `\n${ACCEPTANCE_REGISTER_NOTE}` : ''}` }],
      };
    },
  );

  // ── Tool: guardlink_entitlement_propose ──
  //
  // §3.6 of docs/prd/actor-entitlement-design.md. An agent may file entitlement
  // claims; it may not grant them. There is deliberately no accept tool here —
  // acceptance is a human decision recorded by name through `guardlink entitle`,
  // the same reasoning that keeps @accepts out of an agent's hands.
  //
  // Registered through registerTool so it carries the GL-102 freshness envelope
  // like every other tool: this tool decides what an agent believes about the
  // authorization model, so "which parse is this answer from" matters more here,
  // not less.
  /**
   * @agents #mcp-agent to guardlink_entitlement_propose on #mcp -- "Files an @entitles proposal for a human to accept"
   * @effects write on #mcp -- "proposeEntitlement writes .guardlink/entitlement-proposals.json and never a source file; a decided proposal is not overwritten"
   * @comment -- "The human step is downstream of this effect: an @entitles reaches source only through guardlink entitle, which this server does not expose. It gates the grant, not the proposal file, so no @gates is claimed for this write"
   */
  registerTool(
    server, cache,
    'guardlink_entitlement_propose',
    { title: 'Propose an entitlement', readOnlyHint: false, destructiveHint: true },
    'Propose an @entitles claim (an actor is entitled to a capability BY DESIGN) into .guardlink/entitlement-proposals.json. This writes NOTHING to source: a human accepts the proposal with "guardlink entitle", and only that writes the annotation. Cite the authorization code as file:line in the rationale — without a citation the entitlement is inert and will never affect triage. Never propose one for an ownership question (IDOR, tenant/namespace isolation, CWE-639/862/863): both peers hold the capability, so an entitlement cannot say whose object it was. When unsure which role the code requires, under-grant or write @exposes + @audit instead.',
    {
      root: z.string().describe('Project root directory').default('.'),
      actor: z.string().describe('Actor ref — #id of a declared @actor, or its declared name'),
      capability: z.string().describe('Capability — one identifier, never prose (e.g. configure-archival-destination). It is the join key.'),
      asset: z.string().optional().describe('Optional "on <asset>" context ref'),
      threat: z.string().optional().describe('Threat class this claim is meant to answer for — supply it, it is what enables the ownership-class check'),
      rationale: z.string().describe('Why this is by design. MUST contain a file:line pointer at the authz check, e.g. "By design: namespace config. Authz: common/api/metadata.go:189"'),
      file: z.string().describe('Repo-relative source file the accepted @entitles should be written to'),
      line: z.number().int().positive().describe('1-indexed anchor line in `file` — normally the @exposes line the claim answers for'),
      proposed_by: z.string().optional().describe('Agent or person filing this, e.g. "claude-code"'),
    },
    async ({ root, actor, capability, asset, threat, rationale, file, line, proposed_by }) => {
      const { model } = await getModel(root);
      try {
        const result = await proposeEntitlement(root, {
          actor, capability, asset, threat, rationale, file, line,
          proposed_by: proposed_by || 'mcp-client',
        }, { model });

        if (result.refused) {
          return { content: [{ type: 'text', text: `Refused: ${result.refused}` }] };
        }

        const lines = [
          `${result.created ? 'Filed' : 'Replaced'} proposal ${result.proposal.id} in .guardlink/${PROPOSALS_FILE}.`,
          'No source file was modified. A human must accept it: `guardlink entitle --accept ' + result.proposal.id + '`.',
          result.proposal.inert
            ? 'This claim cites no authorization code, so it would be INERT — say so to the user and offer to add a file:line pointer.'
            : `Citation: ${result.proposal.citation!.raw}`,
        ];
        for (const w of result.warnings) lines.push(`WARNING ${w}`);
        return { content: [{ type: 'text', text: lines.join('\n') }] };
      } catch (err) {
        return { content: [{ type: 'text', text: `Error: ${(err as Error).message}` }] };
      }
    },
  );

  // ── Tool: guardlink_entitlement_list ──
  /**
   * @agents #mcp-agent to guardlink_entitlement_list on #mcp -- "Lists entitlement proposals and their decisions"
   */
  registerTool(
    server, cache,
    'guardlink_entitlement_list',
    { title: 'List entitlement proposals', readOnlyHint: true, destructiveHint: false },
    'List entitlement proposals and their decisions from .guardlink/entitlement-proposals.json. Use it to see what has been proposed, what a human accepted, and what was rejected or deferred — a rejected claim should not be re-filed, and an accepted one is already in source. Accepting is not available to agents: it is a human decision made with "guardlink entitle".',
    {
      root: z.string().describe('Project root directory').default('.'),
      status: z.string().optional().describe('Filter by status: "proposed", "accepted,rejected", etc.'),
    },
    async ({ root, status }) => {
      const statuses = status
        ? status.split(',').map((s: string) => s.trim().toLowerCase()).filter(Boolean) as ProposalStatus[]
        : undefined;
      try {
        const proposals = await listProposals(root, { status: statuses });
        if (proposals.length === 0) {
          return { content: [{ type: 'text', text: 'No entitlement proposals recorded.' }] };
        }
        return { content: [{ type: 'text', text: JSON.stringify(proposals, null, 2) }] };
      } catch (err) {
        return { content: [{ type: 'text', text: `Error: ${(err as Error).message}` }] };
      }
    },
  );

  // ── Tool: guardlink_blame ──
  /**
   * @flows GitRepo -> #mcp via computeBlame -- "Attribution read from blame, log -L and commit trailers for the connected agent"
   * @handles pii on #mcp -- "Author identities, in the configured identity mode (blame.identity in config.json), reach the MCP client"
   * @comment -- "Non-mutating: computeBlame leaves the cached model untouched, so a later guardlink_parse in the same session never carries blame unasked. Nothing is written to the repository"
   * @agents #mcp-agent to guardlink_blame on #blame -- "Attribution for each claim, read from git"
   * @effects execute on #blame -- "computeBlame runs git blame and git log through execFileSync with an argv array"
   */
  registerTool(
    server, cache,
    'guardlink_blame',
    { title: 'Trace annotation authorship', readOnlyHint: true, destructiveHint: false },
    'Who introduced the code beneath each claim, who declared it, who declared its fix, and which AI tool co-authored those commits — read from git (blame, log -L, Co-Authored-By / Assisted-by trailers); nothing is written. AI credit is DECLARED by commit trailers, never detected from code: a commit with no trailer stays human. Pass `file` to narrow to one file. Entries carry the ledger claim key, so they join to .guardlink/verified.json. Outside a git checkout every entry is status no-git; uncommitted means the line has changes git has not seen; shallow means every introduction is a lower bound.',
    {
      root: z.string().describe('Project root directory').default('.'),
      file: z.string().describe('Optional file: only claims declared in, or anchored to, it. Absolute, relative or ./-prefixed; resolved against root.').optional(),
    },
    async ({ root, file }) => {
      const { model } = await getModel(root);
      let rel: string | undefined;
      if (file !== undefined) {
        const normalised = normalizeContextPath(root, file);
        if (normalised === null) {
          return {
            content: [{ type: 'text', text: JSON.stringify({
              file, status: 'outside_root',
              hint: 'That path resolves outside the project root. Paths are interpreted relative to root; nothing outside it is read.',
            }, null, 2) }],
          };
        }
        rel = normalised;
      }
      const { resolve } = await import('node:path');
      const abs = resolve(root);
      const assessed = model.application ? structuredClone(model) : model;
      const payload = buildBlamePayload(assessed, assessed.application ? attachBlame(abs, assessed, { file: rel }) : computeBlame(abs, assessed, { file: rel }), abs);
      return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }] };
    },
  );

  /**
   * @agents #mcp-agent to guardlink_application_view on #workspace-config -- "Reads selected member checkouts and returns a provenance-bound semantic application snapshot; never builds or executes member code"
   * @entitles #mcp-agent to guardlink_application_view on #workspace-config -- "By design: the connected coding agent may read the selected application model and member evidence. Authorization is the operator-launched stdio channel at src/mcp/index.ts:30; the read-only collector is registered at src/mcp/server.ts:1510 and never builds or executes member code."
   * @comment -- "Entitlement accepted by Animesh Srivastava on 2026-11-16 via guardlink entitle (proposal ent-mcp_agent.guardlink_application_view). Note: Explicit maintainer approval: \"grant the read option for agents to use guardlink - approve\". Approves only the connected MCP agent reading selected application semantics and member evidence; no write or execution capability is granted."
   */
  registerTool(server, cache, 'guardlink_application_view',
    { title: 'Read application view', readOnlyHint: true, destructiveHint: false }, 'Read a selected application semantic view with member evidence, references, flow declarations and a shared receipt. Missing members remain explicit partial results.', {
    root: z.string().default('.'), manifest: z.string().optional(), member: z.string().optional(), capabilities: z.boolean().default(false),
  }, async ({ root, manifest, member, capabilities }) => {
    if (capabilities) return { content: [{ type: 'text', text: JSON.stringify(applicationViewCapabilities()) }] };
    const selected = discoverApplicationManifest(root, manifest);
    if (!selected) throw new Error('No selected application manifest; supply manifest or link member checkouts.');
    const view = await collectApplicationView({ root, manifest: manifest ?? selected, memberId: member, ...(!manifest ? { selectionProbe: () => discoverApplicationManifest(root) } : {}) });
    return { content: [{ type: 'text', text: JSON.stringify(view) }] };
  });

  // ── Tool: guardlink_workspace_info ──
  /**
   * @agents #mcp-agent to guardlink_workspace_info on #workspace-config -- "Reads the workspace configuration and flat sibling ids"
   */
  registerTool(
    server, cache,
    'guardlink_workspace_info',
    { title: 'Read workspace information', readOnlyHint: true, destructiveHint: false },
    'Get workspace configuration for multi-repo threat modeling. Returns workspace name, this repo\'s identity, sibling repos, and the flat globally unique id convention. Use this to understand cross-repo references when writing annotations. Returns null fields if the repo is not part of a workspace.',
    {
      root: z.string().describe('Project root directory').default('.'),
    },
    async ({ root }) => {
      const config = loadWorkspaceConfig(root, { strict: true });

      if (!config) {
        const selected = discoverApplicationManifest(root);
        if (selected) {
          const view = await collectApplicationView({ root, manifest: selected, selectionProbe: () => discoverApplicationManifest(root) });
          cache.remember(root, { model: view.model, diagnostics: view.diagnostics });
          return { content: [{ type: 'text', text: JSON.stringify({ workspace: selected.name, this_repo: null, id_convention: 'flat-globally-unique', receipt: view.receipt, members: view.receipt.members, references: view.references }) }] };
        }
        return {
          content: [{ type: 'text', text: JSON.stringify({
            workspace: null,
            message: 'This repo is not part of a workspace. Use "guardlink link-project" to create one.',
          }, null, 2) }],
        };
      }

      const siblings = config.repos.filter(r => r.name !== config.this_repo);

      const sibling = siblings[0]?.name || 'sibling';
      const ours = `#${config.this_repo}-component`;
      const theirs = `#${sibling}-endpoint`;

      return {
        content: [{ type: 'text', text: JSON.stringify({
          workspace: config.workspace,
          this_repo: config.this_repo,
          id_convention: 'flat-globally-unique',
          legacy_tag_prefix: `#${config.this_repo}.`,
          siblings: siblings.map(r => ({
            name: r.name,
            legacy_tag_prefix: `#${r.name}.`,
            registry: r.registry || null,
          })),
          total_repos: config.repos.length,
          cross_repo_annotation_rules: [
            `Use flat globally unique ids, e.g. ${ours}, for definitions in this repo`,
            `Reference sibling assets, threats and controls by the exact id they define (e.g. ${theirs}); do not prepend a repo namespace`,
            'Do not redefine assets that belong to another repo — reference by tag',
            `Cross-repo @flows are encouraged: @flows ${ours} -> ${theirs} -- "what crosses"`,
            `Threats and controls also use flat ids: @exposes ${ours} to #${sibling}-injection [high] -- "why"`,
            'Legacy dotted references remain readable and are reported as legacy; new annotations use flat ids.',
            'Local validation identifies definitions in available linked siblings; validate --workspace requires all siblings. Coverage across members is computed at merge.',
          ],
        }, null, 2) }],
      };
    },
  );

  // ── Resource: guardlink://model ──
  registerResource(
    server, cache,
    'threat-model',
    'guardlink://model',
    { description: 'Full ThreatModel JSON for the current project' },
    async (root: string) => {
      const { model } = await getModel(root);
      return {
        contents: [{ uri: 'guardlink://model', mimeType: 'application/json', text: JSON.stringify(withReachAnalysis(model), null, 2) }],
      };
    },
  );

  // ── Resource: guardlink://definitions ──
  registerResource(
    server, cache,
    'definitions',
    'guardlink://definitions',
    { description: 'All defined assets, threats, and controls with their IDs' },
    async (root: string) => {
      const { model } = await getModel(root);
      const defs = {
        assets: model.assets.map(a => ({ id: a.id, path: a.path.join('.'), description: a.description })),
        threats: model.threats.map(t => ({ id: t.id, name: t.canonical_name, severity: t.severity, description: t.description })),
        controls: model.controls.map(c => ({ id: c.id, name: c.canonical_name, description: c.description })),
      };
      return {
        contents: [{ uri: 'guardlink://definitions', mimeType: 'application/json', text: JSON.stringify(defs, null, 2) }],
      };
    },
  );

  // ── Resource: guardlink://unmitigated ──
  registerResource(
    server, cache,
    'unmitigated',
    'guardlink://unmitigated',
    { description: 'List of unmitigated exposures — assets exposed to threats with no @mitigates or @accepts' },
    async (root: string) => {
      const { model } = await getModel(root);
      // D57: a raw pair set here disagreed with guardlink_status and validate,
      // which route through the canonical predicate. Same server, same model,
      // two different answers to "what is unmitigated" depending on whether the
      // client read the resource or called the tool.
      const unmitigated = findUnmitigatedExposures(model)
        .map(e => ({ asset: e.asset, threat: e.threat, severity: e.severity, file: e.location.file, line: e.location.line }));
      return {
        contents: [{ uri: 'guardlink://unmitigated', mimeType: 'application/json', text: JSON.stringify(unmitigated, null, 2) }],
      };
    },
  );

  return server;
}
