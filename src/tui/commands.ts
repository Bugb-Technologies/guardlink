/**
 * GuardLink TUI — Command implementations.
 *
 * Each command function takes (args, ctx) and prints output directly.
 * Returns void. Throws on fatal errors.
 *
 * @exposes #tui to #path-traversal [high] cwe:CWE-22 -- "File paths from user args in /view, /sarif -o"
 * @mitigates #tui against #path-traversal using #path-validation -- "resolve() with ctx.root constrains file access"
 * @exposes #tui to #arbitrary-write [high] cwe:CWE-73 -- "/report, /sarif, /dashboard write files"
 * @mitigates #tui against #arbitrary-write using #path-validation -- "Output paths resolved relative to project root"
 * @exposes #tui to #cmd-injection [high] cwe:CWE-78 -- "/annotate and /threat-report spawn child processes"
 * @audit #tui -- "Child process spawning delegated to agents/launcher.ts"
 * @exposes #tui to #api-key-exposure [high] cwe:CWE-798 -- "/model handles API key input and storage"
 * @mitigates #tui against #api-key-exposure using #key-redaction -- "API keys masked in /model show output"
 * @exposes #tui to #prompt-injection [medium] cwe:CWE-77 -- "Freeform chat sends user text to LLM"
 * @audit #tui -- "User freeform text passed to LLM via cmdChat; model context is read-only"
 * @flows UserArgs -> #tui via args -- "Command argument input"
 * @flows #tui -> FileSystem via writeFile -- "Report/config output"
 * @flows #tui -> #agent-launcher via launchAgent -- "Agent spawn path"
 * @flows #tui -> #llm-client via chatCompletion -- "LLM API call path"
 * @handles secrets on #tui -- "Processes and stores API keys via /model"
 */

import { resolve, basename } from 'node:path';
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { parseProject, findDanglingRefs, findUnmitigatedExposures, findAcceptedWithoutAudit, findPartialMitigations, findAcceptedExposures, findUndeclaredActors, findAgentReachConflicts, findTicketDiagnostics, findInertEntitlements, findImpreciseEntitlements, findUnresolvedBoundarySides, clearAnnotations, listFeatures, filterByFeature, getFeatureSummaries } from '../parser/index.js';
import { initProject, detectProject, promptAgentSelection, syncAgentFiles } from '../init/index.js';
import { generateReport } from '../report/index.js';
import { generateDashboardHTML } from '../dashboard/index.js';
import { computeStats, computeSeverity, computeExposures } from '../dashboard/data.js';
import { generateThreatReport, serializeModel, listThreatReports, loadThreatReportsForDashboard, FRAMEWORK_LABELS, FRAMEWORK_PROMPTS, buildUserMessage, buildProjectContext, extractCodeSnippets, type AnalysisFramework } from '../analyze/index.js';
import { diffModels, formatDiff, parseAtRef, getChangedFiles, getRenamedFiles } from '../diff/index.js';
import { findUnmitigatedPaths, classifyEndpoints } from '../paths/index.js';
import { formatPaths } from '../paths/format.js';
import { computeBlame, buildBlamePayload, formatBlameText } from '../blame/index.js';
import { generateSarif } from '../analyzer/index.js';
import { diagnosticIcon } from '../parser/format.js';
import type { ThreatModel, ThreatModelExposure } from '../types/index.js';
import { C, severityBadge, severityText, severityTextPad, severityOrder, computeGrade, gradeColored, readCodeContext, trunc, bar, fileLink, fileLinkTrunc, cleanCliArtifacts } from './format.js';
import { resolveLLMConfig, saveTuiConfig, loadTuiConfig } from './config.js';
import { AGENTS, parseAgentFlag, parseAnnotationModeFlag, launchAgent, launchAgentInline, copyToClipboard, buildAnnotatePrompt, type AgentEntry } from '../agents/index.js';
import { loadWorklist, worklistSummaryLine } from '../codegraph/index.js';
import { loadReachCheck } from '../codegraph/reach-check.js';
import { describeConfigSource } from '../agents/config.js';
import { getReviewableExposures, applyReviewAction, summarizeReview, horizonFrom, ReviewRejected, type ReviewResult } from '../review/index.js';
import { readAcceptancePolicy, ACCEPTANCE_REGISTER_NOTE } from '../parser/acceptance.js';
import { explicitDecider, identitySuggestion } from '../review/entitlements.js';
import { loadWorkspaceConfig, readVersionControl, linkProject, addToWorkspace, removeFromWorkspace, mergeReports, formatMergeSummary, diffMergedReports } from '../workspace/index.js';
import type { MergedReport } from '../workspace/index.js';
import { describeCoverage } from '../parser/coverage.js';

// ─── Shared context ──────────────────────────────────────────────────

/** Prompt user to pick an agent interactively (TUI only) */
async function pickAgent(ctx: TuiContext): Promise<AgentEntry | null> {
  console.log('  Which agent?');
  AGENTS.forEach((a, i) => console.log(`    ${C.bold(String(i + 1))} ${a.name}`));
  console.log('');

  const choice = await ask(ctx, `  Agent [1-${AGENTS.length}]: `);
  const idx = parseInt(choice, 10) - 1;
  if (idx < 0 || idx >= AGENTS.length) {
    console.log(C.warn('  Cancelled.'));
    return null;
  }
  return AGENTS[idx] as AgentEntry;
}

export interface TuiContext {
  root: string;
  model: ThreatModel | null;
  projectName: string;
  /** readline interface for prompting */
  rl: import('node:readline').Interface;
  /** Guard: true while ask() is waiting for sub-prompt input */
  _askActive?: boolean;
  /** Cached exposure list from last /exposures call (used by /show) */
  lastExposures: ThreatModelExposure[];
}

/** Re-parse the project and update context */
export async function refreshModel(ctx: TuiContext): Promise<void> {
  const { model } = await parseProject({ root: ctx.root, project: ctx.projectName });
  ctx.model = model;
}

/** Prompt the user for input (single line).
 *  Uses once('line') instead of rl.question() to avoid double-echo
 *  when the main REPL's on('line') handler is also registered. */
function ask(ctx: TuiContext, prompt: string): Promise<string> {
  return new Promise(res => {
    ctx._askActive = true;
    process.stdout.write(prompt);
    ctx.rl.resume();
    ctx.rl.once('line', (answer: string) => {
      ctx._askActive = false;
      ctx.rl.pause();
      res(answer.trim());
    });
  });
}

// ─── /help ───────────────────────────────────────────────────────────

export function cmdHelp(): void {
  console.log('');
  console.log(C.bold('  Commands'));
  console.log('');

  const cmds: [string, string][] = [
    ['/init [name]',            'Initialize GuardLink in this project'],
    ['/parse',                  'Parse annotations, build threat model'],
    ['/status',                 'Risk grade + summary stats'],
    ['/validate [--strict]',    'Check for syntax errors + dangling refs'],
    ['', ''],
    ['/exposures [--all]',      'List open exposures by severity (filter: --asset --severity --threat --file)'],
    ['/show <n>',               'Detail view + code context for an exposure (from /exposures list)'],
    ['/scan',                   'Annotation coverage scanner — find unannotated symbols'],
    ['/assets',                 'Asset tree with threat/control counts'],
    ['/files',                  'Annotated file tree with exposure counts'],
    ['/view <file>',            'Show all annotations in a file with code context'],
    ['/unannotated',            'List source files with no annotations'],
    ['/blame [file]',           'Who introduced, declared and fixed each claim, and which AI co-authored it (from git)'],
    ['', ''],
    ['/threat-report <fw>',    'AI threat report (stride|dread|pasta|attacker|rapid|general|custom)'],
    ['/threat-reports',         'List saved AI threat reports'],
    ['/annotate <prompt>',      'Launch coding agent to annotate codebase'],
    ['/model',                  'Set AI provider (API or CLI agent: Claude Code, Codex, Gemini)'],
    ['/clear',                  'Remove all annotations from source files (start fresh)'],
    ['/sync',                   'Sync agent instruction files with current threat model'],
    ['/review [severity]',      'Interactive governance review of unmitigated exposures'],
    ['(freeform text)',         'Chat about your threat model with AI'],
    ['', ''],
    ['/report',                 'Generate markdown + JSON report'],
    ['/dashboard',              'Generate HTML dashboard + open browser'],
    ['/diff [ref]',             'Compare model against a git ref (default: HEAD~1)'],
    ['/sarif [-o file]',        'Export SARIF 2.1.0 for GitHub / VS Code'],
    ['/paths [--all]',           'Undefended entry-to-sink routes through the flow graph'],
    ['', ''],
    ['/workspace',              'Show workspace config and linked repos'],
    ['/link <repos...>',        'Link repos into a workspace (--add / --remove)'],
    ['/merge <files...>',       'Merge report JSONs into unified dashboard'],
    ['/feature [name]',         'List all features or show detail for one'],
    ['', ''],
    ['/gal',                    'GAL annotation language guide'],
    ['/help',                   'This help'],
    ['/quit',                   'Exit'],
  ];

  for (const [cmd, desc] of cmds) {
    if (!cmd) { console.log(''); continue; }
    console.log(`  ${C.bold(cmd.padEnd(24))} ${C.dim(desc)}`);
  }

  console.log('');
  console.log(C.dim('  Tab to autocomplete · ↑↓ history · /gal for annotation guide · Ctrl+C to exit'));
  console.log('');
}

// ─── /gal ────────────────────────────────────────────────────────────

export function cmdGal(): void {
  const H = (s: string) => C.bold(C.teal(s));
  const V = (s: string) => C.bold(C.cyan(s));
  const K = (s: string) => C.yellow(s);
  const D = (s: string) => C.dim(s);
  const EX = (s: string) => C.green(s);

  console.log('');
  console.log(H('  ══════════════════════════════════════════════════════════'));
  console.log(H('  GAL — GuardLink Annotation Language'));
  console.log(H('  ══════════════════════════════════════════════════════════'));
  console.log('');
  console.log(D('  Annotations live in source comments or standalone .gal files.'));
  console.log(D('  GuardLink parses them into a live threat model for your codebase.'));
  console.log('');
  console.log(D('  Syntax:  @verb  subject  [preposition  object]  [-- "description"]'));
  console.log(D('  Inline examples below use comment prefixes; raw .gal files use the same lines without // or #.'));
  console.log(D('  In .gal files, use @source file:<path> line:<n> [symbol:<name>] to anchor following annotations.'));
  console.log('');

  // ── DEFINITIONS ──────────────────────────────────────────────────
  console.log(H('  ── Definitions ─────────────────────────────────────────────'));
  console.log('');

  console.log(`  ${V('@asset')}  ${K('<path>')}  ${D('[-- "description"]')}`);
  console.log(D('    Declare a named asset (component, service, data store).'));
  console.log(D('    Path uses dot notation for hierarchy.'));
  console.log(EX('    // @asset  api.auth.token_store  -- "Stores JWT refresh tokens"'));
  console.log(EX('    // @asset  db.users'));
  console.log('');

  console.log(`  ${V('@threat')}  ${K('<name>')}  ${D('(#id)')}  ${D('[critical|high|medium|low]')}  ${D('[ext-refs]')}  ${D('[-- "description"]')}`);
  console.log(D('    Declare a named threat. Severity in brackets: [P0]=[critical] [P1]=[high] [P2]=[medium] [P3]=[low].'));
  console.log(D('    Name it for what could go wrong, in plain words; open the description with a plain sentence before " Technical: ".'));
  console.log(EX('    // @threat  A visitor could read any customer record  (#sql-inj)  [high]  cwe:CWE-89  -- "Someone could read or change every customer record. Technical: unsanitized input reaches DB"'));
  console.log(EX('    // @threat  Someone could take over a signed-in session  [P0]'));
  console.log('');

  console.log(`  ${V('@control')}  ${K('<name>')}  ${D('(#id)')}  ${D('[-- "description"]')}`);
  console.log(D('    Declare a security control (mitigation mechanism).'));
  console.log(EX('    // @control  Input Validation  (#input-val)  -- "Sanitize all user-supplied strings"'));
  console.log(EX('    // @control  Rate Limiting'));
  console.log('');

  console.log(`  ${V('@actor')}  ${K('<name>')}  ${D('(#id)')}  ${D('[-- "description"]')}`);
  console.log(D('    Declare a principal in the authorization model — a role, not a person.'));
  console.log(D('    Declared once per project, alongside @asset / @threat / @control.'));
  console.log(EX('    // @actor  Namespace_Admin  (#ns-admin)  -- "Administers one namespace\'s configuration"'));
  console.log(EX('    // @actor  Namespace_Writer  (#ns-writer)  -- "Starts and signals workflows"'));
  console.log('');

  // ── RELATIONSHIPS ─────────────────────────────────────────────────
  console.log(H('  ── Relationships ───────────────────────────────────────────'));
  console.log('');

  console.log(`  ${V('@exposes')}  ${K('<asset>')}  ${D('to')}  ${K('<threat>')}  ${D('[severity]')}  ${D('[ext-refs]')}  ${D('[-- "description"]')}`);
  console.log(D('    Mark an asset as exposed to a threat at this code location.'));
  console.log(D('    This is the primary annotation — every exposure creates a finding.'));
  console.log(EX('    // @exposes  api.auth  to  SQL Injection  [high]  cwe:CWE-89'));
  console.log(EX('    // @exposes  db.users  to  Token Theft  [critical]  -- "No token rotation"'));
  console.log('');

  console.log(`  ${V('@mitigates')}  ${K('<asset>')}  ${D('against')}  ${K('<threat>')}  ${D('[using')}  ${K('<control>')}${D(']')}  ${D('[-- "description"]')}`);
  console.log(D('    Mark that a control mitigates a threat on an asset.'));
  console.log(D('    Closes the exposure — removes it from open findings.'));
  console.log(D('    "using" is the primary keyword; "with" also accepted.'));
  console.log(EX('    // @mitigates  api.auth  against  SQL Injection  using  Input Validation'));
  console.log(EX('    // @mitigates  db.users  against  Token Theft  -- "Rotation implemented in v2"'));
  console.log('');

  console.log(`  ${V('@verified')}  ${K('<threat>')}  ${D('on')}  ${K('<asset>')}  ${D('[ext-refs]')}  ${D('[-- "evidence"]')}`);
  console.log(D('    The threat was attacked here and the guard held (a refuted test). Written only by'));
  console.log(D('    hypothesis refute --write, from the ledger; validate warns once no current refutation backs it.'));
  console.log(EX('    // @verified  #path-traversal  on  #artifacts  -- "clean name 200, ../ name 400, same user"'));
  console.log('');

  console.log(`  ${V('@ticket')}  ${K('<threat>')}  ${D('on')}  ${K('<asset>')}  ${K('<id-or-url>')}  ${D('[sla "<label>"]')}  ${D('[by')}  ${K('<assignee>')}${D(']')}  ${D('[until YYYY-MM-DD]')}  ${D('[-- "description"]')}`);
  console.log(D('    Record that a threat on an asset has an open ticket in your tracker (Jira, Linear, GitHub...).'));
  console.log(D('    The line is the whole record: GuardLink never calls the tracker. Remove it when the ticket closes.'));
  console.log(D('    sla keeps your tracker\'s own priority label verbatim; until is the SLA due date.'));
  console.log(EX('    // @ticket  #sqli  on  App.API  "https://acme.atlassian.net/browse/SEC-42"  sla "Highest"  by  alice@acme.com  until 2026-11-30'));
  console.log(EX('    // @ticket  #xss  on  #web  SEC-77  -- "Found in the Q3 pentest"'));
  console.log('');

  console.log(`  ${V('@accepts')}  ${K('<threat>')}  ${D('on')}  ${K('<asset>')}  ${D('[-- "reason"]')}`);
  console.log(D('    Explicitly accept a risk. Removes it from open findings.'));
  console.log(D('    Use when the risk is known and intentionally not mitigated.'));
  console.log(EX('    // @accepts  Timing Attack  on  api.auth  -- "Acceptable for current threat model"'));
  console.log('');

  console.log(`  ${V('@entitles')}  ${K('<actor>')}  ${D('to')}  ${K('<capability>')}  ${D('[on')}  ${K('<asset>')}${D(']')}  ${D('[against')}  ${K('<threat>')}${D(']')}  ${D('[-- "description"]')}`);
  console.log(D('    State that an actor is legitimately entitled to a capability by design —'));
  console.log(D('    the answer to "is the caller already allowed to do this?".'));
  console.log(D('    <capability> is one identifier, never prose. The JOIN is (actor, asset,'));
  console.log(D('    threat): a claim missing `on` or `against` joins nothing and cannot demote.'));
  console.log(D('    Never suppresses a finding and never gates testing — it only informs'));
  console.log(D('    the recommendation downstream. Absent from the SARIF export entirely.'));
  console.log(D('    Must cite the authz code (file:line) in the description, or it is inert.'));
  console.log(EX('    // @entitles  #ns-admin  to  configure-archival-destination  on  #archival-fs  against  #path-traversal'));
  console.log(EX('    //     -- "By design: the archival URI is namespace config. Authz: common/api/metadata.go:189"'));
  console.log('');

  console.log(`  ${V('@transfers')}  ${K('<threat>')}  ${D('from')}  ${K('<source>')}  ${D('to')}  ${K('<target>')}  ${D('[-- "description"]')}`);
  console.log(D('    Transfer responsibility for a threat to another asset/team.'));
  console.log(EX('    // @transfers  DDoS  from  api.gateway  to  cdn.cloudflare  -- "Handled by CDN layer"'));
  console.log('');

  // ── DATA FLOWS ────────────────────────────────────────────────────
  console.log(H('  ── Data Flows & Boundaries ─────────────────────────────────'));
  console.log('');

  console.log(`  ${V('@flows')}  ${K('<source>')}  ${D('->')}  ${K('<target>')}  ${D('[via')}  ${K('<mechanism>')}${D(']')}  ${D('[-- "description"]')}`);
  console.log(D('    Document data movement between components.'));
  console.log(D('    Appears in the Data Flow Diagram.'));
  console.log(EX('    // @flows  api.auth  ->  db.users  via  TLS 1.3'));
  console.log(EX('    // @flows  #client  ->  #orders  via  GET./orders/<id>  -- "Route, on its handler"'));
  console.log(EX('    // @flows  #orders  ->  #billing  ->  #ledger  via  ledger_id'));
  console.log(EX('    // @flows  mobile.app  ->  api.gateway  via  HTTPS  -- "User credentials"'));
  console.log(D('    Chain: A -> B -> C is two flows sharing the mechanism. Route: via METHOD./path.'));
  console.log('');

  console.log(`  ${V('@boundary')}  ${K('<asset_a>')}  ${D('and')}  ${K('<asset_b>')}  ${D('(#id)')}  ${D('[-- "description"]')}`);
  console.log(D('    Declare a trust boundary between two assets.'));
  console.log(D('    Groups assets in the Data Flow Diagram.'));
  console.log(D('    Alternate: @boundary between A and B  or  @boundary A | B'));
  console.log(D('    Directed: @boundary from <outer> to <inner> when you know which side is less trusted.'));
  console.log(EX('    // @boundary  internet  and  api.gateway  (#edge)  -- "Public-facing edge"'));
  console.log(EX('    // @boundary  api.gateway | db.users  -- "Internal network boundary"'));
  console.log(EX('    // @boundary  from  Client  to  #api  (#edge)  -- "Auth middleware: everything past it is authenticated"'));
  console.log('');

  // ── LIFECYCLE ─────────────────────────────────────────────────────
  console.log(H('  ── Lifecycle & Governance ──────────────────────────────────'));
  console.log('');

  console.log(`  ${V('@handles')}  ${K('<classification>')}  ${D('on')}  ${K('<asset>')}  ${D('[-- "description"]')}`);
  console.log(D('    Declare data classification handled by an asset.'));
  console.log(D('    Classifications: pii  phi  financial  secrets  internal  public'));
  console.log(EX('    // @handles  pii  on  db.users  -- "Stores name, email, phone"'));
  console.log(EX('    // @handles  secrets  on  api.auth.token_store'));
  console.log('');

  console.log(`  ${V('@owns')}  ${K('<owner>')}  ${D('for')}  ${K('<asset>')}  ${D('[-- "description"]')}`);
  console.log(D('    Assign ownership of an asset to a team or person.'));
  console.log(EX('    // @owns  platform-team  for  api.auth'));
  console.log('');

  console.log(`  ${V('@validates')}  ${K('<control>')}  ${D('for')}  ${K('<asset>')}  ${D('[-- "description"]')}`);
  console.log(D('    Assert that a control has been validated/tested on an asset.'));
  console.log(EX('    // @validates  Input Validation  for  api.auth  -- "Pen-tested 2024-Q3"'));
  console.log('');

  console.log(`  ${V('@audit')}  ${K('<asset>')}  ${D('[-- "description"]')}`);
  console.log(D('    Mark that this code path is an audit trail point.'));
  console.log(EX('    // @audit  db.users  -- "All writes logged to audit_log table"'));
  console.log('');

  console.log(`  ${V('@assumes')}  ${K('<asset>')}  ${D('[-- "description"]')}`);
  console.log(D('    Document a security assumption about an asset.'));
  console.log(EX('    // @assumes  api.gateway  -- "Upstream WAF filters malformed requests"'));
  console.log('');

  // ── FEATURE TAGGING ──────────────────────────────────────────────
  console.log(H('  ── Feature Tagging ─────────────────────────────────────────'));
  console.log('');

  console.log(`  ${V('@feature')}  ${K('"Feature Name"')}  ${D('[-- "description"]')}`);
  console.log(D('    Tag code with a feature name for filtering reports and dashboards.'));
  console.log(D('    A file can have multiple @feature tags. All annotations in that file'));
  console.log(D('    are associated with the tagged features.'));
  console.log(EX('    // @feature "SSO Login" -- "Single sign-on authentication flow"'));
  console.log(EX('    // @feature "Payment Processing"'));
  console.log('');

  console.log(`  ${V('@comment')}  ${D('[-- "description"]')}`);
  console.log(D('    Free-form developer security note (no structural effect).'));
  console.log(EX('    // @comment  -- "TODO — add rate limiting before v2 launch"'));
  console.log('');

  // ── SHIELD BLOCKS ─────────────────────────────────────────────────
  console.log(H('  ── Shield Blocks ───────────────────────────────────────────'));
  console.log('');
  console.log(`  ${V('@shield')}  ${D('[-- "reason"]')}`);
  console.log(D('    Single-line marker for a security-sensitive code point.'));
  console.log(EX('    // @shield  -- "Crypto key derivation — do not refactor without review"'));
  console.log('');
  console.log(`  ${V('@shield:begin')}  ${D('/')}  ${V('@shield:end')}`);
  console.log(D('    Wrap a code block to mark it as security-sensitive.'));
  console.log(D('    GuardLink will flag unannotated symbols inside the block.'));
  console.log(EX('    // @shield:begin  -- "Auth verification block"'));
  console.log(EX('    function verifyToken(token: string) { ... }'));
  console.log(EX('    // @shield:end'));
  console.log('');

  // ── EXTERNAL REFERENCES ─────────────────────────────────────────
  console.log(H('  ── External References ─────────────────────────────────────'));
  console.log('');
  console.log(D('  Append space-separated refs after severity on @threat and @exposes:'));
  console.log(EX('    cwe:CWE-89  owasp:A03:2021  capec:CAPEC-66  attack:T1190'));
  console.log('');
  console.log(D('  Example:'));
  console.log(EX('    // @exposes  api.auth  to  SQL Injection  [high]  cwe:CWE-89  owasp:A03:2021'));
  console.log('');

  // ── TIPS ──────────────────────────────────────────────────────────
  console.log(H('  ── Tips ────────────────────────────────────────────────────'));
  console.log('');
  console.log(D('  • Descriptions use -- "quoted text" format (not : colon)'));
  console.log(D('  • Severity uses brackets: [critical] [high] [medium] [low] or [P0]-[P3]'));
  console.log(D('  • Annotations work in any comment style: // /* # -- <!-- -->'));
  console.log(D('  • Place annotations on the line ABOVE the code they describe'));
  console.log(D('  • Asset names are case-insensitive and normalized (spaces→underscores)'));
  console.log(D('  • Threat/control names can reference IDs with #id syntax'));
  console.log(D('  • @flows uses -> arrow syntax (not "to")'));
  console.log(D('  • Run /parse after adding annotations to update the threat model'));
  console.log(D('  • Run /validate to check for syntax errors and dangling references'));
  console.log(D('  • Run /annotate to have an AI agent add annotations automatically'));
  console.log('');
  console.log(H('  ══════════════════════════════════════════════════════════'));
  console.log('');
}

// ─── /status ─────────────────────────────────────────────────────────

export function cmdStatus(ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /init then /run first.'));
    return;
  }
  const m = ctx.model;
  const stats = computeStats(m);
  const sev = computeSeverity(m);
  const grade = computeGrade(stats.exposures, stats.mitigations);
  const total = sev.critical + sev.high + sev.medium + sev.low + sev.unset;

  console.log('');
  console.log(`  ${C.bold('Risk Grade:')} ${gradeColored(grade)}  ${C.dim(`(${stats.exposures} open, ${stats.mitigations} mitigated)`)}`);
  console.log('');

  // Severity bars
  if (total > 0) {
    const bw = 15;
    console.log(`  ${C.red.bold(String(sev.critical).padStart(3))} critical  ${C.red(bar(sev.critical, total, bw))}`);
    console.log(`  ${C.yellow.bold(String(sev.high).padStart(3))} high      ${C.yellow(bar(sev.high, total, bw))}`);
    console.log(`  ${C.yellow(String(sev.medium).padStart(3))} medium    ${C.yellow(bar(sev.medium, total, bw))}`);
    console.log(`  ${C.blue(String(sev.low).padStart(3))} low       ${C.blue(bar(sev.low, total, bw))}`);
    if (sev.unset > 0) {
      console.log(`  ${C.gray(String(sev.unset).padStart(3))} unset     ${C.gray(bar(sev.unset, total, bw))}`);
    }
    console.log('');
  }

  console.log(`  ${C.dim('Assets:')} ${stats.assets}  ${C.dim('Threats:')} ${stats.threats}  ${C.dim('Controls:')} ${stats.controls}`);
  console.log(`  ${C.dim('Flows:')} ${stats.flows}  ${C.dim('Boundaries:')} ${stats.boundaries}  ${C.dim('Annotations:')} ${stats.annotations}`);
  console.log(`  ${C.dim('Coverage:')} ${m.annotated_files.length}/${m.source_files} files annotated (${stats.coveragePercent}%)`);
  console.log(`  ${C.dim('Files:')} ${m.annotated_files.length} annotated, ${m.unannotated_files.length} not annotated of ${m.source_files} scanned`);
  if (m.unannotated_files.length > 0) {
    console.log(`  ${C.dim('Run')} /unannotated ${C.dim('to list files without annotations')}`);
  }
  // Top threats
  if (m.exposures.length > 0) {
    const threatCounts = new Map<string, { count: number; maxSev: string }>();
    for (const e of m.exposures) {
      const key = e.threat;
      const existing = threatCounts.get(key);
      if (!existing) {
        threatCounts.set(key, { count: 1, maxSev: e.severity || '' });
      } else {
        existing.count++;
        if (severityOrder(e.severity) < severityOrder(existing.maxSev)) {
          existing.maxSev = e.severity || '';
        }
      }
    }

    const sorted = [...threatCounts.entries()]
      .sort((a, b) => a[1].count > b[1].count ? -1 : 1)
      .slice(0, 5);

    console.log('');
    console.log(`  ${C.bold('Top threats:')}`);
    for (const [threat, info] of sorted) {
      console.log(`    ${threat.padEnd(22)} ×${String(info.count).padEnd(4)} (${severityText(info.maxSev)})`);
    }
  }

  console.log('');
}

// ─── /exposures ──────────────────────────────────────────────────────

export function cmdExposures(args: string, ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const rows = computeExposures(ctx.model);
  let filtered = rows.filter(r => !r.mitigated && !r.accepted); // open only by default

  // Parse flags
  const parts = args.split(/\s+/).filter(Boolean);
  let showAll = false;
  for (let i = 0; i < parts.length; i++) {
    const flag = parts[i];
    const val = parts[i + 1];
    if (flag === '--asset' && val) { filtered = filtered.filter(r => r.asset.includes(val)); i++; }
    else if (flag === '--severity' && val) { filtered = filtered.filter(r => r.severity === val.toLowerCase()); i++; }
    else if (flag === '--file' && val) { filtered = filtered.filter(r => r.file.includes(val)); i++; }
    else if (flag === '--threat' && val) { filtered = filtered.filter(r => r.threat.includes(val)); i++; }
    else if (flag === '--all') { filtered = rows; showAll = true; }
  }

  // Sort by severity
  filtered.sort((a, b) => severityOrder(a.severity) - severityOrder(b.severity));

  // Cache for /show
  ctx.lastExposures = filtered.map(r => {
    const original = ctx.model!.exposures.find(e =>
      e.asset === r.asset && e.threat === r.threat && e.location.file === r.file && e.location.line === r.line
    );
    return original!;
  }).filter(Boolean);

  if (filtered.length === 0) {
    console.log(C.green('  No matching exposures found.'));
    return;
  }

  console.log('');

  const termWidth = process.stdout.columns || 100;
  const header = `  ${C.dim('#'.padEnd(4))}${C.dim('SEVERITY'.padEnd(12))}${C.dim('ASSET'.padEnd(18))}${C.dim('THREAT'.padEnd(20))}${C.dim('FILE'.padEnd(30))}${C.dim('LINE')}`;
  console.log(header);
  console.log(C.dim('  ' + '─'.repeat(Math.min(termWidth - 4, 96))));

  for (const [i, r] of filtered.entries()) {
    const num = String(i + 1).padEnd(4);
    const sev = severityTextPad(r.severity, 12);
    const asset = trunc(r.asset, 16).padEnd(18);
    const threat = trunc(r.threat, 18).padEnd(20);
    const linkedFile = fileLinkTrunc(r.file, 28, r.line, ctx.root);
    const filePad = ' '.repeat(Math.max(0, 30 - trunc(r.file, 28).length));
    const line = `  ${num}${sev}${asset}${threat}${linkedFile}${filePad}${r.line}`;
    console.log(line);
  }

  console.log('');
  const countMsg = showAll
    ? `  ${filtered.length} exposure(s) total`
    : `  ${filtered.length} open exposure(s)`;
  console.log(C.dim(countMsg + '  ·  /show <n> for detail  ·  --asset --severity --threat --file to filter'));
  console.log('');
}

// ─── /show ───────────────────────────────────────────────────────────

export function cmdShow(args: string, ctx: TuiContext): void {
  const num = parseInt(args.trim(), 10);
  if (!num || num < 1 || num > ctx.lastExposures.length) {
    console.log(C.warn(`  Usage: /show <n> where n is 1-${ctx.lastExposures.length || '?'}. Run /exposures first.`));
    return;
  }

  const exp = ctx.lastExposures[num - 1];
  console.log('');
  console.log(`  ${C.cyan('┌')} ${exp.asset} → ${exp.threat} ${severityBadge(exp.severity)}`);
  if (exp.description) {
    console.log(`  ${C.cyan('│')} ${exp.description}`);
  }
  if (exp.external_refs.length > 0) {
    console.log(`  ${C.cyan('│')} ${C.dim(exp.external_refs.join(' · '))}`);
  }
  console.log(`  ${C.cyan('│')} ${C.dim(fileLink(exp.location.file, exp.location.line, ctx.root))}`);
  console.log(`  ${C.cyan('│')}`);

  const { lines } = readCodeContext(exp.location.file, exp.location.line, ctx.root);
  for (const l of lines) {
    console.log(`  ${C.cyan('│')} ${l}`);
  }
  console.log(`  ${C.cyan('└')}`);
  console.log('');
}

// ─── /scan ───────────────────────────────────────────────────────────

export function cmdScan(ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  // D42: this printed `${annotated_symbols}/${total_symbols} symbols` — three
  // fields that share an object and nothing else. On expense-api it rendered
  // `Coverage: 105/0 symbols (100%)`: 105 annotations, a denominator that is
  // never computed, and a percentage of files. Now it says what it counts.
  const cov = describeCoverage(ctx.model);
  console.log('');
  console.log(`  ${C.bold('Coverage:')} ${cov.annotatedFiles}/${cov.sourceFiles} files annotated (${cov.percent}%)`);
  console.log(`  ${C.dim(`${cov.annotations} annotations parsed`)}`);

  // The `unannotated_critical` branch that used to live here was
  // unconditionally green: the field was hardcoded [] and is gone as of model
  // version 1.2.0. Unannotated FILES are real and already have /unannotated.
  if (ctx.model.unannotated_files.length > 0) {
    console.log(C.warn(`  ${ctx.model.unannotated_files.length} file(s) carry no annotations — /unannotated to list them`));
  }
  console.log('');
}

// ─── /assets ─────────────────────────────────────────────────────────

export function cmdAssets(ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const m = ctx.model;

  // Build asset → exposure/mitigation counts
  const assetNames = new Set<string>();
  for (const a of m.assets) assetNames.add(a.path.join('.'));
  for (const e of m.exposures) assetNames.add(e.asset);
  for (const mi of m.mitigations) assetNames.add(mi.asset);

  const sorted = [...assetNames].sort();

  console.log('');
  console.log(`  ${C.bold('Assets')} (${sorted.length})`);
  console.log('');

  for (const name of sorted) {
    const exposures = m.exposures.filter(e => e.asset === name);
    const mitigations = m.mitigations.filter(mi => mi.asset === name);
    const open = exposures.length - mitigations.length;
    const flowCount = m.flows.filter(f => f.source === name || f.target === name).length;

    let statusIcon = C.green('✓');
    if (open > 0) statusIcon = open >= 3 ? C.red('✗') : C.warn('⚠');

    console.log(`  ${statusIcon} ${C.bold(name)}`);
    console.log(`    ${C.dim('Exposures:')} ${exposures.length}  ${C.dim('Mitigated:')} ${mitigations.length}  ${C.dim('Open:')} ${open > 0 ? C.red(String(open)) : C.green('0')}  ${C.dim('Flows:')} ${flowCount}`);

    // Show threats for this asset
    const threats = new Map<string, string>();
    for (const e of exposures) {
      if (!threats.has(e.threat)) threats.set(e.threat, e.severity || 'unset');
    }
    if (threats.size > 0) {
      const threatList = [...threats.entries()]
        .sort((a, b) => severityOrder(a[1]) - severityOrder(b[1]))
        .map(([t, s]) => `${severityText(s)} ${t}`)
        .join(C.dim(' · '));
      console.log(`    ${C.dim('Threats:')} ${threatList}`);
    }
    console.log('');
  }
}

// ─── /files ──────────────────────────────────────────────────────────

export function cmdFiles(ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const m = ctx.model;

  // Collect per-file stats from all annotation sources
  const fileStats = new Map<string, { annotations: number; exposures: number; maxSev: string; threats: Set<string> }>();

  const touch = (file: string) => {
    if (!fileStats.has(file)) fileStats.set(file, { annotations: 0, exposures: 0, maxSev: 'low', threats: new Set() });
    return fileStats.get(file)!;
  };

  // Count from exposures
  for (const e of m.exposures) {
    const s = touch(e.location.file);
    s.annotations++;
    s.exposures++;
    s.threats.add(e.threat);
    if (severityOrder(e.severity) < severityOrder(s.maxSev)) s.maxSev = e.severity || 'unset';
  }
  // Count from mitigations
  for (const mi of m.mitigations) { touch(mi.location.file).annotations++; }
  // Count from other annotation types
  for (const a of m.acceptances) { touch(a.location.file).annotations++; }
  for (const t of m.transfers) { touch(t.location.file).annotations++; }
  for (const f of m.flows) { touch(f.location.file).annotations++; }

  // Sort: files with exposures first (by severity), then alphabetically
  const sorted = [...fileStats.entries()].sort((a, b) => {
    if (a[1].exposures !== b[1].exposures) return b[1].exposures - a[1].exposures;
    if (a[1].maxSev !== b[1].maxSev) return severityOrder(a[1].maxSev) - severityOrder(b[1].maxSev);
    return a[0].localeCompare(b[0]);
  });

  console.log('');
  console.log(`  ${C.bold('Annotated files')} (${sorted.length})`);
  console.log('');

  // Group by directory
  let lastDir = '';
  for (const [file, stats] of sorted) {
    const parts = file.split('/');
    const dir = parts.slice(0, -1).join('/');
    const name = parts[parts.length - 1];

    if (dir !== lastDir) {
      if (lastDir !== '') console.log('');
      console.log(`  ${C.dim(dir + '/')}`);
      lastDir = dir;
    }

    // Status indicator
    let icon = C.dim('·');
    if (stats.exposures > 0) {
      icon = severityOrder(stats.maxSev) <= 1 ? C.red('●') : C.yellow('●');
    }

    // Counts
    const expLabel = stats.exposures > 0
      ? ` ${C.red(String(stats.exposures) + ' exp')}`
      : '';
    const annLabel = C.dim(`${stats.annotations} ann`);

    // Threat badges (top 2)
    const threatList = [...stats.threats].slice(0, 2).map(t => C.dim(t)).join(C.dim(', '));
    const threatSuffix = threatList ? `  ${threatList}` : '';

    console.log(`    ${icon} ${fileLink(file, undefined, ctx.root, name)}  ${annLabel}${expLabel}${threatSuffix}`);
  }

  console.log('');
  console.log(C.dim(`  /view <file> to see annotations in a file`));
  console.log('');
}

// ─── /view ───────────────────────────────────────────────────────────

export function cmdView(args: string, ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const query = args.trim();
  if (!query) {
    console.log(C.warn('  Usage: /view <file>  (partial path match works)'));
    return;
  }

  const m = ctx.model;

  // Collect all annotations with locations
  type AnnotationEntry = {
    type: string;
    summary: string;
    severity?: string;
    file: string;
    line: number;
    refs: string[];
  };

  const allAnnotations: AnnotationEntry[] = [];

  for (const e of m.exposures) {
    allAnnotations.push({
      type: 'exposes',
      summary: `${e.asset} → ${e.threat}${e.description ? ': ' + e.description : ''}`,
      severity: e.severity,
      file: e.location.file,
      line: e.location.line,
      refs: e.external_refs,
    });
  }
  for (const mi of m.mitigations) {
    allAnnotations.push({
      type: 'mitigates',
      summary: `${mi.asset}: ${mi.threat}${mi.control ? ' via ' + mi.control : ''}`,
      file: mi.location.file,
      line: mi.location.line,
      refs: [],
    });
  }
  for (const a of m.acceptances) {
    allAnnotations.push({
      type: 'accepts',
      summary: `${a.asset}: ${a.threat}`,
      file: a.location.file,
      line: a.location.line,
      refs: [],
    });
  }
  for (const f of m.flows) {
    allAnnotations.push({
      type: 'flows',
      summary: `${f.source} → ${f.target}${f.mechanism ? ' (' + f.mechanism + ')' : ''}`,
      file: f.location.file,
      line: f.location.line,
      refs: [],
    });
  }

  // Find files matching query
  const matchingFiles = [...new Set(allAnnotations.map(a => a.file))]
    .filter(f => f.includes(query));

  if (matchingFiles.length === 0) {
    console.log(C.warn(`  No annotated files matching "${query}".`));
    console.log(C.dim('  Run /files to see all annotated files.'));
    return;
  }

  if (matchingFiles.length > 1) {
    console.log('');
    console.log(`  ${C.bold('Multiple matches')} — be more specific:`);
    for (const f of matchingFiles.slice(0, 10)) {
      console.log(`    ${fileLink(f, undefined, ctx.root)}`);
    }
    if (matchingFiles.length > 10) console.log(C.dim(`    ... and ${matchingFiles.length - 10} more`));
    console.log('');
    return;
  }

  const targetFile = matchingFiles[0];
  const fileAnns = allAnnotations
    .filter(a => a.file === targetFile)
    .sort((a, b) => a.line - b.line);

  console.log('');
  console.log(`  ${C.bold(fileLink(targetFile, undefined, ctx.root))}  ${C.dim(`(${fileAnns.length} annotations)`)}`);
  console.log(C.dim('  ' + '─'.repeat(56)));

  for (const ann of fileAnns) {
    // Type badge
    let badge: string;
    if (ann.type === 'exposes') badge = ann.severity ? severityBadge(ann.severity) : C.red(' EXP  ');
    else if (ann.type === 'mitigates') badge = C.green(' MIT  ');
    else if (ann.type === 'accepts') badge = C.yellow(' ACC  ');
    else if (ann.type === 'flows') badge = C.cyan(' FLOW ');
    else badge = C.dim(` ${ann.type.toUpperCase().padEnd(4)} `);

    console.log('');
    console.log(`  ${badge} ${ann.summary}`);
    if (ann.refs.length > 0) {
      console.log(`  ${C.dim('       ' + ann.refs.join(' · '))}`);
    }

    // Code context (±3 lines for compact view)
    const { lines } = readCodeContext(ann.file, ann.line, ctx.root, 3);
    for (const l of lines) {
      console.log(`  ${l}`);
    }
  }

  console.log('');
  console.log(C.dim('  ' + '─'.repeat(56)));
  console.log('');
}

// ─── /init ───────────────────────────────────────────────────────────

export async function cmdInit(args: string, ctx: TuiContext): Promise<void> {
  const info = detectProject(ctx.root);
  console.log(`  ${C.dim('Detected:')} ${info.language} project "${info.name}"`);

  if (info.alreadyInitialized) {
    console.log(C.warn('  .guardlink/ already exists. Skipping init.'));
    return;
  }

  // Agent selection
  let agentIds: string[] | undefined;
  if (process.stdin.isTTY) {
    agentIds = await promptAgentSelection(info.agentFiles);
  } else {
    agentIds = ['claude'];
  }

  const name = args.trim() || info.name || basename(ctx.root);
  const result = initProject({
    root: ctx.root,
    project: name,
    agentIds,
  });

  console.log('');
  for (const f of result.created) console.log(`  ${C.green('Created:')} ${f}`);
  for (const f of result.updated) console.log(`  ${C.green('Updated:')} ${f}`);
  for (const f of result.skipped) console.log(`  ${C.dim('Skipped:')} ${f}`);

  if (result.created.length > 0 || result.updated.length > 0) {
    ctx.projectName = name;
    console.log('');
    console.log(C.success('  ✓ GuardLink initialized.'));
    console.log(C.dim('  Run /annotate to add annotations, or /run if annotations already exist.'));
  }
  console.log('');
}

// ─── /parse (was /run) ───────────────────────────────────────────────

export async function cmdParse(ctx: TuiContext): Promise<void> {
  console.log(C.dim('  Parsing annotations...'));
  try {
    const { model, diagnostics } = await parseProject({ root: ctx.root, project: ctx.projectName });
    ctx.model = model;

    // Print errors/warnings
    const errors = diagnostics.filter(d => d.level === 'error');
    const warnings = diagnostics.filter(d => d.level === 'warning');
    if (errors.length > 0) {
      for (const d of errors) console.log(`  ${C.red('✗')} ${d.file}:${d.line}: ${d.message}`);
    }
    if (warnings.length > 0 && warnings.length <= 5) {
      for (const d of warnings) console.log(`  ${C.warn('⚠')} ${d.file}:${d.line}: ${d.message}`);
    } else if (warnings.length > 5) {
      console.log(`  ${C.warn('⚠')} ${warnings.length} warnings (run guardlink validate for details)`);
    }

    const grade = computeGrade(model.exposures.length, model.mitigations.length);
    console.log('');
    console.log(`  ${C.success('✓')} Parsed ${C.bold(String(model.annotations_parsed))} annotations from ${model.source_files} files`);
    console.log(`    ${model.assets.length} assets · ${model.threats.length} threats · ${model.controls.length} controls`);
    console.log(`    ${model.exposures.length} exposures · ${model.mitigations.length} mitigations · Grade: ${gradeColored(grade)}`);

    // D16: /parse reads. It used to rewrite seven tracked agent instruction
    // files on the way past, which is the same surprise `validate` had — point
    // at /sync instead of doing it unasked.
    if (model.annotations_parsed > 0) {
      console.log(C.dim(`    Run /sync to refresh agent instruction files with this model.`));
    }
    console.log('');
  } catch (err: any) {
    console.log(C.error(`  ✗ Parse failed: ${err.message}`));
  }
}

// ─── /validate ───────────────────────────────────────────────────────

export async function cmdValidate(ctx: TuiContext): Promise<void> {
  console.log(C.dim('  Checking annotations...'));
  try {
    const { model, diagnostics } = await parseProject({ root: ctx.root, project: ctx.projectName });
    ctx.model = model;

    // Dangling refs, and a directed @boundary whose side names nothing
    const danglingDiags = findDanglingRefs(model);
    const boundarySideDiags = findUnresolvedBoundarySides(model);

    // Check for @accepts without @audit (governance concern)
    const acceptAuditDiags = findAcceptedWithoutAudit(model);

    // Entitlement checks: undeclared actor (error) and uncited/inert claim (warning)
    const actorDiags = findUndeclaredActors(model);
    const agentReachDiags = findAgentReachConflicts(model);
    const ticketDiags = findTicketDiagnostics(model);
    const inertDiags = findInertEntitlements(model);
    const impreciseDiags = findImpreciseEntitlements(model);
    const partialDiags = findPartialMitigations(model);

    const allDiags = [...diagnostics, ...danglingDiags, ...boundarySideDiags, ...acceptAuditDiags, ...partialDiags, ...actorDiags, ...agentReachDiags, ...ticketDiags, ...inertDiags, ...impreciseDiags];

    // Unmitigated exposures
    const unmitigated = findUnmitigatedExposures(model);

    // Accepted-but-unmitigated exposures
    const acceptedOnly = findAcceptedExposures(model);

    // Print diagnostics
    const errors = allDiags.filter(d => d.level === 'error');
    const warnings = allDiags.filter(d => d.level === 'warning');

    if (allDiags.length > 0) {
      console.log('');
      for (const d of allDiags) {
        const icon = diagnosticIcon(d.level);
        const color = d.level === 'fatal' || d.level === 'error' ? C.error : C.warn;
        const prefix = color(`  ${icon}`);
        const loc = d.file ? `${fileLink(d.file, d.line, ctx.root)}` : '';
        console.log(`${prefix} ${d.message}${loc ? `  ${C.dim(loc)}` : ''}`);
      }
    }

    if (unmitigated.length > 0) {
      console.log('');
      console.log(C.warn(`  ${unmitigated.length} unmitigated exposure(s):`));
      for (const u of unmitigated) {
        const sev = u.severity ? severityBadge(u.severity) : C.dim('unset');
        console.log(`    ${sev} ${u.asset} → ${u.threat}  ${C.dim(fileLink(u.location.file, u.location.line, ctx.root))}`);
      }
    }

    if (acceptedOnly.length > 0) {
      console.log('');
      console.log(C.warn(`  ⚡ ${acceptedOnly.length} accepted-but-unmitigated exposure(s) (no control in code):`));
      console.log(`  ${C.dim(ACCEPTANCE_REGISTER_NOTE)}`);
      for (const a of acceptedOnly) {
        const sev = a.severity ? severityBadge(a.severity) : C.dim('unset');
        console.log(`    ${sev} ${a.asset} → ${a.threat}  ${C.dim(fileLink(a.location.file, a.location.line, ctx.root))}`);
      }
    }

    console.log('');
    if (errors.length === 0 && unmitigated.length === 0 && acceptedOnly.length === 0) {
      console.log(C.success('  ✓ All annotations valid, no unmitigated exposures.'));
    } else {
      const parts: string[] = [];
      if (errors.length > 0) parts.push(`${errors.length} error(s)`);
      if (warnings.length > 0) parts.push(`${warnings.length} warning(s)`);
      if (unmitigated.length > 0) parts.push(`${unmitigated.length} unmitigated`);
      if (acceptedOnly.length > 0) parts.push(`${acceptedOnly.length} accepted without mitigation`);
      console.log(`  ${parts.join(', ')}`);
    }
  } catch (err: any) {
    console.log(C.error(`  ✗ ${err.message}`));
  }
  console.log('');
}

// ─── /diff ───────────────────────────────────────────────────────────

export async function cmdDiff(args: string, ctx: TuiContext): Promise<void> {
  const ref = args.trim() || 'HEAD~1';
  console.log(C.dim(`  Comparing against ${ref}...`));
  try {
    const { model: current } = await parseProject({ root: ctx.root, project: ctx.projectName });
    ctx.model = current;

    let previous: ThreatModel;
    try {
      previous = await parseAtRef(ctx.root, ref, ctx.projectName);
    } catch (err: any) {
      console.log(C.error(`  ✗ Could not parse at ${ref}: ${err.message}`));
      console.log(C.dim('    Make sure you have git history and the ref exists.'));
      return;
    }

    // changedFiles lets the engine flag an @entitles whose cited authz code moved
    const diff = diffModels(previous, current, { changedFiles: getChangedFiles(ctx.root, ref), renames: await getRenamedFiles(ctx.root, ref) });
    const output = formatDiff(diff);
    console.log('');
    // Indent each line
    for (const line of output.split('\n')) {
      console.log(`  ${line}`);
    }
  } catch (err: any) {
    console.log(C.error(`  ✗ ${err.message}`));
  }
  console.log('');
}

// ─── /blame ──────────────────────────────────────────────────────────

/**
 * Attribution for the current model, read from git. Prints the same text as
 * `guardlink blame`, indented.
 *
 * @flows GitRepo -> #tui via computeBlame -- "Attribution read from blame, log -L and commit trailers"
 * @handles pii on #tui -- "Author identities printed to the terminal in the configured identity mode"
 * @comment -- "Non-mutating on purpose: ctx.model is reused by every later command, and /blame must not make /report carry attribution unasked"
 */
export async function cmdBlame(args: string, ctx: TuiContext): Promise<void> {
  if (!ctx.model) await refreshModel(ctx);
  const file = args.trim() || undefined;
  console.log(C.dim(`  Reading git history${file ? ` for ${file}` : ''}...`));
  try {
    const payload = buildBlamePayload(ctx.model!, computeBlame(ctx.root, ctx.model!, { file }), ctx.root);
    console.log('');
    for (const line of formatBlameText(payload).trimEnd().split('\n')) {
      console.log(`  ${line}`);
    }
  } catch (err: any) {
    console.log(C.error(`  ✗ ${err.message}`));
  }
  console.log('');
}

// ─── /sarif ──────────────────────────────────────────────────────────

export async function cmdSarif(args: string, ctx: TuiContext): Promise<void> {
  const outputFile = args.replace(/-o\s+/, '').trim() || null;

  if (!ctx.model) {
    console.log(C.dim('  Parsing annotations first...'));
    try {
      const { model } = await parseProject({ root: ctx.root, project: ctx.projectName });
      ctx.model = model;
    } catch (err: any) {
      console.log(C.error(`  ✗ ${err.message}`));
      return;
    }
  }

  try {
    const { diagnostics } = await parseProject({ root: ctx.root, project: ctx.projectName });
    const danglingDiags = findDanglingRefs(ctx.model);

    const sarif = generateSarif(ctx.model, diagnostics, danglingDiags, {
      includeDiagnostics: true,
      includeDanglingRefs: true,
      versionControl: readVersionControl(ctx.root),
    });

    const json = JSON.stringify(sarif, null, 2);
    const resultCount = sarif.runs[0]?.results?.length ?? 0;

    if (outputFile) {
      const outPath = resolve(ctx.root, outputFile);
      writeFileSync(outPath, json + '\n');
      console.log(C.success(`  ✓ Wrote SARIF to ${outputFile}`));
    } else {
      const defaultPath = resolve(ctx.root, 'guardlink.sarif.json');
      writeFileSync(defaultPath, json + '\n');
      console.log(C.success(`  ✓ Wrote SARIF to guardlink.sarif.json`));
    }
    console.log(C.dim(`    ${resultCount} result(s)`));
  } catch (err: any) {
    console.log(C.error(`  ✗ ${err.message}`));
  }
  console.log('');
}


// ─── /paths ──────────────────────────────────────────────────────────

/**
 * Undefended source-to-sink routes over the flow graph.
 *
 * Reads the parsed model only — no file writes, no agent, no network — which is
 * why this handler has no @exposes of its own while its neighbours in this file
 * do. `--all` widens the result to routes a control already covers.
 *
 * @comment -- "Derived query over @flows and @mitigates; every hop it prints is an existing annotation location, so a finding here cannot cite a line that was never written"
 */
export async function cmdPaths(args: string, ctx: TuiContext): Promise<void> {
  const includeMitigated = /(?:^|\s)--all(?=\s|$)/.test(args);
  const boundaryOnly = /(?:^|\s)--boundary-only(?=\s|$)/.test(args);

  if (!ctx.model) {
    console.log(C.dim('  Parsing annotations first...'));
    try {
      const { model } = await parseProject({ root: ctx.root, project: ctx.projectName });
      ctx.model = model;
    } catch (err: any) {
      console.log(C.error(`  ✗ ${err.message}`));
      return;
    }
  }

  try {
    const endpoints = classifyEndpoints(ctx.model);
    let findings = findUnmitigatedPaths(ctx.model, { includeMitigated });
    if (boundaryOnly) findings = findings.filter(f => f.crossesBoundary);

    for (const line of formatPaths(findings, endpoints, { includeMitigated }).split('\n')) {
      console.log(line ? `  ${line}` : '');
    }
  } catch (err: any) {
    console.log(C.error(`  ✗ ${err.message}`));
  }
  console.log('');
}

// ─── /model ──────────────────────────────────────────────────────────

interface ModelOption {
  id: string;
  name: string;
  desc: string;
}

const CLI_AGENT_OPTIONS: ModelOption[] = [
  { id: 'claude-code', name: 'Claude Code',  desc: 'Anthropic\'s coding agent (claude cli)' },
  { id: 'codex',       name: 'Codex CLI',    desc: 'OpenAI\'s coding agent (codex cli)' },
  { id: 'gemini',      name: 'Gemini CLI',   desc: 'Google\'s coding agent (gemini cli)' },
];

const CLI_AGENT_NAMES: Record<string, string> = {
  'claude-code': 'Claude Code',
  'codex': 'Codex CLI',
  'gemini': 'Gemini CLI',
};

/** Provider model catalogs — popular models per provider, ordered by capability */
const PROVIDER_MODELS: Record<string, ModelOption[]> = {
  anthropic: [
    { id: 'claude-sonnet-4-6',  name: 'Claude Sonnet 4.6',    desc: 'Latest, frontier coding & agents' },
    { id: 'claude-opus-4-6',    name: 'Claude Opus 4.6',      desc: 'Most intelligent, complex reasoning' },
    { id: 'claude-sonnet-4-5',  name: 'Claude Sonnet 4.5',    desc: 'Previous gen, strong all-rounder' },
    { id: 'claude-opus-4-5',    name: 'Claude Opus 4.5',      desc: 'Previous gen, deep analysis' },
    { id: 'claude-haiku-4-5',   name: 'Claude Haiku 4.5',     desc: 'Fastest, lowest cost' },
  ],
  openai: [
    { id: 'gpt-5.2',                     name: 'GPT-5.2',              desc: 'Latest flagship, smartest & most precise' },
    { id: 'gpt-5.2-pro',                 name: 'GPT-5.2 Pro',          desc: 'Enhanced GPT-5.2 for complex tasks' },
    { id: 'gpt-5',                        name: 'GPT-5',                desc: 'Frontier model with reasoning' },
    { id: 'gpt-5-mini',                  name: 'GPT-5 Mini',           desc: 'Fast and affordable' },
    { id: 'gpt-5-nano',                  name: 'GPT-5 Nano',           desc: 'Fastest, lowest cost' },
    { id: 'gpt-5.1-codex',              name: 'GPT-5.1 Codex',        desc: 'Optimized for agentic coding' },
    { id: 'o3',                           name: 'o3',                    desc: 'Reasoning model, complex analysis' },
    { id: 'o4-mini',                      name: 'o4-mini',               desc: 'Fast reasoning model' },
    { id: 'gpt-4.1',                     name: 'GPT-4.1',              desc: 'Previous gen flagship' },
    { id: 'gpt-4.1-mini',               name: 'GPT-4.1 Mini',         desc: 'Previous gen, fast' },
  ],
  google: [
    { id: 'gemini-2.5-flash',            name: 'Gemini 2.5 Flash',     desc: 'Best price-performance, reasoning' },
    { id: 'gemini-2.5-pro',              name: 'Gemini 2.5 Pro',       desc: 'Most advanced, deep reasoning & coding' },
    { id: 'gemini-2.5-flash-lite',       name: 'Gemini 2.5 Flash-Lite', desc: 'Fastest, most budget-friendly' },
    { id: 'gemini-3-flash-preview',      name: 'Gemini 3 Flash',       desc: 'Preview: frontier-class at low cost' },
    { id: 'gemini-3-pro-preview',        name: 'Gemini 3 Pro',         desc: 'Preview: state-of-the-art reasoning' },
    { id: 'gemini-3.1-pro-preview',      name: 'Gemini 3.1 Pro',       desc: 'Preview: advanced agentic & coding' },
  ],
  deepseek: [
    { id: 'deepseek-chat',               name: 'DeepSeek V3.2',        desc: 'General purpose, fast (128K context)' },
    { id: 'deepseek-reasoner',            name: 'DeepSeek R1',          desc: 'Thinking mode, best for analysis' },
  ],
  openrouter: [
    { id: 'anthropic/claude-sonnet-4-6',  name: 'Claude Sonnet 4.6',     desc: 'Anthropic via OpenRouter' },
    { id: 'anthropic/claude-opus-4-6',    name: 'Claude Opus 4.6',       desc: 'Anthropic via OpenRouter' },
    { id: 'openai/gpt-5.2',                        name: 'GPT-5.2',              desc: 'OpenAI via OpenRouter' },
    { id: 'openai/o3',                              name: 'o3',                    desc: 'OpenAI reasoning via OpenRouter' },
    { id: 'google/gemini-2.5-pro',                  name: 'Gemini 2.5 Pro',       desc: 'Google via OpenRouter' },
    { id: 'google/gemini-2.5-flash',                name: 'Gemini 2.5 Flash',     desc: 'Google via OpenRouter' },
    { id: 'deepseek/deepseek-r1',                   name: 'DeepSeek R1',          desc: 'DeepSeek via OpenRouter' },
  ],
  ollama: [
    { id: 'llama3.2',                    name: 'Llama 3.2',            desc: 'Meta, good general purpose' },
    { id: 'qwen2.5-coder:32b',           name: 'Qwen 2.5 Coder 32B',  desc: 'Best local coding model' },
    { id: 'deepseek-r1:32b',             name: 'DeepSeek R1 32B',      desc: 'Local reasoning model' },
    { id: 'gemma3:27b',                  name: 'Gemma 3 27B',          desc: 'Google, strong local model' },
    { id: 'mistral',                      name: 'Mistral 7B',           desc: 'Lightweight, fast' },
  ],
};

/** Helper to display a numbered model selection menu and return the chosen model ID */
async function pickModel(ctx: TuiContext, provider: string): Promise<string | null> {
  const models = PROVIDER_MODELS[provider];
  if (!models || models.length === 0) {
    // Fallback to free-text for unknown providers
    const model = await ask(ctx, '  Model name: ');
    return model || null;
  }

  console.log('');
  console.log('  Select model:');
  for (let i = 0; i < models.length; i++) {
    const m = models[i];
    console.log(`    ${C.bold(String(i + 1))} ${m.name.padEnd(24)} ${C.dim(m.desc)}`);
  }
  console.log(`    ${C.bold(String(models.length + 1))} ${C.dim('Custom (enter model ID manually)')}`);
  console.log('');

  const choice = await ask(ctx, `  Model [1-${models.length + 1}]: `);
  const idx = parseInt(choice, 10) - 1;

  if (idx < 0 || idx > models.length) {
    console.log(C.warn('  Cancelled.'));
    return null;
  }

  if (idx === models.length) {
    // Custom model
    const custom = await ask(ctx, '  Model ID: ');
    return custom || null;
  }

  return models[idx].id;
}

export async function cmdModel(ctx: TuiContext): Promise<void> {
  const current = resolveLLMConfig(ctx.root);
  const tuiCfg = loadTuiConfig(ctx.root);
  const source = describeConfigSource(ctx.root);

  // Show current configuration
  if (tuiCfg?.aiMode === 'cli-agent' && tuiCfg?.cliAgent) {
    const agentName = CLI_AGENT_NAMES[tuiCfg.cliAgent] || tuiCfg.cliAgent;
    console.log(`  ${C.dim('Current:')} ${agentName} ${C.dim('(CLI Agent)')}`);  
    console.log(`  ${C.dim('Source:')}  ${source}`);
    console.log('');
  } else if (current) {
    console.log(`  ${C.dim('Current:')} ${current.provider} / ${current.model}`);
    console.log(`  ${C.dim('Source:')}  ${source}`);
    console.log('');

    if (source.includes('env var')) {
      const override = await ask(ctx, '  Override with project config? (y/N): ');
      if (override.toLowerCase() !== 'y') {
        console.log(C.dim('  Keeping environment configuration.'));
        return;
      }
    }
  } else {
    console.log(C.dim('  No AI provider configured.'));
    console.log('');
  }

  // Step 1: Choose mode — CLI Agents or API
  console.log('  How would you like to use AI?');
  console.log(`    ${C.bold('1')} CLI Agents  ${C.dim('(terminal-based coding agents)')}`);
  console.log(`    ${C.bold('2')} API         ${C.dim('(direct LLM API calls)')}`);
  console.log('');

  const modeChoice = await ask(ctx, '  Choice [1-2]: ');
  const modeIdx = parseInt(modeChoice, 10);
  if (modeIdx < 1 || modeIdx > 2) {
    console.log(C.warn('  Cancelled.'));
    return;
  }

  if (modeIdx === 1) {
    // ── CLI Agent selection ──
    console.log('');
    console.log('  Select CLI Agent:');
    for (let i = 0; i < CLI_AGENT_OPTIONS.length; i++) {
      const a = CLI_AGENT_OPTIONS[i];
      console.log(`    ${C.bold(String(i + 1))} ${a.name.padEnd(16)} ${C.dim(a.desc)}`);
    }
    console.log('');

    const agentChoice = await ask(ctx, `  Agent [1-${CLI_AGENT_OPTIONS.length}]: `);
    const agentIdx = parseInt(agentChoice, 10) - 1;
    if (agentIdx < 0 || agentIdx >= CLI_AGENT_OPTIONS.length) {
      console.log(C.warn('  Cancelled.'));
      return;
    }

    const selectedAgent = CLI_AGENT_OPTIONS[agentIdx];
    saveTuiConfig(ctx.root, {
      aiMode: 'cli-agent',
      cliAgent: selectedAgent.id,
    });

    console.log('');
    console.log(`  ${C.success('✓')} Configured: ${C.bold(selectedAgent.name)} ${C.dim('(CLI Agent)')}`);
    console.log(C.dim('    Saved to .guardlink/config.json'));
    console.log(C.dim(`    Use /threat-report or /annotate — they will launch ${selectedAgent.name} automatically.`));
    console.log('');
  } else {
    // ── API provider selection ──
    const providers: ModelOption[] = [
      { id: 'anthropic',   name: 'Anthropic',   desc: 'Claude Sonnet 4.6, Opus 4.6, Haiku 4.5' },
      { id: 'openai',      name: 'OpenAI',      desc: 'GPT-5.2, o3, o4-mini, GPT-5.1 Codex' },
      { id: 'google',      name: 'Google',       desc: 'Gemini 2.5 Flash/Pro, Gemini 3 Pro' },
      { id: 'deepseek',    name: 'DeepSeek',    desc: 'DeepSeek V3.2, R1 reasoning' },
      { id: 'openrouter',  name: 'OpenRouter',  desc: 'Multi-provider gateway' },
      { id: 'ollama',      name: 'Ollama',      desc: 'Local models (Llama, Qwen, Gemma)' },
    ];
    console.log('');
    console.log('  Select provider:');
    for (let i = 0; i < providers.length; i++) {
      const p = providers[i];
      console.log(`    ${C.bold(String(i + 1))} ${p.name.padEnd(14)} ${C.dim(p.desc)}`);
    }
    console.log('');

    const choice = await ask(ctx, `  Provider [1-${providers.length}]: `);
    const idx = parseInt(choice, 10) - 1;
    if (idx < 0 || idx >= providers.length) {
      console.log(C.warn('  Cancelled.'));
      return;
    }

    const provider = providers[idx].id as import('../analyze/llm.js').LLMProvider;

    // Model selection — numbered menu
    const modelId = await pickModel(ctx, provider);
    if (!modelId) return;

    // API key
    let apiKey = '';
    if (provider !== 'ollama') {
      console.log('');
      apiKey = await ask(ctx, '  API Key: ');
      if (!apiKey) {
        console.log(C.warn('  Cancelled — no API key provided.'));
        return;
      }
    } else {
      apiKey = 'ollama-local';
    }

    saveTuiConfig(ctx.root, {
      aiMode: 'api',
      provider,
      model: modelId,
      apiKey,
    });

    const displayKey = apiKey.length > 8 ? apiKey.slice(0, 6) + '•'.repeat(8) : '•'.repeat(8);
    // Find display name for the model
    const modelEntry = PROVIDER_MODELS[provider]?.find(m => m.id === modelId);
    const modelDisplay = modelEntry ? `${modelEntry.name} (${modelId})` : modelId;
    console.log('');
    console.log(`  ${C.success('✓')} Configured: ${C.bold(modelDisplay)}`);
    console.log(`    Provider: ${providers[idx].name}  Key: ${displayKey}`);
    console.log(C.dim('    Saved to .guardlink/config.json'));
    console.log('');
  }
}

// ─── /threat-report ──────────────────────────────────────────────────

/**
 * Build the full analysis prompt for CLI agents.
 * Includes system prompt, serialized model, project context, code snippets,
 * and instructions to read source code.
 */
function buildAgentAnalysisPrompt(
  root: string,
  model: ThreatModel,
  fw: AnalysisFramework,
  customPrompt: string | undefined,
  reportLabel: string,
): string {
  const modelJson = serializeModel(model);
  const projectContext = buildProjectContext(root);
  const codeSnippets = extractCodeSnippets(root, model);
  const systemPrompt = FRAMEWORK_PROMPTS[fw];
  const userMessage = buildUserMessage(modelJson, fw, customPrompt, projectContext || undefined, codeSnippets || undefined);

  return `You are analyzing a codebase with GuardLink security annotations.
You have access to the full source code in the current directory.

${systemPrompt}

## Task
Read the source code and GuardLink annotations, then produce a thorough ${reportLabel}.

## Threat Model (serialized from annotations)
${userMessage}

## Instructions
1. Read the actual source files to understand the code — don't just rely on the serialized model above
2. Cross-reference the annotations with the real code to validate findings
3. Produce the full report as markdown
4. Be specific — reference actual files, functions, and line numbers from the codebase
5. Output ONLY the markdown report content — do NOT add any metadata comments, save confirmations, or file path messages
6. Do NOT include lines like "Generated by...", "Agent:", "Project:", or "The report file write was blocked..."`;
}

/**
 * Save inline agent output as a threat report markdown file.
 */
function saveInlineReport(
  root: string,
  content: string,
  fw: AnalysisFramework,
  agentName: string,
  project: string,
  annotationCount: number,
): string {
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const reportsDir = resolve(root, '.guardlink', 'threat-reports');
  if (!existsSync(reportsDir)) mkdirSync(reportsDir, { recursive: true });

  const filename = `${timestamp}-${fw}.md`;
  const filepath = resolve(reportsDir, filename);

  const cleanedContent = cleanCliArtifacts(content);

  const header = `---
framework: ${fw}
label: ${FRAMEWORK_LABELS[fw]}
model: ${agentName}
timestamp: ${new Date().toISOString()}
project: ${project}
annotations: ${annotationCount}
---

# ${FRAMEWORK_LABELS[fw]}

> Generated by \`guardlink threat-report ${fw}\` on ${new Date().toISOString().slice(0, 10)}
> Agent: ${agentName} | Project: ${project} | Annotations: ${annotationCount}

`;

  writeFileSync(filepath, header + cleanedContent + '\n');
  return `.guardlink/threat-reports/${filename}`;
}

export async function cmdThreatReport(args: string, ctx: TuiContext): Promise<void> {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  // Parse any explicit --agent flag override
  const { agent: flagAgent, cleanArgs } = parseAgentFlag(args);
  const input = cleanArgs.trim();
  const validFrameworks = ['stride', 'dread', 'pasta', 'attacker', 'rapid', 'general'];

  // Show help when no arguments given
  if (!input) {
    console.log('');
    console.log(`  ${C.bold('Threat report frameworks:')}`);
    for (const fw of validFrameworks) {
      console.log(`    ${C.bold('/threat-report ' + fw.padEnd(12))} ${C.dim(FRAMEWORK_LABELS[fw as AnalysisFramework])}`);
    }
    console.log('');
    console.log(`  ${C.bold('Custom prompt:')}`);
    console.log(C.dim('    /threat-report <any text>   Uses your text as the analysis prompt'));
    console.log(C.dim('    Example: /threat-report Create a comprehensive report mixing STRIDE and DREAD'));
    console.log('');
    console.log(C.dim('  Uses the AI provider configured via /model (API or CLI agent).'));
    console.log(C.dim('  Override with: --claude-code  --codex  --gemini  --clipboard'));
    console.log('');
    return;
  }

  // Determine framework vs custom prompt
  const inputLower = input.toLowerCase();
  const isStandard = validFrameworks.includes(inputLower);
  const fw = (isStandard ? inputLower : 'general') as AnalysisFramework;
  const customPrompt = isStandard ? undefined : input;
  const reportLabel = customPrompt ? 'Custom Threat Analysis' : FRAMEWORK_LABELS[fw];

  // ── Resolve execution method ──
  // Priority: explicit --flag > /model config > env-var API
  const tuiCfg = loadTuiConfig(ctx.root);

  // Resolve the agent to use (flag override or configured CLI agent)
  let agent: AgentEntry | null = flagAgent;
  if (!agent && tuiCfg?.aiMode === 'cli-agent' && tuiCfg?.cliAgent) {
    agent = AGENTS.find(a => a.id === tuiCfg.cliAgent) || null;
  }

  // ── Path 1: CLI Agent (inline, non-interactive) ──
  if (agent && agent.cmd) {
    const analysisPrompt = buildAgentAnalysisPrompt(ctx.root, ctx.model, fw, customPrompt, reportLabel);

    console.log(`  ${C.dim('Generating')} ${reportLabel} ${C.dim('via')} ${agent.name} ${C.dim('(inline)...')}`);
    console.log(C.dim(`    Annotations: ${ctx.model.annotations_parsed} | Exposures: ${ctx.model.exposures.length}`));
    console.log('');

    const result = await launchAgentInline(
      agent,
      analysisPrompt,
      ctx.root,
      (text) => process.stdout.write(text),
    );

    if (result.error) {
      console.log(C.error(`\n  ✗ ${result.error}`));
      console.log('');
      return;
    }

    process.stdout.write('\n');

    // Save the agent's output as a report
    if (result.content.trim()) {
      const savedTo = saveInlineReport(
        ctx.root, result.content, fw, agent.name,
        ctx.model.project, ctx.model.annotations_parsed,
      );
      console.log('');
      console.log(`  ${C.success('✓')} Report saved to ${savedTo}`);
    }
    console.log('');
    return;
  }

  // ── Path 2: Clipboard / IDE agent (copy prompt, open app) ──
  if (agent && !agent.cmd) {
    const analysisPrompt = buildAgentAnalysisPrompt(ctx.root, ctx.model, fw, customPrompt, reportLabel);

    const result = launchAgent(agent, analysisPrompt, ctx.root);
    if (result.clipboardCopied) {
      console.log(C.success(`  ✓ Prompt copied to clipboard (${analysisPrompt.length.toLocaleString()} chars)`));
    }
    if (result.launched && agent.app) {
      console.log(`  ${C.success('✓')} ${agent.name} launched with project: ${ctx.projectName}`);
      console.log(`\n  Paste (Cmd+V) the prompt in ${agent.name}.`);
    } else if (result.error) {
      console.log(C.error(`  ✗ ${result.error}`));
    }
    console.log('');
    return;
  }

  // ── Path 3: Direct API call ──
  const llmConfig = resolveLLMConfig(ctx.root);
  if (!llmConfig) {
    console.log(C.warn('  No AI provider configured. Run /model first.'));
    console.log(C.dim('  Or set ANTHROPIC_API_KEY / OPENAI_API_KEY in environment.'));
    console.log(C.dim('  Or use: /threat-report <prompt> --claude-code'));
    return;
  }

  console.log(`  ${C.dim('Generating')} ${reportLabel} ${C.dim('with')} ${llmConfig.model}${C.dim('...')}`);
  console.log(C.dim(`    Annotations: ${ctx.model.annotations_parsed} | Exposures: ${ctx.model.exposures.length}`));
  console.log('');

  try {
    const result = await generateThreatReport({
      root: ctx.root,
      model: ctx.model,
      framework: fw,
      llmConfig,
      customPrompt,
      stream: true,
      onChunk: (text) => process.stdout.write(text),
    });

    process.stdout.write('\n');
    console.log('');
    console.log(`  ${C.success('✓')} Report saved to ${result.savedTo}`);
    if (result.inputTokens || result.outputTokens) {
      console.log(C.dim(`    Tokens: ${result.inputTokens || '?'} in / ${result.outputTokens || '?'} out`));
    }
    console.log('');
  } catch (err: any) {
    console.log(C.error(`\n  ✗ Threat report failed: ${err.message}`));
    console.log('');
  }
}

// ─── /threat-reports ─────────────────────────────────────────────────

export function cmdThreatReports(ctx: TuiContext): void {
  const reports = listThreatReports(ctx.root);
  if (reports.length === 0) {
    console.log('');
    console.log(C.dim('  No saved threat reports yet.'));
    console.log(C.dim('  Run /threat-report <framework> to generate one.'));
    console.log('');
    return;
  }

  console.log('');
  console.log(C.bold(`  ${reports.length} saved threat report(s)`));
  console.log('');

  for (const r of reports) {
    const model = r.model ? C.dim(` (${r.model})`) : '';
    const dirLabel = r.dirName || 'threat-reports';
    const path = `.guardlink/${dirLabel}/${r.filename}`;
    console.log(`  ${C.cyan(r.timestamp)}  ${C.bold(r.label)}${model}`);
    console.log(`    ${C.dim(fileLink(path, undefined, ctx.root))}`);
  }
  console.log('');
}

// ─── /annotate ───────────────────────────────────────────────────────

export async function cmdAnnotate(args: string, ctx: TuiContext): Promise<void> {
  const { mode: annotationMode, cleanArgs: argsWithoutMode, error: modeError } = parseAnnotationModeFlag(args);
  if (modeError) {
    console.log(C.warn(`  ${modeError}`));
    return;
  }
  const { agent: flagAgent, cleanArgs } = parseAgentFlag(argsWithoutMode);

  if (!cleanArgs.trim()) {
    console.log(C.warn('  Usage: /annotate <prompt> [--mode inline|external] [--claude-code|--codex|--gemini|--cursor|--windsurf|--clipboard]'));
    console.log(C.dim('  Example: /annotate "annotate auth endpoints for OWASP Top 10" --mode external --claude-code'));
    return;
  }

  console.log('');

  // Resolve agent: flag takes priority, otherwise interactive picker
  const agent = flagAgent || await pickAgent(ctx);
  if (!agent) return;

  // The optional code graph's entry-point worklist; nothing when none is installed
  const worklist = await loadWorklist(ctx.root, ctx.model);
  const graphLine = worklistSummaryLine(worklist);
  if (graphLine) console.log(C.dim(`  ${graphLine}`));

  // Build context prompt using shared builder
  const reachCheck = worklist.status === 'available' ? await loadReachCheck(ctx.root) : null;
  const prompt = buildAnnotatePrompt(cleanArgs.trim(), ctx.root, ctx.model, annotationMode, undefined, worklist, reachCheck);

  // For terminal agents: foreground spawn (agent takes over terminal)
  if (agent.cmd) {
    const copied = copyToClipboard(prompt);
    if (copied) {
      console.log(C.success(`  ✓ Prompt copied to clipboard (${prompt.length.toLocaleString()} chars)`));
    }
    console.log(`  ${C.dim('Launching')} ${agent.name} ${C.dim('in foreground...')}`);
    console.log(`  ${C.dim('Exit the agent to return to GuardLink TUI.')}`);
    console.log('');

    const result = launchAgent(agent, prompt, ctx.root);

    if (result.error) {
      console.log(C.error(`  ✗ ${result.error}`));
      if (result.clipboardCopied) {
        console.log(C.dim('  Prompt is on your clipboard — paste it manually.'));
      }
    } else {
      console.log('');
      // D31 — a non-zero exit is a failed run, not a finished one.
      if (result.exitCode != null && result.exitCode !== 0) {
        console.log(C.error(`  ✗ ${agent.name} exited with code ${result.exitCode}.`));
      } else {
        console.log(C.success(`  ✓ ${agent.name} session ended.`));
      }
      console.log(`  Run ${C.bold('/parse')} to update the threat model.`);
    }
  } else {
    // IDE or clipboard — copies + opens app
    const result = launchAgent(agent, prompt, ctx.root);

    if (result.clipboardCopied) {
      console.log(C.success(`  ✓ Prompt copied to clipboard (${prompt.length.toLocaleString()} chars)`));
    }

    if (result.launched && agent.app) {
      console.log(`  ${C.success('✓')} ${agent.name} launched with project: ${ctx.projectName}`);
      console.log('');
      console.log(`  ${C.bold('1.')} In ${agent.name}, open the AI Chat/Composer panel`);
      console.log(`  ${C.bold('2.')} ${C.green('Paste (Cmd+V)')} the prompt`);
      console.log(`  ${C.bold('3.')} When done, run ${C.bold('/parse')} to update the model`);
    } else if (result.error) {
      console.log(C.error(`  ✗ ${result.error}`));
    } else if (agent.id === 'clipboard') {
      console.log(C.dim('  Paste the prompt into your preferred AI tool.'));
      console.log(`  When done, run ${C.bold('/parse')} to update the model.`);
    }
  }
  console.log('');
}

// ─── Freeform AI Chat ────────────────────────────────────────────────

export async function cmdChat(text: string, ctx: TuiContext): Promise<void> {
  const tuiCfg = loadTuiConfig(ctx.root);
  const llmConfig = resolveLLMConfig(ctx.root);

  const useAgent = tuiCfg?.aiMode === 'cli-agent' && !!tuiCfg?.cliAgent;

  if (!useAgent && !llmConfig) {
    console.log(C.warn('  No AI provider configured. Run /model first, or set an API key in environment.'));
    return;
  }

  // Build system prompt with model context
  const systemPrompt = `You are a security expert helping a developer understand their project's threat model.
Answer concisely and directly. Reference specific assets, threats, and exposures from the model when relevant.
Keep responses under 500 words unless the user asks for detail.`;

  let userMessage = text;
  if (ctx.model) {
    // Serialize compact model for context
    const compact: any = {
      project: ctx.model.project,
      annotations: ctx.model.annotations_parsed,
      assets: ctx.model.assets.map(a => a.path.join('.')),
      threats: ctx.model.threats.map(t => ({ name: t.name, id: t.id, severity: t.severity })),
      exposures: ctx.model.exposures.map(e => ({ asset: e.asset, threat: e.threat, severity: e.severity, file: e.location.file })),
      mitigations: ctx.model.mitigations.map(m => ({ asset: m.asset, threat: m.threat, control: m.control })),
      controls: ctx.model.controls.map(c => ({ name: c.name, id: c.id })),
      flows: ctx.model.flows.map(f => ({ source: f.source, target: f.target, mechanism: f.mechanism })),
    };
    userMessage = `Threat model context:\n${JSON.stringify(compact, null, 2)}\n\nUser question: ${text}`;
  }

  if (useAgent) {
    const agent = AGENTS.find(a => a.id === tuiCfg.cliAgent);
    if (!agent) {
      console.log(C.error(`  ✗ Configured agent ${tuiCfg.cliAgent} not found.`));
      return;
    }

    console.log('');
    console.log(C.dim(`  Thinking via ${agent.name}...`));
    console.log('');

    const prompt = `${systemPrompt}\n\n${userMessage}`;

    const result = await launchAgentInline(
      agent,
      prompt,
      ctx.root,
      (chunk) => process.stdout.write(chunk),
    );

    if (result.error) {
      console.log(C.error(`\n  ✗ AI request failed: ${result.error}`));
    } else {
      console.log('\n');
    }
  } else {
    console.log('');
    console.log(C.dim(`  Thinking via ${llmConfig!.model}...`));
    console.log('');

    try {
      const { chatCompletion } = await import('../analyze/llm.js');
      await chatCompletion(
        llmConfig!,
        systemPrompt,
        userMessage,
        (chunk) => process.stdout.write(chunk),
      );

      process.stdout.write('\n\n');
    } catch (err: any) {
      console.log(C.error(`  ✗ AI request failed: ${err.message}`));
      console.log('');
    }
  }
}

// ─── /clear ──────────────────────────────────────────────────────

export async function cmdClear(args: string, ctx: TuiContext): Promise<void> {
  const includeDefinitions = args.includes('--include-definitions');
  const isDryRun = args.includes('--dry-run');

  console.log(C.dim('  Scanning for annotations...'));
  const preview = await clearAnnotations({
    root: ctx.root,
    dryRun: true,
    includeDefinitions,
  });

  if (preview.totalRemoved === 0) {
    console.log('');
    console.log(C.dim('  No GuardLink annotations found in source files.'));
    console.log('');
    return;
  }

  console.log('');
  console.log(`  Found ${C.bold(String(preview.totalRemoved))} annotation line(s) across ${C.bold(String(preview.modifiedFiles.length))} file(s):`);
  console.log('');
  for (const [file, count] of preview.perFile) {
    console.log(`    ${file}  ${C.dim(`(${count} line${count > 1 ? 's' : ''})`)}`);
  }
  console.log('');

  if (isDryRun) {
    console.log(C.dim('  (dry run) No files were modified.'));
    console.log('');
    return;
  }

  const answer = await ask(ctx, `  ${C.warn('⚠')}  Remove all annotations? This cannot be undone. (y/N): `);
  if (answer.trim().toLowerCase() !== 'y') {
    console.log(C.dim('  Cancelled.'));
    console.log('');
    return;
  }

  const result = await clearAnnotations({
    root: ctx.root,
    dryRun: false,
    includeDefinitions,
  });

  console.log('');
  console.log(`  ${C.success('✓')} Removed ${C.bold(String(result.totalRemoved))} annotation line(s) from ${result.modifiedFiles.length} file(s).`);
  console.log(C.dim('    Run /annotate to re-annotate from scratch, or /parse to update the model.'));

  ctx.model = null;
  ctx.lastExposures = [];
  console.log('');
}

// ─── /sync ───────────────────────────────────────────────────────

export async function cmdSync(ctx: TuiContext): Promise<void> {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  console.log(C.dim('  Syncing agent instruction files with current threat model...'));
  console.log('');

  const result = syncAgentFiles({ root: ctx.root, model: ctx.model });

  if (result.updated.length > 0) {
    console.log(`  ${C.success('✓')} Updated ${C.bold(String(result.updated.length))} agent instruction file(s):`);
    console.log('');
    for (const f of result.updated) {
      console.log(`    ${f}`);
    }
  }
  if (result.skipped.length > 0) {
    console.log('');
    console.log(C.dim(`  Skipped: ${result.skipped.join(', ')}`));
  }

  console.log('');
  console.log(C.dim('  Each block is stamped with this model; guardlink validate warns when one goes stale.'));
  console.log('');
}

// ─── /unannotated ────────────────────────────────────────────────────

export function cmdUnannotated(ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const files = ctx.model.unannotated_files;
  if (files.length === 0) {
    console.log(`\n  ${C.success('✓')} All source files have GuardLink annotations.\n`);
    return;
  }

  console.log(`\n  ${C.warn('⚠')} ${C.bold(String(files.length))} source file(s) with no annotations:\n`);
  for (const f of files) {
    console.log(`    ${f}`);
  }
  console.log(`\n  ${C.dim('Not all files need annotations — only those that touch security boundaries.')}`);
  console.log('');
}

// ─── /review ─────────────────────────────────────────────────────────

export async function cmdReview(args: string, ctx: TuiContext): Promise<void> {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  let exposures = getReviewableExposures(ctx.model);

  // Parse severity filter from args (e.g., "/review critical,high")
  if (args) {
    const allowed = new Set(args.split(',').map(s => s.trim().toLowerCase()));
    exposures = exposures.filter(e => allowed.has(e.exposure.severity || 'low'));
    exposures = exposures.map((e, i) => ({ ...e, index: i + 1 }));
  }

  if (exposures.length === 0) {
    console.log(`\n  ${C.success('✓')} No unmitigated exposures to review.\n`);
    return;
  }

  // A name and a horizon, once, up front. Neither is defaulted for the reviewer:
  // this path used to hand `applyReviewAction` an acceptance with no author and
  // no expiry at all, which the writer refuses — so /review could not accept
  // anything. Asking is the fix, and asking is also the rule: an acceptance is a
  // named human signing for a risk until a date they chose.
  const policy = readAcceptancePolicy(ctx.root);
  const suggestion = identitySuggestion(ctx.root);
  let reviewer: string | undefined;
  while (!reviewer) {
    reviewer = explicitDecider(await ask(ctx, suggestion
      ? `    Your name — recorded with every decision. git says "${suggestion}", Enter to sign as that: `
      : '    Your name (recorded with every decision): ')) || suggestion;
  }

  console.log(`\n  ${C.bold('guardlink review')} — ${exposures.length} unmitigated exposure(s), deciding as ${reviewer}`);
  console.log(`  ${C.dim(ACCEPTANCE_REGISTER_NOTE)}\n`);

  const results: ReviewResult[] = [];

  for (const reviewable of exposures) {
    const e = reviewable.exposure;
    const sev = severityText(e.severity || 'low');
    console.log(`  ${C.bold(`[${reviewable.index}/${exposures.length}]`)} ${e.asset} → ${e.threat} ${sev}`);
    console.log(`    File: ${fileLink(e.location.file, e.location.line)}`);
    console.log(`    Exposure: ${C.dim('"' + (e.description || 'no description') + '"')}`);
    console.log('');
    console.log(`    ${C.bold('a')} Accept    ${C.dim('— risk acknowledged and intentional')}`);
    console.log(`    ${C.bold('r')} Remediate ${C.dim('— mark as planned fix')}`);
    console.log(`    ${C.bold('s')} Skip      ${C.dim('— leave open for now')}`);
    console.log(`    ${C.bold('q')} Quit`);
    console.log('');

    const choice = (await ask(ctx, '    Choice [a/r/s/q]: ')).toLowerCase();

    if (choice === 'q') {
      console.log(`\n  ${C.dim('Review ended.')}\n`);
      break;
    }

    if (choice === 'a') {
      // Re-prompt on refusal rather than validating here: the rule lives in
      // applyReviewAction, so every writer gets the same one.
      let accepted = false;
      while (!accepted) {
        let justification = '';
        while (!justification) {
          justification = await ask(ctx, `    Justification (required, min ${policy.min_justification} chars): `);
          if (!justification) console.log(C.warn('    ⚠  Justification is mandatory for acceptance.'));
        }
        // The suggestion is the SHORT horizon, never the ceiling: pressing Enter
        // must not be the way to take the longest lease the policy allows.
        const suggested = horizonFrom(policy.default_horizon_days);
        const typed = await ask(ctx, `    Expires [YYYY-MM-DD, blank for ${suggested}`
          + ` — ${policy.default_horizon_days} days; the ceiling is ${policy.max_horizon_days}]: `);
        const until = typed || suggested;
        try {
          const result = await applyReviewAction(ctx.root, reviewable,
            { decision: 'accept', justification, by: reviewer, until }, { policy });
          results.push(result);
          console.log(`    ${C.success('✓')} Accepted by ${reviewer} until ${until} — ${result.linesInserted} line(s) written\n`);
          accepted = true;
        } catch (err) {
          if (!(err instanceof ReviewRejected)) throw err;
          console.log(C.warn(`    ⚠  ${err.message}`));
        }
      }
    } else if (choice === 'r') {
      let note = '';
      while (!note) {
        note = await ask(ctx, '    Remediation note (required): ');
        if (!note) console.log(C.warn('    ⚠  Remediation note is mandatory.'));
      }
      const result = await applyReviewAction(ctx.root, reviewable, { decision: 'remediate', justification: note, by: reviewer }, { policy });
      results.push(result);
      console.log(`    ${C.success('✓')} Marked for remediation — ${result.linesInserted} line(s) written\n`);
    } else {
      results.push({ exposure: reviewable, action: { decision: 'skip', justification: '' }, linesInserted: 0, targetFile: reviewable.exposure.location.file });
      console.log(`    ${C.dim('— Skipped')}\n`);
    }
  }

  if (results.length > 0) {
    console.log(`\n  ${summarizeReview(results)}`);

    // Re-parse and sync if annotations were written
    if (results.some(r => r.linesInserted > 0)) {
      await refreshModel(ctx);
      try {
        const syncResult = syncAgentFiles({ root: ctx.root, model: ctx.model });
        if (syncResult.updated.length > 0) console.log(`  ${C.dim('↻ Synced')} ${syncResult.updated.length} agent instruction file(s)`);
      } catch {}
    }
  }
  console.log('');
}

// ─── /report ─────────────────────────────────────────────────────────

export async function cmdReport(ctx: TuiContext): Promise<void> {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const report = generateReport(ctx.model);
  const outFile = resolve(ctx.root, 'threat-model.md');
  const { writeFile } = await import('node:fs/promises');
  await writeFile(outFile, report + '\n');
  console.log(`  ${C.success('✓')} Report written to threat-model.md`);

  // Also write JSON
  const jsonFile = resolve(ctx.root, 'threat-model.json');
  await writeFile(jsonFile, JSON.stringify(ctx.model, null, 2) + '\n');
  console.log(`  ${C.success('✓')} JSON written to threat-model.json`);
  console.log('');
}

// ─── /dashboard ──────────────────────────────────────────────────────

/**
 * @comment -- "/dashboard opens the written file with spawn and an argument array; the project path never passes through a shell"
 */
export async function cmdDashboard(ctx: TuiContext): Promise<void> {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const analyses = loadThreatReportsForDashboard(ctx.root);
  const html = generateDashboardHTML(ctx.model, ctx.root, analyses);
  const outFile = resolve(ctx.root, 'threat-dashboard.html');
  const { writeFile } = await import('node:fs/promises');
  await writeFile(outFile, html);
  console.log(`  ${C.success('✓')} Dashboard generated: threat-dashboard.html`);

  // Open in browser
  // An argument array, never a command line: outFile carries the project
  // path, and a directory name may hold quotes or `$`.
  try {
    const { spawn } = await import('node:child_process');
    const opener = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'explorer.exe' : 'xdg-open';
    const child = spawn(opener, [outFile], { stdio: 'ignore', detached: true });
    child.on('error', () => { /* no opener on this system; the path is printed above */ });
    child.unref();
    console.log(C.dim('    Opened in browser.'));
  } catch {
    console.log(C.dim('    Open the file in your browser.'));
  }
  console.log('');
}

// ─── /workspace ──────────────────────────────────────────────────────

export function cmdWorkspace(ctx: TuiContext): void {
  const config = loadWorkspaceConfig(ctx.root);
  if (!config) {
    console.log('');
    console.log(C.warn('  This repo is not part of a workspace.'));
    console.log(C.dim('  Use /link to create one, or guardlink link-project in the CLI.'));
    console.log('');
    return;
  }

  console.log('');
  console.log(`  ${C.bold('Workspace:')} ${config.workspace}`);
  console.log(`  ${C.bold('This repo:')} ${config.this_repo}`);
  console.log('');
  console.log(`  ${C.bold('Linked repos')} (${config.repos.length}):`);
  for (const r of config.repos) {
    const isSelf = r.name === config.this_repo ? C.dim(' (this)') : '';
    const reg = r.registry ? C.dim(` → ${r.registry}`) : '';
    console.log(`    ${r.name === config.this_repo ? C.green('●') : C.cyan('○')} ${r.name}${isSelf}${reg}`);
  }
  console.log('');
  console.log(C.dim('  /merge to combine reports · /link --add to add a repo · /link --remove to remove'));
  console.log('');
}

// ─── /feature ────────────────────────────────────────────────────────

export function cmdFeature(args: string, ctx: TuiContext): void {
  if (!ctx.model) {
    console.log(C.warn('  No threat model. Run /parse first.'));
    return;
  }

  const features = listFeatures(ctx.model);
  if (features.length === 0) {
    console.log('  No @feature annotations found.');
    console.log(C.dim('  Tag code with: // @feature "Feature Name" -- "description"'));
    console.log('');
    return;
  }

  const name = args.trim();
  if (name) {
    // Show detail for specific feature
    const filtered = filterByFeature(ctx.model, [name]);
    const total = filtered.assets.length + filtered.threats.length +
      filtered.controls.length + filtered.mitigations.length + filtered.exposures.length +
      filtered.confirmed.length + filtered.flows.length + filtered.boundaries.length;

    if (total === 0) {
      console.log(C.warn(`  No annotations found for feature "${name}".`));
      console.log(`  Available: ${features.map(f => `"${f}"`).join(', ')}`);
      console.log('');
      return;
    }

    console.log(`  Feature: ${C.bold(`"${name}"`)}`);
    console.log('');
    console.log(`    Assets:       ${filtered.assets.length}`);
    console.log(`    Threats:      ${filtered.threats.length}`);
    console.log(`    Controls:     ${filtered.controls.length}`);
    console.log(`    Mitigations:  ${filtered.mitigations.length}`);
    console.log(`    Exposures:    ${filtered.exposures.length}`);
    if (filtered.confirmed.length > 0) console.log(`    Confirmed:    ${filtered.confirmed.length} 🔴`);
    if ((filtered.verified || []).length > 0) console.log(`    Held:         ${filtered.verified!.length} 🟢`);
    console.log(`    Flows:        ${filtered.flows.length}`);
    console.log(`    Boundaries:   ${filtered.boundaries.length}`);

    if (filtered.exposures.length > 0) {
      console.log('');
      console.log(`    ${C.bold('Exposures:')}`);
      for (const e of filtered.exposures) {
        console.log(`      ${e.asset} → ${e.threat} ${severityBadge(e.severity || 'unset')} (${fileLink(e.location.file, e.location.line)})`);
      }
    }
    console.log('');
    return;
  }

  // List all features
  const summaries = getFeatureSummaries(ctx.model);
  console.log(`  ${C.bold('Features:')}`);
  console.log('');
  for (const s of summaries) {
    const files = s.files.length === 1 ? '1 file' : `${s.files.length} files`;
    const exposureInfo = s.exposures > 0 ? C.red(` | ${s.exposures} exposure(s)`) : '';
    const confirmedInfo = s.confirmed > 0 ? C.red(` | ${s.confirmed} confirmed`) : '';
    console.log(`    ${C.cyan(`"${s.name}"`)}  (${files}, ${s.annotations} annotations${exposureInfo}${confirmedInfo})`);
    for (const f of s.files) {
      console.log(`      → ${C.dim(f)}`);
    }
  }
  console.log('');
  console.log(C.dim(`  ${features.length} feature(s) total. Use /feature <name> for detail.`));
  console.log('');
}

// ─── /link ───────────────────────────────────────────────────────────

export async function cmdLink(args: string, ctx: TuiContext): Promise<void> {
  const parts = args.trim().split(/\s+/).filter(Boolean);

  // Parse flags
  let addPath: string | undefined;
  let removeName: string | undefined;
  let workspace = 'workspace';
  let registry: string | undefined;
  const repoPaths: string[] = [];

  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (p === '--add' && parts[i + 1]) { addPath = parts[++i]; }
    else if (p === '--remove' && parts[i + 1]) { removeName = parts[++i]; }
    else if ((p === '-w' || p === '--workspace') && parts[i + 1]) { workspace = parts[++i]; }
    else if ((p === '-r' || p === '--registry') && parts[i + 1]) { registry = parts[++i]; }
    else { repoPaths.push(p); }
  }

  if (removeName) {
    // ── Remove mode ──
    console.log(C.dim(`  Removing "${removeName}" from workspace...`));
    const result = removeFromWorkspace({
      repoName: removeName,
      existingRepoPath: ctx.root,
    });

    for (const name of result.updated) console.log(`  ${C.green('↻')} ${name} — updated`);
    for (const f of result.agentFilesUpdated) {
      if (f.includes('(cleaned)')) console.log(`  ${C.dim('🧹')} ${f}`);
    }
    for (const s of result.skipped) console.log(`  ${C.warn('✗')} ${s.name} — ${s.reason}`);

    if (result.updated.length > 0) {
      console.log('');
      console.log(C.success(`  ✓ Removed "${removeName}", updated ${result.updated.length} repo(s)`));
    }
  } else if (addPath) {
    // ── Add mode (--from is implicit: ctx.root) ──
    console.log(C.dim(`  Adding ${addPath} to workspace...`));
    const result = addToWorkspace({
      newRepoPath: resolve(addPath),
      existingRepoPath: ctx.root,
      registry,
    });

    for (const name of result.initialized) console.log(`  ${C.cyan('⚡')} ${name} — auto-initialized`);
    for (const name of result.linked) console.log(`  ${C.green('✓')} ${name} — linked`);
    for (const name of result.updated) console.log(`  ${C.green('↻')} ${name} — updated`);
    for (const s of result.skipped) console.log(`  ${C.warn('✗')} ${s.name} — ${s.reason}`);

    if (result.linked.length > 0 || result.updated.length > 0) {
      console.log('');
      console.log(C.success(`  ✓ ${result.linked.length} added, ${result.updated.length} updated`));
    }
  } else if (repoPaths.length >= 2) {
    // ── Fresh link mode ──
    console.log(C.dim(`  Linking ${repoPaths.length} repos into "${workspace}"...`));
    const result = linkProject({
      workspace,
      repoPaths: repoPaths.map(p => resolve(p)),
      registry,
    });

    for (const name of result.initialized) console.log(`  ${C.cyan('⚡')} ${name} — auto-initialized`);
    for (const name of result.linked) console.log(`  ${C.green('✓')} ${name} — linked`);
    for (const s of result.skipped) console.log(`  ${C.warn('✗')} ${s.name} — ${s.reason}`);

    if (result.linked.length > 0) {
      console.log('');
      console.log(C.success(`  ✓ Linked ${result.linked.length} repo(s) into "${workspace}"`));
    }
  } else {
    console.log('');
    console.log(`  ${C.bold('Usage:')}`);
    console.log(`    /link <repo1> <repo2> ...           ${C.dim('Fresh workspace setup')}`);
    console.log(`    /link --add <repo-path>             ${C.dim('Add a repo (uses current repo as reference)')}`);
    console.log(`    /link --remove <repo-name>          ${C.dim('Remove a repo by name')}`);
    console.log(`    /link -w <name> -r <registry> ...   ${C.dim('Set workspace name and registry')}`);
  }
  console.log('');
}

// ─── /merge ──────────────────────────────────────────────────────────

export async function cmdMerge(args: string, _ctx: TuiContext): Promise<void> {
  const parts = args.trim().split(/\s+/).filter(Boolean);

  // Parse flags
  let outputFile: string | undefined;
  let jsonFile: string | undefined;
  let diffAgainst: string | undefined;
  let workspaceName: string | undefined;
  const files: string[] = [];

  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if ((p === '-o' || p === '--output') && parts[i + 1]) { outputFile = parts[++i]; }
    else if (p === '--json' && parts[i + 1]) { jsonFile = parts[++i]; }
    else if (p === '--diff-against' && parts[i + 1]) { diffAgainst = parts[++i]; }
    else if ((p === '-w' || p === '--workspace') && parts[i + 1]) { workspaceName = parts[++i]; }
    else { files.push(resolve(p)); }
  }

  if (files.length === 0) {
    console.log('');
    console.log(`  ${C.bold('Usage:')}`);
    console.log(`    /merge <report1.json> <report2.json> ...`);
    console.log(`    /merge *.json -o dashboard.html --json merged.json`);
    console.log(`    /merge *.json --diff-against last-week.json`);
    console.log('');
    return;
  }

  console.log(C.dim(`  Merging ${files.length} report(s)...`));

  // Load and merge
  const reportJsons: any[] = [];
  for (const f of files) {
    if (!existsSync(f)) {
      console.log(C.warn(`  ✗ File not found: ${f}`));
      continue;
    }
    try {
      reportJsons.push(JSON.parse(readFileSync(f, 'utf-8')));
    } catch (err) {
      console.log(C.warn(`  ✗ Invalid JSON: ${f}`));
    }
  }

  if (reportJsons.length === 0) {
    console.log(C.error('  No valid reports to merge.'));
    console.log('');
    return;
  }

  const merged = await mergeReports(reportJsons, { workspace: workspaceName });

  // Summary
  const t = merged.totals;
  console.log('');
  console.log(`  ${C.bold(merged.workspace)} — ${merged.repo_statuses.filter(r => r.loaded).length}/${merged.repo_statuses.length} repos loaded`);
  console.log(`  ${t.annotations} annotations | ${t.assets} assets | ${t.threats} threats | ${t.controls} controls`);
  console.log(`  ${t.mitigations} mitigations | ${t.exposures} exposures | ${t.unmitigated_exposures} unmitigated`);
  console.log(`  ${t.flows} flows | ${t.external_refs_resolved} refs resolved | ${t.external_refs_unresolved} unresolved`);

  // Warnings
  for (const w of merged.warnings) {
    console.log(`  ${C.warn('⚠')} ${w.message}`);
  }

  // Write JSON
  if (jsonFile) {
    writeFileSync(resolve(jsonFile), JSON.stringify(merged, null, 2));
    console.log(`  ${C.green('✓')} Wrote merged JSON to ${jsonFile}`);
  }

  // Diff
  if (diffAgainst && existsSync(resolve(diffAgainst))) {
    try {
      const previous: MergedReport = JSON.parse(readFileSync(resolve(diffAgainst), 'utf-8'));
      const diff = diffMergedReports(merged, previous);

      if (diff.risk_delta === 'decreased') {
        console.log(`  ${C.green('🟢')} Risk decreased since last merge`);
      } else if (diff.risk_delta === 'increased') {
        console.log(`  ${C.red('🔴')} Risk increased since last merge`);
      } else {
        console.log(`  ${C.dim('⚪')} Risk unchanged`);
      }

      if (diff.resolved_unmitigated > 0) {
        console.log(`  ${C.green('🟢')} ${diff.resolved_unmitigated} exposure(s) now mitigated`);
      }
      if (diff.new_unmitigated > 0) {
        console.log(`  ${C.red('🔴')} ${diff.new_unmitigated} new unmitigated exposure(s)`);
      }
    } catch {
      console.log(C.warn(`  ✗ Could not parse diff file: ${diffAgainst}`));
    }
  }

  // Dashboard
  if (outputFile || !jsonFile) {
    const dashPath = resolve(outputFile || 'workspace-dashboard.html');
    const html = generateDashboardHTML(merged.model);
    writeFileSync(dashPath, html);
    console.log(`  ${C.green('✓')} Dashboard: ${outputFile || 'workspace-dashboard.html'}`);
  }

  // Print summary
  const summary = formatMergeSummary(merged);
  console.log('');
  for (const line of summary.split('\n').slice(0, 15)) {
    console.log(`  ${line}`);
  }
  console.log('');
}
