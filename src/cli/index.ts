#!/usr/bin/env node

/**
 * GuardLink CLI — Reference Implementation
 *
 * Usage:
 *   guardlink init [dir]              Initialize GuardLink in a project
 *   guardlink parse [dir]             Parse annotations, output ThreatModel JSON
 *   guardlink status [dir]            Show annotation coverage summary
 *   guardlink validate [dir]          Check for syntax errors and dangling refs
 *   guardlink ci [dir]                Advisory CI checks — unmitigated exposures + anchor drift
 *   guardlink report [dir]            Generate markdown + JSON threat model report
 *   guardlink diff [ref]              Compare threat model against a git ref
 *   guardlink blame [dir]             Who introduced, declared and fixed each claim, and which AI co-authored it
 *   guardlink sarif [dir]             Export SARIF 2.1.0 for GitHub / VS Code
 *   guardlink threat-report <prompt>  AI-powered threat analysis (STRIDE, DREAD, PASTA, etc.)
 *   guardlink threat-reports          List saved AI threat reports
 *   guardlink translate [prompt]      Generate CERT-X-GEN pentest templates from threats
 *   guardlink ask <query>             Ask questions about threats and codebase context
 *   guardlink annotate <prompt>       Launch coding agent to add annotations (a playbook supplies the method; the gate checks the result)
 *   guardlink lint [dir]              Check annotations against the evidence bar; --since <ref> for what a session added
 *   guardlink hypothesis <cmd>        What happened when an exposure was tested: list, next, refute, confirm (--from-scan); and a boundary: boundaries, support, contradict
 *   guardlink review [dir]            Interactive governance review of unmitigated exposures
 *   guardlink entitle [dir]           Accept/reject/defer proposed @entitles claims
 *   guardlink config <action>         Manage LLM provider configuration
 *   guardlink dashboard [dir]         Generate interactive HTML dashboard
 *   guardlink mcp                     Start MCP server (stdio) for Claude Code, Grok Build, etc.
 *   guardlink tui [dir]               Interactive TUI with slash commands + AI chat
 *   guardlink gal                     Display GAL annotation language quick reference
 *   guardlink link-project <repos...>  Link repos into a shared workspace
 *   guardlink merge <files...>         Merge repo reports into unified dashboard
 *
 * @exposes #cli to #path-traversal [high] cwe:CWE-22 -- "User-supplied dir argument resolved via path.resolve"
 * @mitigates #cli against #path-traversal using #path-validation -- "resolve() canonicalizes paths; cwd-relative by design"
 * @exposes #cli to #arbitrary-write [high] cwe:CWE-73 -- "init/report/sarif/dashboard write files to user-specified paths"
 * @mitigates #cli against #arbitrary-write using #path-validation -- "Output paths resolved relative to project root"
 * @exposes #cli to #api-key-exposure [high] cwe:CWE-798 -- "API keys handled in config set/show commands"
 * @mitigates #cli against #api-key-exposure using #key-redaction -- "maskKey() redacts keys in show output"
 * @exposes #cli to #cmd-injection [critical] cwe:CWE-78 -- "Agent launcher spawns child processes"
 * @audit #cli -- "Child process spawning delegated to agents/launcher.ts with explicit args"
 * @flows UserArgs -> #cli via process.argv -- "CLI argument input path"
 * @flows #cli -> FileSystem via writeFile -- "Report/config output path"
 * @boundary #cli and UserInput (#cli-input-boundary) -- "Trust boundary at CLI argument parsing"
 * @handles secrets on #cli -- "Processes API keys via config commands"
 */

import { SecurityTestsConfigError } from '../parser/security-tests.js';
import { Command } from 'commander';
import fg from 'fast-glob';
import { resolve, basename, join, isAbsolute, relative } from 'node:path';
import { readFileSync, writeFileSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { AGENT_CONFIG_ENV } from '../parser/parse-project.js';
import { parseProject, findDanglingRefs, findUnmitigatedExposures, findAcceptedWithoutAudit, findPartialMitigations, findAcceptedExposures, findUndeclaredActors, findAgentReachConflicts, findAgentConfigDiagnostics, findInertEntitlements, findImpreciseEntitlements, findOffConventionGalFiles, findUnresolvedBoundarySides, findTicketDiagnostics, ticketStatusResolver, checkHandoff, HANDOFF_COMMAND, findAnchorDrift, applyReanchor, migrateAnnotationMode, annotationsLeftBehind, computeAnnotationHash, computeAnchorHash, canonicalAnchorRecords, countAnchors, lostAnchors, clearAnnotations, listFeatures, filterByFeature, getFeatureSummaries, readAcceptancePolicy, findAcceptanceDefects, acceptanceBlastRadius, formatBlastRadius, DEFAULT_ACCEPTANCE_POLICY, MAX_ACCEPTANCE_WARN_DAYS, ACCEPTANCE_REGISTER_NOTE, ACCEPTANCE_REGISTER_SHORT, readLedger, writeLedger, classifyClaims, migrateClaimKeys, CLAIM_KEY_VERSION, planVerification, applyVerification, defaultVerifier, headCommit, nowIso, LEDGER_FILE, withReachAnalysis } from '../parser/index.js';
import { verifyArtifacts, type ArtifactVerification } from '../artifacts/verify.js';
import { diagnosticIcon } from '../parser/format.js';
import { buildAnnotationWorklist, WORKLIST_SCHEMA, type AnnotationWorklist } from '../parser/annotation-worklist.js';
import { runCiChecks, formatCiReport, ESTATE_ROUTE } from '../ci/index.js';
import type { CiWorkspaceScope } from '../ci/index.js';
import { initProject, detectProject, describeScope, promptAgentSelection, syncAgentFiles } from '../init/index.js';
import { findPrePrDrift } from '../init/pre-pr.js';
import { findDefinitionsDiagnostics } from '../init/definitions-path.js';
import { ensurePromptMd } from '../init/migrate.js';
import { generateReport, generateMermaid, generateAgentReachReport } from '../report/index.js';
import { diffModels, diffArtifactClaims, formatArtifactChange, formatDiff, formatDiffMarkdown, parseAtRef, getChangedFiles, getRenamedFiles, readFileAtRef } from '../diff/index.js';
import { carriedClaimKeys } from '../diff/moves.js';
import { findUnmitigatedPaths, classifyEndpoints } from '../paths/index.js';
import { formatPaths, pathsPayload } from '../paths/format.js';
import { generateSarif, isSarifProfile, SARIF_PROFILES, MITIGATED_RULE_ID, BOUNDARY_CLAIM_RULE_ID, AGENT_REACH_RULE_ID } from '../analyzer/index.js';
import { emitArtifacts, checkArtifactDrift, checkArtifactRenderability } from '../artifacts/emit.js';
import { describeViolation, ARTIFACT_FALLBACK, MERMAID_LIMITS_SOURCE } from '../dashboard/render-budget.js';
import { startStdioServer } from '../mcp/index.js';
import { generateThreatReport, listThreatReports, loadThreatReportsForDashboard, loadPentestData, serializePentestFindings, buildConfig, FRAMEWORK_LABELS, FRAMEWORK_PROMPTS, serializeModel, buildUserMessage, type AnalysisFramework } from '../analyze/index.js';
import { generateDashboardHTML, loadSince } from '../dashboard/index.js';
import type { SinceInput } from '../dashboard/analytics.js';
import { AGENTS, agentFromOpts, launchAgent, launchAgentInline, buildAnnotatePrompt, buildTranslatePrompt, buildAskPrompt, resolveAnnotationMode } from '../agents/index.js';
import { buildTranslateContext, loadTranslateContext, selectTranslateThreats, type TranslateContract, type TranslateGraphStatus } from '../agents/translate-context.js';
import { validateProbeIdentities } from '../agents/translate-probe.js';
import { validateScannerYaml } from '../agents/translate-yaml.js';
import { translateContract, loadProbeGuide } from '../agents/prompts.js';
import { translateHeadless, snapshotTemplates, translateAgentTimeoutMs, type TranslateAgent } from '../agents/translate-headless.js';
import { loadTranslateSources, translateDraftOutput } from '../agents/translate-source.js';
import { loadWorklist, worklistSummaryLine } from '../codegraph/index.js';
import { checkBoundaries, boundaryCheckSummaryLine } from '../codegraph/boundary-check.js';
import { loadReachCheck, checkReach, reachCheckSummaryLine, reachDrafts, renderDrafts, type ReachCheck } from '../codegraph/reach-check.js';
import { selectAnnotatePlaybook, selectReportShape, ANNOTATE_PLAYBOOKS, REPORT_SHAPES } from '../playbooks/index.js';
import { lintAnnotations, runGate, formatGateReport, buildGateFollowUp, stripViolations, RULE_FIX, threatSignature } from '../gate/index.js';
import { relationRecords, CLAIM_KEY_NAMES, CLAIM_KEY_SURFACES } from '../parser/claim-key.js';
import { lookup } from '../mcp/lookup.js';
import { parseFindingsBlock, validateFindings } from '../analyze/findings.js';
import { rekeyLedgers, readHypotheses, classifyHypotheses, attachHypotheses, rankUntested, findStaleVerified, recordOutcome, importScan, confirmedLine, writeConfirmedLine, verifiedLine, writeVerifiedLine, formatHypothesisList, formatQueue, formatIntake, formatOutcome, formatImport, HYPOTHESES_FILE, classifyBoundaryClaims, recordBoundaryOutcome, formatBoundaryOutcome, formatBoundaryList, BOUNDARY_CLAIM_KEY_NAMES } from '../hypothesis/index.js';
import type { HypothesisClassification } from '../hypothesis/index.js';
import { resolveConfig, saveProjectConfig, saveGlobalConfig, loadProjectConfig, loadGlobalConfig, maskKey, describeConfigSource } from '../agents/config.js';
import {
  getReviewableExposures, applyReviewAction, formatExposureForReview, summarizeReview,
  parseReviewBatch, horizonFrom, ReviewRejected,
  type ReviewResult, type ReviewAction, type ReviewableExposure, type ScriptedDecision,
} from '../review/index.js';
import {
  proposeEntitlement, proposeFromConfig, listProposals, loadProposals, acceptedEntitlements, parseLedgerAtRef, PROPOSALS_FILE, ENTITLEMENT_LEDGER_MAX_BYTES, findProposal, applyProposalDecision, checkEntitlementProvenance,
  explicitDecider, identitySuggestion, formatProposalForReview, formatProposalLine, summarizeDecisions, proposalsPath,
  type DecisionResult, type EntitlementProposal, type ProposalStatus,
} from '../review/entitlements.js';
import { applicationViewCapabilities, captureMemberSnapshot, collectApplicationView, discoverApplicationManifest, APPLICATION_MANIFEST_ENV } from '../workspace/application.js';
import { loadWorkspaceConfig, populateMetadata, readVersionControl, mergeReports, resolveReportPaths, mergeVerdict, formatMergeVerdict, formatMergeSummary, diffMergedReports, formatDiffSummary, linkProject, addToWorkspace, removeFromWorkspace, estateReport, formatEstateReport, readMergedReport, NotAMergedReport } from '../workspace/index.js';
import type { MergedReport, LinkResult } from '../workspace/index.js';
import type { ThreatModel, ParseDiagnostic, Severity, ThreatModelEntitlement } from '../types/index.js';
import type { VerificationReport, HandoffReport } from '../parser/index.js';
import gradient from 'gradient-string';
import { readConfiguredProject } from '../parser/annotation-mode.js';
import { computeBlame, attachBlame, buildBlamePayload, formatBlameText, readBlameConfig, type BlamePayload, type IdentityMode } from '../blame/index.js';
import { getPackageVersion } from '../version.js';

const program = new Command();

const ASCII_LOGO = `
 ██████  ██    ██  █████  ██████  ██████  ██      ██ ███    ██ ██   ██ 
██       ██    ██ ██   ██ ██   ██ ██   ██ ██      ██ ████   ██ ██  ██  
██   ███ ██    ██ ███████ ██████  ██   ██ ██      ██ ██ ██  ██ █████   
██    ██ ██    ██ ██   ██ ██   ██ ██   ██ ██      ██ ██  ██ ██ ██  ██  
 ██████   ██████  ██   ██ ██   ██ ██████  ███████ ██ ██   ████ ██   ██ 
`;

/** Generic placeholder names produced by scaffolding tools (v0, CRA, Vite, etc.) */
const GENERIC_PKG_NAMES = new Set([
  'my-v0-project', 'my-app', 'my-project', 'my-next-app', 'vite-project',
  'react-app', 'create-react-app', 'starter', 'app', 'project', 'unknown',
]);

/** Auto-detect project name from git remote, package.json, Cargo.toml, or directory name */
function detectProjectName(root: string, explicit?: string): string {
  if (explicit && explicit !== 'unknown') return explicit;
  try {
    const gitConfigPath = resolve(root, '.git', 'config');
    if (existsSync(gitConfigPath)) {
      const gitConfig = readFileSync(gitConfigPath, 'utf-8');
      const m = gitConfig.match(/url\s*=\s*.*[/:]([^/\s]+?)(?:\.git)?\s*$/m);
      if (m) return m[1];
    }
  } catch {}
  try {
    const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf-8'));
    if (pkg.name && !GENERIC_PKG_NAMES.has(pkg.name)) return pkg.name;
  } catch {}
  try {
    const cargo = readFileSync(resolve(root, 'Cargo.toml'), 'utf-8');
    const m = cargo.match(/^name\s*=\s*"([^"]+)"/m);
    if (m) return m[1];
  } catch {}
  return basename(root) || 'unknown';
}

program
  .name('guardlink')
  .description('GuardLink — Security annotations for code. Threat modeling that lives in your codebase.')
  .version(getPackageVersion())
  .option('--application-manifest <file>', 'Explicit selected application manifest for read-only projections')
  .option('--no-agent-config', "Leave the repository's coding-agent configuration out of the model (SPEC §5.6); .guardlink/config.json \"agent_config\": {\"enabled\": false} does the same per project")
  .addHelpText('before', gradient(['#00ff41', '#00d4ff'])(ASCII_LOGO));

// One switch for every command that parses: parseProject reads it.
program.hook('preAction', () => {
  process.env.GUARDLINK_APPLICATION_VIEW = 'on';
  if (program.opts().applicationManifest) process.env[APPLICATION_MANIFEST_ENV] = resolve(program.opts().applicationManifest);
  if (program.opts().agentConfig === false) process.env[AGENT_CONFIG_ENV] = 'off';
});

// ─── init ────────────────────────────────────────────────────────────

program
  .command('init')
  .description('Initialize GuardLink in a project — creates .guardlink/ and updates agent instruction files')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Override project name')
  .option('-a, --agent <agents>', 'Agent(s) to create files for: claude,cursor,codex,copilot,windsurf,cline,none (comma-separated)')
  .option('--mode <mode>', 'Where annotations live: external (default, .gal sidecars under .guardlink/annotations/) or inline (comments in source)', 'external')
  .option('--no-root-files', 'Write nothing outside .guardlink/ — no root .mcp.json, no agent instruction files, no docs/')
  .option('--skip-agent-files', 'Only create .guardlink/, skip agent file updates')
  .option('--force', 'Re-scaffold config and agent instructions — never overwrites an authored definitions file')
  .option('--reset', 'DESTRUCTIVE: also overwrite the definitions file and a customised config.json with the empty template')
  .option('--refresh-scope', 'Rewrite only the include list in an existing config.json from the languages present now')
  .option('--dry-run', 'Show what would be created without writing files')
  .action(async (dir: string, opts: { project?: string; agent?: string; mode?: string; rootFiles?: boolean; skipAgentFiles?: boolean; force?: boolean; reset?: boolean; refreshScope?: boolean; dryRun?: boolean }) => {
    const root = resolve(dir);

    // Show detection results first
    const info = detectProject(root);
    console.log(`Detected: ${info.language} project "${info.name}"`);

    const existingAgentFiles = info.agentFiles.filter(f => f.exists);
    if (existingAgentFiles.length > 0) {
      console.log(`Found:    ${existingAgentFiles.map(f => f.path).join(', ')}`);
    }

    if (info.alreadyInitialized && !opts.force && !opts.reset && !opts.refreshScope) {
      console.log(`\n.guardlink/ already exists. Use --force to reinitialize, or --refresh-scope to update the include list.`);
    }

    // Determine agent IDs — always show picker in interactive mode
    let agentIds: string[] | undefined;
    if (!opts.skipAgentFiles) {
      if (opts.agent) {
        // From --agent flag
        agentIds = opts.agent.split(',').map(s => s.trim().toLowerCase());
      } else if (process.stdin.isTTY) {
        // Interactive picker — shows detected + optional agents
        agentIds = await promptAgentSelection(info.agentFiles);
      }
      // Non-interactive with no --agent: the block goes only into instruction
      // files that already exist; none is created unasked.
    }

    console.log('');

    // Run init. The block each agent file gets is stamped from the model as it
    // stands, which on a re-init may already carry annotations.
    const mode = resolveAnnotationMode(opts.mode);
    const { model: existingModel } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const result = initProject({
      model: existingModel,
      root,
      project: opts.project ?? readConfiguredProject(root) ?? undefined,
      mode,
      // Commander sets rootFiles=false for --no-root-files, true otherwise.
      rootFiles: opts.rootFiles !== false,
      skipAgentFiles: opts.skipAgentFiles,
      force: opts.force,
      reset: opts.reset,
      refreshScope: opts.refreshScope,
      dryRun: opts.dryRun,
      agentIds,
    });

    const prefix = opts.dryRun ? '(dry run) ' : '';

    // Which languages the include covers and why — printed whenever this run
    // wrote it, so a language left out is visible now rather than as an empty
    // model later.
    if (result.scopeWritten) {
      console.log(`${prefix}Scope (${result.scope.source === 'git' ? 'tracked files' : 'files on disk'}, default excludes applied):`);
      for (const line of describeScope(result.scope)) console.log(`${prefix}${line}`);
      console.log('');
    }
    if (result.scopeMissing.length > 0) {
      console.log(`Note: .guardlink/config.json does not include ${result.scopeMissing.join(', ')}, found in this repository.`);
      console.log(`      Those files are not parsed. Re-run with --refresh-scope to add them.\n`);
    }

    for (const f of result.created) {
      console.log(`${prefix}Created:  ${f}`);
    }
    for (const f of result.updated) {
      console.log(`${prefix}Updated:  ${f}`);
    }
    for (const f of result.skipped) {
      console.log(`${prefix}Skipped:  ${f}`);
    }
    if (!opts.skipAgentFiles && opts.rootFiles !== false && !agentIds && existingAgentFiles.length === 0) {
      console.log(`${prefix}Note:     no agent instruction file exists, so none was written. GuardLink adds its block only to files`);
      console.log(`${prefix}          that exist; create one with --agent claude (or cursor, codex, copilot, windsurf, cline).`);
    }

    // D24: an overwrite was asked for and refused. Say so loudly — the whole
    // point of the guard is that the user finds out now, not from git later.
    if (result.preserved.length > 0) {
      console.log('');
      for (const f of result.preserved) {
        console.log(`${prefix}Preserved: ${f}`);
      }
      console.log(`\n--force does not overwrite authored content. Your threat model is intact.`);
      console.log(`Re-run with --reset only if you intend to discard the declarations above.`);
    }

    if (!opts.dryRun && !result.scopeRefreshOnly && (result.created.length > 0 || result.updated.length > 0)) {
      // D38: step 2 said "Add annotations to your source files" regardless of
      // mode, while the `.guardlink/README.md` written by this same command says
      // annotations do NOT go in source files under the default. One command
      // contradicting itself inside one screen of output, and the terminal is
      // the half a cold agent acts on. Both halves now come from the mode.
      const external = mode === 'external';
      console.log(`\n✓ GuardLink initialized. Next steps:`);
      console.log(`  1. Review .guardlink/definitions${info.definitionsExt} — remove threats/controls not relevant to your project`);
      console.log(external
        ? `  2. Add annotations in .guardlink/annotations/<source path>.gal sidecars — NOT in source files (or ask your coding agent to do it)`
        : `  2. Add annotations in source-file comments (or ask your coding agent to do it)`);
      console.log(`  3. Run: guardlink validate .`);
      // The step that made external mode a trap. GuardLink reads sidecars;
      // nothing downstream of it does — a consumer with no export falls back to
      // scraping inline source comments, so inline annotations survive that
      // fallback and sidecars cannot. Measured on a fresh repository: identical
      // annotations gave 2 exposures / 1 acceptance inline and 0 / 0 in the
      // sidecars this same screen recommends. Step 2 without step 4 is how a
      // correctly annotated repository renders an empty dashboard.
      if (external) {
        console.log(`  4. Run: ${HANDOFF_COMMAND}`);
        console.log(`     Sidecars are read by GuardLink and by nothing else. That export is how`);
        console.log(`     the code graph, dashboards and CI see them — without it they read zero.`);
        console.log(`     guardlink validate . and guardlink status . both say when it is missing or stale.`);
      }
    }
  });

program
  .command('ai-bom')
  .description('Export agent configuration and declared reach as a CycloneDX 1.6 inventory')
  .argument('[dir]', 'Project directory', '.')
  .option('-o, --output <file>', 'Write JSON to a file')
  .action(async (dir: string, opts: { output?: string }) => {
    const { generateAiBom } = await import('../bom/index.js');
    const { model, diagnostics } = await parseProject({ root: resolve(dir) });
    printDiagnostics(diagnostics);
    if (diagnostics.some(d => d.level === 'error')) { process.exitCode = 1; return; }
    const json = JSON.stringify(generateAiBom(model), null, 2) + '\n';
    if (opts.output) writeFileSync(opts.output, json); else process.stdout.write(json);
  });

/**
 * @mitigates #cli against #vacuous-pass using #fail-closed -- "release-pack exits non-zero on incomplete evidence or if the inputs cannot be read and packaged"
 */
program
  .command('release-pack')
  .description('Write an offline release evidence pack with a CycloneDX ML-BOM')
  .argument('<release>', 'Release name used in .guardlink/releases/<release>.json')
  .argument('[dir]', 'Project directory', '.')
  .requiredOption('-o, --output <dir>', 'Write the pack to a new directory under an existing parent')
  .action(async (release: string, dir: string, opts: { output: string }) => {
    try {
      const { readReleaseDeclarations, buildReleaseAttestation } = await import('../attest/index.js');
      const { writeReleasePack } = await import('../bom/release-pack.js');
      const { workspaceContainer } = await import('../workspace/discovery.js');
      const root = resolve(dir);
      if (workspaceContainer(root)) throw new Error('Select one release project within the workspace.');
      const inputs = readReleaseDeclarations(root, release);
      const { model, diagnostics } = await parseProject({
        root,
        project: readConfiguredProject(root) ?? undefined,
        application: false,
        anchors: false,
        agentConfig: false,
        checkSiblings: false,
        allowMissingArtifactParents: true,
      });
      printDiagnostics(diagnostics);
      if (diagnostics.some(d => d.level !== 'warning')) throw new Error('Fix annotation errors before packaging the release.');
      const evidence = await buildReleaseAttestation(root, model.artifacts ?? [], inputs);
      writeReleasePack(opts.output, release, model, evidence);
      console.log(`Release evidence ${evidence.status}: ${JSON.stringify(opts.output)}`);
      if (evidence.status === 'incomplete') process.exitCode = 1;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      // eslint-disable-next-line no-control-regex -- strip terminal control characters from path errors
      console.error(`Error: ${message.replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ')}`);
      process.exitCode = 1;
    }
  });

/**
 * @comment -- "attest prints the local comparison before failing on drift; a thrown refusal is reported as a single error message"
 */
program
  .command('attest')
  .description('Import a local observed-reach document, compare declarations and description pins, and exit 1 on drift')
  .argument('<doc>', 'Observed-reach JSON file')
  .argument('[dir]', 'Project directory', '.')
  .action(async (doc: string, dir: string) => {
    try {
      const { storeObservedReach } = await import('../attest/index.js');
      const root = resolve(dir);
      storeObservedReach(root, doc);
      const { model, diagnostics } = await parseProject({ root });
      printDiagnostics(diagnostics);
      const attestation = model.reach_attestation;
      console.log(JSON.stringify(attestation, null, 2));
      if (diagnostics.some(d => d.level === 'error') || attestation?.observed_not_declared.length
        || attestation?.declared_not_observed.length || attestation?.pin_changed.length) {
        process.exitCode = 1;
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`Error: ${message.replace(/[\r\n\u2028\u2029]+/g, ' ')}`);
      process.exitCode = 1;
    }
  });

program.command('application-view')
  .description('Collect the selected application semantic model and versioned completeness/revision receipt')
  .argument('[dir]', 'Application root', '.')
  .option('--manifest <file>', 'Selected member manifest (JSON)')
  .option('--member <id>', 'Project the selected member only')
  .option('--capabilities', 'Print contract capabilities without reading a project')
  .option('--json', 'Print JSON (the default)')
  .option('--strict', 'Fail if mandatory selected inputs are incomplete')
  .action(async (dir: string, opts: { manifest?: string; member?: string; capabilities?: boolean; strict?: boolean }) => {
    if (opts.capabilities) { console.log(JSON.stringify(applicationViewCapabilities())); return; }
    const root = resolve(dir);
    try {
      const manifest = opts.manifest ?? process.env[APPLICATION_MANIFEST_ENV] ?? discoverApplicationManifest(root);
      if (!manifest) throw new Error('No selected application manifest; supply --manifest <file>');
      const view = await collectApplicationView({ root, manifest, memberId: opts.member, ...(typeof manifest === 'string' ? {} : { selectionProbe: () => discoverApplicationManifest(root) }) });
      console.log(JSON.stringify(view));
      if (opts.strict && (view.receipt.completeness !== 'complete' || view.references.some(r => r.state !== 'resolved'))) process.exitCode = 1;
    } catch (error) { console.error(`Application view unavailable: ${(error as Error).message}`); process.exitCode = 1; }
  });

// ─── parse ───────────────────────────────────────────────────────────

program
  .command('parse')
  .description('Parse all GuardLink annotations and output the threat model as JSON')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <name>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-o, --output <file>', 'Write JSON to file instead of stdout')
  .option('--pretty', 'Pretty-print JSON output', true)
  .option('--no-pretty', 'Emit compact JSON on one line')
  .option('--blame', 'Attach git attribution to each exposure, confirmed and mitigation: who introduced, declared and fixed it, and which AI co-authored those commits')
  .action(async (dir: string, opts: { project: string; output?: string; pretty: boolean; blame?: boolean }) => {
    const root = resolve(dir);
    const { model, diagnostics, config } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined, memberSnapshot: true });

    // Print diagnostics to stderr
    printDiagnostics(diagnostics);

    // @flows GitRepo -> #cli via attachBlame -- "Opt-in attribution; without --blame the JSON is byte-identical to before"
    if (opts.blame) attachBlame(root, model);

    // R10: stamp the export with the annotations it was cut from. `parse -o
    // .guardlink/report.json` is how the model reaches the graph and everything
    // downstream of it, and until now that file said nothing about which
    // annotations produced it — so a report.json three commits old was
    // indistinguishable from a current one, and `validate --artifacts` had
    // nothing to compare. Additive: `metadata` is a new key beside every field
    // this command already emitted.
    //
    // `reach_analysis` (SPEC §5.5) is derived here, from the model as exported,
    // and only when it declares a reach, effect or gate. The additive config
    // member exposes the resolved security-test directory without LLM secrets.
    if (model.member_snapshot) await captureMemberSnapshot(root, model, model.member_snapshot.revision);
    const stamped = { ...withReachAnalysis(populateMetadata(model, root, diagnostics)), config };

    // Output model
    const json = JSON.stringify(stamped, null, opts.pretty ? 2 : 0);
    if (opts.output) {
      const { writeFile } = await import('node:fs/promises');
      await writeFile(opts.output, json + '\n');
      console.error(`Wrote threat model to ${opts.output}`);
    } else {
      console.log(json);
    }

    // Set the code and let the process end on its own: process.exit() would
    // truncate the JSON above at the pipe buffer before stdout has flushed.
    process.exitCode = diagnostics.some(d => d.level === 'error') ? 1 : 0;
  });

// ─── status ──────────────────────────────────────────────────────────

program
  .command('status')
  .description('Show annotation coverage summary')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--not-annotated', 'List source files with no GuardLink annotations')
  .option('--feature <names>', 'Filter status to specific feature(s) (comma-separated)')
  .option('--sync', 'Also refresh agent instruction files (this used to happen unasked — see D16)')
  .option('--blame', 'Append who introduces and fixes exposures, per person and per AI tool (read from git, nothing written)')
  .action(async (dir: string, opts: { project: string; notAnnotated?: boolean; feature?: string; sync?: boolean; blame?: boolean }) => {
    const root = resolve(dir);
    let { model, diagnostics } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });

    // Apply feature filter if specified
    if (opts.feature) {
      const featureNames = opts.feature.split(',').map(s => s.trim());
      model = filterByFeature(model, featureNames);
      console.log(`Filtered to feature(s): ${featureNames.map(f => `"${f}"`).join(', ')}\n`);
    }

    printDiagnostics(diagnostics);
    // @flows LedgerFile -> #cli via readLedger -- "status reports verified/stale/unverified claim counts alongside annotation coverage"
    // @flows LedgerFile -> #cli via readHypotheses -- "status reports how many exposures were tested, and with what outcome"
    printStatus(model, classifyClaims(model, readLedger(root)), classifyHypotheses(model, readHypotheses(root)), checkHandoff(root, model));
    // @flows GitRepo -> #cli via computeBlame -- "status --blame reads attribution without touching the model"
    if (opts.blame) printBlameSummary(buildBlamePayload(model, model.application ? attachBlame(root, model) : computeBlame(root, model), root));

    if (opts.notAnnotated) {
      printUnannotatedFiles(model);
    }

    // D16: syncing is opt-in. `status` reads; it does not rewrite seven tracked
    // files on the way past.
    if (opts.sync && model.annotations_parsed > 0) {
      const syncResult = syncAgentFiles({ root, model });
      if (syncResult.updated.length > 0) {
        console.error(`↻ Synced ${syncResult.updated.length} agent instruction file(s)`);
      }
    }
  });

// ─── validate ────────────────────────────────────────────────────────

program
  .command('validate')
  .description('Check annotations for syntax errors and dangling references')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--workspace', 'Check linked sibling checkouts; fail if any sibling is unavailable or a reference is unresolved')
  .option('--strict', 'Also fail on unmitigated exposures (for CI gates)')
  .option('--artifacts', 'Also check .guardlink/graph/ artifacts against the current model; exits non-zero on drift')
  .option('--sync', 'Also refresh agent instruction files (this used to happen unasked — see D16)')
  .option('--code-graph', 'Also check declared claims against a code graph, when one is installed and built: a @boundary access level a route contradicts, a route handler with no boundary to the outside, a boundary nothing crosses, a gate the graph finds no route through, an effect no agent reaches, a tool registration with no @agents. Warnings only, each a claim to check')
  .action(async (dir: string, opts: { project: string; workspace?: boolean; strict?: boolean; artifacts?: boolean; sync?: boolean; codeGraph?: boolean }) => {
    const root = resolve(dir);
    const { model, diagnostics } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined, requireSiblings: opts.workspace });

    // Check for dangling refs
    const danglingDiags = findDanglingRefs(model);

    // A directed @boundary whose outer or inner side names nothing (error)
    const boundarySideDiags = findUnresolvedBoundarySides(model);

    // Check for @accepts without @audit (governance concern)
    const acceptAuditDiags = findAcceptedWithoutAudit(model);
    // A same-site @mitigates whose own text says it is partial (warning; coverage unchanged)
    const partialDiags = findPartialMitigations(model);

    // An acceptance that does not meet this project's policy. A WARNING here,
    // an exit code in `guardlink ci --strict`: validate says what is true about
    // the annotations, the gate decides what stops a build. Measured before
    // this existed, `validate` on a repository whose whole exposure list had
    // been silenced by 67 one-character acceptances printed
    // "Validation passed" and exited 0 while merely advising the count.
    const acceptancePolicy = readAcceptancePolicy(root);
    const acceptanceDiags: ParseDiagnostic[] = findAcceptanceDefects(model, acceptancePolicy).map(f => ({
      level: 'warning' as const,
      code: 'acceptance-unqualified' as const,
      message: `${f.message}. It does not count as an acceptance in guardlink ci --strict.`,
      file: f.file,
      line: f.line,
    }));

    // Entitlement checks: undeclared actor (error) and uncited/inert claim (warning)
    const actorDiags = findUndeclaredActors(model);
    const inertDiags = findInertEntitlements(model);
    const impreciseDiags = findImpreciseEntitlements(model);
    // One actor under both @agents and @reaches (error)
    const agentReachDiags = findAgentReachConflicts(model);
    // @ticket: an impossible due date (error), a ticket on a pair nothing exposes (warning)
    const ticketDiags = findTicketDiagnostics(model);

    // §3.6: an entitlement in source with no accepted proposal behind it. Skipped
    // in projects with no proposal ledger, so this only bites where the flow is used.
    const provenanceDiags = await checkEntitlementProvenance(root, model);

    // GL-501 — sidecars that are not where the convention says. Warnings only:
    // the file still parsed and every annotation in it counted.
    const galConventionDiags = findOffConventionGalFiles(model);

    // A ledger that exists but cannot be read is an error: every surface that
    // reads it is silently treating it as absent until someone fixes it.
    // @flows LedgerFile -> #cli via readLedger -- "Read-only; a corrupt ledger becomes a validate error (ledger-corrupt) instead of being silently treated as absent"
    // @comment -- "Closes the same blind spot ci's third check already closed (src/ci/index.ts) for the validate/CI-gate surface"
    const ledgerRead = readLedger(root);
    const ledgerDiags = ledgerRead.diagnostic ? [ledgerRead.diagnostic] : [];
    // @flows LedgerFile -> #cli via readHypotheses -- "An @verified is checked against a current refuted outcome on its pair; read-only"
    const verifiedDiags = (model.verified ?? []).length ? findStaleVerified(model, classifyHypotheses(model, readHypotheses(root))) : [];

    // Opt-in, so validate without the flag never consults a graph and prints what
    // it always printed. The checks are warnings: the graph's measurement
    // disagrees with a claim a human wrote, and a human decides which is wrong.
    let boundaryDiags: ParseDiagnostic[] = [];
    if (opts.codeGraph) {
      // @flows #cli -> #codegraph via loadWorklist -- "validate --code-graph: project root; ranked entry points with route access, or a status"
      const worklist = await loadWorklist(root, model);
      boundaryDiags = checkBoundaries(model, worklist);
      console.error(boundaryCheckSummaryLine(worklist, boundaryDiags));
      // The declared agent reach against the same graph: the call graph beside the annotations, never over them.
      // @flows #cli -> #codegraph via loadReachCheck -- "validate --code-graph: project root; the declared reach measured against the call graph, or a status"
      const reachCheck = await loadReachCheck(root);
      const reachDiags = checkReach(reachCheck);
      boundaryDiags = [...boundaryDiags, ...reachDiags];
      const reachLine = reachCheckSummaryLine(reachCheck, reachDiags);
      if (reachLine) console.error(reachLine);
    }

    // The repository's agent configuration (SPEC §5.6): hidden Unicode, block
    // stamps, unreadable files and hand-written coding-agent reach.
    const agentConfigDiags = findAgentConfigDiagnostics(model);
    // The block's pre-PR lines against `pre_pr`, which its stamp does not cover.
    const prePrDiags = findPrePrDrift(root);

    const definitionsDiags = findDefinitionsDiagnostics(root);
    const allDiags = [...diagnostics, ...danglingDiags, ...boundarySideDiags, ...acceptAuditDiags, ...partialDiags, ...acceptanceDiags, ...actorDiags, ...agentReachDiags, ...ticketDiags, ...inertDiags, ...impreciseDiags, ...provenanceDiags, ...galConventionDiags, ...ledgerDiags, ...verifiedDiags, ...boundaryDiags, ...agentConfigDiags, ...prePrDiags, ...definitionsDiags];

    // Check for unmitigated exposures
    const unmitigated = findUnmitigatedExposures(model);

    // Check for accepted-but-unmitigated exposures (risk acceptance without real controls)
    const acceptedOnly = findAcceptedExposures(model);

    printDiagnostics(allDiags);

    if (unmitigated.length > 0) {
      console.error(`\n⚠  ${unmitigated.length} unmitigated exposure(s):`);
      for (const u of unmitigated) {
        console.error(`   ${u.asset} → ${u.threat} [${u.severity || 'unset'}] (${u.location.file}:${u.location.line})`);
      }
    }

    if (acceptedOnly.length > 0) {
      console.error(`\n⚡ ${acceptedOnly.length} accepted-but-unmitigated exposure(s) (risk accepted, no control in code):`);
      console.error(`   ${ACCEPTANCE_REGISTER_NOTE}`);
      for (const a of acceptedOnly) {
        console.error(`   ${a.asset} → ${a.threat} [${a.severity || 'unset'}] (${a.location.file}:${a.location.line})`);
      }
    }

    if ((model.confirmed || []).length > 0) {
      console.error(`\n🔴 ${model.confirmed.length} confirmed exploitable finding(s) — verified, not false positives:`);
      for (const c of model.confirmed) {
        console.error(`   ${c.asset} ← ${c.threat} [${c.severity || 'unset'}] (${c.location.file}:${c.location.line})`);
      }
    }

    // Does any of the above leave this repository? An externally annotated
    // project whose export is missing or stale reads as a healthy model here
    // and as an empty one everywhere else — measured, and the reason this
    // check exists at all (see src/parser/handoff.ts). Reported before the
    // verdict line, because "✓ All annotations valid" is exactly the sentence
    // it qualifies.
    const handoff = checkHandoff(root, model);
    if (handoff.message) {
      console.error(`\n⚠  Annotations do not leave this repository:`);
      console.error(`   ${handoff.message}`);
    }

    const errorCount = allDiags.filter(d => d.level === 'error').length;
    const hasUnmitigated = unmitigated.length > 0;

    if (errorCount === 0 && !hasUnmitigated && acceptedOnly.length === 0) {
      // "All annotations valid" is true and, with a broken handoff, misleading
      // on its own — the annotations are valid *here* and absent everywhere
      // else. The tick keeps its meaning by saying which half it covers.
      console.error(handoff.message
        ? '\n✓ All annotations valid, no unmitigated exposures — in this repository. See above for what consumers of it see.'
        : '\n✓ All annotations valid, no unmitigated exposures.');
    } else if (errorCount === 0 && !hasUnmitigated && acceptedOnly.length > 0) {
      console.error(`\nValidation passed. ${acceptedOnly.length} exposure(s) accepted without mitigation — ensure these are intentional human decisions.`);
    } else if (errorCount === 0 && hasUnmitigated) {
      console.error(`\nValidation passed with ${unmitigated.length} unmitigated exposure(s).`);
    }

    // D16: `validate` is a check, and a check that rewrites CLAUDE.md,
    // AGENTS.md, .clinerules, .cursor/rules/guardlink.mdc, .gemini/GEMINI.md,
    // .github/copilot-instructions.md and .windsurfrules on its way past cannot
    // be a CI gate — it dirties the tree it was asked to inspect. Syncing is now
    // opt-in here and the job of `guardlink sync` everywhere else.
    if (opts.sync && model.annotations_parsed > 0) {
      const syncResult = syncAgentFiles({ root, model });
      if (syncResult.updated.length > 0) {
        console.error(`↻ Synced ${syncResult.updated.length} agent instruction file(s)`);
      }
    }

    // ── Artifact drift (GL-302) ──
    // A generated .mmd in a repo looks like source, so a stale one is trusted
    // rather than questioned. This is the check that makes emission safe.
    //
    // Drawability is checked separately and reported separately, because it is a
    // different question with a different answer. "Current" and "drawable" were
    // one line for as long as only the first was asked, and the second fails
    // first: at the measured 257-file repository the committed threat graph is
    // over Mermaid's edge cap while its hash is perfectly correct.
    let artifactDrift = false;
    let artifactUndrawable = false;
    if (opts.artifacts) {
      const findings = checkArtifactDrift(root, model);
      if (findings.length === 0) {
        console.error('\n✓ Artifacts are current.');
      } else {
        artifactDrift = true;
        console.error(`\n⚠  ${findings.length} artifact issue(s):`);
        for (const f of findings) {
          if (f.kind === 'missing') {
            console.error(`   ${f.path} — not emitted. Run: guardlink artifacts .`);
          } else if (f.kind === 'unheadered') {
            console.error(`   ${f.path} — no provenance header; cannot tell whether it is current. Regenerate.`);
          } else {
            console.error(`   ${f.path} — STALE`);
            console.error(`      built from: ${f.found}`);
            console.error(`      model is:   ${f.expected}`);
          }
        }
        console.error('\n   Regenerate with: guardlink artifacts .');
        console.error('   Never hand-edit an artifact to silence this — the hash describes the annotations.');
      }

      const undrawable = checkArtifactRenderability(root);
      if (undrawable.length === 0) {
        console.error('✓ Artifacts are drawable.');
      } else {
        artifactUndrawable = true;
        console.error(`\n⚠  ${undrawable.length} artifact(s) no renderer will draw:`);
        for (const f of undrawable) {
          console.error(`   ${f.path}`);
          for (const v of f.violations) {
            console.error(`      ${describeViolation(v)}`);
            console.error(`      ${v.symptom}`);
          }
        }
        console.error(`\n   These are Mermaid's own defaults (${MERMAID_LIMITS_SOURCE}), so the same files do not`);
        console.error('   draw in GitHub, in mermaid.live or in the VS Code preview either.');
        console.error('   Regenerate with: guardlink artifacts .');
        console.error('   That writes a stub saying what exceeded, in place of a diagram nothing can draw.');
        console.error(`   ${ARTIFACT_FALLBACK}`);
      }
    }

    // Exit 1 on errors always; also on unmitigated if --strict, or on an artifact
    // that is stale or undrawable. Undrawable is an exit code and not a warning
    // on purpose: --artifacts is already opt-in, its whole job is to say whether
    // the committed artifacts can be trusted, and a diagram nothing will draw
    // cannot. It is also self-clearing — one `guardlink artifacts .` turns it
    // green again — so it stops a pipeline exactly once, with the fix in the
    // message.
    process.exit(errorCount > 0 || artifactDrift || artifactUndrawable || (opts.strict && hasUnmitigated) ? 1 : 0);
  });

/**
 * @mitigates #cli against #vacuous-pass using #fail-closed -- "verify-artifacts exits non-zero when the declarations cannot be read, the model is invalid, or any file did not match"
 */
program
  .command('verify-artifacts')
  .description('Check the SHA-256 of local files declared with @artifact')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('--json', 'Emit per-file results as JSON')
  .action(async (dir: string, opts: { json?: boolean }) => {
    const root = resolve(dir);
    let results: ArtifactVerification[] = [];
    let reason: string | undefined;
    try {
      const { model, diagnostics } = await parseProject({
        root, application: false, anchors: false, agentConfig: false, checkSiblings: false,
      });
      const artifacts = model.artifacts ?? [];
      const errors = diagnostics.filter(diagnostic => diagnostic.level !== 'warning');
      if (errors.length) {
        printDiagnostics(errors);
        reason = 'Fix the annotation errors before checking files.';
        results = artifacts.map(artifact => ({ ...artifact, status: 'not-checked', reason: 'Invalid annotation model.' }));
      } else if (!artifacts.length) {
        reason = 'No artifact declarations found.';
      } else {
        results = await verifyArtifacts(root, artifacts);
      }
    } catch (error) {
      reason = (error as Error).message;
    }

    if (opts.json) {
      console.log(JSON.stringify({ results, ...(reason ? { status: 'not-checked', reason } : {}) }, null, 2));
    } else {
      for (const result of results) {
        const label = result.status === 'not-checked' ? 'not checked' : result.status;
        const detail = result.status === 'mismatch' && 'actual_sha256' in result
          ? ` — expected sha256:${result.sha256}, got sha256:${result.actual_sha256}`
          : 'reason' in result ? ` — ${result.reason}` : '';
        console.log(`${label}: #${result.id} ${JSON.stringify(result.path)}${detail}`);
      }
      if (reason) console.error(`Artifacts not checked: ${reason}`);
    }
    process.exitCode = reason || results.some(result => result.status !== 'matched') ? 1 : 0;
  });

// ─── verify ──────────────────────────────────────────────────────────

/**
 * @exposes #cli to #arbitrary-write [low] cwe:CWE-73 -- "The one command that writes .guardlink/verified.json"
 * @mitigates #cli against #arbitrary-write using #path-validation -- "Path is the constant LEDGER_FILE under a root that must already carry .guardlink/; targets only select claims, they are never written to"
 * @flows UserInput -> #cli via verify -- "Targets, --by and mode flags"
 * @comment -- "Re-locking a stale claim is an assertion that the control still holds, so the default form never does it: --stale, --all or a named target is required, and each says so in its output"
 */
program
  .command('verify')
  .description('Record that the code beneath each claim was checked — writes .guardlink/verified.json and nothing else')
  .argument('[dir]', 'Project directory (default .). A file or file:line here is taken as a target.', '.')
  .argument('[targets...]', 'file or file:line — lock unverified and re-lock stale claims there')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-f, --format <fmt>', 'Output format: text (default) or json', 'text')
  .option('--stale', 'Re-lock every stale claim (asserts each control still holds)')
  .option('--all', 'Lock unverified and re-lock stale — adoption bootstrap, or a deliberate reset')
  .option('--dry-run', 'Print what would change; write nothing')
  .option('--by <name>', 'Verifier name (default: git user.name, then the OS user)')
  .option('--force', 'Replace a ledger that failed to parse')
  .action(async (dirArg: string, targetArgs: string[], opts: { project?: string; format: string; stale?: boolean; all?: boolean; dryRun?: boolean; by?: string; force?: boolean }) => {
    if (opts.format !== 'text' && opts.format !== 'json') {
      console.error(`Unknown --format '${opts.format}'. Use text or json.`);
      process.exit(1);
    }
    if (opts.stale && opts.all) {
      console.error('--stale and --all are exclusive: --all already re-locks stale claims.');
      process.exit(1);
    }

    // A first positional that is not a directory is a target, and the root is cwd.
    let dir = dirArg;
    const targets = [...targetArgs];
    const isDir = (p: string): boolean => { try { return statSync(resolve(p)).isDirectory(); } catch { return false; } };
    if (!isDir(dirArg)) { targets.unshift(dirArg); dir = '.'; }
    const root = resolve(dir);

    // `verify src/mcp` reads as "verify the claims under src/mcp", but the
    // positional-is-a-directory rule above turns it into a project root, and this
    // is the one read-and-write command — so it would parse src/mcp as a project
    // and drop a stray src/mcp/.guardlink/verified.json there. Checked before the
    // ledger is read and before anything is written.
    if (!existsSync(join(root, '.guardlink'))) {
      console.error(`✗ ${root} is not a GuardLink project root (no .guardlink/ directory). Run it from the project root and pass files as targets.`);
      process.exit(1);
    }

    const read = readLedger(root);
    if (read.status === 'corrupt' && !opts.force) {
      console.error(`✗ ${read.diagnostic!.message}`);
      console.error('   Refusing to write over it. Re-run with --force to rebuild the ledger from the current code.');
      process.exit(1);
    }

    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    if (model.application) { console.error('Application evidence is member-owned. Run guardlink verify in the selected member checkout; the application view will collect its ledger.'); process.exitCode = 1; return; }
    const report = classifyClaims(model, read);

    const mode = targets.length > 0
      ? { kind: 'targets' as const, targets: targets.map(t => { const m = /^(.*?)(?::(\d+))?$/.exec(t)!; return m[2] ? { file: m[1], line: Number(m[2]) } : { file: m[1] }; }) }
      : opts.all ? { kind: 'all' as const } : opts.stale ? { kind: 'stale' as const } : { kind: 'default' as const };
    // A corrupt ledger only reaches here with --force already given (the earlier guard
    // exits otherwise); `stale`/`targets` still cannot partially rebuild it, matching the
    // version-mismatch refusal below — only a whole-repository run may rebuild.
    if (read.status === 'corrupt' && (mode.kind === 'stale' || mode.kind === 'targets')) {
      console.error(`✗ ${LEDGER_FILE} could not be read. Rebuild it with \`guardlink verify --force\` (or \`--all --force\`) before re-locking individual claims.`);
      process.exit(1);
    }
    const plan = planVerification(report, mode);
    if (plan.refused === 'hash-version-mismatch') {
      console.error(`✗ ${LEDGER_FILE} was written at another anchor hash version. Run \`guardlink verify\` (or \`guardlink verify --all\`) to rebuild it before re-locking individual claims.`);
      process.exit(1);
    }
    if (plan.unmatched.length > 0) {
      for (const u of plan.unmatched) console.error(`   no claim at ${u}`);
      console.error('✗ Nothing written: every target must name a file or file:line that carries a claim.');
      process.exit(1);
    }

    const verified_by = opts.by ? `human:${opts.by}` : defaultVerifier(root);
    const identity = { verified_by, verified_at: nowIso(), commit: headCommit(root) };
    // Re-key a ledger written under an earlier claim-key scheme before merging this run into it,
    // so an entry whose claim's key moved is carried over rather than left beside its successor.
    const next = applyVerification(read.ledger && migrateClaimKeys(read.ledger, model), plan, identity);
    if (!opts.dryRun) writeLedger(root, next);

    const staleLeft = report.claims.filter(c => c.state === 'stale' && !plan.relock.includes(c));

    if (opts.format === 'json') {
      const brief = (c: { key: string; location: { file: string; line: number }; verb: string; claim: string }) =>
        ({ key: c.key, file: c.location.file, line: c.location.line, verb: c.verb, claim: c.claim });
      console.log(JSON.stringify({
        schema: 'guardlink.verify/v1',
        dry_run: opts.dryRun === true,
        verified_by,
        commit: identity.commit ?? null,
        locked: plan.lock.map(brief),
        relocked: plan.relock.map(brief),
        pruned: plan.prune.map(e => ({ key: e.key, file: e.file, verb: e.verb, claim: e.claim })),
        skipped: plan.skipped,
        unmatched: plan.unmatched,
        stale_remaining: staleLeft.map(brief),
        ledger: LEDGER_FILE,
      }, null, 2));
      return;
    }

    const verb = opts.dryRun ? 'Would lock' : 'Locked';
    console.error(`${verb} ${plan.lock.length} claim(s), re-locked ${plan.relock.length}, pruned ${plan.prune.length} orphan(s) as ${verified_by}${opts.dryRun ? ' (dry run — nothing written)' : ` → ${LEDGER_FILE}`}`);
    for (const c of plan.relock) console.error(`   re-locked  ${c.location.file}:${c.location.line}  @${c.verb} ${c.claim}`);
    for (const s of plan.skipped) console.error(`   skipped    ${s.file}:${s.line}  (${s.reason}: unreadable file or un-anchorable claim)`);
    for (const u of plan.unmatched) console.error(`   no claim at ${u}`);
    if (staleLeft.length > 0) {
      console.error(`${staleLeft.length} stale claim(s) left as they are — run \`guardlink verify --stale\`, or name the file, to re-lock them:`);
      for (const c of staleLeft) console.error(`   ${c.location.file}:${c.location.line}  @${c.verb} ${c.claim}`);
    }
  });

// ─── rekey ───────────────────────────────────────────────────────────

/**
 * Rewrite .guardlink/verified.json and .guardlink/hypotheses.json under the
 * current claim-key scheme, keys and version stamp only.
 *
 * @flows #cli -> LedgerFile via rekeyLedgers -- "Both ledgers rewritten with keys and claim_key_version changed, nothing else"
 * @comment -- "Run it once after upgrading and before editing pointer refs (sast:, record:, ...) on tested claims; a version-1 key cannot be recomputed once such a ref changes. Readers and every ledger write re-key on their own, so it is never required for correctness otherwise"
 */
program
  .command('rekey')
  .description('Rewrite verified.json and hypotheses.json under the current claim-key scheme (keys and version only). Run once after upgrading, before editing pointer refs such as sast: on tested claims')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-f, --format <fmt>', 'Output format: text (default) or json', 'text')
  .option('--dry-run', 'Print what would change; write nothing')
  .action(async (dir: string, opts: { project?: string; format: string; dryRun?: boolean }) => {
    if (opts.format !== 'text' && opts.format !== 'json') {
      console.error(`Unknown --format '${opts.format}'. Use text or json.`);
      process.exit(1);
    }
    const root = resolve(dir);
    if (!existsSync(join(root, '.guardlink'))) {
      console.error(`✗ ${root} is not a GuardLink project root (no .guardlink/ directory).`);
      process.exit(1);
    }
    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    if (model.application) { console.error('Ledgers are member-owned. Run guardlink rekey in each member checkout.'); process.exitCode = 1; return; }
    const results = rekeyLedgers(root, model, opts.dryRun === true);
    if (opts.format === 'json') {
      console.log(JSON.stringify({ schema: 'guardlink.rekey/v1', dry_run: opts.dryRun === true, claim_key_version: CLAIM_KEY_VERSION, ledgers: results }, null, 2));
    } else {
      for (const r of results) {
        const what = r.status === 'rekeyed'
          ? `${opts.dryRun ? 'would re-key' : 're-keyed'} from version ${r.from}: ${r.changed} of ${r.entries} key(s) changed`
          : r.status === 'current' ? `already at claim-key version ${r.from}` : r.status;
        console.error(`${r.file}: ${what}`);
      }
    }
    if (results.some(r => r.status === 'corrupt')) process.exitCode = 1;
  });

// ─── blame ───────────────────────────────────────────────────────────

/**
 * Who introduced the code beneath each claim, who declared the claim, who
 * declared its fix, and which AI tool each of those commits credited — read
 * from git history at run time. Nothing is written, not even a trailer.
 *
 * @flows GitRepo -> #cli via computeBlame -- "Attribution read from blame, log -L and commit trailers"
 * @handles pii on #cli -- "Author identities printed or emitted as JSON; --identity hash (or blame.identity in config.json) redacts emails"
 * @comment -- "Always exits 0 once the model parsed: outside a git checkout every claim reads as unattributed, which is an answer, not a failure. Only an unknown --identity is an error"
 */
program
  .command('blame')
  .description('Who introduced, declared and fixed each claim, and which AI tool co-authored it — read from git, nothing written')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--file <path>', 'Only claims declared in, or anchored to, this file (root-relative)')
  .option('--json', 'Emit the guardlink.blame/v1 payload instead of text')
  .option('--identity <mode>', 'How people are shown: name (default), email, or hash (overrides blame.identity in config.json)')
  .action(async (dir: string, opts: { project?: string; file?: string; json?: boolean; identity?: string }) => {
    const root = resolve(dir);
    if (opts.identity !== undefined && opts.identity !== 'name' && opts.identity !== 'email' && opts.identity !== 'hash') {
      console.error(`Unknown --identity '${opts.identity}'. Use name, email or hash.`);
      process.exitCode = 1;
      return;
    }
    const { model, diagnostics } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const errors = diagnostics.filter(d => d.level === 'error');
    if (errors.length > 0) printDiagnostics(errors);

    const config = readBlameConfig(root);
    if (opts.identity) config.identity = opts.identity as IdentityMode;
    const file = opts.file ? (isAbsolute(opts.file) ? relative(root, opts.file) : opts.file) : undefined;
    const payload = buildBlamePayload(model, model.application ? attachBlame(root, model, { config, file }) : computeBlame(root, model, { config, file }), root);
    if (opts.json) console.log(JSON.stringify(payload, null, 2));
    else process.stdout.write(formatBlameText(payload));
    // Let the process end on its own: process.exit() would truncate the JSON
    // above at the pipe buffer before stdout has flushed (a whole-repo payload
    // is well over 64 KB), and the parse already succeeded, so the code is 0.
    process.exitCode = 0;
  });

// ─── ci ──────────────────────────────────────────────────────────────
/**
 * The workspace `guardlink ci` is running inside, if any.
 *
 * `ci` reports it and nothing more: it cannot read a sibling repository's
 * model — `workspace.yaml` carries names and remote registry URLs, never a
 * local path — and on a CI runner the sibling is not checked out at all. See
 * the header of `src/ci/index.ts` for why naming what was not read beats
 * guessing at it.
 */
function ciWorkspaceScope(root: string): CiWorkspaceScope | null {
  const config = loadWorkspaceConfig(root);
  if (!config) return null;
  return {
    workspace: config.workspace,
    this_repo: config.this_repo,
    siblings: config.repos.map(r => r.name).filter(n => n !== config.this_repo),
    answers: 'single-repo',
    estate_command: ESTATE_ROUTE,
  };
}



/**
 * A numeric flag, or `undefined` when it was not given — and a hard exit when
 * it was given and cannot be honoured.
 *
 * The alternative, clamping or ignoring, is the failure this whole command is
 * about: `--severity critcal` used to narrow the gate to nothing and report a
 * pass, and a `--min-coverage 1000` that quietly became 100, or a
 * `--expiring-within -5` that quietly became "never", would each be a gate
 * silently answering a question nobody asked. Zero is a legitimate value for
 * both flags and is preserved as one.
 */
function readBoundedInt(raw: string | undefined, flag: string, min: number, max: number): number | undefined {
  if (raw === undefined) return undefined;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    console.error(`Invalid ${flag} '${raw}'. Use a whole number between ${min} and ${max}.`);
    process.exit(1);
  }
  return value;
}

program
  .command('ci')
  .description('Advisory CI checks — parse diagnostics, unmitigated exposures, confirmed exploits, unqualified acceptances, drifted @source anchors, and stale claims (exit 0 unless --strict)')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-f, --format <fmt>', 'Output format: text (default) or json', 'text')
  .option('--strict', 'Exit 1 when any check finds something to gate on. Off by default — these are warnings, not a gate')
  .option('--severity <levels>', 'Gate only on exposures and confirmed exploits at these severities (comma-separated: critical,high,medium,low). Unrated findings always count; drift and parse errors are unaffected')
  .option('--scope <paths>', 'Gate only on findings under these root-relative paths (comma-separated). Prefix match on path segments')
  .option('--expiring-within <days>', 'Warn when a qualifying @accepts lapses within this many days (0 = never warn). Default: acceptance.warn_days in .guardlink/config.json, else 14 — the same boundary the server register warns at. Never changes the exit code')
  .option('--min-coverage <percent>', 'Fail when file coverage is below this percentage. Opt-in, and gates on its own without --strict: an empty model otherwise passes every check by having nothing to fail')
  .action(async (dir: string, opts: {
    project: string; format: string; strict?: boolean; severity?: string; scope?: string;
    expiringWithin?: string; minCoverage?: string;
  }) => {
    const root = resolve(dir);

    if (opts.format !== 'text' && opts.format !== 'json') {
      console.error(`Unknown --format '${opts.format}'. Use text or json.`);
      process.exit(1);
    }

    // Both numeric flags are refused rather than clamped, because here there is
    // a person at a keyboard: silently storing 365 for someone who typed 3,650,
    // or 100 for someone who typed 1,000, is how a gate ends up meaning
    // something nobody asked for and nobody notices. The config file, read by a
    // machine and possibly written by an older build, clamps instead.
    const warnDays = readBoundedInt(opts.expiringWithin, '--expiring-within', 0, MAX_ACCEPTANCE_WARN_DAYS);
    const minCoverage = readBoundedInt(opts.minCoverage, '--min-coverage', 0, 100);

    // A misspelled severity must not narrow the gate to nothing and report a
    // pass. `--severity critcal` would otherwise match no finding and exit 0.
    let severity: Severity[] | undefined;
    if (opts.severity) {
      const asked = opts.severity.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
      const valid = ['critical', 'high', 'medium', 'low'];
      const unknown = asked.filter(s => !valid.includes(s));
      if (unknown.length > 0) {
        console.error(`Unknown --severity '${unknown.join(', ')}'. Use ${valid.join(', ')}.`);
        process.exit(1);
      }
      severity = asked as Severity[];
    }
    const scope = opts.scope?.split(',').map(s => s.trim()).filter(Boolean);

    const { model, diagnostics } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const report = runCiChecks(root, model, {
      strict: opts.strict, diagnostics, severity, scope,
      warnDays, minCoverage,
      policy: readAcceptancePolicy(root),
      workspace: ciWorkspaceScope(root),
    });

    if (report.summary.ledger === 'corrupt' && opts.format === 'text') {
      console.error(`✗ ${readLedger(root).diagnostic!.message}`);
    }

    if (opts.format === 'json') {
      console.log(JSON.stringify(report, null, 2));
      console.error(`GuardLink CI: ${report.summary.parse_errors} parse error(s), ${report.summary.parse_warnings} parse warning(s), `
        + `${report.summary.exposures} unmitigated exposure(s), ${report.summary.confirmed} confirmed exploit(s), `
        + `${report.summary.unqualified_acceptances} unqualified acceptance(s), `
        + `${report.summary.expiring_acceptances} acceptance(s) lapsing within ${report.summary.acceptance_warn_days} day(s), `
        + `${report.summary.drift} drifted anchor(s), ${report.summary.stale} stale claim(s), `
        + `${report.summary.coverage.percent}% coverage`);
    } else {
      console.error(formatCiReport(report));
    }

    // Advisory by default: 0 even with findings. `--strict` is the only path to 1.
    // Set the code and let the process end on its own: process.exit() would
    // truncate the JSON above at the pipe buffer before stdout has flushed.
    process.exitCode = report.summary.exit_code;
  });

// ─── report ──────────────────────────────────────────────────────────

program
  .command('report')
  .description('Generate a threat model report with Mermaid diagram')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-o, --output <file>', 'Write report to file')
  .option('-f, --format <fmt>', 'Output format: md, json, or both (default: md)', 'md')
  .option('--diagram-only', 'Output only the Mermaid diagram, no report wrapper')
  .option('--json', 'Also output threat-model.json alongside the report (legacy; prefer --format)')
  .option('--feature <names>', 'Filter report to specific feature(s) (comma-separated)')
  .option('--blame', 'Add an Attribution section: who introduced and fixed each claim, per person and per AI tool (read from git)')
  .option('--agents', 'Write only the agent threat model: what each agent and principal can reach, unentitled reaches, ungated mutations and the OWASP LLM mapping (default file threat-model-agents.md)')
  .option('--code-graph', 'Add a measured-route column for each declared agent reach, read from a code graph when one is installed and built (a claim to check, never evidence)')
  .action(async (dir: string, opts: { project: string; output?: string; format: string; diagramOnly?: boolean; json?: boolean; feature?: string; blame?: boolean; agents?: boolean; codeGraph?: boolean }) => {
    const root = resolve(dir);

    // Validate --format before doing any work. An unrecognised value used to
    // leave both wantMd and wantJson false, so the command wrote nothing and
    // still exited 0 — indistinguishable from success. Matches `migrate --to`.
    if (opts.format !== 'md' && opts.format !== 'json' && opts.format !== 'both') {
      console.error(`Invalid --format "${opts.format}". Use "md", "json", or "both".`);
      process.exit(1);
    }

    let { model, diagnostics } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined, memberSnapshot: true });

    // Apply feature filter if specified
    if (opts.feature) {
      const featureNames = opts.feature.split(',').map(s => s.trim());
      model = filterByFeature(model, featureNames);
      console.error(`Filtered to feature(s): ${featureNames.map(f => `"${f}"`).join(', ')}`);
    }

    // Show errors if any. Per-annotation errors don't block the report —
    // affected annotations are skipped, the rest of the model still renders.
    const errors = diagnostics.filter(d => d.level === 'error');
    if (errors.length > 0) printDiagnostics(errors);

    // @flows GitRepo -> #cli via attachBlame -- "report --blame attaches attribution before the metadata spread, so the shared records carry it"
    if (opts.blame) attachBlame(root, model);

    // Enrich with provenance metadata (git SHA, branch, workspace, schema version)
    const enrichedModel = populateMetadata(model, root, diagnostics);

    // Auto-create .guardlink/prompt.md if a v1.4.x project doesn't have it
    // (`init` short-circuits when .guardlink/ exists, so upgrades skip the
    // template). One-line hint on first creation so the user knows it's a
    // feature; silent thereafter.
    const migrationResult = ensurePromptMd(root);
    if (migrationResult === 'created') {
      console.error('• Created .guardlink/prompt.md — fill it in to customize the report\'s Application Overview.');
    }

    // Load project description from .guardlink/prompt.md if it exists
    try {
      const { readFile } = await import('node:fs/promises');
      const promptPath = resolve(root, '.guardlink', 'prompt.md');
      const promptContent = await readFile(promptPath, 'utf-8');
      if (promptContent.trim()) {
        enrichedModel.prompt = promptContent.trim();
      }
    } catch {
      // No prompt file — that's fine, report will use annotation-derived overview
    }

    // First-run prompt migration and optional attribution can change inputs after
    // parsing. Recheck before exporting a native snapshot, preserving any mixed flag.
    if (enrichedModel.member_snapshot) await captureMemberSnapshot(root, enrichedModel, enrichedModel.member_snapshot.revision);
    if (opts.diagramOnly) {
      // Just output Mermaid
      const mermaid = generateMermaid(enrichedModel);
      if (opts.output) {
        const { writeFile } = await import('node:fs/promises');
        await writeFile(opts.output, mermaid + '\n');
        console.error(`Wrote Mermaid diagram to ${opts.output}`);
      } else {
        console.log(mermaid);
      }
      return;
    }

    const { writeFile } = await import('node:fs/promises');

    const measured = await loadMeasured(root, opts.codeGraph);

    // The agent threat model alone: the same section the full report carries,
    // with no JSON beside it, because the export is the whole model's.
    if (opts.agents) {
      const mdFile = opts.output || 'threat-model-agents.md';
      await writeFile(resolve(root, mdFile), generateAgentReachReport(enrichedModel, measured) + '\n');
      console.error(`✓ Wrote agent threat model to ${mdFile}`);
      return;
    }

    const wantJson = opts.format === 'json' || opts.format === 'both' || opts.json;
    const wantMd = opts.format === 'md' || opts.format === 'both' || opts.json;

    if (wantMd) {
      const report = generateReport(enrichedModel, measured);
      const mdFile = opts.output || 'threat-model.md';
      await writeFile(resolve(root, mdFile), report + '\n');
      console.error(`✓ Wrote threat model report to ${mdFile}`);
    }

    if (wantJson) {
      const jsonFile = opts.output && opts.format === 'json'
        ? opts.output
        : (opts.output || 'threat-model').replace(/\.md$/, '') + '.json';
      await writeFile(
        resolve(root, jsonFile),
        JSON.stringify(withReachAnalysis(enrichedModel), null, 2) + '\n',
      );
      console.error(`✓ Wrote threat model JSON to ${jsonFile} (schema v${enrichedModel.metadata?.schema_version})`);
    }
  });

// ─── migrate ─────────────────────────────────────────────────────────

program
  .command('migrate')
  .description('Move annotations between source comments and .guardlink/annotations/ sidecars')
  .argument('[dir]', 'Project directory', '.')
  .requiredOption('--to <mode>', 'Target mode: external (.gal sidecars) or inline (source comments)')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--dry-run', 'Report what would move without writing anything')
  .option('--allow-anchor-loss', 'Proceed even when the migration discards symbol anchors (D48)')
  .action(async (dir: string, opts: { to: string; project: string; dryRun?: boolean; allowAnchorLoss?: boolean }) => {
    const root = resolve(dir);
    if (opts.to !== 'inline' && opts.to !== 'external') {
      console.error(`Invalid --to "${opts.to}". Use "inline" or "external".`);
      process.exit(1);
    }

    const before = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const hashBefore = computeAnnotationHash(before.model);

    // D48 — refuse BEFORE writing, not after.
    //
    // Going to inline mode discards every symbol anchor: inline annotations have
    // nowhere to record one, and `serialiseGal` is right to refuse to invent one
    // on the way back, so the loss is total and irreversible. That is knowable
    // up front — it does not need the migration to run first — and checking
    // afterwards would mean reporting a loss already on disk while telling the
    // user to "re-run with a flag", which cannot undo it.
    //
    // `annotation_hash` cannot see this: it excludes `parent_symbol` on purpose,
    // because that exclusion is what makes inline and external hash identically.
    // The anchoring gets its own hash instead. See parser/annotation-hash.ts.
    const anchorsAtRisk = opts.to === 'inline' ? countAnchors(before.model) : 0;
    if (anchorsAtRisk > 0 && !opts.allowAnchorLoss) {
      console.error(`✗ This migration would discard ${anchorsAtRisk} symbol anchor(s), and inline mode cannot hold them.\n`);
      for (const a of canonicalAnchorRecords(before.model).slice(0, 20)) {
        console.error(`    ${a.split(String.fromCharCode(1)).slice(1).join(':')}`);
      }
      if (anchorsAtRisk > 20) console.error(`    … and ${anchorsAtRisk - 20} more`);
      console.error('\n  `guardlink reanchor` uses these to detect drift. Without them it has');
      console.error('  nothing to check and reports success — a green light produced by the');
      console.error('  absence of the thing it checks.');
      console.error('\n  annotation_hash will NOT move, so the model is genuinely unchanged.');
      console.error('  The anchoring is not the model, and this is the loss that hash cannot see.');
      console.error('\n  Re-run with --allow-anchor-loss to proceed. Nothing has been written.');
      process.exit(1);
    }

    const result = migrateAnnotationMode({ root, to: opts.to, model: before.model, diagnostics: before.diagnostics, dryRun: opts.dryRun });

    const verb = opts.dryRun ? 'Would move' : 'Moved';
    console.error(`${verb} ${result.annotationsMoved} annotation(s) to ${opts.to} mode.`);
    for (const f of result.sourceFiles) console.error(`  source   ${f}`);
    for (const f of result.galFiles) console.error(`  sidecar  ${f}`);
    if (result.alreadyThere.length > 0) {
      console.error(`  ${result.alreadyThere.length} file(s) already in ${opts.to} mode — left alone.`);
    }
    for (const s of result.skipped) console.error(`  skipped  ${s.file} — ${s.reason}`);
    if (result.unmigrated.length > 0) {
      console.error(`\n✗ ${result.unmigrated.length} annotation line(s) ${opts.dryRun ? 'would not move' : 'not moved'}; each file listed here is left as it was:`);
      for (const u of result.unmigrated) console.error(`    ${u.file}:${u.line} — ${u.reason}`);
    }

    if (opts.dryRun) {
      console.error('\nDry run — nothing was written.');
      process.exit(result.unmigrated.length > 0 ? 1 : 0);
    }

    // The correctness check, run every time rather than offered as a flag.
    // A migration that moves the hash changed the threat model, which is the
    // one thing it must not do.
    const after = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const hashAfter = computeAnnotationHash(after.model);
    if (hashBefore !== hashAfter) {
      console.error('\n✗ annotation_hash CHANGED across the migration:');
      console.error(`    before  ${hashBefore}`);
      console.error(`    after   ${hashAfter}`);
      console.error('  The threat model is not the same one you started with. Revert with git and report this.');
      process.exit(1);
    }
    console.error(`\n✓ annotation_hash unchanged: ${hashAfter}`);

    // D48. The gate above is real and it is not enough. `annotation_hash`
    // excludes `parent_symbol` by design — that exclusion is what makes inline
    // and external authoring hash identically — so it cannot see a migration
    // that discards every symbol anchor in the repo. On the expense-api corpus
    // an external → inline → external round trip took 21 anchors to 0 and
    // printed this same ✓ both ways, truthfully.
    //
    // So the anchoring is checked with its own hash, and a loss is reported
    // rather than prevented. Prevented is wrong: inline mode genuinely has
    // nowhere to keep an anchor, and `serialiseGal` is right to refuse to
    // invent one on the way back. What was missing was anyone saying so.
    // The same question asked again, after the fact. The pre-check above knows
    // that `--to inline` loses anchors; this one catches a loss nobody
    // predicted, including in the `--to external` direction, and it generalises
    // to any future field the anchor hash learns to cover.
    const anchorsBefore = countAnchors(before.model);
    const anchorsAfter = countAnchors(after.model);
    const lost = lostAnchors(before.model, after.model);
    if (lost.length > 0) {
      console.error(`\n⚠ anchor_hash CHANGED — ${lost.length} symbol anchor(s) discarded (${anchorsBefore} → ${anchorsAfter}):`);
      for (const a of lost.slice(0, 20)) console.error(`    ${a}`);
      if (lost.length > 20) console.error(`    … and ${lost.length - 20} more`);
      console.error('  This is already on disk. `guardlink reanchor` has nothing left to check.');
      console.error('  They cannot be reconstructed — recover them with git, not by migrating back.');
      if (!opts.allowAnchorLoss) process.exit(1);
      console.error('  Proceeding: --allow-anchor-loss was given.');
    } else if (anchorsAfter > 0) {
      console.error(`✓ anchor_hash unchanged: ${computeAnchorHash(after.model)} (${anchorsAfter} anchors)`);
    }

    // The hash cannot see an annotation that never moved: left where it was, it
    // still parses, and the model is unchanged. So ask the re-parsed model
    // directly whether anything is still written in the mode we left, and name
    // each one. A partial migration does not flip annotation_mode; re-running
    // after the fix moves only what is left.
    // A file named in result.unmigrated was left whole, so everything in it is
    // already accounted for.
    const reported = new Set(result.unmigrated.map(u => u.file));
    const leftBehind = annotationsLeftBehind(after.model, opts.to).filter(a => !reported.has(a.file));
    if (leftBehind.length > 0) {
      console.error(`\n✗ ${leftBehind.length} annotation(s) are still in ${opts.to === 'external' ? 'source comments' : 'sidecars'} after the migration, with no reason recorded:`);
      for (const a of leftBehind) console.error(`    ${a.file}:${a.line}`);
      console.error('  This is a migrate defect. Revert with git and report it.');
    }
    if (result.unmigrated.length > 0 || leftBehind.length > 0) {
      console.error(`\n✗ Migration incomplete — annotation_mode left unchanged. Fix the lines above and re-run.`);
      process.exit(1);
    }

    if (!opts.dryRun) {
      const configPath = join(root, '.guardlink', 'config.json');
      if (existsSync(configPath)) {
        const cfg = JSON.parse(readFileSync(configPath, 'utf-8'));
        cfg.annotation_mode = opts.to;
        writeFileSync(configPath, JSON.stringify(cfg, null, 2) + '\n');
        console.error(`✓ .guardlink/config.json annotation_mode → ${opts.to}`);
      }
    }
    process.exit(0);
  });

// ─── reanchor ────────────────────────────────────────────────────────

program
  .command('reanchor')
  .description('Find @source blocks whose file:line no longer holds the symbol they name')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--apply', 'Rewrite @source lines to the proposed positions (moved symbols only)')
  .action(async (dir: string, opts: { project: string; apply?: boolean }) => {
    const root = resolve(dir);
    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const drifts = findAnchorDrift(root, model);

    if (drifts.length === 0) {
      // D48. "Every anchored block is fine" is vacuously true when there are no
      // anchored blocks, and that green check is exactly what a repo looks like
      // after a migration has destroyed its anchors. A drift detector must not
      // report success for the absence of the thing it detects drift in.
      const anchors = countAnchors(model);
      if (anchors === 0) {
        console.error('No anchored @source blocks to check.');
        console.error('  Nothing here carries `symbol:`, so there is no drift to detect.');
        console.error('  Inline repos never have anchors. If this repo is external and you');
        console.error('  expected some, they may have been discarded by a mode migration —');
        console.error('  see `guardlink migrate --help` (D48).');
      } else {
        console.error(`✓ All ${anchors} anchored @source block(s) still point at their symbol.`);
      }
      process.exit(0);
    }

    console.error(`${drifts.length} drifted @source block(s):\n`);
    for (const d of drifts) {
      console.error(`  [${d.kind}] ${d.message}`);
    }

    if (!opts.apply) {
      const movable = drifts.filter(d => d.kind === 'moved').length;
      console.error(`\n${movable} of ${drifts.length} can be re-anchored automatically.`);
      console.error('Run with --apply to move them. The rest need a human — their symbol is gone.');
      process.exit(1);
    }

    const { updated, skipped } = applyReanchor(root, drifts);
    console.error(`\n✓ Re-anchored ${updated.length} file(s): ${updated.join(', ')}`);
    if (skipped.length > 0) {
      console.error(`⚠  ${skipped.length} left alone — their symbol was renamed or removed, so there is no`);
      console.error('   correct line to move them to. Rewrite those annotations rather than re-pointing them.');
    }
    process.exit(0);
  });

// ─── artifacts ───────────────────────────────────────────────────────

program
  .command('artifacts')
  .description('Emit .guardlink/model.json and .guardlink/graph/ — diagrams and the model as plain files')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--dry-run', 'Show what would be written without writing')
  .action(async (dir: string, opts: { project: string; dryRun?: boolean }) => {
    const root = resolve(dir);
    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });

    if (model.annotations_parsed === 0) {
      console.error('No annotations found — nothing to emit.');
      process.exit(1);
    }

    const result = emitArtifacts({ root, model, dryRun: opts.dryRun });
    const verb = opts.dryRun ? 'Would write' : 'Wrote';
    console.error(`${verb} ${result.written.length} artifact(s):`);
    for (const path of result.written) console.error(`   ${path}`);

    // Loud, and above the provenance block: a run that quietly replaced the
    // threat graph with a stub and then printed its hash would be the same
    // silent-success failure this guard exists to end.
    if (result.undrawable.length > 0) {
      console.error(`\n⚠  ${result.undrawable.length} diagram(s) exceeded the Mermaid render budget and were written as a stub:`);
      for (const u of result.undrawable) {
        console.error(`   ${u.path}`);
        for (const v of u.verdict.violations) {
          console.error(`      ${describeViolation(v)}`);
          console.error(`      ${v.symptom}`);
        }
      }
      console.error(`\n   The model is intact — only this picture of it is. ${ARTIFACT_FALLBACK}`);
      console.error('   Tagging code with @feature also gives you one smaller, drawable graph per feature.');
    }
    console.error(`\nannotation_hash: ${result.provenance.annotation_hash}`);
    console.error(`generated_at:    ${result.emission.generated_at}`);
    console.error(`git_sha:         ${result.emission.git_sha ?? 'not a git checkout'}`);
    console.error('(the last two are reported here, not written into the files — they would');
    console.error(' otherwise churn every commit; the files are tracked.)');
    console.error('Every .mmd carries that hash in a %% header. Check with: guardlink validate . --artifacts');
  });

// ─── diff ────────────────────────────────────────────────────────────

program
  .command('diff')
  .description('Compare threat model against a git ref — find what changed')
  .argument('[ref]', 'Git ref to compare against (commit, branch, tag, HEAD~1)', 'HEAD~1')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--markdown', 'Output as markdown (for PR comments)')
  .option('--json', 'Output as JSON')
  .option('--fail-on-new', 'Exit 1 if new unmitigated exposures found (CI mode)')
  .action(async (ref: string, opts: { dir: string; project: string; markdown?: boolean; json?: boolean; failOnNew?: boolean }) => {
    const root = resolve(opts.dir);

    // Parse current state
    console.error(`Parsing current threat model...`);
    const { model: current } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });

    // Parse at ref
    console.error(`Parsing threat model at ${ref}...`);
    let previous: ThreatModel;
    try {
      previous = await parseAtRef(root, ref, opts.project);
    } catch (err: any) {
      console.error(`Error: ${err.message}`);
      process.exit(1);
    }

    // Compute diff. The changed-file list lets the engine report an @entitles
    // whose cited authorization code moved as stale (actor-entitlement §3.7);
    // the renames let an exposure that only moved with its file stay one exposure.
    const diff = diffModels(previous, current, { changedFiles: getChangedFiles(root, ref), renames: await getRenamedFiles(root, ref) });

    // Output
    if (opts.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else if (opts.markdown) {
      console.log(formatDiffMarkdown(diff));
    } else {
      console.log(formatDiff(diff));
    }

    // CI gate. Set the code and let the process end on its own: process.exit()
    // would truncate the output above at the pipe buffer before stdout has flushed.
    if (opts.failOnNew && diff.newUnmitigatedExposures.length > 0) {
      process.exitCode = 1;
    }
  });

// ─── paths ───────────────────────────────────────────────────────────

program
  .command('paths')
  .description('Find source-to-sink flow paths with no control on them (derived from @flows, no LLM)')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--all', 'Include paths a control already defends')
  .option('--boundary-only', 'Only paths that cross a declared @boundary')
  .option('--json', 'Output as JSON')
  .option('--fail-on-found', 'Exit 1 if any path is reported (CI mode)')
  .action(async (dir: string, opts: {
    project?: string; all?: boolean; boundaryOnly?: boolean; json?: boolean; failOnFound?: boolean;
  }) => {
    const root = resolve(dir);
    const { model } = await parseProject({
      root,
      project: opts.project ?? readConfiguredProject(root) ?? undefined,
    });

    const endpoints = classifyEndpoints(model);
    let findings = findUnmitigatedPaths(model, { includeMitigated: opts.all });
    if (opts.boundaryOnly) findings = findings.filter(f => f.crossesBoundary);

    if (opts.json) {
      console.log(JSON.stringify(pathsPayload(endpoints, findings), null, 2));
    } else {
      console.log(formatPaths(findings, endpoints, { includeMitigated: opts.all }));
    }

    if (opts.failOnFound && findings.length > 0) process.exit(1);
  });

/**
 * The graph's reach-check answer for `report --code-graph` and `dashboard --code-graph`,
 * or null without the flag, so a document built without it never consults a graph.
 * Says on stderr what the graph added, or why nothing.
 *
 * @flows #cli -> #codegraph via loadReachCheck -- "report and dashboard --code-graph: project root; the declared reach measured against the call graph, or a status"
 */
async function loadMeasured(root: string, enabled: boolean | undefined): Promise<ReachCheck | null> {
  if (!enabled) return null;
  const rc = await loadReachCheck(root);
  console.error(rc.status === 'available'
    ? `Measured route (code graph via ${rc.via}): ${rc.routes.length} declared reach(es) measured`
    : `Measured route: not added — ${rc.note || `code graph ${rc.status}`}`);
  return rc;
}

// ─── reach ───────────────────────────────────────────────────────────

// @comment -- "guardlink reach asks an installed code graph to check the declared agent reach and prints what it measured; --drafts prints annotation text for tool registrations nothing declares. It writes no file: a draft is stdout, and a person or the annotate agent decides what goes into source"
// @flows #cli -> #codegraph via loadReachCheck -- "reach: project root; the declared reach measured against the call graph, or a status"
program
  .command('reach')
  .description('Check the declared @agents/@reaches/@effects/@gates against an optional code graph. With --drafts, print draft @agents/@effects for tool registrations that declare no reach. Prints text and writes nothing')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--drafts', 'Print draft @agents and @effects lines for each agent tool registration with no declared reach, for review. Never writes source or the model')
  .option('--json', 'Output as JSON')
  .action(async (dir: string, opts: { project?: string; drafts?: boolean; json?: boolean }) => {
    const root = resolve(dir);
    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const reachCheck = await loadReachCheck(root);
    const where = { status: reachCheck.status, via: reachCheck.via, note: reachCheck.note };

    // A graph that could not be read is not an empty answer: say which, and fail.
    if (reachCheck.status !== 'available') {
      if (opts.json) console.log(JSON.stringify({ ...where, ...(opts.drafts ? { drafts: [] } : { warnings: [] }) }, null, 2));
      else console.error(`No code-graph answer: ${reachCheck.note || `status ${reachCheck.status}`}`);
      process.exitCode = 1;
      return;
    }

    if (opts.drafts) {
      const drafts = reachDrafts(reachCheck, model);
      if (opts.json) console.log(JSON.stringify({ ...where, drafts }, null, 2));
      else console.log(renderDrafts(drafts));
      return;
    }

    const warnings = checkReach(reachCheck);
    if (opts.json) {
      console.log(JSON.stringify({ ...where, verdict: reachCheck.verdict, joins: reachCheck.joins, warnings: warnings.map(d => ({ code: d.code, file: d.file, line: d.line, message: d.message })) }, null, 2));
      return;
    }
    printDiagnostics(warnings);
    console.error(reachCheckSummaryLine(reachCheck, warnings));
  });

// ─── lookup ──────────────────────────────────────────────────────────

// @comment -- "guardlink lookup is read-only: it parses the project as parse and validate do and answers with the same pure lookup() the guardlink_lookup MCP tool uses, so it adds no input surface beyond the query text, which lookup's anchored patterns already bound"
program
  .command('lookup')
  .description('Query the threat model with the guardlink_lookup forms, e.g. "unentitled reaches", "agents", "effects for #db", "cwe:CWE-89". Prints JSON; an unrecognised form lists the supported ones')
  .argument('<query...>', 'Query form')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--fail-on-found', 'Exit 1 if the query returns any result (CI mode, e.g. no unentitled reaches)')
  .action(async (queryParts: string[], opts: { dir: string; project?: string; failOnFound?: boolean }) => {
    const root = resolve(opts.dir);
    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const result = lookup(model, queryParts.join(' '));
    console.log(JSON.stringify(result, null, 2));
    if (result.type === 'no_match') process.exit(2);
    if (opts.failOnFound && result.count > 0) process.exit(1);
  });

// ─── sarif ───────────────────────────────────────────────────────────

program
  .command('sarif')
  .description('Export findings as SARIF 2.1.0 for GitHub Advanced Security, VS Code, etc.')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-o, --output <file>', 'Write SARIF to file (default: stdout)')
  .option('--min-severity <sev>', 'Only include unmitigated exposures at or above this severity (critical|high|medium|low); @confirmed results are always included')
  .option('--no-diagnostics', 'Exclude parse errors from SARIF output')
  .option('--profile <name>', 'github (default): findings for code scanning. pentest: also covered exposures, boundary claims and hypothesis-ledger state, appended after the github results', 'github')
  .option('--baseline <file>', 'Pentest profile only: an earlier SARIF export; sets each result\'s baselineState (new, unchanged, updated)')
  .action(async (dir: string, opts: { project: string; output?: string; minSeverity?: string; diagnostics?: boolean; profile: string; baseline?: string }) => {
    const root = resolve(dir);
    if (!isSarifProfile(opts.profile)) {
      console.error(`Unknown --profile ${JSON.stringify(opts.profile)}: expected ${SARIF_PROFILES.join(' or ')}`);
      process.exit(2);
    }
    const pentest = opts.profile === 'pentest';
    if (opts.baseline && !pentest) {
      console.error('--baseline needs --profile pentest: the github profile never carries baselineState');
      process.exit(2);
    }
    // @comment -- "--baseline reads a file the caller names, relative to the cwd like any CLI path argument; it is parsed as JSON and only compared, never written or executed"
    let baseline: unknown;
    if (opts.baseline) {
      try {
        baseline = JSON.parse(readFileSync(resolve(opts.baseline), 'utf-8'));
      } catch (e) {
        console.error(`Cannot read --baseline ${opts.baseline}: ${(e as Error).message}`);
        process.exit(2);
      }
    }
    const { model, diagnostics } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });

    // Compute dangling refs (reuse validate logic)
    const danglingDiags = findDanglingRefs(model);

    // @flows LedgerFile -> #cli via readHypotheses -- "pentest profile: each claim's tested state goes into the SARIF"
    const hypotheses = pentest ? readHypotheses(root) : undefined;
    if (hypotheses?.status === 'corrupt') {
      console.error(`⚠ ${HYPOTHESES_FILE} is corrupt (${hypotheses.error}); no hypothesis state is exported`);
    }

    const sarif = generateSarif(
      model,
      diagnostics,
      danglingDiags,
      {
        includeDiagnostics: opts.diagnostics !== false,
        includeDanglingRefs: true,
        minSeverity: opts.minSeverity as any,
        versionControl: readVersionControl(root),
        ...(pentest ? { profile: 'pentest' as const, hypotheses } : {}),
        ...(baseline !== undefined ? { baseline } : {}),
      },
    );

    const json = JSON.stringify(sarif, null, 2);

    if (opts.output) {
      const { writeFile } = await import('node:fs/promises');
      await writeFile(resolve(root, opts.output), json + '\n');
      console.error(`✓ Wrote SARIF to ${opts.output}`);
    } else {
      console.log(json);
    }

    // Summary to stderr
    const resultCount = sarif.runs[0]?.results.length ?? 0;
    const errors = sarif.runs[0]?.results.filter(r => r.level === 'error').length ?? 0;
    const warnings = sarif.runs[0]?.results.filter(r => r.level === 'warning').length ?? 0;
    console.error(`SARIF: ${resultCount} result(s) — ${errors} error(s), ${warnings} warning(s)`);
    if (pentest) {
      const all = sarif.runs[0]?.results ?? [];
      const mitigated = all.filter(r => r.ruleId === MITIGATED_RULE_ID).length;
      const boundaries = all.filter(r => r.ruleId === BOUNDARY_CLAIM_RULE_ID).length;
      const reach = all.filter(r => r.ruleId === AGENT_REACH_RULE_ID).length;
      console.error(`Pentest profile: ${mitigated} mitigated exposure(s), ${boundaries} boundary claim(s)${reach ? `, ${reach} agent-reach target(s)` : ''} appended; hypothesis ledger ${sarif.runs[0]?.properties.hypothesis_ledger}`);
      const b = sarif.runs[0]?.properties.baseline;
      if (b) {
        const count = (state: string) => all.filter(r => r.baselineState === state).length;
        console.error(`Baseline: ${count('new')} new, ${count('updated')} updated, ${count('unchanged')} unchanged, ${b.absent} absent (counted, not exported)`);
      }
    }
  });

// ─── threat-report ───────────────────────────────────────────────────

program
  .command('threat-report')
  .description('Generate an AI threat report using a framework or custom prompt')
  .argument('[prompt...]', 'Framework (stride, dread, pasta, attacker, rapid, general) or custom prompt text')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--provider <provider>', 'LLM provider: anthropic, openai, google, openrouter, deepseek (auto-detected from env)')
  .option('--model <model>', 'Model name (default: provider-specific)')
  .option('--api-key <key>', 'API key (default: from env variable)')
  .option('--no-stream', 'Disable streaming output')
  .option('--web-search', 'Enable web search grounding (OpenAI only)')
  .option('--thinking', 'Enable extended thinking / reasoning (Anthropic, DeepSeek only)')
  .option('--claude-code', 'Run via Claude Code (inline)')
  .option('--codex', 'Run via Codex CLI (inline)')
  .option('--gemini', 'Run via Gemini CLI (inline)')
  .option('--cursor', 'Open Grok Build (formerly Cursor) with prompt on clipboard')
  .option('--windsurf', 'Open Windsurf IDE with prompt on clipboard')
  .option('--clipboard', 'Copy threat report prompt to clipboard only')
  .option('--shape <shape>', `Who the report is for: ${REPORT_SHAPES.map(s => s.id).join(', ')} (default full — the framework's own structure)`)
  .action(async (promptParts: string[], opts: {
    dir: string; project: string; provider?: string; model?: string; apiKey?: string;
    stream?: boolean; webSearch?: boolean; thinking?: boolean;
    claudeCode?: boolean; codex?: boolean; gemini?: boolean;
    cursor?: boolean; windsurf?: boolean; clipboard?: boolean; shape?: string;
  }) => {
    const root = resolve(opts.dir);
    const project = detectProjectName(root, opts.project);
    const input = promptParts.join(' ').trim();
    let shape;
    try { shape = selectReportShape(opts.shape); } catch (e) { console.error((e as Error).message); process.exit(1); }

    // Determine framework vs custom prompt
    const validFrameworks = ['stride', 'dread', 'pasta', 'attacker', 'rapid', 'general'];
    const inputLower = input.toLowerCase();
    const isStandard = validFrameworks.includes(inputLower);
    const fw = (isStandard ? inputLower : 'general') as AnalysisFramework;
    // Free text is a focus under the framework, never a replacement: the framework is the method.
    const customPrompt = isStandard ? undefined : (input || undefined);
    const reportLabel = `${FRAMEWORK_LABELS[fw]}${customPrompt ? ` (focus: ${customPrompt})` : ''}${shape.id !== 'full' ? ` — ${shape.id} shape` : ''}`;

    // Parse project
    const { model, diagnostics } = await parseProject({ root, project });
    const errors = diagnostics.filter(d => d.level === 'error');
    if (errors.length > 0) printDiagnostics(errors);

    if (model.annotations_parsed === 0) {
      console.error('No annotations found. Run: guardlink init . && add annotations first.');
      process.exit(1);
    }

    // Build analysis prompt (shared by agent and API paths)
    const serialized = serializeModel(model);
    const { buildProjectContext, extractCodeSnippets } = await import('../analyze/index.js');
    const projectContext = buildProjectContext(root);
    const codeSnippets = extractCodeSnippets(root, model);
    const pentestData = loadPentestData(root);
    const pentestContext = serializePentestFindings(pentestData);
    const systemPrompt = FRAMEWORK_PROMPTS[fw];
    const userMessage = buildUserMessage(serialized, fw, customPrompt, projectContext || undefined, codeSnippets || undefined, pentestContext || undefined, shape.id);
    const hasPentest = pentestData.totalFindings > 0;
    /** What the findings block said, on stderr, so a report with no block or made-up ids is noticed at once. */
    const reportFindings = (content: string): number => {
      const parsed = parseFindingsBlock(content);
      if (!parsed.present) { console.error('  ! No findings block: the report cannot feed the dashboard\'s findings table. Re-run; the prompt asks for one.'); return 0; }
      if (parsed.error) { console.error(`  ! Findings block unusable: ${parsed.error}`); return 0; }
      const { unresolved } = validateFindings(parsed.findings, model);
      console.error(`  Findings: ${parsed.findings.length} declared${unresolved.length > 0 ? `, ${unresolved.length} name nothing in the model` : ''}`);
      for (const u of unresolved) console.error(`    ! ${u.id}: ${u.field} ${u.ref} is not in the model`);
      return parsed.findings.length;
    };
    const analysisPrompt = `You are analyzing a codebase with GuardLink security annotations.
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
6. Do NOT include lines like "Generated by...", "Agent:", "Project:", or "The report file write was blocked..."${hasPentest ? `
7. The <pentest_findings> section contains CONFIRMED vulnerabilities from automated CXG security scans with real evidence. Cross-reference these against the threat model — mark confirmed findings as exploitable, identify which @exposes are now validated, and include a dedicated "Pentest Results" section summarizing all confirmed findings with their evidence and remediation guidance` : ''}`;

    // Resolve agent: explicit flag > project config CLI agent
    let agent = agentFromOpts(opts);
    if (!agent) {
      const projCfg = loadProjectConfig(root);
      if (projCfg?.aiMode === 'cli-agent' && projCfg?.cliAgent) {
        agent = AGENTS.find(a => a.id === projCfg.cliAgent) || null;
      }
    }

    // ── Path 1: CLI Agent (inline, non-interactive) ──
    if (agent && agent.cmd) {
      console.error(`\n🔍 ${reportLabel}`);
      console.error(`   Agent: ${agent.name} (inline)`);
      console.error(`   Annotations: ${model.annotations_parsed} | Exposures: ${model.exposures.length}\n`);

      const result = await launchAgentInline(
        agent,
        analysisPrompt,
        root,
        (text) => process.stdout.write(text),
      );

      if (result.error) {
        console.error(`\n✗ ${result.error}`);
        process.exit(1);
      }

      process.stdout.write('\n');

      // Save the agent's output as a report
      if (result.content.trim()) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        const reportsDir = resolve(root, '.guardlink', 'threat-reports');
        if (!existsSync(reportsDir)) mkdirSync(reportsDir, { recursive: true });
        const filename = `${timestamp}-${fw}.md`;
        const filepath = resolve(reportsDir, filename);
        
        // Clean ANSI codes and CLI artifacts from the output before saving
        const { cleanCliArtifacts } = await import('../tui/format.js');
        const cleanedContent = cleanCliArtifacts(result.content);
        
        const declared = parseFindingsBlock(cleanedContent).findings.length;
        const header = `---\nframework: ${fw}\nlabel: ${FRAMEWORK_LABELS[fw]}\nmodel: ${agent.name}\ntimestamp: ${new Date().toISOString()}\nproject: ${project}\nannotations: ${model.annotations_parsed}\nshape: ${shape.id}\nfindings: ${declared}\n---\n\n# ${FRAMEWORK_LABELS[fw]}\n\n> Generated by \`guardlink threat-report ${fw}\` on ${new Date().toISOString().slice(0, 10)}\n> Agent: ${agent.name} | Project: ${project} | Annotations: ${model.annotations_parsed}\n\n`;
        writeFileSync(filepath, header + cleanedContent + '\n');
        console.error(`\n✓ Report saved to .guardlink/threat-reports/${filename}`);
        reportFindings(cleanedContent);
      }
      return;
    }

    // ── Path 2: Clipboard / IDE agent ──
    if (agent && !agent.cmd) {
      const result = launchAgent(agent, analysisPrompt, root);
      if (result.clipboardCopied) {
        console.log(`✓ Prompt copied to clipboard (${analysisPrompt.length.toLocaleString()} chars)`);
      }
      if (result.launched && agent.app) {
        console.log(`✓ ${agent.name} launched with project: ${project}`);
        console.log('\nPaste (Cmd+V) the prompt in the AI chat panel.');
        console.log('When done, run: guardlink threat-reports');
      } else if (agent.id === 'clipboard') {
        console.log('\nPaste the prompt into your preferred AI tool.');
        console.log('When done, run: guardlink threat-reports');
      } else if (result.error) {
        console.error(`✗ ${result.error}`);
        process.exit(1);
      }
      return;
    }

    // ── Path 3: Direct API call ──
    const llmConfig = buildConfig({
      provider: opts.provider,
      model: opts.model,
      apiKey: opts.apiKey,
    }) || resolveConfig(root);

    if (!llmConfig) {
      console.error('No AI provider configured. Use one of:');
      console.error('  guardlink config          Configure API provider');
      console.error('  --claude-code / --codex   Use a CLI agent');
      console.error('  ANTHROPIC_API_KEY=...     Set env var');
      process.exit(1);
    }

    console.error(`\n🔍 ${reportLabel}`);
    console.error(`   Provider: ${llmConfig.provider} | Model: ${llmConfig.model}`);
    console.error(`   Annotations: ${model.annotations_parsed} | Exposures: ${model.exposures.length}\n`);

    try {
      const result = await generateThreatReport({
        root,
        model,
        framework: fw,
        llmConfig,
        customPrompt,
        shape: shape.id,
        stream: opts.stream !== false,
        onChunk: opts.stream !== false ? (text) => process.stdout.write(text) : undefined,
        webSearch: opts.webSearch,
        extendedThinking: opts.thinking,
      });

      if (opts.stream !== false) {
        process.stdout.write('\n');
      } else {
        console.log(result.content);
      }

      console.error(`\n✓ Report saved to ${result.savedTo}`);
      reportFindings(result.content);
      if (result.inputTokens || result.outputTokens) {
        console.error(`  Tokens: ${result.inputTokens || '?'} in / ${result.outputTokens || '?'} out`);
      }
      if (result.thinkingTokens) {
        console.error(`  Thinking: ${result.thinkingTokens} tokens`);
      }
    } catch (err: any) {
      console.error(`\n✗ Threat report generation failed: ${err.message}`);
      process.exit(1);
    }
  });

// ─── threat-reports (list) ───────────────────────────────────────────

program
  .command('threat-reports')
  .description('List saved AI threat reports')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .action(async (opts: { dir: string }) => {
    const root = resolve(opts.dir);
    const reports = listThreatReports(root);
    if (reports.length === 0) {
      console.log('No saved threat reports found.');
      console.log('Run: guardlink threat-report <framework>  (e.g., guardlink threat-report stride --claude-code)');
      return;
    }
    console.log('Saved threat reports:\n');
    for (const r of reports) {
      const dirLabel = r.dirName || 'threat-reports';
      console.log(`  ${r.timestamp}  ${r.label.padEnd(28)} ${r.model || ''}`);
      console.log(`  ${' '.repeat(21)}→ .guardlink/${dirLabel}/${r.filename}`);
    }
    console.log(`\n${reports.length} report(s)`);
  });

// ─── annotate ────────────────────────────────────────────────────────

program
  .command('annotate')
  .description('Launch a coding agent to add GuardLink security annotations')
  .argument('<prompt>', 'Annotation instructions (e.g., "annotate auth endpoints for OWASP Top 10")')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--mode <mode>', 'Annotation placement mode: inline (default) or external (externalized .gal files)', 'inline')
  .option('--claude-code', 'Launch Claude Code in foreground')
  .option('--codex', 'Launch Codex CLI in foreground')
  .option('--gemini', 'Launch Gemini CLI in foreground')
  .option('--cursor', 'Open Grok Build (formerly Cursor) with prompt on clipboard')
  .option('--windsurf', 'Open Windsurf IDE with prompt on clipboard')
  .option('--clipboard', 'Copy annotation prompt to clipboard only')
  .option('--stdout', 'Print annotation prompt to stdout and exit (for piping)')
  .option('--playbook <id>', `The method: ${ANNOTATE_PLAYBOOKS.map(p => p.id).join(', ')} (inferred from the prompt when omitted; exploitable by default)`)
  .option('--since <ref>', 'For the diff playbook: the ref the changed-file list is taken from (default HEAD)')
  .option('--no-gate', 'Skip the acceptance check after a terminal agent returns')
  .option('--gate-retries <n>', 'How many times to re-prompt the agent with the gate\'s violations before stripping what still fails', '1')
  .option('--no-code-graph', 'Do not read a code graph for the entry-point worklist, even when codegraph-mcp or bravos is installed (also: GUARDLINK_CODEGRAPH=off)')
  .action(async (prompt: string, dir: string, opts: {
    project: string;
    mode?: string;
    claudeCode?: boolean; codex?: boolean; gemini?: boolean;
    cursor?: boolean; windsurf?: boolean; clipboard?: boolean; stdout?: boolean;
    playbook?: string; since?: string; gate?: boolean; gateRetries?: string; codeGraph?: boolean;
  }) => {
    const root = resolve(dir);
    const project = detectProjectName(root, opts.project);

    // The playbook is the method; the prompt is scope and intent. Chosen by rule, announced.
    let selection;
    try { selection = selectAnnotatePlaybook(prompt, opts.playbook); } catch (e) { console.error((e as Error).message); process.exit(1); }
    console.error(`Playbook: ${selection.id} (${selection.reason})`);
    let scopedPrompt = prompt;
    if (selection.id === 'diff') {
      const ref = opts.since || 'HEAD';
      const changed = getChangedFiles(root, ref);
      scopedPrompt = `${prompt}\n\nChanged files (git diff --name-only ${ref}):\n${changed.length > 0 ? changed.map(f => `- ${f}`).join('\n') : '- (none — the working tree matches the ref)'}`;
    }
    let annotationMode;
    try {
      annotationMode = resolveAnnotationMode(opts.mode);
    } catch (err: any) {
      console.error(err.message);
      process.exit(1);
    }

    // Resolve agent
    const agent = agentFromOpts(opts);
    if (!agent) {
      console.error('No agent specified. Use one of:');
      for (const a of AGENTS) {
        console.error(`  ${a.flag.padEnd(16)} ${a.name}`);
      }
      process.exit(1);
    }

    // Parse model (optional — annotations may not exist yet). The parse is also
    // the gate's baseline: what the run adds is what it is checked on.
    let model: ThreatModel | null = null;
    let baseline: ThreatModel | null = null;
    try {
      const result = await parseProject({ root, project });
      baseline = result.model;
      if (result.model.annotations_parsed > 0) {
        model = result.model;
      }
    } catch { /* no model yet — that's fine */ }

    // The optional code graph: a ranked entry-point worklist when one is installed
    // and built for this repo, nothing otherwise. Announced on stderr either way,
    // so --stdout still pipes only the prompt.
    // @flows #cli -> #codegraph via loadWorklist -- "Project root; the graph answers with ranked entry points or a status"
    const worklist = await loadWorklist(root, baseline, { enabled: opts.codeGraph !== false });
    const graphLine = worklistSummaryLine(worklist);
    if (graphLine) console.error(graphLine);

    // The same graph's list of agent tools no @agents covers. Asked only when the
    // worklist reached a graph, so a machine without one runs nothing extra.
    // @flows #cli -> #codegraph via loadReachCheck -- "annotate: project root; tool registrations with no declared reach, or a status"
    const reachCheck: ReachCheck | null = worklist.status === 'available' ? await loadReachCheck(root) : null;

    // Build prompt
    const fullPrompt = buildAnnotatePrompt(scopedPrompt, root, model, annotationMode, selection.id, worklist, reachCheck);

    // Launch agent
    if (agent.id !== 'stdout') {
      console.log(`Launching ${agent.name} for annotation...`);
      if (agent.cmd) {
        console.log(`${agent.name} will take over this terminal. Exit the agent to return.\n`);
      }
    }

    const result = launchAgent(agent, fullPrompt, root);

    // stdout mode: prompt already written to stdout — nothing else to do
    if (agent.id === 'stdout') return;

    if (result.clipboardCopied) {
      console.log(`✓ Prompt copied to clipboard (${fullPrompt.length.toLocaleString()} chars)`);
    }

    if (result.error) {
      console.error(`✗ ${result.error}`);
      if (result.clipboardCopied) {
        console.log('Prompt is on your clipboard — paste it manually.');
      }
      process.exit(1);
    }

    if (agent.cmd && result.launched) {
      // Agent exited — suggest next step
      // D31 — a non-zero exit is a failed run, not a finished one.
      if (result.exitCode != null && result.exitCode !== 0) {
        console.error(`\n✗ ${agent.name} exited with code ${result.exitCode}.`);
        process.exitCode = 1;
        return;
      }
      console.log(`\n✓ ${agent.name} session ended.`);
      if (opts.gate === false) { console.log('  Gate skipped (--no-gate). Run: guardlink lint . --since HEAD'); return; }

      // The gate: what did the run add, and does it meet the evidence bar?
      // Re-prompt with the violations, then strip what still fails so a bad
      // claim never lands in the tree as if it had been checked.
      // @flows #cli -> #gate via runGate -- "The model before and after the agent"
      const parseNow = async (): Promise<ThreatModel> => {
        const m = (await parseProject({ root, project })).model;
        attachHypotheses(m, classifyHypotheses(m, readHypotheses(root)));
        return m;
      };
      let report = runGate(baseline, await parseNow());
      console.log('\n' + formatGateReport(report));
      let retries = Math.max(0, parseInt(opts.gateRetries ?? '1', 10) || 0);
      while (!report.ok && retries > 0) {
        retries--;
        console.log(`\nRe-prompting ${agent.name} with the violations (${retries} ${retries === 1 ? 'retry' : 'retries'} left after this)...`);
        const again = launchAgent(agent, buildGateFollowUp(report), root);
        if (again.error) { console.error(`✗ ${again.error}`); break; }
        report = runGate(baseline, await parseNow());
        console.log('\n' + formatGateReport(report));
      }
      if (report.ok) {
        console.log(`\n✓ Gate passed: ${report.added.length} added ${report.added.length === 1 ? 'claim meets' : 'claims meet'} the evidence bar.`);
        return;
      }
      const { removed, refused } = stripViolations(root, report);
      console.error(`\n✗ Gate: ${report.errors} ${report.errors === 1 ? 'error remains' : 'errors remain'}. Removed ${removed.length} annotation ${removed.length === 1 ? 'line' : 'lines'} that failed the evidence bar:`);
      for (const r of removed) console.error(`  ${r.file}:${r.line}  ${r.text}`);
      for (const r of refused) console.error(`  ! ${r}`);
      console.error('  They are printed above so nothing is lost. Narrow the scope and re-run, or write them by hand; guardlink lint . --since HEAD re-checks.');
      process.exitCode = 1;
    } else if (agent.app && result.launched) {
      console.log(`✓ ${agent.name} launched with project: ${project}`);
      console.log('\nPaste (Cmd+V) the prompt in the AI chat panel.');
      console.log('When done, run: guardlink lint . --since HEAD');
    } else if (agent.id === 'clipboard') {
      console.log('\nPaste the prompt into your preferred AI tool.');
      console.log('When done, run: guardlink lint . --since HEAD');
    }
  });

// ─── lint ────────────────────────────────────────────────────────────

program
  .command('lint')
  .description('Check annotation evidence and governance. Use --since <ref> to check new claims and review artifact changes')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--since <ref>', 'Check claims added since a git ref and show artifact declaration changes')
  .option('--json', 'Machine-readable output (guardlink.lint/v1)')
  .action(async (dir: string, opts: { project?: string; since?: string; json?: boolean }) => {
    const root = resolve(dir);
    const project = detectProjectName(root, opts.project);
    const { model } = await parseProject({ root, project });
    let only: Set<string> | undefined;
    let threatsBefore: Set<string> | undefined;
    let artifactChanges: ReturnType<typeof diffArtifactClaims> = [];
    let scopeClaims = relationRecords(model).length;
    if (opts.since) {
      try {
        const before = await parseAtRef(root, opts.since, project);
        const beforeKeys = new Set(relationRecords(before).map(r => r.key));
        // A claim whose file only moved is not one this change wrote (diff/moves.ts).
        const carried = carriedClaimKeys(before, model, await getRenamedFiles(root, opts.since));
        const added = relationRecords(model).filter(r => !beforeKeys.has(r.key) && !carried.has(r.key));
        only = new Set(added.map(r => r.key));
        threatsBefore = new Set(before.threats.map(threatSignature));
        artifactChanges = diffArtifactClaims(before, model);
        scopeClaims = added.length + artifactChanges.length;
      } catch (e) {
        console.error(`--since ${opts.since}: ${(e as Error).message}`);
        process.exitCode = 1;
        return;
      }
    }
    // A refuted exposure counts as paired: the ledger is the evidence.
    attachHypotheses(model, classifyHypotheses(model, readHypotheses(root)));
    // Without --since a person may have written the @accepts in the tree; only a session's additions are held to the no-governance rule.
    let approved: Set<ThreatModelEntitlement> | undefined;
    // @mitigates #gate against #config-tamper using #config-validation -- "An @entitles counts as approved only when its accepted decision was already in .guardlink/entitlement-proposals.json at the --since commit and is still accepted now; a ledger record written on the branch under check, whose decision.by is free text, cannot approve that branch's own grant"
    // @flows GitRef -> #gate via readFileAtRef -- "The proposal ledger as committed at the --since commit"
    if (opts.since && model.entitlements?.length) {
      try {
        const ledgerPath = `.guardlink/${PROPOSALS_FILE}`;
        const atBase = new Set(acceptedEntitlements(model, parseLedgerAtRef(
          readFileAtRef(root, opts.since, ledgerPath, ENTITLEMENT_LEDGER_MAX_BYTES), `${opts.since}:${ledgerPath}`)));
        approved = new Set(acceptedEntitlements(model, await loadProposals(root)).filter(en => atBase.has(en)));
      }
      catch (error) {
        console.error(`Entitlement approvals unavailable: ${(error as Error).message}`);
        process.exitCode = 1;
        return;
      }
    }
    const violations = lintAnnotations(model, { only, governance: opts.since ? 'error' : 'ignore', acceptedEntitlements: approved, threatsBefore });
    const errors = violations.filter(v => v.level === 'error').length;
    const warnings = violations.filter(v => v.level === 'warn').length;
    const infos = violations.length - errors - warnings;
    if (opts.json) {
      console.log(JSON.stringify({
        schema: 'guardlink.lint/v1',
        root,
        scope: { since: opts.since ?? null, claims: scopeClaims },
        summary: { errors, warnings, infos, violations: violations.length },
        violations: violations.map(v => ({ rule: v.rule, level: v.level, verb: v.verb, file: v.file, line: v.line, claim: v.claim, message: v.message, fix: RULE_FIX[v.rule] })),
        ...(artifactChanges.length ? { artifact_changes: artifactChanges } : {}),
      }, null, 2));
    } else {
      // A whole-tree run reads models written before the threat wording convention (SPEC §2.13):
      // one line says how many threats it would reword, instead of a warning per threat.
      // --since lists each threat the change added or reworded, and --json lists all of them.
      const unplain = opts.since ? [] : violations.filter(v => v.rule === 'threat-not-plain');
      const untitled = opts.since ? [] : violations.filter(v => v.rule === 'exposes-no-title');
      for (const v of violations) {
        if (unplain.includes(v) || untitled.includes(v)) continue;
        console.log(`${v.file}:${v.line}  ${v.level === 'error' ? 'error' : v.level === 'warn' ? 'warn ' : 'info '}  ${v.rule}  ${v.message}`);
      }
      if (unplain.length > 0) {
        const files = [...new Set(unplain.map(v => v.file))];
        console.log(`${files.length === 1 ? files[0] : `${files.length} files`}  warn   threat-not-plain  ${unplain.length} of ${model.threats.length} ${model.threats.length === 1 ? 'threat has' : 'threats have'} no plain title or sentence (SPEC §2.13); --json lists them, --since <ref> checks only new ones`);
      }
      if (untitled.length > 0) {
        const files = [...new Set(untitled.map(v => v.file))];
        console.log(`${files.length === 1 ? files[0] : `${files.length} files`}  warn   exposes-no-title  ${untitled.length} of ${model.exposures.length} ${model.exposures.length === 1 ? 'exposure is' : 'exposures are'} untitled (SPEC §2.13.1); --json lists them, --since <ref> checks only new ones`);
      }
      if (violations.length > 0) console.log('');
      for (const change of artifactChanges) for (const line of formatArtifactChange(change)) console.log(line);
      if (artifactChanges.length > 0) console.log('');
      const scope = opts.since ? ` ${artifactChanges.length ? 'reviewed' : 'added'} since ${opts.since}` : '';
      // Threats are definitions, not claims: name the ones --since checked beside the claims.
      const threatsChecked = threatsBefore ? model.threats.filter(t => !threatsBefore!.has(threatSignature(t))).length : 0;
      const threatScope = threatsChecked > 0 ? `, ${threatsChecked} ${threatsChecked === 1 ? 'threat' : 'threats'} added or reworded` : '';
      console.log(`${scopeClaims} ${scopeClaims === 1 ? 'claim' : 'claims'}${scope}${threatScope}: ${errors} ${errors === 1 ? 'error' : 'errors'}, ${warnings} ${warnings === 1 ? 'warning' : 'warnings'}${infos > 0 ? `, ${infos} info` : ''}`);
      if (!opts.since) console.log('(governance verbs are not checked without --since: a person may have written them)');
    }
    if (errors > 0) process.exitCode = 1;
  });

// ─── hypothesis ──────────────────────────────────────────────────────

const hypothesis = program
  .command('hypothesis')
  .description('What happened when an exposure was tested: record confirmed or refuted outcomes with evidence, see what is untested, and what to test next. Declared boundaries are claims too: record them supported or contradicted');

/** Parse, classify, and hand back both — every subcommand starts here. */
async function hypothesisContext(dir: string, projectOpt?: string): Promise<{ root: string; project: string; model: ThreatModel; c: HypothesisClassification }> {
  const root = resolve(dir);
  const project = detectProjectName(root, projectOpt);
  const { model } = await parseProject({ root, project });
  const c = classifyHypotheses(model, readHypotheses(root));
  return { root, project, model, c };
}

hypothesis
  .command('list')
  .description('Every exposure with its tested state: untested, confirmed, refuted, or retest (confirmed, then the code changed)')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--state <state>', 'Only this state: untested, confirmed, refuted, retest')
  .option('--json', 'Machine-readable output (guardlink.hypotheses-list/v1)')
  .action(async (dir: string, opts: { project?: string; state?: string; json?: boolean }) => {
    const { root, c } = await hypothesisContext(dir, opts.project);
    if (opts.state && !['untested', 'confirmed', 'refuted', 'retest'].includes(opts.state)) { console.error(`Unknown state ${opts.state}`); process.exitCode = 1; return; }
    if (opts.json) {
      const records = (opts.state ? c.records.filter(r => r.state === opts.state) : c.records).map(r => ({
        // external_refs: every ref as written, taxonomy and pointer alike, so a consumer joining a
        // scanner finding through a pointer can compare it with the claim's current one (SPEC §6.5).
        key: r.key, claim: r.claim, asset: r.asset, threat: r.threat, severity: r.severity, external_refs: r.refs, file: r.file, line: r.line, state: r.state, expired: r.expired,
        outcome: r.entry ? { outcome: r.entry.outcome, evidence: r.entry.evidence, by: r.entry.by, at: r.entry.at, source: r.entry.source, history: r.entry.history.length } : null,
        previous: r.previous ? { outcome: r.previous.outcome, by: r.previous.by, at: r.previous.at } : null,
      }));
      console.log(JSON.stringify({ schema: 'guardlink.hypotheses-list/v1', root, ledger: c.ledger, summary: c.summary, records }, null, 2));
      return;
    }
    console.log(formatHypothesisList(c, opts.state));
  });

hypothesis
  .command('next')
  .description('What to test next: retests first, then untested by severity, undefended path, and ownership')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-n, --count <n>', 'How many to list', '10')
  .option('--intake', 'Print the queue as a brief for bugb intake')
  .option('--json', 'Machine-readable output (guardlink.hypotheses-next/v1)')
  .action(async (dir: string, opts: { project?: string; count?: string; intake?: boolean; json?: boolean }) => {
    const { root, project, model, c } = await hypothesisContext(dir, opts.project);
    // @flows ThreatModel -> #cli via findUnmitigatedPaths -- "Which assets sit on an undefended path, for the ranking"
    const pathAssets = new Set<string>();
    for (const f of findUnmitigatedPaths(model)) for (const a of f.assetsOnPath) pathAssets.add(a);
    const n = Math.max(1, parseInt(opts.count ?? '10', 10) || 10);
    // @comment -- "ONE bound, applied before any renderer runs. `--intake` used to take the whole queue while --json and the table took -n, so the renderer built for the downstream consumer was the one that could not be asked for a bounded brief — `-n 3 --intake` printed all 142 on temporal. A per-renderer slice is the shape that drifts; a renderer added later inherits this one"
    const ranked = rankUntested(c.records, model, pathAssets);
    const queue = ranked.slice(0, n);
    // @comment -- "`key` is the claim key, the same one hypotheses-list/v1 carries and `hypothesis confirm`/`--from-scan` join on, so a consumer can address a queued claim instead of joining back to `hypothesis list` on (asset, threat, file, line). That join is positional and GAP-58 proved it unsafe: this population collides at the coarser (asset, threat, file) tier. The schema stays at v1 deliberately — the field is purely additive, nothing v1 carried is renamed or removed, and a consumer tells whether a build has it by the field's presence; bumping would strand consumers pinned to the v1 string for a change that breaks none of them"
    // @comment -- "`total` is the queue length before the bound, carried into all three renderers because a bounded queue that does not say it is bounded reads as the whole of what there is to test — the failure this guards is an operator handing bugb a 10-item plan off a 142-claim queue believing nothing else is outstanding. It is additive exactly as `key` is, so the schema stays at v1: nothing v1 carried is renamed or removed, and a consumer holding a page tells it apart from a whole queue by the field's presence"
    if (opts.json) { console.log(JSON.stringify({ schema: 'guardlink.hypotheses-next/v1', root, total: ranked.length, queue: queue.map(r => ({ rank: r.rank, key: r.key, state: r.state, asset: r.asset, threat: r.threat, severity: r.severity, file: r.file, line: r.line, onPath: r.onPath, unowned: r.unowned, claim: r.claim })) }, null, 2)); return; }
    console.log(opts.intake ? formatIntake(queue, project, ranked.length) : formatQueue(queue, ranked.length));
  });

const outcomeAction = (outcome: 'refuted' | 'confirmed') => async (target: string | undefined, dir: string, opts: { project?: string; evidence?: string; by?: string; write?: boolean; fromScan?: string }) => {
  const { root, model } = await hypothesisContext(dir, opts.project);
  // @comment -- "`defaultVerifier` already returns `human:<name>` (src/parser/verify.ts:172), so prefixing it here recorded `human:human:<name>` — the form the ledger schema and this command's own --by help both say it is not. Do NOT 'repair' older entries that carry the doubled form: `by` is display and provenance metadata, never a join key — upsert and every reader match on the claim key — so pre-fix and post-fix entries coexist in one ledger and nothing stops matching. An explicit --by is passed through verbatim on this path, which is how `--by cxg:login-sqli` names its scheme"
  const by = opts.by || defaultVerifier(root);
  const at = nowIso();
  try {
    if (outcome === 'confirmed' && opts.fromScan) {
      // @flows ScanReport -> #cli via importScan -- "cxg findings recorded as confirmations, joined to claims"
      const r = importScan(root, model, opts.fromScan, { by: opts.by || 'cxg', at });
      console.log(formatImport(r));
      // @comment -- "Withheld is a fact about a CLAIM, not about a finding. Several findings can join to one claim — a stamped one beside an unstamped one during a cxg stamp rollout, or two templates probing the same exposure — so a per-finding list printed one claim's remediation command twice and, worse, could report a claim as skipped in the very run that wrote it. Keyed by record.key on the same rule `writes` uses, last occurrence kept because that is the entry the ledger ends up holding"
      const coarse = [...new Map(r.confirmed.filter(c => c.joinedBy !== 'claim-key').map(c => [c.record.key, c])).values()];
      let withheld = coarse;
      // @comment -- "THE one calculation of where a line sits once the writes are done, used by every coordinate this command hands a user: the confirmations that landed, the ones already present, and the by-hand commands for both the withheld and the ambiguous. Each done.line is a PRE-write coordinate — descending order guarantees nothing at or above a target had been spliced when it was written — so an insertion at or at a lower number than a pre-write position pushes that position down by one. Only SUCCESSFUL writes are in `done`, so a write that threw shifts nothing, and with no --write it is empty and this is the identity. Two sites computing this independently is the shape that disagrees silently, and this command has already produced that defect twice"
      const done: { file: string; line: number }[] = [];
      const afterWrites = (file: string, pre: number) => pre + done.filter(o => o.file === file && o.line <= pre).length;
      if (opts.write) {
        // @comment -- "Writes are applied per file in DESCENDING line order. Every record.line was resolved from the PRE-write model and writeConfirmedLine splices at line + 1, so an ascending pass shifts each later target in that file down by one: with consecutive @exposes lines the second write lands beneath the wrong claim's @exposes and its guards all pass, writing a confirmation against a claim the probe never tested. Inserting below a line never moves a line above it, so descending order cannot shift a target it has not written yet"
        // @comment -- "ONE CLAIM, ONE WRITE. Two findings can carry the same claim key — the ordinary shape when two cxg templates probe one exposure — and both resolve to the same record and fold into ONE ledger entry, so writing per finding attempted the same insertion twice and the second was refused as a failure. Keyed by record.key, keeping the LAST occurrence: upsert replaces the entry object on every call, so only the final one is the entry the ledger actually holds"
        const writes = [...new Map(r.confirmed.filter(c => c.joinedBy === 'claim-key').map(c => [c.record.key, c])).values()]
          .sort((a, b) => (a.record.file < b.record.file ? -1 : a.record.file > b.record.file ? 1 : b.record.line - a.record.line));
        // @comment -- "An exit code is a claim about what happened, and it has to be true in BOTH directions: honest about an under-write and honest about a success. A confirmation already in the source is the state we were asked to reach — from an earlier run, or a re-import of the same report — so it is separated from a real failure by the TYPE writeConfirmedLine returns, never by matching the wording of an error. Every remaining throw is a failure and still exits non-zero"
        const present: { file: string; line: number }[] = [];
        // @comment -- "A confirmation that replaced an @verified in place moved no line, so it shifts nothing; it is reported after the writes through afterWrites like `present`, never as already confirmed, because it was not"
        const replaced: { file: string; line: number }[] = [];
        const reached = new Set<string>();
        for (const c of writes) {
          try {
            const w = writeConfirmedLine(root, c.record, confirmedLine(c.record, c.entry));
            (w.outcome === 'inserted' ? done : w.outcome === 'replaced' ? replaced : present).push({ file: w.file, line: w.line });
            reached.add(c.record.key);
          }
          catch (e) { console.error(`  ! ${(e as Error).message}`); process.exitCode = 1; }
        }
        // @comment -- "Reconciled against what the writes actually did. A claim whose confirmation IS in the source — inserted just now or already there — was not withheld, whatever else joined to it coarsely, so it is neither told to the operator as skipped nor counted toward the exit status. The rule it serves is the one the exit check states: the code is a claim about what happened and has to be true in BOTH directions, and reporting a claim as withheld in the run that wrote it is the half that was still false"
        withheld = coarse.filter(c => !reached.has(c.record.key));
        // @comment -- "An inserted @confirmed comes to rest directly above the line it displaced, so it is that line's new position less one — derived from afterWrites rather than counted a second way. Printed in reading order, not in the order the writes went in"
        const landed = done.map(w => ({ file: w.file, line: afterWrites(w.file, w.line) - 1 }));
        for (const w of landed.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))) console.log(`  wrote ${w.file}:${w.line}`);
        // @comment -- "Said in terms of what is true rather than as an error: the confirmation is there. The line an already-present @confirmed was found at is a pre-write coordinate like any other — the scan that found it stops at the next @exposes, and descending order means every insertion so far sits below that — so it goes through the same afterWrites"
        for (const w of present.map(p => ({ file: p.file, line: afterWrites(p.file, p.line) })).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))) console.log(`  already confirmed ${w.file}:${w.line}`);
        for (const w of replaced.map(p => ({ file: p.file, line: afterWrites(p.file, p.line) })).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))) console.log(`  replaced the @verified at ${w.file}:${w.line} with @confirmed: the guard no longer holds`);
        // @comment -- "--write only inserts an UNCONTESTED key-verified confirmation. An @confirmed in source is a claim in this repository that the exposure was tested and proven — later scans, reviewers and the SARIF export all read it, and unlike a ledger entry it never expires. A location- or CWE-joined confirmation may be about a different exposure than the one probed (GAP-58), and a contested one came from a report that named two different claims at once, so identity is in doubt in both cases. Losing that throughput is the point: those are exactly the joins that can be wrong"
        // @comment -- "Reported AFTER the writes, at the line the withheld claim occupies once they have landed. Printing pre-write lines here handed the operator a command naming a line that this same run then moved: with consecutive @exposes the shifted line holds a DIFFERENT claim, resolveTarget finds exactly one @exposes there, and the operator writes a confirmation against an exposure the probe never tested — GAP-58 one layer out, in a human's fingers instead of ours. Documenting the hazard one block down was not guarding against it"
        // @comment -- "GAP-77: `hypothesis confirm` addresses a claim only as file:line, so every command printed here is position-dependent and is correct AT THE MOMENT OF PRINTING and no longer — a later write, or an edit, moves the target again. Tracked there, not widened here"
        for (const c of withheld) {
          const why = c.joinedBy === 'claim-key-contested'
            ? 'the report carried more than one claim key naming different claims, so this one won on precedence rather than agreement — which exposure was tested is in doubt'
            : `joined by ${c.joinedBy}, not key-verified, so it may be about a different exposure than the probe tested`;
          const at = `${c.record.file}:${afterWrites(c.record.file, c.record.line)}`;
          console.error(`  ! skipped ${at} — ${why}. The outcome is in the ledger; if you judge it right, record it deliberately:`);
          console.error(`      guardlink hypothesis confirm ${at} --evidence "…" --write`);
        }
      } else if (r.confirmed.some(c => c.joinedBy === 'claim-key')) {
        console.log('\nadd --write to insert an @confirmed line beneath each key-verified @exposes');
      }
      // @comment -- "The candidates for an ambiguous finding are by-hand targets like the withheld ones, so they are emitted here rather than inside formatImport: that formatter runs BEFORE the writes, and a key-verified write higher up the same file moves an ambiguous candidate exactly as it moves a withheld claim. With consecutive @exposes the shifted line holds a DIFFERENT claim, resolveTarget finds exactly one @exposes there, and the operator records a confirmation against an exposure the probe never tested — GAP-58 through a human's fingers, on our own instruction. Stays on stdout, where it was"
      // @comment -- "GAP-77: `hypothesis confirm` addresses a claim only as file:line, so these are correct AT THE MOMENT OF PRINTING and no longer. That residue is the addressing scheme and is tracked there; a command this run itself invalidated is a different problem and is fixed here"
      for (const a of r.ambiguous) {
        console.log(`\nAmbiguous  ${a.finding.id} (${a.finding.template_id}) fits ${a.candidates.length} claims — pick one and record it by hand:`);
        for (const c of a.candidates) console.log(`  guardlink hypothesis confirm ${c.file}:${afterWrites(c.file, c.line)} --evidence "…"`);
      }
      // @comment -- "A scan whose findings were not all recorded exits non-zero: ambiguous, stale (the stamped claim is not in the model any more), malformed (a stamp arrived that is not a claim key) and unmatched each need a human, and a silent 0 would read as 'all imported'. A --write that withheld any confirmation is the same fact about the same run, so it exits non-zero too — PARTIALLY written included, not only the all-withheld case. The reader of this exit code is bravos, which orchestrates this loop and never sees the `! skipped` lines on stderr: give 0 two meanings and a half-written run is indistinguishable from a complete one, and the orchestrator proceeds believing the corpus carries confirmations that are not in it"
      if (r.ambiguous.length > 0 || r.stale.length > 0 || r.malformed.length > 0 || r.unmatched.length > 0
        || (opts.write && withheld.length > 0)) process.exitCode = 1;
      return;
    }
    if (!target) { console.error('Name the exposure as file:line, or pass --from-scan <report.json>.'); process.exitCode = 1; return; }
    if (!opts.evidence) { console.error(`--evidence is required: say what was tried and what came back. A ${outcome === 'refuted' ? 'refutation' : 'confirmation'} without it is a guess.`); process.exitCode = 1; return; }
    if (model.application) { console.error('Application evidence is member-owned. Record this outcome from the affected member checkout.'); process.exitCode = 1; return; }
    const { record, entry } = recordOutcome(root, model, target, outcome, { evidence: opts.evidence, by, at });
    const offered = outcome === 'confirmed' ? confirmedLine(record, entry) : undefined;
    console.log(formatOutcome(record, entry, opts.write ? undefined : offered));
    if (outcome === 'confirmed' && opts.write) {
      // @comment -- "The by-hand path reads the same typed outcome as --from-scan. A claim whose source already carries this confirmation is in the state that was asked for, so it is reported and exits 0; it used to throw into the ✗ handler and exit non-zero on a run that changed nothing and needed to change nothing"
      const w = writeConfirmedLine(root, record, offered!);
      console.log(w.outcome === 'already-present' ? `\n${w.file}:${w.line} already carries this confirmation`
        : w.outcome === 'replaced' ? `\nReplaced the @verified at ${w.file}:${w.line}: the guard no longer holds` : `\nWrote ${w.file}:${w.line}`);
    }
    // @comment -- "refute --write puts the refutation beside its claim as @verified, written from the ledger entry just recorded, so the source and the ledger say the same thing. An @verified already there is the asked-for state and exits 0; an @confirmed still there refuses, since removing a confirmed exploit is a person's act"
    if (outcome === 'refuted' && opts.write) {
      const w = writeVerifiedLine(root, record, verifiedLine(record, entry));
      console.log(w.outcome === 'already-present' ? `\n${w.file}:${w.line} already carries this @verified` : `\nWrote ${w.file}:${w.line}`);
      // @comment -- "Where a claim has no syntax tree (no grammar for the language), its anchor is a hash of the whole file, comments included, so the line just written expires the refutation it states. The outcome is re-recorded against the file as it now reads, with the same evidence: only a comment changed, and leaving it would make every such @verified stale on arrival"
      if (w.outcome === 'inserted' && entry.anchor?.scope === 'file') {
        const { model: after } = await hypothesisContext(dir, opts.project);
        recordOutcome(root, after, `${record.file}:${record.line}`, 'refuted', { evidence: opts.evidence, by, at });
      }
    }
  } catch (e) {
    console.error(`✗ ${(e as Error).message}`);
    process.exitCode = 1;
  }
};

hypothesis
  .command('refute')
  .description('Record that an exposure was tested and is not exploitable, with the evidence (--write also states it in source as @verified)')
  .argument('<target>', 'The exposure as file:line')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--evidence <text>', 'What was tried and what came back (required)')
  .option('--by <name>', 'Who tested it (default: human:<git user.name>)')
  .option('--write', 'Also insert an @verified line beneath the @exposes, so the source says the guard held. Refused while an @confirmed for the same pair is still there')
  .action(outcomeAction('refuted'));

hypothesis
  .command('confirm')
  .description('Record that an exposure was tested and is exploitable, from evidence in hand or a cxg scan report')
  .argument('[target]', 'The exposure as file:line (omit with --from-scan)')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--evidence <text>', 'The request and response, the reproduction, or the scan proof (required without --from-scan)')
  // @comment -- "The accepted names and containers are INTERPOLATED from the one shared definition, not written out here. A hand-written copy drifts benignly when the definition widens (the help under-advertises) and harmfully when it narrows: the help then advertises a name the reader refuses, which is the one thing this definition exists to make impossible. The no-stamp banner in format.ts interpolates for the same reason, and both are pinned by tests that take the names out of the text and require the reader to accept them"
  .option('--from-scan <file>', `A cxg scan report (JSON). A finding carrying the claim key (${CLAIM_KEY_NAMES.join(', ')} — at the finding's top level or in its annotation, spread or as a forwarded ${CLAIM_KEY_SURFACES.map(s => s.container).join('/')} map) resolves to the claim with that key, or is reported stale; only an unstamped finding falls to the weaker joins — location, then asset and threat, then CWE. A key that names a @boundary, or one under ${BOUNDARY_CLAIM_KEY_NAMES.join('/')} beside the exposure's, records that boundary contradicted (supported when the finding's boundary_outcome says so), in the ledger only`)
  .option('--by <name>', 'Who tested it (default: human:<git user.name>; cxg for --from-scan)')
  // @comment -- "ONE string stating BOTH behaviours, because --write sits on `confirm` and genuinely serves both paths. An author writing against this flag reads --help, not our runtime output: 'inserts the @confirmed line' alone over-promises on the one surface that writes into someone else's repository, and an operator who believes every joined confirmation landed stops checking the ones that did not — which is exactly the knowledge the withholding rule exists to give them. Two per-path wordings were rejected for the reason this branch has already corrected on names, containers, grammars and positions: two descriptions of one thing can disagree, and one string cannot contradict itself"
  .option('--write', 'Also insert the @confirmed line into the source. On the manual confirm <file:line> path it goes beneath that @exposes, replacing an @verified for the same pair in place, since the guard no longer holds; under --from-scan only uncontested key-verified confirmations are written — the rest stay in the ledger alone and are reported with the command to record them by hand')
  .action(outcomeAction('confirmed'));

hypothesis
  .command('boundaries')
  .description('Every declared @boundary with its tested state: unverified, supported, contradicted, or retest (contradicted, then the code changed)')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--state <state>', 'Only this state: unverified, supported, contradicted, retest')
  .option('--json', 'Machine-readable output (guardlink.boundary-claims/v1)')
  .action(async (dir: string, opts: { project?: string; state?: string; json?: boolean }) => {
    const { root, model } = await hypothesisContext(dir, opts.project);
    if (opts.state && !['unverified', 'supported', 'contradicted', 'retest'].includes(opts.state)) { console.error(`Unknown state ${opts.state}`); process.exitCode = 1; return; }
    // @flows LedgerFile -> #cli via classifyBoundaryClaims -- "Boundary outcomes read back by claim key"
    const c = classifyBoundaryClaims(model, readHypotheses(root));
    if (opts.json) {
      const records = (opts.state ? c.records.filter(r => r.state === opts.state) : c.records).map(r => ({
        key: r.key, claim: r.claim, id: r.id || null, asset_a: r.asset_a, asset_b: r.asset_b, directed: r.directed, description: r.description, file: r.file, line: r.line, state: r.state, expired: r.expired,
        outcome: r.entry ? { outcome: r.entry.outcome, evidence: r.entry.evidence, by: r.entry.by, at: r.entry.at, source: r.entry.source, history: r.entry.history.length } : null,
        previous: r.previous ? { outcome: r.previous.outcome, by: r.previous.by, at: r.previous.at } : null,
      }));
      console.log(JSON.stringify({ schema: 'guardlink.boundary-claims/v1', root, ledger: c.ledger, summary: c.summary, records }, null, 2));
      return;
    }
    console.log(formatBoundaryList(c, opts.state));
  });

const boundaryAction = (outcome: 'supported' | 'contradicted') => async (target: string, dir: string, opts: { project?: string; evidence?: string; by?: string }) => {
  const { root, model } = await hypothesisContext(dir, opts.project);
  if (!opts.evidence) { console.error(`--evidence is required: say what was sent from the outer side and what came back. A boundary marked ${outcome} without it is a guess.`); process.exitCode = 1; return; }
  try {
    const { record, entry } = recordBoundaryOutcome(root, model, target, outcome, { evidence: opts.evidence, by: opts.by || defaultVerifier(root), at: nowIso() });
    console.log(formatBoundaryOutcome(record, entry));
  } catch (e) {
    console.error(`✗ ${(e as Error).message}`);
    process.exitCode = 1;
  }
};

hypothesis
  .command('support')
  .description('Record that a declared @boundary held when tested: a probe from the outer side was refused where the boundary says it is')
  .argument('<target>', 'The boundary: its claim key, its #id, or the file:line of its @boundary')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--evidence <text>', 'What was sent from the outer side and what came back (required)')
  .option('--by <name>', 'Who tested it (default: human:<git user.name>)')
  .action(boundaryAction('supported'));

hypothesis
  .command('contradict')
  .description('Record that a declared @boundary did not hold: a probe from the outer side got through where the boundary says it is refused')
  .argument('<target>', 'The boundary: its claim key, its #id, or the file:line of its @boundary')
  .argument('[dir]', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--evidence <text>', 'The request that got through and its response (required)')
  .option('--by <name>', 'Who tested it (default: human:<git user.name>)')
  .action(boundaryAction('contradicted'));

// ─── translate ───────────────────────────────────────────────────────

program
  .command('translate')
  .description('Translate GuardLink threats into CERT-X-GEN pentest templates (generation only, no execution)')
  .argument('[prompt...]', 'Optional translation instructions')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--claude-code', 'Launch Claude Code in foreground')
  .option('--codex', 'Launch Codex CLI in foreground')
  .option('--gemini', 'Launch Gemini CLI in foreground')
  .option('--cursor', 'Open Grok Build (formerly Cursor) with prompt on clipboard')
  .option('--windsurf', 'Open Windsurf IDE with prompt on clipboard')
  .option('--clipboard', 'Copy translation prompt to clipboard only')
  .option('--stdout', 'Print the translation prompt to stdout and exit, launching nothing (for an agent already in session)')
  .option('--feature <names>', 'Filter to specific feature(s) (comma-separated)')
  .option('--context <file.json>', 'Version 1 per-threat authoring context pack')
  .option('--contract <contract>', 'Template output contract: scanner (default) or probe')
  .option('--from <path>', 'Convert a scanner template file or directory to draft JS probes (repeatable; requires --contract probe)', (path: string, paths: string[]) => [...paths, path], [] as string[])
  .option('--headless', 'Run an author CLI to completion without a TTY')
  .option('--agent <agent>', 'Headless author: claude, codex or gemini')
  .option('--agent-timeout <ms>', 'Headless author timeout in milliseconds (default 900000)')
  .option('--out <dir>', 'Template output directory (default .guardlink/cxg-templates/)')
  .option('--threat <id>', 'Select a threat or exposure id (repeatable)', (id: string, ids: string[]) => [...ids, id], [] as string[])
  .option('--format <format>', 'Headless result format: json')
  .option('--no-code-graph', 'Do not supplement translate with optional graph facts')
  .option('--code-graph-timeout <ms>', 'Graph query timeout in milliseconds (default 300000; also GUARDLINK_CODEGRAPH_TIMEOUT_MS)')
  .action(async (promptParts: string[], opts: {
    dir: string; project: string;
    claudeCode?: boolean; codex?: boolean; gemini?: boolean;
    cursor?: boolean; windsurf?: boolean; clipboard?: boolean; stdout?: boolean;
    feature?: string; context?: string; contract?: TranslateContract; headless?: boolean;
    agent?: TranslateAgent; agentTimeout?: string; out?: string; threat?: string[]; format?: string; codeGraph?: boolean; codeGraphTimeout?: string; from?: string[];
  }) => {
    try {
      if (opts.contract && !['scanner', 'probe'].includes(opts.contract)) throw new Error('Invalid --contract: use scanner or probe');
      if (opts.headless && !['claude', 'codex', 'gemini'].includes(opts.agent || '')) throw new Error('--headless requires --agent claude, codex or gemini');
      if (opts.format && (opts.format !== 'json' || !opts.headless)) throw new Error('--format json requires --headless');
      if (opts.agent && !opts.headless) throw new Error('--agent requires --headless; use the interactive agent flags otherwise');
      if (opts.from?.length && opts.contract !== 'probe') throw new Error('--from requires --contract probe');
      if (opts.agentTimeout !== undefined && !opts.headless) throw new Error('--agent-timeout requires --headless');
      if (opts.stdout && (opts.headless || opts.claudeCode || opts.codex || opts.gemini || opts.cursor || opts.windsurf || opts.clipboard)) {
        throw new Error('--stdout prints the prompt for the calling agent; it cannot be combined with --headless or an agent, IDE or clipboard flag');
      }
      const agentTimeoutMs = opts.headless ? translateAgentTimeoutMs(opts.agentTimeout === undefined ? undefined : Number(opts.agentTimeout)) : undefined;
      const root = resolve(opts.dir);
      const sources = opts.from?.length ? loadTranslateSources(opts.from, root) : undefined;
      if (sources) {
        translateDraftOutput(root, opts.out);
        if (!opts.headless && sources.failures.length) throw new Error(sources.failures.map(f => `${f.source}: ${f.error}`).join('\n'));
      }
      const project = detectProjectName(root, opts.project);
      const userPrompt = promptParts.join(' ').trim();

      let { model, diagnostics } = await parseProject({ root, project });

      // Apply feature filter if specified
      if (opts.feature) {
        const featureNames = opts.feature.split(',').map(s => s.trim());
        model = filterByFeature(model, featureNames);
        console.error(`Filtered to feature(s): ${featureNames.map(f => `"${f}"`).join(', ')}`);
      }
      const errors = diagnostics.filter(d => d.level === 'error');
      if (errors.length > 0) printDiagnostics(errors);

      if (model.annotations_parsed === 0 && !sources) {
        if (opts.headless) throw new Error('No annotations found. Add annotations first.');
        console.error('No annotations found. Run: guardlink init . && add annotations first.');
        process.exit(1);
      }

      model = selectTranslateThreats(model, opts.threat);
      if (opts.contract === 'probe') loadProbeGuide();
      let contextGraph: TranslateGraphStatus = { status: 'not_requested', reason: 'Explicit context pack supplied' };
      const context = opts.context ? loadTranslateContext(opts.context, root)
        : await buildTranslateContext(root, model, { enabled: opts.codeGraph !== false, timeoutMs: opts.codeGraphTimeout === undefined ? undefined : Number(opts.codeGraphTimeout), onStatus: status => { contextGraph = status; } });
      if (contextGraph.status === 'skipped' || contextGraph.status === 'partial') {
        console.error(`Translate graph context ${contextGraph.status}: ${contextGraph.reason}`);
      }
      if (opts.headless) {
        const report = await translateHeadless({ root, model, userPrompt, context, sources,
          contract: opts.contract, out: opts.out || '.guardlink/cxg-templates/',
          agent: opts.agent!, agentTimeoutMs, selected: !!opts.threat?.length });
        for (const warning of report.warnings) console.error(`Translate warning [${warning.threat ?? warning.source}]: ${warning.message}`);
        console.log(JSON.stringify({ ...report, context_graph: contextGraph }));
        if (report.failures.length) process.exitCode = 1;
        return;
      }
      const fullPrompt = buildTranslatePrompt(userPrompt, root, model, {
        context, sources: sources?.sources, contract: opts.contract, out: opts.out, threats: opts.threat,
      });

      // Resolve agent: explicit flag > project config > default (Claude Code)
      let agent = agentFromOpts(opts);
      if (!agent) {
        const projCfg = loadProjectConfig(root);
        if (projCfg?.aiMode === 'cli-agent' && projCfg?.cliAgent) {
          agent = AGENTS.find(a => a.id === projCfg.cliAgent) || null;
        }
        if (!agent) {
          agent = AGENTS.find(a => a.id === 'claude-code') || null;
        }
      }

      if (!agent) {
        console.error('No agent available. Use one of:');
        for (const a of AGENTS) {
          console.error(`  ${a.flag.padEnd(16)} ${a.name}`);
        }
        process.exit(1);
      }

      // --stdout: the calling agent does the authoring itself. Stdout carries only the prompt (diagnostics,
      // the feature filter and graph-context status go to stderr), and nothing is launched, written or validated.
      // @comment -- "translate --stdout: prints the generation-only template prompt for an agent already in session and launches no author; refused with --headless or any agent, IDE or clipboard flag"
      // @flows #cli -> AgentSession via stdout -- "Filtered threat model and translate method as a prompt; the same text guardlink_translate returns"
      if (agent.id === 'stdout') {
        launchAgent(agent, fullPrompt, root);
        return;
      }

      console.log(`Launching ${agent.name} for CXG template translation...`);
      console.log(`Threat model: ${model.annotations_parsed} annotations, ${model.exposures.length} exposures`);
      if (agent.cmd) {
        console.log(`${agent.name} will take over this terminal. Exit the agent to return.\n`);
      }

      const outputDir = resolve(root, opts.out || '.guardlink/cxg-templates/');
      const writtenContract = translateContract(model, { context, contract: opts.contract });
      const validateWritten = !!agent.cmd;
      const before = validateWritten ? snapshotTemplates(outputDir) : new Map<string, string>();
      const result = launchAgent(agent, fullPrompt, root);
      if (validateWritten && result.launched) {
        for (const [file, hash] of snapshotTemplates(outputDir)) {
          if (before.get(file) === hash) continue;
          const errors = writtenContract === 'scanner' && /\.ya?ml$/i.test(file) ? validateScannerYaml(file)
            : writtenContract === 'probe' && /\.(js|mjs)$/i.test(file) ? validateProbeIdentities(file, model, context) : [];
          for (const error of errors) {
            console.error(`Invalid ${writtenContract} template ${file}: ${error}`);
            process.exitCode = 1;
          }
        }
      }

      if (result.clipboardCopied) {
        console.log(`✓ Prompt copied to clipboard (${fullPrompt.length.toLocaleString()} chars)`);
      }

      if (result.error) {
        console.error(`✗ ${result.error}`);
        if (result.clipboardCopied) {
          console.log('Prompt is on your clipboard — paste it manually.');
        }
        process.exit(1);
      }

      if (agent.cmd && result.launched) {
        // D31 — a non-zero exit is a failed run, not a finished one.
        if (result.exitCode != null && result.exitCode !== 0) {
          console.error(`\n✗ ${agent.name} exited with code ${result.exitCode}.`);
          process.exitCode = 1;
        } else {
          console.log(`\n✓ ${agent.name} session ended.`);
        }
        console.log(`  Expected output location: ${opts.out || '.guardlink/cxg-templates/'}`);
        console.log('  Note: Templates are generated only, not executed.');
      } else if (agent.app && result.launched) {
        console.log(`✓ ${agent.name} launched with project: ${project}`);
        console.log('\nPaste (Cmd+V) the prompt in the AI chat panel.');
        console.log(`When done, review ${opts.out || '.guardlink/cxg-templates/'}`);
      } else if (agent.id === 'clipboard') {
        console.log('\nPaste the prompt into your preferred AI tool.');
        console.log(`When done, review ${opts.out || '.guardlink/cxg-templates/'}`);
      }
    } catch (error) {
      const message = (error as Error).message;
      if (opts.headless) console.log(JSON.stringify({ version: 1, results: [], failures: [{ threat: '*', error: message, exit_code: null }], warnings: [] }));
      else console.error(message);
      process.exitCode = 1;
    }
  });

// ─── ask ─────────────────────────────────────────────────────────────

program
  .command('ask')
  .description('Ask questions about this project, its threat model, and security posture')
  .argument('[query...]', 'Question to answer')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--claude-code', 'Launch Claude Code in foreground')
  .option('--codex', 'Launch Codex CLI in foreground')
  .option('--gemini', 'Launch Gemini CLI in foreground')
  .option('--cursor', 'Open Grok Build (formerly Cursor) with prompt on clipboard')
  .option('--windsurf', 'Open Windsurf IDE with prompt on clipboard')
  .option('--clipboard', 'Copy ask prompt to clipboard only')
  .action(async (queryParts: string[], opts: {
    dir: string; project: string;
    claudeCode?: boolean; codex?: boolean; gemini?: boolean;
    cursor?: boolean; windsurf?: boolean; clipboard?: boolean;
  }) => {
    const root = resolve(opts.dir);
    const project = detectProjectName(root, opts.project);
    const query = queryParts.join(' ').trim();

    if (!query) {
      console.error('Usage: guardlink ask "<question>" [--claude-code|--codex|--gemini|--cursor|--windsurf|--clipboard]');
      process.exit(1);
    }

    // Parse model if available; allow questions even for lightly-annotated projects
    let model: ThreatModel | null = null;
    try {
      const parsed = await parseProject({ root, project });
      model = parsed.model;
    } catch {
      model = null;
    }

    const fullPrompt = buildAskPrompt(query, root, model);

    // Resolve agent: explicit flag > project config > default (Claude Code)
    let agent = agentFromOpts(opts);
    if (!agent) {
      const projCfg = loadProjectConfig(root);
      if (projCfg?.aiMode === 'cli-agent' && projCfg?.cliAgent) {
        agent = AGENTS.find(a => a.id === projCfg.cliAgent) || null;
      }
      if (!agent) {
        agent = AGENTS.find(a => a.id === 'claude-code') || null;
      }
    }

    if (!agent) {
      console.error('No agent available. Use one of:');
      for (const a of AGENTS) {
        console.error(`  ${a.flag.padEnd(16)} ${a.name}`);
      }
      process.exit(1);
    }

    console.log(`Launching ${agent.name} for question answering...`);
    if (agent.cmd) {
      console.log(`${agent.name} will take over this terminal. Exit the agent to return.\n`);
    }

    const result = launchAgent(agent, fullPrompt, root);

    if (result.clipboardCopied) {
      console.log(`✓ Prompt copied to clipboard (${fullPrompt.length.toLocaleString()} chars)`);
    }

    if (result.error) {
      console.error(`✗ ${result.error}`);
      if (result.clipboardCopied) {
        console.log('Prompt is on your clipboard — paste it manually.');
      }
      process.exit(1);
    }

    if (agent.cmd && result.launched) {
      // D31 — a non-zero exit is a failed run, not a finished one.
      if (result.exitCode != null && result.exitCode !== 0) {
        console.error(`\n✗ ${agent.name} exited with code ${result.exitCode}.`);
        process.exitCode = 1;
      } else {
        console.log(`\n✓ ${agent.name} session ended.`);
      }
    } else if (agent.app && result.launched) {
      console.log(`✓ ${agent.name} launched with project: ${project}`);
      console.log('\nPaste (Cmd+V) the prompt in the AI chat panel.');
    } else if (agent.id === 'clipboard') {
      console.log('\nPaste the prompt into your preferred AI tool.');
    }
  });

// ─── clear ───────────────────────────────────────────────────────────

program
  .command('clear')
  .description('Remove all GuardLink annotations from source files — start fresh')
  .argument('[dir]', 'Project directory', '.')
  .option('--dry-run', 'Show what would be removed without modifying files')
  .option('--include-definitions', 'Also clear .guardlink/definitions files')
  .option('-y, --yes', 'Skip confirmation prompt')
  .action(async (dir: string, opts: { dryRun?: boolean; includeDefinitions?: boolean; yes?: boolean }) => {
    const root = resolve(dir);

    // First, show what will be cleared
    const preview = await clearAnnotations({
      root,
      dryRun: true,
      includeDefinitions: opts.includeDefinitions,
    });

    if (preview.totalRemoved === 0) {
      console.log('No GuardLink annotations found in source files.');
      return;
    }

    console.log(`\nFound ${preview.totalRemoved} annotation line(s) across ${preview.modifiedFiles.length} file(s):\n`);
    for (const [file, count] of preview.perFile) {
      console.log(`  ${file}  (${count} line${count > 1 ? 's' : ''})`);
    }
    console.log('');

    if (opts.dryRun) {
      console.log('(dry run) No files were modified.');
      return;
    }

    // Confirmation prompt
    if (!opts.yes) {
      if (!process.stdin.isTTY) {
        console.error('Use --yes to confirm in non-interactive mode.');
        process.exit(1);
      }

      const readline = await import('node:readline');
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      const answer = await new Promise<string>(resolve => {
        rl.question('⚠  This will remove all annotations from source files. Continue? (y/N): ', resolve);
      });
      rl.close();

      if (answer.trim().toLowerCase() !== 'y') {
        console.log('Cancelled.');
        return;
      }
    }

    // Actually clear
    const result = await clearAnnotations({
      root,
      dryRun: false,
      includeDefinitions: opts.includeDefinitions,
    });

    console.log(`\n✓ Removed ${result.totalRemoved} annotation line(s) from ${result.modifiedFiles.length} file(s).`);
    console.log('  Run: guardlink annotate  to re-annotate from scratch.');
  });

// ─── sync ────────────────────────────────────────────────────────────

program
  .command('sync')
  .description('Rewrite the stamped GuardLink block in the agent instruction files that exist, and .guardlink/README.md')
  .argument('[dir]', 'Project directory', '.')
  .option('--dry-run', 'Show what would be updated without modifying files')
  .action(async (dir: string, opts: { dryRun?: boolean }) => {
    const root = resolve(dir);

    // Parse the current model
    const { model } = await parseProject({ root, project: readConfiguredProject(root) ?? basename(root) });

    if (model.annotations_parsed === 0) {
      console.log('No annotations found. Run: guardlink annotate  to add annotations first.');
      console.log('Syncing agent files with the empty-model block...\n');
    }

    const result = syncAgentFiles({ root, model, dryRun: opts.dryRun });

    if (result.updated.length > 0) {
      console.log(`${opts.dryRun ? '(dry run) Would update' : '✓ Updated'} ${result.updated.length} agent instruction file(s):\n`);
      for (const f of result.updated) {
        console.log(`  ${f}`);
      }
    }
    if (result.skipped.length > 0) {
      console.log(`\nSkipped: ${result.skipped.join(', ')}`);
    }

    if (!opts.dryRun && result.updated.length > 0) {
      console.log(`\n✓ Every block is stamped with this model (annotation_hash and agent_config_hash);`);
      console.log('  guardlink validate warns when one goes stale. Agents read the live model through');
      console.log('  guardlink_lookup and guardlink_context, so the block itself carries no copy of it.');
    }
  });

// ─── unannotated ─────────────────────────────────────────────────────

program
  .command('unannotated')
  .description('List the annotation worklist: files in scope with no GuardLink annotations, and why every other file is left out')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--json', `Print the whole worklist as JSON (${WORKLIST_SCHEMA}): worklist, annotated and excluded files, each with a reason`)
  .option('--excluded', 'Also list each excluded file with its reason')
  .action(async (dir: string, opts: { project: string; json?: boolean; excluded?: boolean }) => {
    const root = resolve(dir);
    const { model } = await parseProject({ root, project: opts.project ?? readConfiguredProject(root) ?? undefined });
    const worklist = buildAnnotationWorklist(root, model);
    if (opts.json) {
      console.log(JSON.stringify(worklist, null, 2));
      return;
    }
    printUnannotatedFiles(model);
    printWorklistExclusions(worklist, opts.excluded === true);
  });

// ─── review ──────────────────────────────────────────────────────────
//
// The other human-only verb, and until now the one with no cost.
//
// Measured before this: a piped `guardlink review` **exited 0 having written
// nothing** — readline drained every line into the first `question`, the later
// promises never resolved, and Node exited cleanly — so a bot or a PR job that
// "ran the review" reported success for work it did not do. Through a real pty
// it accepted a **critical** plaintext-password exposure on a **one-character**
// justification and recorded **no author**.
//
// So: `--accept`/`--remediate`/`--skip` with `--by`, `--justification` and
// `--until`, a `--from <file>` batch, and a non-TTY invocation with none of them
// that FAILS rather than pretending. The rule itself is not here — it is in
// `applyReviewAction`, so the MCP server and every future caller get it too.

program
  .command('review')
  .description('Governance review of unmitigated exposures — accept, remediate, or skip. Interactive at a TTY; scriptable with --accept/--from. Every acceptance records who, why, and until when.')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--severity <levels>', 'Filter by severity: critical,high,medium,low', undefined)
  .option('--list', 'Just list reviewable exposures without prompting')
  .option('-f, --format <fmt>', 'Output format for --list: text (default) or json', 'text')
  .option('--accept <id>', 'Accept one exposure by id (non-interactive). Needs --by, --justification and --until — none of the three is defaulted')
  .option('--remediate <id>', 'Mark one exposure for remediation by id (non-interactive). Needs --justification')
  .option('--skip <id>', 'Record no decision for one exposure by id. Writes nothing; reported for symmetry with a batch file')
  .option('--by <name>', 'Human recording the decision. Never defaulted: a name nobody supplied is a fabricated signature')
  .option('--until <date>', `Acceptance horizon, YYYY-MM-DD. Required — omitting it used to hand out the ${DEFAULT_ACCEPTANCE_POLICY.max_horizon_days}-day ceiling. At a TTY the prompt suggests ${DEFAULT_ACCEPTANCE_POLICY.default_horizon_days} days`)
  .option('--justification <text>', 'Why this risk is acceptable, or what the planned fix is')
  .option('--from <file>', 'Apply a JSON batch of decisions: {"decisions":[{"id","decision","justification","by","until"}]}')
  .action(async (dir: string, opts: {
    project: string; severity?: string; list?: boolean; format: string;
    accept?: string; remediate?: string; skip?: string;
    by?: string; justification?: string; until?: string; from?: string;
  }) => {
    const root = resolve(dir);
    const project = opts.project ?? readConfiguredProject(root) ?? undefined;
    const policy = readAcceptancePolicy(root);
    const { model } = await parseProject({ root, project });
    let exposures = getReviewableExposures(model, { policy });

    // Filter by severity if requested
    if (opts.severity) {
      const allowed = new Set(opts.severity.split(',').map(s => s.trim().toLowerCase()));
      exposures = exposures.filter(e => allowed.has(e.exposure.severity || 'low'));
      // Re-index after filtering
      exposures = exposures.map((e, i) => ({ ...e, index: i + 1 }));
    }

    /** Re-parse and refresh agent files after anything landed in source. */
    const syncAfterWrite = async (results: ReviewResult[]) => {
      if (!results.some(r => r.linesInserted > 0)) return;
      try {
        const { model: newModel } = await parseProject({ root, project });
        const syncResult = syncAgentFiles({ root, model: newModel });
        if (syncResult.updated.length > 0) console.error(`↻ Synced ${syncResult.updated.length} agent instruction file(s)`);
      } catch {}
    };

    /**
     * What one acceptance would silence, in both surfaces, before it is written.
     *
     * The gate and the SARIF cxg probes from share one coverage predicate, so
     * this count is true of both — which is the sentence a reviewer needed and
     * never had.
     */
    const blastRadiusLine = (r: ReviewableExposure): string => {
      const e = r.exposure;
      const radius = acceptanceBlastRadius(model, e.asset, e.threat, e.location.file);
      return `  Silences: ${formatBlastRadius(radius)} — in the gate AND in the SARIF a pentest reads`;
    };

    // ── scripted decisions (R9) ──
    const scripted: ScriptedDecision[] = [];
    if (opts.from) {
      try {
        scripted.push(...parseReviewBatch(readFileSync(resolve(opts.from), 'utf-8'), opts.from));
      } catch (err) {
        console.error(`✗ ${(err as Error).message}`);
        process.exitCode = 1;
        return;
      }
    }
    for (const [id, decision] of [
      [opts.accept, 'accept'], [opts.remediate, 'remediate'], [opts.skip, 'skip'],
    ] as const) {
      if (id) scripted.push({ id, decision, justification: opts.justification, by: opts.by, until: opts.until });
    }

    if (scripted.length > 0) {
      if (opts.list) {
        console.error('✗ --list and a scripted decision do the opposite things. Pick one.');
        process.exitCode = 1;
        return;
      }
      // Bottom-up within a file: an acceptance inserts lines, so deciding a
      // lower anchor first would shift every anchor above it. Same rule
      // `guardlink entitle` follows for the same reason.
      const byId = new Map(exposures.map(r => [r.id, r]));
      const planned: Array<{ row: ScriptedDecision; target: ReviewableExposure }> = [];
      for (const row of scripted) {
        const target = byId.get(row.id);
        if (!target) {
          console.error(`✗ No reviewable exposure with id "${row.id}".`);
          console.error('  Valid ids: guardlink review . --list --format json');
          process.exitCode = 1;
          return;
        }
        planned.push({ row, target });
      }
      planned.sort((a, b) => {
        const fa = a.target.exposure.location.file, fb = b.target.exposure.location.file;
        return fa === fb ? b.target.exposure.location.line - a.target.exposure.location.line : fa.localeCompare(fb);
      });

      const results: ReviewResult[] = [];
      for (const { row, target } of planned) {
        const action: ReviewAction = {
          decision: row.decision,
          justification: row.justification ?? '',
          // Neither field is defaulted on an unattended path. A signer read off
          // the local git config is a forged attribution, and an omitted horizon
          // used to silently take the longest lease the policy allows — so both
          // are the caller's to state, and `assertAcceptable` refuses without them.
          by: row.decision === 'skip' ? undefined : explicitDecider(row.by),
          until: row.decision === 'accept' ? (row.until?.trim() || undefined) : undefined,
        };
        if (row.decision === 'accept') console.error(blastRadiusLine(target));
        try {
          results.push(await applyReviewAction(root, target, action, { policy }));
        } catch (err) {
          // Stop on the first refusal rather than applying the rest: a batch
          // that half-lands leaves a reviewer guessing which half.
          console.error(`✗ ${row.id}: ${(err as Error).message}`);
          if (results.length > 0) console.error(`  ${results.length} earlier decision(s) in this run were written.`);
          process.exitCode = 1;
          await syncAfterWrite(results);
          return;
        }
        const e = target.exposure;
        const verb = row.decision === 'accept' ? 'Accepted' : row.decision === 'remediate' ? 'Marked for remediation' : 'Skipped';
        console.error(`✓ ${verb}: ${e.asset} → ${e.threat} [${e.severity || '?'}]`
          + (action.by ? ` — recorded for ${action.by}` : '')
          + (action.until ? `, expires ${action.until}` : '')
          + (results[results.length - 1].linesInserted > 0 ? `; ${results[results.length - 1].linesInserted} line(s) written to ${results[results.length - 1].targetFile}` : ''));
      }
      console.error(summarizeReview(results));
      await syncAfterWrite(results);
      return;
    }

    if (exposures.length === 0) {
      console.error('✓ No unmitigated exposures to review.');
      return;
    }

    // List-only mode
    if (opts.list) {
      if (opts.format === 'json') {
        // Ids on stdout, so a bot can build a --from batch from this output
        // without scraping a human-readable stream.
        console.log(JSON.stringify(exposures.map(r => ({
          id: r.id,
          index: r.index,
          asset: r.exposure.asset,
          threat: r.exposure.threat,
          severity: r.exposure.severity ?? null,
          file: r.exposure.location.file,
          line: r.exposure.location.line,
          description: r.exposure.description ?? null,
          silences: acceptanceBlastRadius(model, r.exposure.asset, r.exposure.threat, r.exposure.location.file).silenced.length,
        })), null, 2));
        return;
      }
      console.error(`\n${exposures.length} unmitigated exposure(s):\n`);
      for (const r of exposures) {
        const e = r.exposure;
        console.error(`  ${r.index}. ${e.asset} → ${e.threat} [${e.severity || '?'}]  (${e.location.file}:${e.location.line})`);
      }
      // Which register decided that these are still open. `@accepts` in this
      // repository's code is the only one this command reads.
      console.error(`\n${ACCEPTANCE_REGISTER_NOTE}`);
      console.error('');
      return;
    }

    // ── interactive review ──
    //
    // Refuse without a TTY. This used to run anyway: readline over a pipe
    // drained every answer into the first question, nothing was ever written,
    // and the process exited 0 — a command reporting success for work it did
    // not do. Failing loudly is the only honest reading of that input.
    if (!process.stdin.isTTY) {
      console.error('✗ guardlink review needs a terminal to prompt, and stdin is not one.');
      console.error('  Piping answers in silently accepted nothing and exited 0 — that is why this is an error.');
      console.error('  Non-interactively, decide explicitly:');
      console.error('    guardlink review . --list --format json');
      console.error('    guardlink review . --accept <id> --by "<name>" --justification "<why>" --until <YYYY-MM-DD>');
      console.error('    (all three are required — none of them is defaulted; see --help)');
      console.error('    guardlink review . --from decisions.json');
      process.exitCode = 1;
      return;
    }

    const { createInterface } = await import('node:readline');
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    const ask = (q: string): Promise<string> =>
      new Promise(resolve => rl.question(q, resolve));

    // A name is either typed here or confirmed here. What it is never again is
    // read off the machine and written down as a signature without anyone
    // seeing it — that is the difference between this prompt and the scripted
    // path above, and it is why the git identity appears as text to confirm
    // rather than as a value already chosen.
    let reviewer = explicitDecider(opts.by);
    const suggestion = reviewer ? undefined : identitySuggestion(root);
    while (!reviewer) {
      const q = suggestion
        ? `  Your name — recorded with every decision.\n    git on this machine says "${suggestion}". Enter to sign as that, or type another name: `
        : '  Your name (recorded with every decision): ';
      reviewer = (await ask(q)).trim() || suggestion;
    }

    console.error(`\n  guardlink review — ${exposures.length} unmitigated exposure(s), deciding as ${reviewer}`);
    console.error(`  ${ACCEPTANCE_REGISTER_NOTE}\n`);

    const results: ReviewResult[] = [];

    for (const reviewable of exposures) {
      console.error(formatExposureForReview(reviewable, exposures.length));
      console.error(blastRadiusLine(reviewable));
      console.error('');
      console.error('  (a) Accept — risk acknowledged and intentional');
      console.error('  (r) Remediate — mark as planned fix');
      console.error('  (s) Skip — leave open for now');
      console.error('  (q) Quit review');
      console.error('');

      const choice = (await ask('  Choice [a/r/s/q]: ')).trim().toLowerCase();

      if (choice === 'q') {
        console.error('\n  Review ended.\n');
        break;
      }

      if (choice === 'a' || choice === 'r') {
        const label = choice === 'a' ? 'Justification' : 'Remediation note';
        // Re-prompt on refusal rather than validating inline: the rule lives in
        // applyReviewAction, so the prompt asks and the writer decides. That is
        // what keeps the interactive path and the scripted path honest about
        // the same rule.
        let done = false;
        while (!done) {
          const text = (await ask(`  ${label} (required, min ${policy.min_justification} chars): `)).trim();
          if (!text) { console.error(`  ⚠  ${label} is mandatory.`); continue; }
          let until: string | undefined;
          if (choice === 'a') {
            // The suggestion is the SHORT horizon, not the ceiling. It used to
            // be the ceiling, which made "press Enter" the way to take the
            // longest lease the policy permits.
            const suggested = horizonFrom(policy.default_horizon_days);
            const typed = (await ask(`  Expires [YYYY-MM-DD, blank for ${suggested}`
              + ` — ${policy.default_horizon_days} days; the ceiling is ${policy.max_horizon_days}]: `)).trim();
            until = typed || suggested;
          }
          try {
            const result = await applyReviewAction(root, reviewable, {
              decision: choice === 'a' ? 'accept' : 'remediate',
              justification: text, by: reviewer, until,
            }, { policy });
            results.push(result);
            console.error(choice === 'a'
              ? `  ✓ Accepted by ${reviewer} until ${until} — ${result.linesInserted} line(s) written to ${result.targetFile}\n`
              : `  ✓ Marked for remediation — ${result.linesInserted} line(s) written to ${result.targetFile}\n`);
            done = true;
          } catch (err) {
            if (!(err instanceof ReviewRejected)) throw err;
            console.error(`  ⚠  ${err.message}`);
          }
        }
      } else {
        results.push({ exposure: reviewable, action: { decision: 'skip', justification: '' }, linesInserted: 0, targetFile: reviewable.exposure.location.file });
        console.error('  — Skipped\n');
      }
    }

    rl.close();

    if (results.length > 0) {
      console.error(summarizeReview(results));
      await syncAfterWrite(results);
    }
  });

// ─── entitle ─────────────────────────────────────────────────────────
//
// §3.6 of docs/prd/actor-entitlement-design.md: an agent proposes entitlements
// with citations, a human accepts. Proposing never touches source; accepting is
// the only thing that writes an @entitles annotation, and it records a name.

program
  .command('entitle')
  .description('Review proposed entitlements (@entitles) — accept, reject, or defer. Only acceptance writes to source, under the name of the human who accepted.')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--list', 'List proposals without prompting')
  .option('--status <states>', 'Filter by status: proposed,accepted,rejected,deferred')
  .option('--propose', 'File a proposal instead of reviewing (needs --actor, --capability, --rationale, --file, --line)')
  .option('--from-config', 'With --propose: draft one proposal per coding-agent capability the repository\'s agent configuration grants and no @entitles covers, each citing the line that grants it (narrow with --actor; the accepted annotation goes to --file/--line, default the definitions file)')
  .option('--actor <ref>', 'Actor being entitled — #id or a declared @actor name')
  .option('--capability <id>', 'Capability — one identifier, never prose (it is the join key)')
  .option('--asset <ref>', 'Optional "on <asset>" context')
  .option('--threat <ref>', 'Threat class the claim is meant to answer for (enables the ownership-class check)')
  .option('--rationale <text>', 'Why this is by design — must cite the authz code as file:line, or the claim is inert')
  .option('--file <path>', 'Source file an accepted @entitles should be written to')
  .option('--line <n>', 'Line in --file to anchor the annotation to')
  .option('--proposed-by <name>', 'Who or what is filing the proposal', 'cli')
  .option('--accept <id>', 'Accept a proposal by id (non-interactive)')
  .option('--reject <id>', 'Reject a proposal by id (requires --note)')
  .option('--defer <id>', 'Defer a proposal by id')
  .option('--by <name>', 'Human recording the decision (defaults to git user.name)')
  .option('--note <text>', 'Decision note — required when rejecting')
  .option('--acknowledge-inert', 'Accept a proposal that cites no authz code, acknowledging the annotation will be inert (§3.4)')
  .option('--acknowledge-ownership', 'Accept a proposal the ownership-class check warned about, having read the warning (§3.5)')
  .action(async (dir: string, opts: {
    project?: string; list?: boolean; status?: string; propose?: boolean; fromConfig?: boolean;
    actor?: string; capability?: string; asset?: string; threat?: string;
    rationale?: string; file?: string; line?: string; proposedBy: string;
    accept?: string; reject?: string; defer?: string;
    by?: string; note?: string; acknowledgeInert?: boolean; acknowledgeOwnership?: boolean;
  }) => {
    const root = resolve(dir);
    // Same resolution as every other command: flag, then .guardlink/config.json.
    // Used to hardcode 'unknown', which then travelled into the parsed model.
    const project = opts.project ?? readConfiguredProject(root) ?? undefined;

    // ── propose from agent configuration, in bulk (SPEC §5.6) ──
    if (opts.propose && opts.fromConfig) {
      try {
        const { model } = await parseProject({ root, project });
        let target: { file: string; line: number } | null = opts.file && opts.line ? { file: opts.file, line: Number(opts.line) } : null;
        if (!target) {
          const defs = (await fg('.guardlink/definitions.*', { cwd: root, dot: true })).sort()[0];
          if (defs) target = { file: defs, line: 1 };
        }
        if (!target) {
          console.error('✗ No .guardlink/definitions.* to write accepted entitlements into; pass --file and --line.');
          process.exitCode = 1;
          return;
        }
        const r = await proposeFromConfig(root, model, target, { actor: opts.actor, proposed_by: opts.proposedBy === 'cli' ? undefined : opts.proposedBy });
        if (r.filed.length === 0 && r.refused.length === 0) {
          console.error(model.agent_config
            ? '✓ Every coding-agent capability the configuration grants is already covered by a cited @entitles.'
            : '✗ Agent configuration was not read (switched off in .guardlink/config.json or by --no-agent-config).');
          if (!model.agent_config) process.exitCode = 1;
          return;
        }
        const created = r.filed.filter(x => x.created).length;
        console.error(`✓ Filed ${created} and refreshed ${r.filed.length - created} proposal(s) in ${proposalsPath(root)}, one per unentitled coding-agent capability.`);
        if (r.refused.length > 0) console.error(`  ${r.refused.length} already decided by a person and left as they are.`);
        console.error('  Nothing was written to source. A human reviews and accepts them with:');
        console.error(`    guardlink entitle ${dir}`);
      } catch (err) {
        console.error(`✗ ${(err as Error).message}`);
        process.exitCode = 1;
      }
      return;
    }

    // ── propose (agent-side; writes only the artifact) ──
    if (opts.propose) {
      const missing = (['actor', 'capability', 'rationale', 'file', 'line'] as const)
        .filter(k => !opts[k]);
      if (missing.length > 0) {
        console.error(`✗ --propose needs ${missing.map(m => `--${m}`).join(', ')}`);
        process.exitCode = 1;
        return;
      }
      try {
        const { model } = await parseProject({ root, project });
        const result = await proposeEntitlement(root, {
          actor: opts.actor!,
          capability: opts.capability!,
          asset: opts.asset,
          threat: opts.threat,
          rationale: opts.rationale!,
          file: opts.file!,
          line: Number(opts.line),
          proposed_by: opts.proposedBy,
        }, { model });

        if (result.refused) {
          console.error(`✗ ${result.refused}`);
          process.exitCode = 1;
          return;
        }

        console.error(`${result.created ? '✓ Filed' : '↻ Replaced'} proposal ${result.proposal.id} in ${proposalsPath(root)}`);
        console.error('  Nothing was written to source. A human accepts it with:');
        console.error(`    guardlink entitle ${dir} --accept ${result.proposal.id}`);
        for (const w of result.warnings) console.error(`  ⚠  ${w}`);
      } catch (err) {
        console.error(`✗ ${(err as Error).message}`);
        process.exitCode = 1;
      }
      return;
    }

    // ── non-interactive decision ──
    const decisionId = opts.accept || opts.reject || opts.defer;
    if (decisionId) {
      const status = opts.accept ? 'accepted' : opts.reject ? 'rejected' : 'deferred';
      const by = explicitDecider(opts.by);
      if (!by) {
        console.error('✗ Pass --by "<name>" — an entitlement carries a human\'s name, and this used to fall back to the local git identity, which signs a privilege grant for someone who never saw it.');
        process.exitCode = 1;
        return;
      }
      // Show what the proposal was warned about before acting on it, not after.
      const target = await findProposal(root, decisionId).catch(() => undefined);
      for (const w of target?.warnings || []) console.error(`⚠  ${w}`);

      try {
        const result = await applyProposalDecision(root, decisionId, {
          status: status as 'accepted' | 'rejected' | 'deferred',
          by,
          note: opts.note,
          acknowledgeInert: opts.acknowledgeInert,
          acknowledgeOwnership: opts.acknowledgeOwnership,
        });
        if (status === 'accepted') {
          console.error(`✓ Accepted ${decisionId} — recorded for ${by}; ${result.linesInserted} line(s) written to ${result.targetFile}`);
          await syncAfterEntitlement(root, project);
        } else {
          console.error(`✓ Recorded ${status} for ${decisionId} by ${by}. Source untouched.`);
        }
      } catch (err) {
        console.error(`✗ ${(err as Error).message}`);
        process.exitCode = 1;
      }
      return;
    }

    const statusFilter = opts.status
      ? opts.status.split(',').map(s => s.trim().toLowerCase()).filter(Boolean) as ProposalStatus[]
      : undefined;

    // ── list ──
    if (opts.list) {
      let all: EntitlementProposal[];
      try {
        all = await listProposals(root, { status: statusFilter });
      } catch (err) {
        console.error(`✗ ${(err as Error).message}`);
        process.exitCode = 1;
        return;
      }
      if (all.length === 0) {
        console.error('No entitlement proposals recorded.');
        return;
      }
      console.error(`\n${all.length} entitlement proposal(s):\n`);
      for (const p of all) console.error(`  ${formatProposalLine(p)}`);
      console.error('');
      return;
    }

    // ── interactive review ──
    let pending: EntitlementProposal[];
    try {
      pending = await listProposals(root, { status: statusFilter || ['proposed', 'deferred'] });
    } catch (err) {
      console.error(`✗ ${(err as Error).message}`);
      process.exitCode = 1;
      return;
    }
    if (pending.length === 0) {
      console.error('✓ No entitlement proposals awaiting a decision.');
      return;
    }

    // Walk a file bottom-up: an acceptance inserts lines, so deciding a lower
    // anchor first would shift every anchor above it in the same file.
    pending.sort((a, b) => a.target.file === b.target.file
      ? b.target.line - a.target.line
      : a.target.file.localeCompare(b.target.file));

    const { createInterface } = await import('node:readline');
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    const ask = (q: string): Promise<string> => new Promise(res => rl.question(q, res));

    // Typed or confirmed at this prompt — never read off the machine unseen.
    // Same rule as `guardlink review`, same reason: see `explicitDecider`.
    let resolvedBy = explicitDecider(opts.by);
    const suggestion = resolvedBy ? undefined : identitySuggestion(root);
    while (!resolvedBy) {
      const q = suggestion
        ? `  Your name — recorded with every decision.\n    git on this machine says "${suggestion}". Enter to sign as that, or type another name: `
        : '  Your name (recorded with every decision): ';
      resolvedBy = (await ask(q)).trim() || suggestion;
    }
    const by: string = resolvedBy;

    console.error(`\n  guardlink entitle — ${pending.length} proposal(s), deciding as ${by}\n`);

    const results: DecisionResult[] = [];

    for (let i = 0; i < pending.length; i++) {
      const p = pending[i];
      console.error(formatProposalForReview(p, i + 1, pending.length));
      console.error('');
      console.error('  (a) Accept — write @entitles into source under your name');
      console.error('  (r) Reject — record the refusal and its reason; source untouched');
      console.error('  (d) Defer — still contested, decide later');
      console.error('  (s) Skip — no record at all');
      console.error('  (q) Quit');
      console.error('');

      const choice = (await ask('  Choice [a/r/d/s/q]: ')).trim().toLowerCase();

      if (choice === 'q') {
        console.error('\n  Review ended.\n');
        break;
      }

      if (choice === 'a') {
        const ownership = p.warnings.filter(w => w.startsWith('ownership-class:'));
        let acknowledgeOwnership = false;
        if (ownership.length > 0) {
          console.error('');
          console.error('  ⚠  This proposal is aimed at an ownership question, which an entitlement cannot answer (§3.5).');
          for (const w of ownership) console.error(`     ${w}`);
          const go = (await ask('  Accept anyway? [y/N]: ')).trim().toLowerCase();
          if (go !== 'y') {
            console.error('  — Not accepted\n');
            continue;
          }
          acknowledgeOwnership = true;
        }

        let acknowledgeInert = false;
        if (p.inert) {
          console.error('');
          console.error('  ⚠  This proposal cites no authorization code. §3.4: no citation, no effect.');
          console.error('     Accepting writes an annotation that triage will parse and then ignore.');
          const typed = (await ask('  Type "inert" to accept it anyway, anything else to skip: ')).trim().toLowerCase();
          if (typed !== 'inert') {
            console.error('  — Not accepted; add a file:line pointer at the authz check and re-propose\n');
            continue;
          }
          acknowledgeInert = true;
        }

        const note = (await ask('  Note (optional): ')).trim();
        try {
          const result = await applyProposalDecision(root, p.id, {
            status: 'accepted', by, note, acknowledgeInert, acknowledgeOwnership,
          });
          results.push(result);
          console.error(`  ✓ Accepted — ${result.linesInserted} line(s) written to ${result.targetFile}\n`);
        } catch (err) {
          console.error(`  ✗ ${(err as Error).message}\n`);
        }
      } else if (choice === 'r') {
        let note = '';
        while (!note) {
          note = (await ask('  Reason for rejection (required): ')).trim();
          if (!note) console.error('  ⚠  A rejection must say why.');
        }
        const result = await applyProposalDecision(root, p.id, { status: 'rejected', by, note });
        results.push(result);
        console.error('  ✓ Rejected — recorded in the ledger; source untouched\n');
      } else if (choice === 'd') {
        const note = (await ask('  Deferral note (optional): ')).trim();
        const result = await applyProposalDecision(root, p.id, { status: 'deferred', by, note });
        results.push(result);
        console.error('  ✓ Deferred — still contested; source untouched\n');
      } else {
        console.error('  — Skipped\n');
      }
    }

    rl.close();

    if (results.length > 0) {
      console.error(summarizeDecisions(results));
      if (results.some(r => r.linesInserted > 0)) {
        await syncAfterEntitlement(root, project);
      }
    }
  });

/**
 * Re-parse and refresh agent instruction files after an entitlement lands in source,
 * and report the one thing acceptance cannot check for itself: whether the actor the
 * claim names is actually declared with @actor (§3.7). An entitlement pointing at a
 * principal that does not exist can never be joined downstream, so it is worth saying
 * immediately rather than at the next `guardlink validate`.
 */
async function syncAfterEntitlement(root: string, project: string | undefined): Promise<void> {
  try {
    const { model } = await parseProject({ root, project });
    for (const d of findUndeclaredActors(model)) {
      console.error(`⚠  ${d.file}:${d.line}: ${d.message}`);
    }
    const syncResult = syncAgentFiles({ root, model });
    if (syncResult.updated.length > 0) console.error(`↻ Synced ${syncResult.updated.length} agent instruction file(s)`);
  } catch {}
}

// ─── config ──────────────────────────────────────────────────────────

program
  .command('config')
  .description('Manage LLM provider configuration')
  .argument('<action>', 'Action: set, show, clear')
  .argument('[key]', 'Config key: provider, api-key, model, ai-mode, cli-agent, redact-evidence')
  .argument('[value]', 'Value to set')
  .option('--global', 'Use global config (~/.config/guardlink/) instead of project')
  .action(async (action: string, key?: string, value?: string, opts?: { global?: boolean }) => {
    const root = resolve('.');
    const isGlobal = opts?.global ?? false;

    switch (action) {
      case 'show': {
        const config = resolveConfig(root);
        const source = describeConfigSource(root);
        const projCfg = isGlobal ? loadGlobalConfig() : loadProjectConfig(root);
        const aiMode = projCfg?.aiMode || 'api';
        const cliAgent = projCfg?.cliAgent;
        const redactEvidence = projCfg?.redactEvidence === true;

        console.log(`AI Mode:           ${aiMode}${cliAgent ? ` (${cliAgent})` : ''}`);
        if (config) {
          console.log(`Provider:          ${config.provider}`);
          console.log(`Model:             ${config.model}`);
          console.log(`API Key:           ${maskKey(config.apiKey)}`);
          console.log(`Source:            ${source}`);
        } else if (aiMode !== 'cli-agent') {
          console.log('No LLM configuration found.');
          console.log('\nSet one with:');
          console.log('  guardlink config set provider anthropic');
          console.log('  guardlink config set api-key sk-ant-...');
          console.log('\nOr use a CLI agent:');
          console.log('  guardlink config set ai-mode cli-agent');
          console.log('  guardlink config set cli-agent claude-code');
          console.log('\nOr set environment variables:');
          console.log('  export GUARDLINK_LLM_KEY=sk-ant-...');
          console.log('  export GUARDLINK_LLM_PROVIDER=anthropic');
        }
        console.log(`Redact evidence:   ${redactEvidence ? 'on  (pentest evidence is surgically redacted at load)' : 'off (full evidence; see docs/handling-evidence.md)'}`);
        break;
      }

      case 'set': {
        if (!key || !value) {
          console.error('Usage: guardlink config set <key> <value>');
          console.error('Keys: provider, api-key, model, ai-mode, cli-agent');
          process.exit(1);
        }

        const existing = isGlobal
          ? loadGlobalConfig() || {}
          : loadProjectConfig(root) || {};

        const validProviders = ['anthropic', 'openai', 'google', 'openrouter', 'deepseek', 'ollama'];
        const validAgentIds = AGENTS.map(a => a.id);

        switch (key) {
          case 'provider':
            if (!validProviders.includes(value)) {
              console.error(`Unknown provider: ${value}`);
              console.error(`Available: ${validProviders.join(', ')}`);
              process.exit(1);
            }
            (existing as any).provider = value;
            break;
          case 'api-key':
            (existing as any).apiKey = value;
            break;
          case 'model':
            (existing as any).model = value;
            break;
          case 'ai-mode':
            if (!['api', 'cli-agent'].includes(value)) {
              console.error(`Unknown ai-mode: ${value}`);
              console.error('Available: api, cli-agent');
              process.exit(1);
            }
            (existing as any).aiMode = value;
            break;
          case 'cli-agent':
            if (!validAgentIds.includes(value)) {
              console.error(`Unknown cli-agent: ${value}`);
              console.error(`Available: ${validAgentIds.join(', ')}`);
              process.exit(1);
            }
            (existing as any).cliAgent = value;
            (existing as any).aiMode = 'cli-agent';
            break;
          case 'redact-evidence': {
            // Accept truthy/falsy spellings — `true`, `false`, `on`, `off`,
            // `1`, `0`. Reject anything else so a typo doesn't silently
            // enable redaction the user didn't want.
            const v = value.toLowerCase();
            if (['true', 'on', '1', 'yes'].includes(v)) {
              (existing as any).redactEvidence = true;
            } else if (['false', 'off', '0', 'no'].includes(v)) {
              (existing as any).redactEvidence = false;
            } else {
              console.error(`Invalid value for redact-evidence: ${value}`);
              console.error('Use: true | false (also accepted: on/off, 1/0, yes/no)');
              process.exit(1);
            }
            break;
          }
          default:
            console.error(`Unknown config key: ${key}. Use: provider, api-key, model, ai-mode, cli-agent, redact-evidence`);
            process.exit(1);
        }

        if (isGlobal) {
          saveGlobalConfig(existing);
          console.log(`✓ Saved to ~/.config/guardlink/config.json`);
        } else {
          saveProjectConfig(root, existing);
          console.log(`✓ Saved to .guardlink/config.json`);
        }
        break;
      }

      case 'clear': {
        const emptyConfig = {};
        if (isGlobal) {
          saveGlobalConfig(emptyConfig);
          console.log('✓ Global config cleared.');
        } else {
          saveProjectConfig(root, emptyConfig);
          console.log('✓ Project config cleared.');
        }
        break;
      }

      default:
        console.error(`Unknown action: ${action}. Use: show, set, clear`);
        process.exit(1);
    }
  });

// ─── dashboard ───────────────────────────────────────────────────────

program
  .command('dashboard')
  .description('Generate an interactive, self-contained HTML threat model dashboard')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('-o, --output <file>', 'Output file (default: threat-dashboard.html)')
  .option('--light', 'Pin the light theme (by default the page follows the OS preference)')
  .option('--feature <names>', 'Filter dashboard to specific feature(s) (comma-separated)')
  .option('--blame', 'Add an Attribution page: exposures introduced and fixed per person and per AI tool (read from git)')
  .option('--since <ref>', 'Add a "what changed" strip: exposures added and resolved, and claims gone stale, since a git ref (tag, branch, commit)')
  .option('--code-graph', 'Add a measured-route table to the Agents page, read from a code graph when one is installed and built (a claim to check, never evidence)')
  .action(async (dir: string, opts: { project: string; output?: string; light?: boolean; feature?: string; blame?: boolean; since?: string; codeGraph?: boolean }) => {
    const root = resolve(dir);
    const project = detectProjectName(root, opts.project);
    let { model, diagnostics } = await parseProject({ root, project });

    // Apply feature filter if specified
    if (opts.feature) {
      const featureNames = opts.feature.split(',').map(s => s.trim());
      model = filterByFeature(model, featureNames);
      console.error(`Filtered to feature(s): ${featureNames.map(f => `"${f}"`).join(', ')}`);
    }

    const errors = diagnostics.filter(d => d.level === 'error');
    if (errors.length > 0) printDiagnostics(errors);

    // @flows GitRepo -> #cli via attachBlame -- "dashboard --blame; identities land in the page, so blame.identity=hash is the setting for a shared dashboard"
    if (opts.blame) attachBlame(root, model);

    // @flows GitRepo -> #cli via loadSince -- "dashboard --since <ref>: the model at the ref, diffed against this one"
    let since: SinceInput | undefined;
    if (opts.since) {
      try {
        if (model.application) throw new Error('Application comparison requires per-member base revisions in the selected manifest; a single repository --since ref cannot describe the application.');
        since = await loadSince(root, opts.since, project, model);
        console.error(`Compared against ${opts.since}: ${since.diff.summary.newUnmitigated} new unmitigated, ${since.diff.summary.resolvedUnmitigated} resolved`);
      } catch (e) {
        console.error(`--since ${opts.since}: ${(e as Error).message}`);
        process.exitCode = 1;
        return;
      }
    }

    const analyses = loadThreatReportsForDashboard(root, model);
    const measured = await loadMeasured(root, opts.codeGraph);
    // The page follows the OS light/dark preference; --light pins light.
    const html = generateDashboardHTML(model, root, analyses, { since, theme: opts.light ? 'light' : undefined, measured });

    const outFile = opts.output || 'threat-dashboard.html';
    const { writeFile } = await import('node:fs/promises');
    await writeFile(resolve(root, outFile), html);
    console.error(`✓ Dashboard generated: ${outFile}`);
    console.error(`  Open in a browser to view. It follows the OS light/dark setting; the top bar toggles it.`);
  });

// ─── link-project ────────────────────────────────────────────────────

program
  .command('link-project')
  .description('Link repos into a shared workspace for cross-repo threat modeling')
  .argument('[repos...]', 'Repo directories to link (fresh setup: 2+ paths)')
  .option('-w, --workspace <n>', 'Workspace name (fresh link only)', 'workspace')
  .option('-r, --registry <url>', 'GitHub/GitLab org base URL (e.g. github.com/unstructured)')
  .option('--member <name=path>', 'Explicit member name and directory (repeatable, fresh link)', (value: string, previous: string[]) => [...previous, value], [])
  .option('--name <name>', 'Explicit member name for --add')
  .option('--add <path>', 'Add a new repo to an existing workspace (provide path to new repo)')
  .option('--remove <name>', 'Remove a repo from the workspace by name')
  .option('--from <path>', 'Existing workspace repo to read config from (used with --add or --remove)')
  .action(async (repos: string[], opts: { workspace: string; registry?: string; add?: string; remove?: string; from?: string; member: string[]; name?: string }) => {
    let result: LinkResult;
    const memberNames: Record<string, string> = {};
    for (const member of opts.member) {
      const equal = member.indexOf('=');
      if (equal < 1 || !member.slice(equal + 1)) throw new Error('--member requires name=path');
      const path = resolve(member.slice(equal + 1));
      if (memberNames[path]) throw new Error(`Duplicate --member path: ${path}`);
      memberNames[path] = member.slice(0, equal);
      if (!repos.some(r => resolve(r) === path)) repos.push(path);
    }

    if (opts.remove) {
      // ── Remove mode: remove a repo from an existing workspace ──
      if (!opts.from) {
        console.error('⚠ --remove requires --from <existing-workspace-repo-path>');
        console.error('  Example: guardlink link-project --remove payment-svc --from ./api-gateway');
        process.exit(1);
      }

      console.error(`Removing "${opts.remove}" from workspace...`);
      console.error(`  Reference repo: ${opts.from}`);
      console.error('');

      result = removeFromWorkspace({
        repoName: opts.remove,
        existingRepoPath: opts.from,
      });

      for (const name of result.updated) {
        console.error(`  ↻ ${name} — workspace.yaml updated`);
      }
      for (const f of result.agentFilesUpdated) {
        if (f.includes('(cleaned)')) console.error(`  🧹 ${f}`);
      }
      for (const s of result.skipped) {
        console.error(`  ✗ ${s.name} — ${s.reason}`);
      }
      console.error('');

      if (result.updated.length > 0) {
        console.error(`✓ Removed "${opts.remove}", updated ${result.updated.length} remaining repo(s)`);
        console.error('');
        console.error('Next steps:');
        console.error('  1. Review and commit changes in each updated repo');
      } else if (result.skipped.length > 0) {
        process.exit(1);
      }
    } else if (opts.add) {
      // ── Add mode: add a new repo to an existing workspace ──
      if (!opts.from) {
        console.error('⚠ --add requires --from <existing-workspace-repo-path>');
        console.error('  Example: guardlink link-project --add ./new-service --from ./api-gateway');
        process.exit(1);
      }

      console.error(`Adding repo to existing workspace...`);
      console.error(`  New repo:      ${opts.add}`);
      console.error(`  From workspace: ${opts.from}`);
      console.error('');

      result = addToWorkspace({
        newRepoPath: opts.add,
        memberName: opts.name,
        existingRepoPath: opts.from,
        registry: opts.registry,
      });

      // Report results
      for (const name of result.initialized) {
        console.error(`  ⚡ ${name} — auto-initialized (no prior guardlink setup)`);
      }
      for (const name of result.linked) {
        console.error(`  ✓ ${name} — linked to workspace`);
      }
      for (const name of result.updated) {
        console.error(`  ↻ ${name} — workspace.yaml updated`);
      }
      for (const s of result.skipped) {
        console.error(`  ✗ ${s.name} — skipped: ${s.reason}`);
      }
      console.error('');

      if (result.linked.length > 0 || result.updated.length > 0) {
        console.error(`✓ ${result.linked.length} repo(s) added, ${result.updated.length} existing repo(s) updated`);
        if (result.agentFilesUpdated.length > 0) {
          console.error(`  ↻ Updated ${result.agentFilesUpdated.length} agent instruction file(s)`);
        }
        // Warn about repos not found on disk
        // (they're in workspace.yaml but we couldn't locate their directory)
        console.error('');
        console.error('Next steps:');
        console.error('  1. Review and commit changes in each updated repo');
        console.error('  2. Add "guardlink report --format json" to the new repo\'s CI');
        console.error('  3. Run "guardlink merge" with all repo reports');
      } else {
        console.error('✗ No repos were added. Check the paths provided.');
        process.exit(1);
      }
    } else {
      // ── Fresh link mode: link N repos together ──
      if (repos.length < 2) {
        console.error('⚠ Fresh linking requires at least 2 repo paths.');
        console.error('  To add a repo to an existing workspace, use:');
        console.error('  guardlink link-project --add <new-repo> --from <existing-repo>');
        process.exit(1);
      }

      console.error(`Linking ${repos.length} repos into workspace "${opts.workspace}"...`);
      console.error('');

      result = linkProject({
        workspace: opts.workspace,
        repoPaths: repos,
        memberNames,
        registry: opts.registry,
      });

      for (const name of result.initialized) {
        console.error(`  ⚡ ${name} — auto-initialized (no prior guardlink setup)`);
      }
      for (const name of result.linked) {
        console.error(`  ✓ ${name} — workspace.yaml written, agent files updated`);
      }
      for (const s of result.skipped) {
        console.error(`  ✗ ${s.name} — skipped: ${s.reason}`);
      }
      console.error('');

      if (result.linked.length > 0) {
        console.error(`✓ Linked ${result.linked.length} repo(s) into "${opts.workspace}"`);
        if (result.agentFilesUpdated.length > 0) {
          console.error(`  ↻ Updated ${result.agentFilesUpdated.length} agent instruction file(s)`);
        }
        console.error('');
        console.error('Next steps:');
        console.error('  1. Review and commit .guardlink/workspace.yaml in each repo');
        console.error('  2. Add "guardlink report --format json -o guardlink-report.json" to each repo\'s CI');
        console.error('  3. Use "guardlink merge" to combine reports into a unified dashboard');
      } else {
        console.error('✗ No repos were linked. Check the paths provided.');
        process.exit(1);
      }
    }
  });

// ─── merge ───────────────────────────────────────────────────────────

program
  .command('merge')
  .description('Merge multiple repo report JSONs into a unified workspace threat model')
  .argument('<files...>', 'Report JSON file paths. Globs are expanded here, so quote them: \'*/guardlink-report.json\'')
  .option('-o, --output <file>', 'Output file for merged dashboard HTML (default: workspace-dashboard.html)')
  .option('--json <file>', 'Also write merged report JSON to this file')
  .option('--diff-against <file>', 'Compare against a previous merged JSON for weekly summary')
  .option('-w, --workspace <name>', 'Workspace name (auto-detected from reports if not set)')
  .option('--summary-only', 'Print only the text summary, skip dashboard generation')
  .option('--strict', 'Exit 1 when the estate has unmitigated exposures, confirmed exploits, or a repository that could not be read. Off by default')
  .action(async (
    files: string[],
    opts: {
      output?: string; json?: string; diffAgainst?: string; workspace?: string;
      summaryOnly?: boolean; strict?: boolean;
    },
  ) => {
    const { writeFile, readFile } = await import('node:fs/promises');
    const { resolve: resolvePath } = await import('node:path');

    // Expand globs here rather than relying on the shell. `--help` has always
    // advertised them; a quoted pattern used to arrive intact, fail to open as a
    // literal filename, and leave the command reporting an empty estate as clean.
    const { files: resolvedFiles, unmatched, globbed } = await resolveReportPaths(files, process.cwd());

    if (resolvedFiles.length === 0 && unmatched.length === 0) {
      console.error('✗ No report files provided.');
      process.exit(1);
    }

    console.error(globbed.length > 0
      ? `Merging ${resolvedFiles.length} report(s) (${globbed.length} pattern(s) expanded)...`
      : `Merging ${resolvedFiles.length} report(s)...`);

    // Run merge
    const merged = await mergeReports(resolvedFiles, {
      workspace: opts.workspace,
      ...(process.env[APPLICATION_MANIFEST_ENV] ? { applicationManifest: discoverApplicationManifest(process.cwd(), process.env[APPLICATION_MANIFEST_ENV]) ?? undefined } : {}),
    });

    // One verdict, decided before anything is written, so the exit code and the
    // text below cannot disagree about the same estate.
    const verdict = mergeVerdict(merged, { strict: opts.strict, unmatched });

    const t = merged.totals;

    // An estate nobody read has no summary worth leading with, so the headline
    // tick is spent only when at least one repository was actually loaded.
    const readNothing = verdict.failures.some(f => !f.strict_only);

    // Print summary to stderr
    console.error('');
    console.error(`${readNothing ? '✗' : '✓'} ${merged.workspace} — ${t.repos_loaded}/${t.repos} repos loaded`);
    console.error(`  ${t.annotations} annotations | ${t.assets} assets | ${t.threats} threats | ${t.controls} controls`);
    console.error(`  ${t.mitigations} mitigations | ${t.exposures} exposures | ${t.unmitigated_exposures} unmitigated`);
    console.error(`  ${t.confirmed} confirmed | ${t.flows} flows | ${t.external_refs_resolved} refs resolved | ${t.external_refs_unresolved} unresolved`);
    // Reported beside the model counts because it qualifies every one of them:
    // an annotation a member repo's parser could not read is in none of them.
    // The unknown repos are named rather than summed in, so a 0 here cannot be
    // read as "the estate parsed cleanly" when part of it never said.
    if (t.repos_loaded > 0) {
      console.error(`  ${t.unparsed_annotations} unreadable annotation(s)`
        + ` (${t.parse_errors} error(s))`
        + (t.repos_parse_unknown > 0 ? ` | ${t.repos_parse_unknown} repo(s) did not say` : ''));
    }

    // Print warnings
    for (const w of merged.warnings) {
      const icon = w.level === 'error' ? '✗' : w.level === 'warning' ? '⚠' : 'ℹ';
      console.error(`  ${icon} ${w.message}`);
    }
    console.error('');

    // Nothing was read, so nothing is written. A dashboard on disk outlives the
    // exit code that qualified it: whoever opens `workspace-dashboard.html`
    // tomorrow sees "0 unmitigated" and no trace of the fact that the merge it
    // came from never opened a repository.
    if (readNothing) {
      console.error(formatMergeVerdict(verdict));
      console.error('');
      console.error('  Nothing written — a dashboard reading "0 unmitigated" for an estate that was');
      console.error('  never read is the failure this exit code exists to prevent.');
      process.exitCode = verdict.exit_code;
      return;
    }

    // Write merged JSON
    if (opts.json) {
      const jsonPath = resolvePath(opts.json);
      await writeFile(jsonPath, JSON.stringify(merged, null, 2) + '\n');
      console.error(`✓ Wrote merged JSON to ${opts.json}`);
      // Mark 20: this file has always been written and never read back. Say
      // what reads it, at the moment it is produced.
      console.error(`  What is open across the estate:  guardlink estate ${opts.json}`);
    }

    // Diff against previous
    if (opts.diffAgainst) {
      try {
        const prevRaw = await readFile(resolvePath(opts.diffAgainst), 'utf-8');
        const previous: MergedReport = JSON.parse(prevRaw);
        const diff = diffMergedReports(merged, previous);
        const diffMd = formatDiffSummary(diff, merged.workspace);

        // Write diff markdown
        const diffFile = (opts.json || 'workspace-merge').replace(/\.json$/, '') + '-weekly-diff.md';
        await writeFile(resolvePath(diffFile), diffMd + '\n');
        console.error(`✓ Wrote weekly diff to ${diffFile}`);

        // Also print a compact version to stderr
        const riskIcon = diff.risk_delta === 'increased' ? '🔴'
          : diff.risk_delta === 'decreased' ? '🟢' : '⚪';
        console.error(`  ${riskIcon} Risk ${diff.risk_delta} since last merge`);
        if (diff.new_unmitigated > 0) console.error(`  🔴 +${diff.new_unmitigated} new unmitigated exposure(s)`);
        if (diff.resolved_unmitigated > 0) console.error(`  🟢 ${diff.resolved_unmitigated} exposure(s) now mitigated`);
        if (diff.mitigations_removed > 0) console.error(`  ⚠️  ${diff.mitigations_removed} mitigation(s) removed`);
        console.error('');
      } catch (err) {
        console.error(`⚠ Could not diff against ${opts.diffAgainst}: ${err instanceof Error ? err.message : err}`);
      }
    }

    // Generate dashboard HTML (unless --summary-only)
    if (!opts.summaryOnly) {
      const html = generateDashboardHTML(merged.model);
      const outFile = opts.output || 'workspace-dashboard.html';
      await writeFile(resolvePath(outFile), html);
      console.error(`✓ Wrote workspace dashboard to ${outFile}`);
    }

    // Print full markdown summary to stdout (pipeable)
    console.log(formatMergeSummary(merged));

    // The verdict last, under everything it is a verdict on. Advisory unless
    // --strict, exactly as `guardlink ci` is.
    const rendered = formatMergeVerdict(verdict, t);
    if (rendered) console.error('\n' + rendered);
    else if (!opts.strict && (t.unmitigated_exposures > 0 || t.confirmed > 0)) {
      console.error('\nAdvisory — nothing here failed the build. Run with --strict to gate on it.');
    }

    // Set the code and let the process end on its own: process.exit() would
    // truncate the stdout summary above at the pipe buffer before it has flushed.
    process.exitCode = verdict.exit_code;
  });

// ─── estate ──────────────────────────────────────────────────────────

program
  .command('estate')
  .description('Estate-wide open risk, read back from the merged report `guardlink merge --json` wrote (exit 0 unless --strict)')
  .argument('[file]', 'Merged report JSON', 'workspace-merge.json')
  .option('-f, --format <fmt>', 'Output format: text (default) or json', 'text')
  .option('--severity <levels>', 'Report only findings at these severities (comma-separated: critical,high,medium,low). Unrated findings always count')
  .option('--repo <names>', 'Report only findings from these repos (comma-separated)')
  .option('--strict', 'Exit 1 when anything is open or confirmed, or when the estate was not fully read')
  .action(async (file: string, opts: {
    format: string; severity?: string; repo?: string; strict?: boolean;
  }) => {
    if (opts.format !== 'text' && opts.format !== 'json') {
      console.error(`Unknown --format '${opts.format}'. Use text or json.`);
      process.exit(1);
    }

    // Same guard as `ci`: a misspelled severity must not narrow the view to
    // nothing and then report an estate with nothing open.
    let severity: Severity[] | undefined;
    if (opts.severity) {
      const asked = opts.severity.split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
      const valid = ['critical', 'high', 'medium', 'low'];
      const unknown = asked.filter(x => !valid.includes(x));
      if (unknown.length > 0) {
        console.error(`Unknown --severity '${unknown.join(', ')}'. Use ${valid.join(', ')}.`);
        process.exit(1);
      }
      severity = asked as Severity[];
    }
    const repo = opts.repo?.split(',').map(x => x.trim()).filter(Boolean);

    let merged;
    try {
      merged = await readMergedReport(resolve(file));
    } catch (err) {
      // Refuse rather than summarise. A lenient read of the wrong file is how
      // a clean estate gets reported over a report of one repository.
      console.error(`\u2717 ${err instanceof NotAMergedReport ? err.message : String(err)}`);
      process.exit(1);
      return;
    }

    const report = estateReport(merged, { severity, repo, strict: opts.strict });

    if (opts.format === 'json') {
      console.log(JSON.stringify(report, null, 2));
      console.error(`GuardLink estate: ${report.summary.repos_loaded}/${report.summary.repos} repo(s) read, `
        + `${report.summary.open} open, ${report.summary.confirmed} confirmed`);
    } else {
      console.log(formatEstateReport(report));
    }

    process.exitCode = report.summary.exit_code;
  });

// ─── feature ──────────────────────────────────────────────────────────

const featureCmd = program
  .command('feature')
  .description('Manage and inspect feature tags across the threat model');

featureCmd
  .command('list')
  .description('List all features found in annotations')
  .argument('[dir]', 'Project directory to scan', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--json', 'Output as JSON')
  .action(async (dir: string, opts: { project: string; json?: boolean }) => {
    const root = resolve(dir);
    const project = detectProjectName(root, opts.project);
    const { model } = await parseProject({ root, project });

    const features = listFeatures(model);
    if (features.length === 0) {
      console.log('No @feature annotations found.');
      console.log('Tag code with: // @feature "Feature Name" -- "description"');
      return;
    }

    if (opts.json) {
      const summaries = getFeatureSummaries(model);
      console.log(JSON.stringify(summaries, null, 2));
      return;
    }

    const summaries = getFeatureSummaries(model);
    console.log(`Features in ${project}:\n`);
    for (const s of summaries) {
      const files = s.files.length === 1 ? '1 file' : `${s.files.length} files`;
      const exposureInfo = s.exposures > 0 ? ` | ${s.exposures} exposure(s)` : '';
      const confirmedInfo = s.confirmed > 0 ? ` | ${s.confirmed} confirmed` : '';
      console.log(`  "${s.name}"  (${files}, ${s.annotations} annotations${exposureInfo}${confirmedInfo})`);
      for (const f of s.files) {
        console.log(`    → ${f}`);
      }
    }
    console.log(`\n${features.length} feature(s) total`);
  });

featureCmd
  .command('show')
  .description('Show detailed threat model for a specific feature')
  .argument('<name>', 'Feature name (case-insensitive)')
  .option('-d, --dir <dir>', 'Project directory', '.')
  .option('-p, --project <n>', 'Project name (default: the name in .guardlink/config.json)')
  .option('--json', 'Output as JSON')
  .action(async (name: string, opts: { dir: string; project: string; json?: boolean }) => {
    const root = resolve(opts.dir);
    const project = detectProjectName(root, opts.project);
    const { model } = await parseProject({ root, project });

    const filtered = filterByFeature(model, [name]);
    const totalAnnotations = filtered.assets.length + filtered.threats.length +
      filtered.controls.length + filtered.mitigations.length + filtered.exposures.length +
      filtered.confirmed.length + filtered.flows.length + filtered.boundaries.length;

    if (totalAnnotations === 0) {
      console.error(`No annotations found for feature "${name}".`);
      const available = listFeatures(model);
      if (available.length > 0) {
        console.error(`Available features: ${available.map(f => `"${f}"`).join(', ')}`);
      }
      process.exit(1);
    }

    if (opts.json) {
      console.log(JSON.stringify(filtered, null, 2));
      return;
    }

    console.log(`Feature: "${name}"\n`);
    console.log(`  Assets:       ${filtered.assets.length}`);
    console.log(`  Threats:      ${filtered.threats.length}`);
    console.log(`  Controls:     ${filtered.controls.length}`);
    console.log(`  Mitigations:  ${filtered.mitigations.length}`);
    console.log(`  Exposures:    ${filtered.exposures.length}`);
    if (filtered.confirmed.length > 0) console.log(`  Confirmed:    ${filtered.confirmed.length} 🔴`);
    console.log(`  Flows:        ${filtered.flows.length}`);
    console.log(`  Boundaries:   ${filtered.boundaries.length}`);

    if (filtered.exposures.length > 0) {
      console.log(`\n  Exposures:`);
      for (const e of filtered.exposures) {
        console.log(`    ${e.asset} → ${e.threat} [${e.severity || 'unset'}] (${e.location.file}:${e.location.line})`);
      }
    }

    if (filtered.mitigations.length > 0) {
      console.log(`\n  Mitigations:`);
      for (const m of filtered.mitigations) {
        console.log(`    ${m.asset} against ${m.threat}${m.control ? ` using ${m.control}` : ''} (${m.location.file}:${m.location.line})`);
      }
    }
  });

// ─── mcp ─────────────────────────────────────────────────────────────

program
  .command('mcp')
  .description('Start GuardLink MCP server (stdio transport) — for Claude Code, Grok Build, etc.')
  .action(async () => {
    await startStdioServer();
  });

program
  .command('tui')
  .description('Interactive TUI — slash commands, AI chat, exposure triage')
  .argument('[dir]', 'project directory', '.')
  .option('--provider <provider>', 'LLM provider for this session (anthropic, openai, google, openrouter, deepseek)')
  .option('--api-key <key>', 'LLM API key for this session (not persisted)')
  .option('--model <model>', 'LLM model override')
  .action(async (dir: string, opts: { provider?: string; apiKey?: string; model?: string }) => {
    // Pass session-level LLM config to TUI via environment
    if (opts.apiKey) process.env.GUARDLINK_LLM_KEY = opts.apiKey;
    if (opts.provider) process.env.GUARDLINK_LLM_PROVIDER = opts.provider;
    if (opts.model) process.env.GUARDLINK_LLM_MODEL = opts.model;
    const { startTui } = await import('../tui/index.js');
    await startTui(dir);
  });

program
  .command('gal')
  .description('Display GuardLink Annotation Language (GAL) quick reference')
  .action(() => {
    import('chalk').then(({ default: c }) => {
      const H = (s: string) => c.bold.cyan(s);
      const V = (s: string) => c.bold.cyanBright(s);
      const K = (s: string) => c.yellow(s);
      const D = (s: string) => c.dim(s);
      const EX = (s: string) => c.green(s);

      console.log(gradient(['#00ff41', '#00d4ff'])(ASCII_LOGO));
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

      // ── DEFINITIONS ──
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

      console.log(`  ${V('@artifact')}  ${K('<name> (#id) sha256:<hex> file:<path>')}  ${D('[format:<format>] [from:#parent] [-- "description"]')}`);
      console.log(D('    Pin one local file next to the code that uses it. Check the declared digest with verify-artifacts.'));
      console.log(D('    Quote paths containing spaces. Formats: gguf, safetensors, openvino.'));
      console.log('');

      // ── RELATIONSHIPS ──
      console.log(H('  ── Relationships ───────────────────────────────────────────'));
      console.log('');

      console.log(`  ${V('@exposes')}  ${K('<asset>')}  ${D('to')}  ${K('<threat>')}  ${D('[severity]')}  ${D('[ext-refs]')}  ${D('[-- "description"]')}`);
      console.log(D('    Mark an asset as exposed to a threat at this code location.'));
      console.log(D('    This is the primary annotation — every exposure creates a finding.'));
      console.log(EX('    // @exposes  api.auth  to  SQL Injection  [high]  cwe:CWE-89'));
      console.log(D('    Open the description with a title for this one place, then " Technical: " and the code detail.'));
      console.log(EX('    // @exposes  db.users  to  Token Theft  [critical]  -- "A stolen sign-in could keep working for months. Technical: refresh() never rotates the token"'));
      console.log('');

      console.log(`  ${V('@mitigates')}  ${K('<asset>')}  ${D('against')}  ${K('<threat>')}  ${D('[using')}  ${K('<control>')}${D(']')}  ${D('[-- "description"]')}`);
      console.log(D('    Mark that a control mitigates a threat on an asset.'));
      console.log(D('    Closes the exposure — removes it from open findings.'));
      console.log(D('    "using" is the primary keyword; "with" also accepted.'));
      console.log(EX('    // @mitigates  api.auth  against  SQL Injection  using  Input Validation'));
      console.log(EX('    // @mitigates  db.users  against  Token Theft  -- "Rotation implemented in v2"'));
      console.log('');

      console.log(`  ${V('@confirmed')}  ${K('<threat>')}  ${D('on')}  ${K('<asset>')}  ${D('[severity]')}  ${D('[ext-refs]')}  ${D('[-- "evidence"]')}`);
      console.log(D('    Mark a threat as verified exploitable (pentest, scan, or manual repro).'));
      console.log(D('    Not a false positive — use observed severity. Distinct from @exposes (hypothesis).'));
      console.log(EX('    // @confirmed  SQL Injection  on  api.auth  [critical]  cwe:CWE-89  -- "Pen test: blind SQLi on /login"'));
      console.log(EX('    // @confirmed  #secret-exposure  on  App.Config  [critical]  -- "Live key in repo; verified with provider"'));
      console.log('');

      console.log(`  ${V('@verified')}  ${K('<threat>')}  ${D('on')}  ${K('<asset>')}  ${D('[ext-refs]')}  ${D('[-- "evidence"]')}`);
      console.log(D('    The threat was attacked here and the guard held (a refuted test). Written only by'));
      console.log(D('    hypothesis refute --write, from the ledger; validate warns once no current refutation backs it.'));
      console.log(EX('    // @verified  #path-traversal  on  #artifacts  -- "clean name 200, ../ name 400, same user; engine-observed"'));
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
      console.log(D('    Not written by hand and never by an agent: an over-grant closes a real'));
      console.log(D('    escalation as by-design, so entitlements are proposed and then accepted.'));
      console.log(D('    An @entitles with no accepted proposal behind it is a validation error.'));
      console.log(EX('    guardlink entitle --propose --actor "#ns-admin" --capability configure-archival-destination \\'));
      console.log(EX('        --asset "#archival-fs" --threat "#path-traversal" --file common/api/metadata.go --line 189 \\'));
      console.log(EX('        --rationale "By design: namespace config. Authz: common/api/metadata.go:189"'));
      console.log(EX('    guardlink entitle                 # review proposals: accept / reject / defer'));
      console.log(EX('    guardlink entitle --list          # see the ledger, .guardlink/entitlement-proposals.json'));
      console.log('');

      console.log(`  ${V('@transfers')}  ${K('<threat>')}  ${D('from')}  ${K('<source>')}  ${D('to')}  ${K('<target>')}  ${D('[-- "description"]')}`);
      console.log(D('    Transfer responsibility for a threat to another asset/team.'));
      console.log(EX('    // @transfers  DDoS  from  api.gateway  to  cdn.cloudflare  -- "Handled by CDN layer"'));
      console.log('');

      // ── DATA FLOWS ──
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

      // ── LIFECYCLE ──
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

      // ── FEATURE TAGGING ──
      console.log(H('  ── Feature Tagging ─────────────────────────────────────────'));
      console.log('');

      console.log(`  ${V('@feature')}  ${K('"Feature Name"')}  ${D('[-- "description"]')}`);
      console.log(D('    Tag code with a feature name for filtering reports and dashboards.'));
      console.log(D('    A file can have multiple @feature tags. All annotations in that file'));
      console.log(D('    are associated with the tagged features.'));
      console.log(EX('    // @feature "SSO Login" -- "Single sign-on authentication flow"'));
      console.log(EX('    // @feature "Payment Processing"'));
      console.log(D(''));
      console.log(D('    Filter commands by feature:'));
      console.log(EX('    guardlink feature list'));
      console.log(EX('    guardlink report . --feature "SSO Login"'));
      console.log(EX('    guardlink dashboard . --feature "SSO Login,Payment Processing"'));
      console.log('');

      console.log(`  ${V('@comment')}  ${D('[-- "description"]')}`);
      console.log(D('    Free-form developer security note (no structural effect).'));
      console.log(EX('    // @comment  -- "TODO — add rate limiting before v2 launch"'));
      console.log('');

      // ── SHIELD BLOCKS ──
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

      // ── EXTERNAL REFERENCES ──
      console.log(H('  ── External References ─────────────────────────────────────'));
      console.log('');
      console.log(D('  Append space-separated refs after severity on @threat, @exposes, and @confirmed:'));
      console.log(EX('    cwe:CWE-89  owasp:A03:2021  capec:CAPEC-66  attack:T1190'));
      console.log('');
      console.log(D('  Example:'));
      console.log(EX('    // @exposes  api.auth  to  SQL Injection  [high]  cwe:CWE-89  owasp:A03:2021'));
      console.log('');

      // ── TIPS ──
      console.log(H('  ── Tips ────────────────────────────────────────────────────'));
      console.log('');
      console.log(D('  • Descriptions use -- "quoted text" format (not : colon)'));
      console.log(D('  • Severity uses brackets: [critical] [high] [medium] [low] or [P0]-[P3]'));
      console.log(D('  • Annotations work in any comment style: // /* # -- <!-- -->'));
      console.log(D('  • Place annotations on the line ABOVE the code they describe'));
      console.log(D('  • Asset names are case-insensitive and normalized (spaces→underscores)'));
      console.log(D('  • Threat/control names can reference IDs with #id syntax'));
      console.log(D('  • @flows uses -> arrow syntax (not "to")'));
      console.log(D('  • Run guardlink parse after adding annotations to update the threat model'));
      console.log(D('  • Run guardlink validate to check for syntax errors and dangling references'));
      console.log(D('  • Run guardlink annotate to have an AI agent add annotations automatically'));
      console.log(D('  • Run guardlink entitle to decide proposed @entitles claims — an agent drafts, a human accepts'));
      console.log('');
      console.log(H('  ══════════════════════════════════════════════════════════'));
      console.log('');
    });
  });

// If no subcommand given, launch TUI
if (process.argv.length <= 2) {
  import('../tui/index.js').then(({ startTui }) => startTui('.')).catch(handleCliError);
} else {
  program.parseAsync().catch(handleCliError);
}

/** Keep expected configuration refusals concise while surfacing unexpected bugs. */
function handleCliError(error: unknown): void {
  if (!(error instanceof SecurityTestsConfigError)) throw error;
  console.error(`error: ${error.message}`);
  process.exitCode = 1;
}

// ─── Helpers ─────────────────────────────────────────────────────────

function printDiagnostics(diagnostics: ParseDiagnostic[]) {
  // D29: prose-like lines get their own heading. Mixed into the error list they
  // read as failures, which is what made writing documentation about GuardLink
  // inside a GuardLink repo feel like breaking it.
  const prose = diagnostics.filter(d => d.code === 'prose-like');
  const rest = diagnostics.filter(d => d.code !== 'prose-like');

  for (const d of rest) {
    console.error(`${diagnosticIcon(d.level)} ${d.file}:${d.line}: ${d.message}`);
    if (d.raw) console.error(`  → ${d.raw}`);
  }

  if (prose.length > 0) {
    console.error(`\nLines that look like prose, not annotations (${prose.length}) — these do not fail validation:`);
    for (const d of prose) {
      console.error(`  ${d.file}:${d.line}: ${d.raw ?? ''}`);
    }
    console.error(`  Each begins with a GuardLink verb but carries no #reference, no \`--\` delimiter,`);
    console.error(`  and none of that verb's grammar keywords, so it was read as prose and not parsed.`);
    console.error(`  If one IS an annotation, it is missing its arguments. If it is documentation,`);
    console.error(`  wrap it in @shield:begin / @shield:end.`);
  }

  if (diagnostics.length > 0) {
    const fatals = diagnostics.filter(d => d.level === 'fatal').length;
    const errors = diagnostics.filter(d => d.level === 'error').length;
    const warnings = diagnostics.filter(d => d.level === 'warning').length;
    const parts: string[] = [];
    if (fatals > 0) parts.push(`${fatals} fatal(s)`);
    parts.push(`${errors} error(s)`, `${warnings} warning(s)`);
    // A diagnostic can stand for many lines: the parser collapses repeats of the
    // same problem in the same file so one house convention is one warning rather
    // than a flood. Said out loud only when the two numbers differ, because
    // otherwise it is the same number twice.
    const lines = diagnostics.reduce((n, d) => n + (d.occurrences && d.occurrences > 1 ? d.occurrences : 1), 0);
    console.error(`\n${parts.join(', ')}`
      + (lines === diagnostics.length ? '' : ` — ${lines} annotation line(s) affected`) + '\n');
  }
}

function printStatus(model: ThreatModel, verification?: VerificationReport, hypotheses?: HypothesisClassification, handoff?: HandoffReport) {
  console.log(`GuardLink Status: ${model.project}`);
  console.log(`${'─'.repeat(40)}`);
  if (model.application) {
    console.log(`Application inputs: ${model.application.receipt.completeness} (${model.application.receipt.inputDigest})`);
    for (const member of model.application.receipt.members) console.log(`  ${member.id}: ${member.state}${member.reason ? ' — ' + member.reason : ''}`);
    if (model.application.coverage.overallPercent === null) console.log('Overall annotation coverage: unknown. File counts below are the known subtotal.');
  }
  console.log(`Files in scope:   ${model.source_files}`);
  console.log(`  Files annotated:    ${model.annotated_files.length}`);
  console.log(`  Files unannotated:  ${model.unannotated_files.length}`);
  console.log(`Annotations:      ${model.annotations_parsed}`);
  // Whether any of that leaves the repository. Silent in a purely inline
  // project, where there is nothing an export would rescue; loud in an external
  // one, where this line is the difference between a model and a model nothing
  // can read. Computed by the caller — see the no-I/O note below.
  if (handoff && handoff.verdict !== 'not-needed') {
    console.log(`Consumers read:   ${describeHandoff(handoff)}`);
  }
  // @comment -- "Displays ledger state (absent, corrupt, or counts) computed by the caller; this function performs no I/O of its own"
  if (verification) {
    const s = verification.summary;
    if (verification.ledger === 'absent') {
      console.log(model.application ? 'Verified claims:  none recorded in selected member ledgers (verify in the affected member checkout)' : 'Verified claims:  none recorded (run guardlink verify --all)');
    } else if (verification.ledger === 'corrupt') {
      console.log('Verified claims:  ledger unreadable (run guardlink validate)');
    } else {
      console.log(`Verified claims:  ${s.verified} / ${s.verified + s.stale + s.unverified} (stale ${s.stale}, unverified ${s.unverified})`);
    }
  }
  console.log(`${'─'.repeat(40)}`);
  console.log(`Assets:           ${model.assets.length}`);
  console.log(`Threats:          ${model.threats.length}`);
  console.log(`Controls:         ${model.controls.length}`);
  if ((model.actors || []).length > 0) console.log(`Actors:           ${model.actors!.length}`);
  console.log(`Mitigations:      ${model.mitigations.length}`);
  const refuted = hypotheses ? hypotheses.summary.refuted : 0;
  console.log(`Exposures:        ${model.exposures.length}${refuted > 0 ? ` (${refuted} refuted with evidence)` : ''}`);
  if ((model.confirmed || []).length > 0) console.log(`Confirmed:        ${model.confirmed.length} 🔴`);
  // @verified lines, not the verification ledger above: a refuted test written back beside its claim.
  if ((model.verified || []).length > 0) console.log(`Held (@verified): ${model.verified!.length} 🟢`);
  // Tickets on a pair that is now mitigated or accepted are the ones to ask about closing.
  if ((model.tickets || []).length > 0) {
    const status = ticketStatusResolver(model);
    const covered = model.tickets!.filter(t => { const st = status(t).state; return st === 'mitigated' || st === 'accepted'; }).length;
    console.log(`Tickets:          ${model.tickets!.length}${covered > 0 ? ` (${covered} on mitigated or accepted pairs)` : ''}`);
  }
  // Two neighbouring lines, two different registers. Each says which one it is:
  // the tested outcomes come from the hypothesis ledger, the acceptances from
  // @accepts comments in this repository, and neither is the server decision log.
  if (hypotheses && hypotheses.ledger !== 'absent') {
    const h = hypotheses.summary;
    console.log(hypotheses.ledger === 'corrupt'
      ? `Hypotheses:       ledger unreadable (${HYPOTHESES_FILE})`
      : `Hypotheses:       ${h.untested} untested, ${h.confirmed} confirmed, ${h.refuted} refuted, ${h.retest} retest  (source: ${HYPOTHESES_FILE})`);
  }
  console.log(`Acceptances:      ${model.acceptances.length}  (${ACCEPTANCE_REGISTER_SHORT})`);
  if ((model.entitlements || []).length > 0) {
    const inert = model.entitlements!.filter(e => e.inert).length;
    console.log(`Entitlements:     ${model.entitlements!.length}${inert > 0 ? ` (${inert} inert — no citation)` : ''}`);
  }
  // @agents and @reaches both land in reaches; each row below is one counted
  // collection, so the rows add up to the Annotations headline.
  if ((model.reaches || []).length > 0) console.log(`Reaches:          ${model.reaches!.length}`);
  if ((model.effects || []).length > 0) console.log(`Effects:          ${model.effects!.length}`);
  if ((model.gates || []).length > 0) console.log(`Gates:            ${model.gates!.length}`);
  console.log(`Transfers:        ${model.transfers.length}`);
  console.log(`Flows:            ${model.flows.length}`);
  console.log(`Boundaries:       ${model.boundaries.length}`);
  console.log(`Validations:      ${model.validations.length}`);
  console.log(`Audits:           ${model.audits.length}`);
  console.log(`Ownership:        ${model.ownership.length}`);
  console.log(`Data handling:    ${model.data_handling.length}`);
  console.log(`Assumptions:      ${model.assumptions.length}`);
  if (model.features.length > 0) {
    const uniqueFeatures = new Set(model.features.map(f => f.feature));
    // Lead with the tag count: that is what the headline counts.
    console.log(`Features:         ${model.features.length} tag${model.features.length > 1 ? 's' : ''} (${uniqueFeatures.size} feature${uniqueFeatures.size > 1 ? 's' : ''})`);
  }
  const artifactCount = model.artifacts?.length ?? 0;
  if (artifactCount > 0) console.log(`Artifacts:        ${artifactCount}`);
  console.log(`Comments:         ${model.comments.length}`);
  console.log(`Shields:          ${model.shields.length}`);
  // Anything the headline counted that no row above names, so the rows always
  // reconcile with it instead of silently falling short.
  const listed = model.assets.length + model.threats.length + model.controls.length
    + (model.actors || []).length + model.mitigations.length + model.exposures.length
    + (model.confirmed || []).length + (model.verified || []).length + (model.tickets || []).length + model.acceptances.length + (model.entitlements || []).length
    + (model.reaches || []).length + (model.effects || []).length + (model.gates || []).length
    + model.transfers.length + model.flows.length + model.boundaries.length + model.validations.length
    + model.audits.length + model.ownership.length + model.data_handling.length + model.assumptions.length
    + model.features.length + artifactCount + model.comments.length + model.shields.length;
  const other = model.annotations_parsed - listed;
  if (other !== 0) console.log(`Other:            ${other}`);
}

/**
 * The one-line form of the handoff check for `guardlink status`.
 *
 * Each verdict gets its own wording because each has a different next action,
 * and `unverifiable` in particular must not be flattened into either neighbour:
 * an export with no provenance stamp is not known to be stale and is not known
 * to be current, and saying either would be a guess printed as a fact.
 */
function describeHandoff(h: HandoffReport): string {
  switch (h.verdict) {
    case 'current':
      return `${h.path} (current)`;
    case 'missing':
      return `nothing — ${h.external} sidecar annotation(s), and ${h.path} does not exist. Run: ${h.command}`;
    case 'stale':
      return `${h.path}, which is behind these annotations. Run: ${h.command}`;
    case 'unverifiable':
      return `${h.path}, with no provenance stamp — current or stale is unknown. Run: ${h.command}`;
    default:
      return h.path;
  }
}

/**
 * The short form of `guardlink blame` for `status --blame`: the top five
 * people and AI tools by exposures introduced.
 *
 * @handles pii on #cli -- "Identity strings printed to the terminal"
 * @comment -- "Prints only what the payload already holds; no I/O here"
 */
function printBlameSummary(payload: BlamePayload): void {
  console.log(`${'─'.repeat(40)}`);
  if (payload.status === 'no-git') {
    console.log('Attribution:      not a git checkout — nothing to attribute');
    return;
  }
  const note = payload.status === 'shallow' ? ' (shallow clone: introductions are lower bounds)' : '';
  console.log(`Attribution:      ${payload.entries.length} claim(s) read from git${note}`);
  console.log('By person:');
  if (payload.summary.by_human.length === 0) console.log('  (no one attributed)');
  for (const r of payload.summary.by_human.slice(0, 5)) {
    console.log(`  ${r.identity.padEnd(34)} introduced ${r.introduced}, fixed ${r.fixed}, open ${r.open}`);
  }
  console.log('By AI tool:');
  if (payload.summary.by_agent.length === 0) console.log('  (no AI tool credited on any attributed commit)');
  for (const r of payload.summary.by_agent.slice(0, 5)) {
    console.log(`  ${`${r.tool}${r.model ? ` (${r.model})` : ''}`.padEnd(34)} introduced ${r.introduced}, fixed ${r.fixed}, open ${r.open}`);
  }
  console.log('Run `guardlink blame .` for the full picture.');
}

function printWorklistExclusions(worklist: AnnotationWorklist, listEach: boolean) {
  const reasons = Object.entries(worklist.summary.excluded_by_reason).sort((a, b) => b[1]! - a[1]!);
  if (reasons.length === 0) return;
  console.log(`\n${worklist.summary.excluded} file(s) left out of annotation work (${worklist.view === 'git' ? '.gitignore and .gitattributes read' : 'not a git work tree: .gitignore and .gitattributes not read'}):`);
  for (const [reason, n] of reasons) console.log(`   ${String(n).padStart(6)}  ${reason}`);
  const declared = worklist.excluded.filter(x => x.annotated).length;
  if (declared > 0) console.log(`   ${declared} of them declare annotations, which stay in the model.`);
  if (listEach) {
    for (const x of worklist.excluded) console.log(`   ${x.path}  [${x.reason}] ${x.detail}${x.annotated ? ' (annotated)' : ''}`);
  } else {
    console.log('   --excluded lists each file and why; --json prints the whole worklist.');
  }
}

function printUnannotatedFiles(model: ThreatModel) {
  if (model.unannotated_files.length === 0) {
    console.log(`\n✓ All source files have GuardLink annotations.`);
    return;
  }
  console.log(`\n⚠  ${model.unannotated_files.length} source file(s) with no annotations:`);
  for (const f of model.unannotated_files) {
    console.log(`   ${f}`);
  }
}
