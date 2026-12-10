/**
 * GuardLink init — Project initialization.
 *
 * Detects project language and existing agent files, creates .guardlink/
 * directory with shared definitions, and injects GuardLink instructions
 * into agent instruction files (CLAUDE.md, .cursorrules, etc.).
 *
 * @exposes #init to #arbitrary-write [high] cwe:CWE-73 -- "Creates/modifies files: .guardlink/, CLAUDE.md, .cursorrules, etc."
 * @mitigates #init against #arbitrary-write using #path-validation -- "All paths are relative to root; join() constrains"
 * @exposes #init to #path-traversal [medium] cwe:CWE-22 -- "Reads/writes files based on root argument"
 * @mitigates #init against #path-traversal using #path-validation -- "join() with explicit root constrains file access"
 * @exposes #init to #data-exposure [low] cwe:CWE-200 -- "Writes API key config to .guardlink/config.json"
 * @audit #init -- "Config file may contain API keys; .gitignore entry added automatically"
 * @flows ProjectRoot -> #init via options.root -- "Project root input"
 * @flows #init -> AgentFiles via writeFileSync -- "Agent instruction file and managed skill writes"
 * @flows #init -> ConfigFile via writeFileSync -- "Config file write"
 * @handles internal on #init -- "Generates definitions and agent instruction content"
 */

import { existsSync, readFileSync, mkdirSync, writeFileSync, appendFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { detectProject, type ProjectInfo } from './detect.js';
import { readConfiguredDefinitions } from './definitions-path.js';
import { detectIncludeScope, type IncludeScope } from './scope.js';
import {
  agentInstructions,
  agentInstructionsWithModel,
  cursorRulesContent,
  cursorRulesContentWithModel,
  CURSOR_MDC_FRONTMATTER,
  definitionsContent,
  configContent,
  mcpConfig,
  referenceDocContent,
  promptMdContent,
  guardlinkReadmeContent,
  GITIGNORE_ENTRY,
  referenceDocPath,
  REFERENCE_DOC_IN_GUARDLINK,
  REFERENCE_DOC_IN_DOCS,
  GITATTRIBUTES_ENTRY,
  type ModelContextFreshness,
} from './templates.js';
import { computeAnnotationHash } from '../parser/annotation-hash.js';
import { readAgentConfig } from '../agentconfig/index.js';
import { readAgentConfigEnabled } from '../parser/annotation-mode.js';
import { classifyScope } from '../agentconfig/discover.js';
import { detectAnnotationMode, readConfiguredMode } from '../parser/annotation-mode.js';
// The mode a repo can be OBSERVED in, which includes 'mixed'. `InitOptions.mode`
// stays the narrower 'inline' | 'external' — init chooses one, sync reports what
// is actually there, and the templates have to render both.
import type { AnnotationMode as ObservedAnnotationMode } from '../parser/annotation-mode.js';
import type { ThreatModel } from '../types/index.js';
import type { AnnotationMode } from '../agents/index.js';
import { AGENT_CHOICES } from './picker.js';
import { managedSkillFiles, SKILL_GENERATED_MARKER } from '../playbooks/index.js';
import { definitionsArePopulated, configIsCustomised } from './preserve.js';
import { readPrePrSteps, type PrePrStep } from './pre-pr.js';

/**
 * Read a file we are about to consider overwriting.
 *
 * Returns `null` when the read fails, and both D24 guards treat `null` as
 * authored content. A file we cannot read is the last one to destroy on the
 * assumption that it was empty.
 */
function readForGuard(path: string): string | null {
  try {
    return readFileSync(path, 'utf-8');
  } catch {
    return null;
  }
}

/**
 * Whether `existing` would match the template if the template carried its own
 * include — i.e. the scope is the only thing setting it apart. That case has a
 * narrower remedy than `--reset`, so the preserved line names it.
 */
function onlyIncludeDiffers(existing: string | null, project: ProjectInfo, mode: AnnotationMode): boolean {
  if (existing === null) return false;
  try {
    const include = (JSON.parse(existing) as { include?: unknown }).include;
    if (!Array.isArray(include) || !include.every(g => typeof g === 'string')) return false;
    return !configIsCustomised(existing, configContent(project, mode, include));
  } catch {
    return false;
  }
}

export { detectProject, type ProjectInfo, type AgentFile } from './detect.js';
export { detectIncludeScope, describeScope, type IncludeScope } from './scope.js';
export { promptAgentSelection, resolveAgentFiles, AGENT_CHOICES } from './picker.js';

// ─── Types ───────────────────────────────────────────────────────────

export interface InitOptions {
  /** Project root directory */
  root: string;
  /** Override project name */
  project?: string;
  /** Skip agent file updates (only create .guardlink/) */
  skipAgentFiles?: boolean;
  /**
   * Re-scaffold an already-initialized project: rewrite config, README, prompt,
   * reference doc, `.mcp.json` and the agent instruction blocks.
   *
   * It does NOT overwrite authored content. A definitions file holding
   * declarations the template does not, and a `config.json` carrying settings
   * the template does not, are preserved and reported (D24). Use `reset` for
   * those.
   */
  force?: boolean;
  /**
   * Overwrite authored content too — the definitions file and a customised
   * `config.json`.
   *
   * This DESTROYS the threat model's declarations. Typing the flag is the
   * confirmation; there is no prompt, because the flag exists so the
   * destructive intent has to be stated separately from "re-scaffold".
   * Implies `force`.
   */
  reset?: boolean;
  /** Dry run — show what would be created without writing */
  dryRun?: boolean;
  /**
   * Agents whose instruction files this run may CREATE when they do not exist.
   * Without it, init writes its block only into instruction files that already
   * exist: GuardLink does not add files to a repository it was not asked to.
   */
  agentIds?: string[];
  /**
   * The model as parsed before init ran, when the caller has one. Decides the
   * block's opening (a repository being re-initialised may already have
   * annotations) and its provenance stamp. Without it the stamp is computed
   * for an empty annotation set, which is what a first `init` describes.
   */
  model?: ThreatModel | null;
  /**
   * Where annotations LIVE. Nothing else.
   *
   *   external (default) — `.gal` sidecars under `.guardlink/annotations/`
   *   inline             — comments in the source files themselves
   *
   * This used to also decide whether init wrote anything outside `.guardlink/`,
   * which conflated two unrelated questions and made "keep annotations out of my
   * source" cost you MCP auto-discovery and every agent instruction file — the
   * two things that make an agent aware GuardLink exists at all. That footprint
   * question is now `rootFiles` (GL-506).
   */
  mode?: AnnotationMode;
  /**
   * Whether init may write outside `.guardlink/`.
   *
   * Default true: root `.mcp.json`, agent instruction files, `docs/`,
   * `.gitignore` and `.gitattributes`. Set false for a zero-footprint install
   * where `.guardlink/` is the entire diff — what `--mode external` used to
   * imply, now asked for on its own.
   */
  rootFiles?: boolean;
  /**
   * Rewrite `include` in an existing `config.json` from the languages present
   * now, leaving every other key as it is. Without it an existing config is
   * never touched for scope: its include may be one a person chose.
   */
  refreshScope?: boolean;
}

export interface InitResult {
  project: ProjectInfo;
  /** The include scope detected for this repository, and why. */
  scope: IncludeScope;
  /**
   * Whether `scope.include` is what `config.json` now holds — it was created,
   * re-scaffolded or refreshed by this run. False when an existing include was
   * left alone.
   */
  scopeWritten: boolean;
  /**
   * Globs the detected scope has that an existing, untouched `config.json`
   * include lacks — languages present that the config does not parse. Empty
   * when the scope was written or nothing is missing.
   */
  scopeMissing: string[];
  /** True when the only write to `config.json` was `refreshScope`'s. */
  scopeRefreshOnly: boolean;
  created: string[];
  updated: string[];
  skipped: string[];
  /**
   * Files `--force` declined to overwrite because they hold authored content
   * (D24). Distinct from `skipped`, which is the ordinary "exists, not forcing"
   * case: an entry here means the user asked for an overwrite and did not get
   * one, so callers are expected to say so loudly.
   */
  preserved: string[];
}

// ─── Marker for detecting our content ────────────────────────────────

const GUARDLINK_MARKER = '<!-- guardlink:begin -->';
const GUARDLINK_MARKER_END = '<!-- guardlink:end -->';

// ─── Main init function ──────────────────────────────────────────────

export function initProject(options: InitOptions): InitResult {
  const { root, dryRun = false, skipAgentFiles = false, rootFiles = true, reset = false } = options;
  // --reset implies --force: it is --force plus permission to destroy authored
  // content, not a separate mode.
  const force = options.force === true || reset;
  // Annotation storage. Defaults to external: source files stay clean and the
  // model is reviewable as one directory.
  const mode: 'inline' | 'external' = options.mode === 'inline' ? 'inline' : 'external';

  const project = detectProject(root, { resetConfig: reset });
  if (options.project) project.name = options.project;

  const created: string[] = [];
  const updated: string[] = [];
  const skipped: string[] = [];
  const preserved: string[] = [];

  // ── 1. Create .guardlink/ directory ──

  const tsDir = join(root, '.guardlink');
  if (!existsSync(tsDir)) {
    if (!dryRun) mkdirSync(tsDir, { recursive: true });
    created.push('.guardlink/');
  }

  // ── 2. Create config.json ──

  const configPath = join(tsDir, 'config.json');
  const scope = detectIncludeScope(root, project.language);
  const configTemplate = configContent(project, mode, scope.include);
  let scopeWritten = false;
  if (!existsSync(configPath)) {
    if (!dryRun) writeFileSync(configPath, configTemplate);
    created.push('.guardlink/config.json');
    scopeWritten = true;
  } else if (options.refreshScope && !reset) {
    // Read-modify-write of `include` alone. Every other key — exclude, mode,
    // anything a person added — is theirs, and this flag is not a re-scaffold.
    const existing = readForGuard(configPath);
    let parsed: unknown;
    try { parsed = existing === null ? null : JSON.parse(existing); } catch { parsed = null; }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      preserved.push('.guardlink/config.json (unreadable — include not refreshed)');
    } else {
      const cfg = parsed as Record<string, unknown>;
      if (JSON.stringify(cfg.include) === JSON.stringify(scope.include)) {
        skipped.push('.guardlink/config.json (include already up to date)');
      } else {
        cfg.include = scope.include;
        if (!dryRun) writeFileSync(configPath, JSON.stringify(cfg, null, 2) + '\n');
        updated.push('.guardlink/config.json (include refreshed)');
      }
      scopeWritten = true;
    }
  } else if (force) {
    // D24: --force must not discard settings a human put here.
    const existing = readForGuard(configPath);
    if (!reset && (existing === null || configIsCustomised(existing, configTemplate))) {
      preserved.push(onlyIncludeDiffers(existing, project, mode)
        ? '.guardlink/config.json (include differs from the languages detected — --refresh-scope to update it)'
        : '.guardlink/config.json (customised — --reset to overwrite)');
    } else {
      if (!dryRun) writeFileSync(configPath, configTemplate);
      updated.push('.guardlink/config.json');
      scopeWritten = true;
    }
  } else {
    skipped.push('.guardlink/config.json (exists)');
  }

  let scopeMissing: string[] = [];
  if (!scopeWritten) {
    try {
      const include = (JSON.parse(readFileSync(configPath, 'utf-8')) as { include?: unknown }).include;
      if (Array.isArray(include)) scopeMissing = scope.include.filter(g => !include.includes(g));
    } catch { /* unreadable config: nothing to compare against */ }
  }

  // ── 3. Create definitions file ──
  // The one file in a GuardLink repo that is entirely hand-written. D24: --force
  // overwriting it destroyed 38 declarations once already, so it is now guarded
  // by content, not by the flag.

  const defsFile = `definitions${project.definitionsExt}`;
  const defsPath = join(tsDir, defsFile);
  const defsTemplate = definitionsContent(project);
  if (!existsSync(defsPath)) {
    if (!dryRun) writeFileSync(defsPath, defsTemplate);
    created.push(`.guardlink/${defsFile}`);
  } else if (force) {
    const existing = readForGuard(defsPath);
    if (!reset && (existing === null || definitionsArePopulated(existing, defsTemplate, defsFile))) {
      preserved.push(`.guardlink/${defsFile} (has declarations — --reset to overwrite)`);
    } else {
      if (!dryRun) writeFileSync(defsPath, defsTemplate);
      updated.push(`.guardlink/${defsFile}`);
    }
  } else {
    skipped.push(`.guardlink/${defsFile} (exists)`);
  }

  // ── 3b. Create .guardlink/README.md (agent cold-start, GL-402) ──
  // Written unconditionally. With --no-root-files this is the only discovery
  // path an agent has left, so it is never the thing that gets skipped.

  const readmePath = join(tsDir, 'README.md');
  if (!existsSync(readmePath) || force) {
    if (!dryRun) {
      writeFileSync(readmePath, guardlinkReadmeContent(project, {
        mode,
        modeSource: 'config',
        model: null,
        annotationHash: null,
        mcpAtRoot: rootFiles,
        // D45: the same rule init writes by, not a guess from annotation mode.
        referencePath: referenceDocPath(rootFiles),
      }));
    }
    created.push('.guardlink/README.md');
  } else {
    skipped.push('.guardlink/README.md (exists)');
  }

  // ── 4. Create .guardlink/prompt.md (skeleton for report) ──

  const promptPath = join(tsDir, 'prompt.md');
  if (!existsSync(promptPath) || force) {
    if (!dryRun) writeFileSync(promptPath, promptMdContent(project));
    created.push('.guardlink/prompt.md');
  } else {
    skipped.push('.guardlink/prompt.md (exists)');
  }

  // ── 5. Create reference doc ──
  // --no-root-files: inside .guardlink/ (zero footprint outside it)
  // default:         docs/GUARDLINK_REFERENCE.md (visible to humans browsing the project)

  // D45: one rule for where this goes, shared with the README writer that
  // points at it. They used to decide independently, off different inputs.
  const refRelative = referenceDocPath(rootFiles);
  const refDocPath = join(root, refRelative);
  if (!existsSync(refDocPath) || force) {
    if (!dryRun) {
      ensureDir(dirname(refDocPath));
      writeFileSync(refDocPath, referenceDocContent(project));
    }
    created.push(refRelative);
  } else {
    skipped.push(`${refRelative} (exists)`);
  }

  // ── 6. Update .gitignore ──
  // A root file, so gated on rootFiles — and it only ever ignores root-level
  // exports; .guardlink/ is committed as a whole either way.

  // D44: this only ever appended, so a project with no `.gitignore` — every
  // fresh one — got no entry at all. init has already decided which four
  // generated names it expects ignored; it then left `guardlink dashboard`
  // output both untracked and unignored. Create the file when it is absent,
  // exactly as the `.gitattributes` block below already does.
  if (rootFiles) {
    const gitignorePath = join(root, '.gitignore');
    const existing = existsSync(gitignorePath) ? readFileSync(gitignorePath, 'utf-8') : null;
    const alreadyOurs = existing !== null
      && (existing.includes('GuardLink') || existing.includes('.guardlink'));
    if (!alreadyOurs) {
      if (!dryRun) {
        if (existing === null) writeFileSync(gitignorePath, GITIGNORE_ENTRY.trimStart());
        else appendFileSync(gitignorePath, GITIGNORE_ENTRY);
      }
      (existing === null ? created : updated).push('.gitignore');
    }
  }

  // ── 6b. Mark derived artifacts as generated (GL-302/GL-304) ──

  const gitattributesPath = join(root, '.gitattributes');
  const existingAttrs = rootFiles && existsSync(gitattributesPath) ? readFileSync(gitattributesPath, 'utf-8') : '';
  if (rootFiles && !existingAttrs.includes('.guardlink/graph')) {
    if (!dryRun) {
      if (existingAttrs) appendFileSync(gitattributesPath, GITATTRIBUTES_ENTRY);
      else writeFileSync(gitattributesPath, GITATTRIBUTES_ENTRY.trimStart());
    }
    (existingAttrs ? updated : created).push('.gitattributes');
  }

  // ── 7. Create .mcp.json for Claude Code MCP integration ──
  // Before the agent files: the block each one carries is stamped with the
  // agent-config hash, and this file is part of what that hash covers.
  // --no-root-files: inside .guardlink/ as a reference template — not auto-discovered
  //   by MCP clients, but it documents the config for devs who want it locally.
  // default: at the project root, where Claude Code and other MCP clients find it.

  if (!rootFiles) {
    const mcpPath = join(tsDir, '.mcp.json');
    if (!existsSync(mcpPath) || force) {
      if (!dryRun) writeFileSync(mcpPath, mcpConfig());
      created.push('.guardlink/.mcp.json');
    } else {
      skipped.push('.guardlink/.mcp.json (exists)');
    }
  } else {
    const mcpPath = join(root, '.mcp.json');
    if (!existsSync(mcpPath) || force) {
      if (!dryRun) writeFileSync(mcpPath, mcpConfig());
      created.push('.mcp.json');
    } else {
      skipped.push('.mcp.json (exists)');
    }
  }

  // ── 8. Update/create agent instruction files ──
  // Written under external mode too, since GL-506: an agent that never learns
  // GuardLink exists cannot annotate in either mode.

  if (!skipAgentFiles && rootFiles) {
    // D45's rule, not a guess: `init` knows where it just put the reference,
    // so the block it writes points at the file that is actually there.
    const agentResults = updateAgentFiles(root, project, force, dryRun, mode, refRelative, options.agentIds,
      options.model ?? null, () => blockStamp(root, options.model ?? null));
    created.push(...agentResults.created);
    updated.push(...agentResults.updated);
    skipped.push(...agentResults.skipped);
  }

  const scopeRefreshOnly = created.length === 0
    && updated.length === 1 && updated[0] === '.guardlink/config.json (include refreshed)';
  return { project, scope, scopeWritten, scopeMissing, scopeRefreshOnly, created, updated, skipped, preserved };
}

// ─── Agent file update logic ─────────────────────────────────────────

/**
 * Install or refresh GuardLink-managed skills; authored files keep ownership.
 *
 * @effects write on #init -- "Writes fixed skill paths under root; unreadable files and files without the generated marker are kept"
 */
function refreshSkills(root: string, dryRun: boolean, securityTestsDir?: string): { created: string[]; updated: string[]; skipped: string[] } {
  const created: string[] = [];
  const updated: string[] = [];
  const skipped: string[] = [];
  for (const skill of managedSkillFiles(securityTestsDir)) {
    const abs = join(root, skill.path);
    if (existsSync(abs)) {
      const existing = readForGuard(abs);
      if (existing === null || !existing.includes(SKILL_GENERATED_MARKER)) { skipped.push(`${skill.path} (authored — kept)`); continue; }
      if (existing === skill.content) { skipped.push(`${skill.path} (up to date)`); continue; }
      if (!dryRun) writeFileSync(abs, skill.content);
      updated.push(skill.path);
      continue;
    }
    if (!dryRun) { mkdirSync(dirname(abs), { recursive: true }); writeFileSync(abs, skill.content); }
    created.push(skill.path);
  }
  return { created, updated, skipped };
}

function updateAgentFiles(
  root: string,
  project: ProjectInfo,
  force: boolean,
  dryRun: boolean,
  // D27: the mode init just recorded in config.json. Without it the agent files
  // it writes cannot say where annotations go, which is the whole defect.
  mode: AnnotationMode,
  // Where `init` wrote the annotation reference in this repository. Threaded
  // rather than assumed: `--no-root-files` puts it inside `.guardlink/`.
  referencePath: string,
  agentIds: string[] | undefined,
  model: ThreatModel | null,
  // Taken after the skill files below are written, since they are agent configuration the stamp covers.
  stampNow: () => ModelContextFreshness,
): { created: string[]; updated: string[]; skipped: string[] } {
  const created: string[] = [];
  const updated: string[] = [];
  const skipped: string[] = [];

  // Every agent's file is updated where it exists; only an agent named in
  // `agentIds` gets its file created.
  const ids = AGENT_CHOICES.map(c => c.id).filter(id => agentIds?.includes(id) || agentFileExists(root, AGENT_CHOICES.find(c => c.id === id)!.file));

  if (ids.includes('claude')) {
    const skills = refreshSkills(root, dryRun, project.securityTestsDir);
    created.push(...skills.created);
    updated.push(...skills.updated);
    skipped.push(...skills.skipped);
  }

  const stamp = stampNow();
  // Steps other tools contribute to the block's pre-PR step. A refused entry
  // is reported, not dropped silently: someone wrote it expecting it to render.
  const prePr = readPrePrSteps(root);
  for (const p of prePr.problems) skipped.push(`.guardlink/config.json ${p}`);
  for (const id of ids) {
    const choice = AGENT_CHOICES.find(c => c.id === id);
    if (!choice) continue;

    const filePath = join(root, choice.file);
    const exists = existsSync(filePath);

    if (exists) {
      // File exists — inject/update GuardLink block
      const af = project.agentFiles.find(f => f.path === choice.file);
      if (af?.hasGuardLink && !force) {
        skipped.push(`${choice.file} (already has GuardLink)`);
        continue;
      }
      const result = injectIntoAgentFile(root, choice.file, project, force, dryRun, mode, referencePath, model, stamp, prePr.steps);
      if (result === 'updated') updated.push(choice.file);
      else if (result === 'skipped') skipped.push(choice.file);
      else skipped.push(result.skippedReason);
    } else {
      // File doesn't exist — create fresh. Route through safeWriteAgentFile so a
      // pre-existing path-type conflict (e.g. a `.cursor/rules` FILE where we need a
      // directory) skips just this agent file with a warning instead of crashing init.
      let content: string;
      if (choice.file.endsWith('.mdc')) {
        content = `${CURSOR_MDC_FRONTMATTER}\n${wrapMarkers(cursorRulesContentWithModel(project, model, stamp, mode, { prePr: prePr.steps }), stamp)}`;
      } else if (choice.file === '.cursorrules' || choice.file === '.windsurfrules' || choice.file === '.clinerules') {
        content = wrapMarkers(cursorRulesContentWithModel(project, model, stamp, mode, { prePr: prePr.steps }), stamp);
      } else {
        // Markdown-based (CLAUDE.md, AGENTS.md, copilot-instructions.md, .gemini/GEMINI.md)
        content = buildMdFromScratch(project, model, stamp, mode, referencePath, prePr.steps);
      }
      const res = safeWriteAgentFile(filePath, content, dryRun, project, mode, stamp, prePr.steps);
      if (!res.ok) skipped.push(res.skipReason);
      else if (res.action === 'merged') updated.push(`${choice.file} → merged into existing .cursor/rules`);
      else created.push(choice.file);
    }
  }

  return { created, updated, skipped };
}

function injectIntoAgentFile(
  root: string,
  relPath: string,
  project: ProjectInfo,
  force: boolean,
  dryRun: boolean,
  mode: AnnotationMode,
  referencePath: string,
  model: ThreatModel | null,
  stamp: ModelContextFreshness,
  prePr: PrePrStep[],
): 'updated' | 'skipped' | { skippedReason: string } {
  const fullPath = join(root, relPath);

  // Guard: if the target path exists as a DIRECTORY, every branch below that does
  // readFileSync/writeFileSync would throw EISDIR. Skip this agent file with a reason.
  if (existsSync(fullPath) && statSync(fullPath).isDirectory()) {
    return { skippedReason: `${relPath} (exists as a directory; expected a file — skipped)` };
  }

  // Cursor .mdc: the block is replaced between its markers like every other
  // file's, so frontmatter and rules another tool or a person added stay.
  if (relPath.endsWith('.mdc')) {
    if (!dryRun) writeFileSync(fullPath, mdcWithBlock(readFileSync(fullPath, 'utf-8'), wrapMarkers(cursorRulesContentWithModel(project, model, stamp, mode, { prePr }), stamp)));
    return 'updated';
  }

  // Special handling for .cursorrules / .windsurfrules / .clinerules (no markdown headers)
  if (relPath === '.cursorrules' || relPath === '.windsurfrules' || relPath === '.clinerules') {
    const existing = readFileSync(fullPath, 'utf-8');
    if (existing.includes('GuardLink') && !force) return 'skipped';

    if (!dryRun) {
      const block = wrapMarkers(cursorRulesContentWithModel(project, model, stamp, mode, { prePr }), stamp);
      const newContent = replaceOrAppend(existing, block);
      writeFileSync(fullPath, newContent);
    }
    return 'updated';
  }

  // Special handling for Gemini settings.json
  if (relPath.endsWith('settings.json')) {
    return 'skipped';
  }

  // All other markdown-based files
  const existing = readFileSync(fullPath, 'utf-8');
  if (existing.includes('GuardLink') && !force) return 'skipped';

  if (!dryRun) {
    const block = wrapMarkers(agentInstructions(project, mode, { referencePath, model, prePr }), stamp);
    const newContent = replaceOrAppend(existing, block);
    writeFileSync(fullPath, newContent);
  }
  return 'updated';
}

/**
 * Whether an agent's instruction file exists. Cursor's counts when the legacy
 * single-file `.cursor/rules` exists in place of the `.cursor/rules/` directory:
 * that file is where the block is merged (see safeWriteAgentFile).
 */
function agentFileExists(root: string, file: string): boolean {
  if (existsSync(join(root, file))) return true;
  const legacy = join(root, '.cursor', 'rules');
  return file.endsWith('.mdc') && existsSync(legacy) && statSync(legacy).isFile();
}

/**
 * The provenance stamp for a block written now: the annotation hash of
 * `model` (of an empty annotation set when there is none yet, which is what a
 * first `init` describes) and the hash of what the repository's agent
 * configuration grants, unless reading it is switched off.
 */
export function blockStamp(root: string, model: ThreatModel | null): ModelContextFreshness {
  const annotation_hash = computeAnnotationHash(model ?? ({} as ThreatModel));
  if (model) return { annotation_hash, agent_config_hash: model.agent_config?.agent_config_hash ?? null };
  return { annotation_hash, agent_config_hash: readAgentConfigEnabled(root) ? readAgentConfig(root).block.agent_config_hash : null };
}

// ─── Helpers ─────────────────────────────────────────────────────────

/**
 * A Cursor rule file with the block in it.
 *
 * `.cursor/rules/guardlink.mdc` used to be rewritten whole on every write, on
 * the reasoning that the file is GuardLink's. Rules another tool or a person
 * added to it were deleted with no trace. It now follows the same rule as
 * every other instruction file (see `replaceOrAppend`). A file that is empty
 * gets the frontmatter Cursor needs to load it; one with content keeps the
 * frontmatter it has, which is not GuardLink's to rewrite.
 *
 * One exception, taken once: GuardLink 2.3.0 and earlier wrote this file with
 * no markers, so a file carrying GuardLink's own frontmatter and no begin
 * marker has no boundary to preserve around. Appending would leave the old
 * unmarked copy above the new block, so that file is replaced whole, as it
 * always was; from then on it has markers and the rule holds.
 */
function mdcWithBlock(existing: string, block: string): string {
  const fresh = `${CURSOR_MDC_FRONTMATTER}\n${block}`;
  if (existing.trim() === '') return fresh;
  if (!existing.includes(GUARDLINK_MARKER) && existing.startsWith(CURSOR_MDC_FRONTMATTER)) return fresh;
  return replaceOrAppend(existing, block);
}

/**
 * The block between its markers, with its provenance stamp on the line after
 * the begin marker. `guardlink validate` reads the stamp back and warns when
 * either hash no longer matches the model (SPEC §5.6).
 */
function wrapMarkers(content: string, stamp: ModelContextFreshness): string {
  const fields = [`annotation_hash=${stamp.annotation_hash}`, ...(stamp.agent_config_hash ? [`agent_config_hash=${stamp.agent_config_hash}`] : [])];
  return `${GUARDLINK_MARKER}\n<!-- guardlink:stamp ${fields.join(' ')} -->\n${content}\n${GUARDLINK_MARKER_END}\n`;
}

/** The start of the last line GuardLink renders in a markdown block (templates.ts). */
const GUARDLINK_FOOTER = '_Generated by `guardlink sync`';

/**
 * The block to write, carrying forward what another tool appended to the old
 * block after GuardLink's footer line.
 *
 * Workspace tooling appends a one-line member note there. GuardLink has never
 * rendered anything after that footer, so the text can only be another
 * writer's; rewriting the block used to delete it on every sync. It is kept
 * verbatim, in the layout that writer uses (blank line, note, blank line), so
 * neither writer's next run produces a diff. Everything before the footer is
 * still GuardLink's and is rewritten. A block without the footer on either
 * side (an older GuardLink, the Cursor rule form) carries nothing.
 *
 * @comment -- "Copies only text already inside this file's own GuardLink block, after the footer, back into the same file; it reads no other file and adds no text of its own"
 */
function carryFooterTail(oldBlock: string, block: string): string {
  const oldFooter = oldBlock.indexOf(GUARDLINK_FOOTER);
  if (oldFooter === -1) return block;
  const oldLineEnd = oldBlock.indexOf('\n', oldFooter);
  const note = oldLineEnd === -1 ? '' : oldBlock.slice(oldLineEnd + 1).trim();
  if (!note) return block;
  const footer = block.indexOf(GUARDLINK_FOOTER);
  const lineEnd = footer === -1 ? -1 : block.indexOf('\n', footer);
  const end = block.indexOf(GUARDLINK_MARKER_END, lineEnd);
  if (lineEnd === -1 || end === -1) return block;
  return `${block.slice(0, lineEnd + 1)}\n${note}\n\n${block.slice(end)}`;
}

/**
 * If markers exist, replace the content between them.
 * Otherwise append to end of file.
 *
 * The rule, in every file `init` and `sync` write into: **text outside the
 * markers is preserved byte for byte.** Only the block between
 * `<!-- guardlink:begin -->` and `<!-- guardlink:end -->`, and the one line
 * break that ends it, are GuardLink's — except a note another tool appended
 * after GuardLink's footer line inside the block, which is carried forward
 * (see `carryFooterTail`).
 */
export function replaceOrAppend(existing: string, block: string): string {
  const beginIdx = existing.indexOf(GUARDLINK_MARKER);
  const endIdx = beginIdx === -1 ? -1 : existing.indexOf(GUARDLINK_MARKER_END, beginIdx);

  if (beginIdx !== -1 && endIdx !== -1) {
    // Replace existing block.
    //
    // `wrapMarkers` ends the block with exactly one line break, and the tail
    // begins with the one the previous write put there, so exactly that one is
    // dropped. Keeping it added a blank line on every run — this repo's own
    // CLAUDE.md once accumulated 55 of them. Dropping every leading line break
    // instead, as this used to, deleted the blank lines a person or another
    // tool had put after the block. One is the replacement that is idempotent
    // and touches nothing it did not write.
    const tail = existing.slice(endIdx + GUARDLINK_MARKER_END.length).replace(/^\r?\n/, '');
    return existing.slice(0, beginIdx) + carryFooterTail(existing.slice(beginIdx, endIdx), block) + tail;
  }

  // Append with separator
  const separator = existing.endsWith('\n') ? '\n' : '\n\n';
  return existing + separator + block;
}

/**
 * Ensure a directory exists, creating it if needed.
 *
 * @exposes #init to #arbitrary-write [high] cwe:CWE-73 -- "Creates directories for agent-file writes"
 * @mitigates #init against #arbitrary-write using #path-validation -- "callers pass join(root, ...) constrained paths"
 *
 * Throws GuardLinkPathConflictError if the path already exists but is a FILE, not a
 * directory. This happens when a project ships an older single-file agent config (e.g.
 * a `.cursor/rules` file) where GuardLink expects the newer directory layout
 * (`.cursor/rules/`). Without this guard, mkdirSync no-ops on the existing file and the
 * subsequent writeFileSync throws a raw ENOTDIR with no actionable message.
 */
function ensureDir(dir: string): void {
  if (existsSync(dir)) {
    if (!statSync(dir).isDirectory()) {
      throw new GuardLinkPathConflictError(dir, 'directory');
    }
    return; // exists and is a directory — good
  }
  mkdirSync(dir, { recursive: true });
}

/**
 * Error raised when a path GuardLink needs to write already exists as the WRONG type
 * (a file where a directory is required, or vice versa). Carries the path and expected
 * type so callers can present a clear, actionable message and skip that one file.
 */
class GuardLinkPathConflictError extends Error {
  constructor(
    public readonly conflictPath: string,
    public readonly expected: 'directory' | 'file',
  ) {
    const other = expected === 'directory' ? 'file' : 'directory';
    super(
      `Path conflict: expected '${conflictPath}' to be a ${expected}, but it already exists as a ${other}. ` +
      `This usually means an existing agent-tool config uses a different layout than GuardLink expects ` +
      `(e.g. an older single-file '.cursor/rules' vs the newer '.cursor/rules/' directory). ` +
      `Rename or remove '${conflictPath}' and re-run, or use 'guardlink init --mode external' to keep all writes inside .guardlink/.`,
    );
    this.name = 'GuardLinkPathConflictError';
  }
}

/**
 * Write an agent file, resolving path-type conflicts intelligently.
 *
 * Returns one of:
 *   { ok: true, action: 'created' | 'merged' }  — write (or legacy-merge) succeeded
 *   { ok: false, skipReason: string }            — unmergeable conflict; skip with reason
 *
 * Two conflict cases are handled:
 *
 *  CASE A (mergeable) — the target is a Cursor `.mdc` whose parent (`.cursor/rules`) already
 *  exists as a FILE. This is a legacy single-file Cursor rules layout. Rather than failing,
 *  we merge GuardLink's block INTO that existing rules file using the same marker-based
 *  inject used for `.cursorrules`/`.clinerules` — preserving the user's content and staying
 *  idempotent. The user keeps a working Cursor setup that now includes GuardLink.
 *
 *  CASE B (unmergeable) — the target path itself already exists as a DIRECTORY (e.g. someone
 *  has a directory named `CLAUDE.md`). There is no safe way to write file content "into" a
 *  directory without destroying it, so we skip with a clear reason.
 */
function safeWriteAgentFile(
  filePath: string,
  content: string,
  dryRun: boolean,
  project: ProjectInfo,
  // Only used by the legacy `.cursor/rules`-is-a-file merge path below, which
  // regenerates the block itself instead of writing `content`.
  mode: ObservedAnnotationMode | null = null,
  stamp: ModelContextFreshness = { annotation_hash: computeAnnotationHash({} as ThreatModel) },
  prePr: PrePrStep[] = [],
): { ok: true; action: 'created' | 'merged' } | { ok: false; skipReason: string } {
  // CASE B: target path is itself a directory — cannot write a file there.
  if (existsSync(filePath) && statSync(filePath).isDirectory()) {
    return { ok: false, skipReason: `${filePath} (exists as a directory; expected a file — skipped)` };
  }

  const parent = dirname(filePath);

  // CASE A: parent is an existing FILE (legacy single-file `.cursor/rules`). Merge into it.
  if (existsSync(parent) && !statSync(parent).isDirectory()) {
    // Normalize separators so this works cross-platform.
    const normParent = parent.split('\\').join('/');
    const isCursorLegacy = normParent.endsWith('.cursor/rules');
    if (isCursorLegacy) {
      if (!dryRun) {
        const existing = readFileSync(parent, 'utf-8');
        const block = wrapMarkers(cursorRulesContent(project, mode, { prePr }), stamp);
        writeFileSync(parent, replaceOrAppend(existing, block));
      }
      return { ok: true, action: 'merged' };
    }
    // Some other parent-is-a-file collision we don't know how to merge — skip.
    return { ok: false, skipReason: `${parent} (exists as a file; expected a directory — skipped)` };
  }

  // Normal path: parent is a dir (or absent). Ensure it, then write.
  try {
    if (!dryRun) {
      ensureDir(parent);
      writeFileSync(filePath, content);
    }
    return { ok: true, action: 'created' };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (err instanceof GuardLinkPathConflictError || code === 'ENOTDIR' || code === 'EISDIR') {
      return { ok: false, skipReason: `${filePath} (path-type conflict; skipped)` };
    }
    throw err;
  }
}

function toPascalCase(s: string): string {
  return s
    .replace(/[-_./]/g, ' ')
    .split(/\s+/)
    .map(w => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    .join('');
}

function buildMdFromScratch(
  project: ProjectInfo,
  model: ThreatModel | null,
  freshness: ModelContextFreshness,
  mode: ObservedAnnotationMode | null = null,
  referencePath?: string,
  prePr: PrePrStep[] = [],
): string {
  return `# ${toPascalCase(project.name)} — Project Instructions

${wrapMarkers(agentInstructionsWithModel(project, model, freshness, mode, { referencePath, prePr }), freshness)}`;
}

/**
 * Where this repository's annotation reference actually is.
 *
 * D45: `sync` does not write the reference doc, so it observes where it is
 * rather than assuming — the same shape as `mcpAtRoot`. Shared by the README
 * and by the agent block, which used to hardcode the `docs/` path and was
 * therefore wrong in every `--no-root-files` repository.
 */
function observedReferencePath(root: string): string {
  return existsSync(join(root, REFERENCE_DOC_IN_GUARDLINK))
    ? REFERENCE_DOC_IN_GUARDLINK
    : REFERENCE_DOC_IN_DOCS;
}

// ─── Sync: regenerate agent files with live threat model ─────────────

export interface SyncOptions {
  root: string;
  model: ThreatModel | null;
  dryRun?: boolean;
}

export interface SyncResult {
  updated: string[];
  skipped: string[];
}

/**
 * Rewrite the stamped GuardLink block in every agent instruction file that exists.
 * Called after parse/validate/annotate to keep instructions up to date.
 * Uses marker-based replacement so text outside the markers is preserved byte
 * for byte, in every file — `.cursor/rules/guardlink.mdc` included.
 */
export function syncAgentFiles(options: SyncOptions): SyncResult {
  const { root, model, dryRun = false } = options;
  const definitions = readConfiguredDefinitions(root);
  if (definitions && 'problem' in definitions) {
    return { updated: [], skipped: [`.guardlink/config.json (${definitions.problem})`] };
  }
  const project = detectProject(root);
  project.definitionsFile = definitions?.file;
  const updated: string[] = [];
  const skipped: string[] = [];

  // Skills contribute to agent configuration; refresh before taking its stamp.
  if (agentFileExists(root, 'CLAUDE.md')) {
    const skills = refreshSkills(root, dryRun, project.securityTestsDir);
    updated.push(...skills.created, ...skills.updated);
    skipped.push(...skills.skipped);
  }

  // The provenance stamp every block carries: the content hashes, nothing
  // volatile. synced_at and git_sha used to be in the block and are gone —
  // these are TRACKED files regenerated on every sync, and a field that moves
  // for reasons unrelated to the content turns every regeneration into a diff.
  // Both still ship in the MCP envelope, computed per call and written nowhere.
  // The empty-model block is stamped too: "nothing recorded yet" is a claim
  // about a particular model, and validate can only check a claim it can read.
  const freshness: ModelContextFreshness = blockStamp(root, model);

  // Regenerate .guardlink/README.md so it cannot drift from what the tooling
  // actually does. Mode comes from config where recorded, and is otherwise
  // observed from the annotations rather than assumed.
  const configuredMode = readConfiguredMode(root);
  const observed = model ? detectAnnotationMode(model) : null;
  const readmeMode = configuredMode
    ?? (observed && observed.inline + observed.external > 0 ? observed.mode : null);
  const readmeModeSource = configuredMode ? 'config' as const
    : readmeMode ? 'observed' as const : 'default' as const;

  // D27: the same resolved mode the README states now also reaches every agent
  // instruction file. They were allowed to disagree, and did — config.json said
  // external while CLAUDE.md said nothing at all.
  const mode = readmeMode;

  const readmePath = join(root, '.guardlink', 'README.md');
  const readme = guardlinkReadmeContent(project, {
    mode: readmeMode,
    modeSource: readmeModeSource,
    model,
    annotationHash: model && model.annotations_parsed > 0 ? freshness.annotation_hash : null,
    mcpAtRoot: existsSync(join(root, '.mcp.json')),
    referencePath: observedReferencePath(root),
  });
  if (!dryRun) {
    ensureDir(join(root, '.guardlink'));
    writeFileSync(readmePath, readme);
  }
  updated.push('.guardlink/README.md');

  // Ensure .guardlink/prompt.md exists (fallback if init wasn't run)
  const promptPath = join(root, '.guardlink', 'prompt.md');
  if (!existsSync(promptPath)) {
    if (!dryRun) {
      ensureDir(join(root, '.guardlink'));
      writeFileSync(promptPath, promptMdContent(project));
    }
    updated.push('.guardlink/prompt.md');
  }

  const prePr = readPrePrSteps(root);
  for (const p of prePr.problems) skipped.push(`.guardlink/config.json ${p}`);

  // GuardLink writes its block only into instruction files that already
  // exist, and never into one that ships to others (a packaged or fixture
  // path): adding an agent's file is the repository owner's call, made with
  // `guardlink init --agent <id>`.
  for (const choice of AGENT_CHOICES) {
    const filePath = join(root, choice.file);
    if (!agentFileExists(root, choice.file)) {
      skipped.push(`${choice.file} (absent — sync writes only into instruction files that exist)`);
      continue;
    }
    if (!existsSync(filePath)) {
      // The legacy single-file .cursor/rules: merge into it.
      const res = safeWriteAgentFile(filePath, '', dryRun, project, mode, freshness, prePr.steps);
      if (!res.ok) skipped.push(res.skipReason);
      else updated.push(`${choice.file} → merged into existing .cursor/rules`);
      continue;
    }
    const scope = classifyScope(choice.file, () => false);
    if (scope === 'packaged' || scope === 'fixture') {
      skipped.push(`${choice.file} (${scope} — not this repository's own instructions)`);
      continue;
    }
    // Guard: an existing path that is a DIRECTORY would make readFileSync/writeFileSync
    // below throw EISDIR. Skip it with a reason instead of crashing sync.
    if (statSync(filePath).isDirectory()) {
      skipped.push(`${choice.file} (exists as a directory; expected a file — skipped)`);
      continue;
    }
    if (choice.file.endsWith('settings.json')) {
      skipped.push(`${choice.file} (json format — not supported)`);
      continue;
    }
    // File exists — update the GuardLink block (marker-based replacement)
    if (choice.file.endsWith('.mdc')) {
      const existing = readFileSync(filePath, 'utf-8');
      if (!dryRun) {
        writeFileSync(filePath, mdcWithBlock(existing, wrapMarkers(cursorRulesContentWithModel(project, model, freshness, mode, { prePr: prePr.steps }), freshness)));
      }
      updated.push(choice.file);
    } else if (choice.file === '.cursorrules' || choice.file === '.windsurfrules' || choice.file === '.clinerules') {
      const existing = readFileSync(filePath, 'utf-8');
      if (!dryRun) {
        const block = wrapMarkers(cursorRulesContentWithModel(project, model, freshness, mode, { prePr: prePr.steps }), freshness);
        writeFileSync(filePath, replaceOrAppend(existing, block));
      }
      updated.push(choice.file);
    } else {
      const existing = readFileSync(filePath, 'utf-8');
      if (!dryRun) {
        const block = wrapMarkers(agentInstructionsWithModel(project, model, freshness, mode,
          { referencePath: observedReferencePath(root), prePr: prePr.steps }), freshness);
        writeFileSync(filePath, replaceOrAppend(existing, block));
      }
      updated.push(choice.file);
    }
  }

  return { updated, skipped };
}
