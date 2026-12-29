/**
 * GuardLink — Core type definitions
 * Mirrors the canonical schema from §5 of the specification.
 */

// ─── Enums ───────────────────────────────────────────────────────────

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type SeverityAlias = 'P0' | 'P1' | 'P2' | 'P3';

export type DataClassification = 'pii' | 'phi' | 'financial' | 'secrets' | 'internal' | 'public';

export type AnnotationVerb =
  // Definition
  | 'asset' | 'threat' | 'control' | 'actor'
  // Relationship
  | 'mitigates' | 'exposes' | 'accepts' | 'transfers' | 'flows' | 'boundary' | 'entitles'
  // Reach — what a principal can invoke, what code does, and who approves it
  | 'agents' | 'reaches' | 'effects' | 'gates'
  // Evidence
  | 'confirmed' | 'verified'
  // Tracking — an open ticket in an external tracker
  | 'ticket'
  // Lifecycle
  | 'validates' | 'audit' | 'owns' | 'handles' | 'assumes'
  // Metadata
  | 'feature' | 'artifact'
  // Special
  | 'comment' | 'shield' | 'shield:begin' | 'shield:end';

// ─── Location ────────────────────────────────────────────────────────

/** How much code an anchor covers. */
export type AnchorScope = 'symbol' | 'block' | 'file';

/**
 * Why an anchor resolved to a wider scope than the comment's position implied.
 * Absent on a clean symbol- or block-scope resolution.
 */
export type AnchorReason = 'no-grammar' | 'grammar-failed' | 'no-sibling' | 'import-sibling' | 'first-node';

/**
 * The code beneath an annotation, as the structure layer resolved it.
 * Attached to every annotation location by `parseProject` (src/structure/attach.ts).
 * Excluded from the annotation hash: it describes the code, not the claim.
 */
export interface Anchor {
  scope: AnchorScope;
  /** `name` field of the anchor node, else the nearest enclosing named node, else null. */
  symbol: string | null;
  /** 1-based, inclusive. For scope 'file' this is the whole file. */
  start_line: number;
  end_line: number;
  /** `sha256-v1:<hex>` over the anchor's non-comment leaf tokens, in order. */
  hash: string;
  reason?: AnchorReason;
}

export interface SourceLocation {
  /** Application occurrence owner and native member-relative claim identity. */
  memberId?: string;
  memberFile?: string;
  claimKey?: string;
  file: string;
  line: number;
  end_line?: number | null;
  parent_symbol?: string | null;
  origin_file?: string | null;
  origin_line?: number | null;
  /** Populated by parseProject unless `anchors: false`. Null when the logical file could not be read. */
  anchor?: Anchor | null;
  /**
   * Sidecar claims only (SPEC §3.6.1): the statement a `@source … line:N
   * symbol:S` block points at when line N lies inside S's body rather than on
   * its first line — the place inside the handler the author put the claim.
   * Also set when S is not one declaration (`router.get`, or a method name two
   * classes share): the statement or declaration line N is in.
   * Absent otherwise. Coverage sites the claim here; the anchor, its hash and
   * route attribution stay on the symbol. Not part of any hash.
   */
  statement?: { start_line: number; end_line: number } | null;
  /**
   * Generated rows only (SPEC §5.6): rows that share a binding were read off
   * the same configuration entry, and are bound together the way claims in
   * one doc-block are bound to one declaration. The JSON pointer of the entry.
   */
  binding?: string;
}

// ─── Parsed Annotations ──────────────────────────────────────────────

export interface BaseAnnotation {
  verb: AnnotationVerb;
  location: SourceLocation;
  description?: string;
  raw: string;  // Original comment text
}

export interface AssetAnnotation extends BaseAnnotation {
  verb: 'asset';
  path: string;
  id?: string;
}

export interface ThreatAnnotation extends BaseAnnotation {
  verb: 'threat';
  name: string;
  canonical_name: string;
  id?: string;
  severity?: Severity;
  external_refs: string[];
}

export interface ControlAnnotation extends BaseAnnotation {
  verb: 'control';
  name: string;
  canonical_name: string;
  id?: string;
}

/**
 * A principal in the system's authorization model — a role, not a person.
 * Declared once per project alongside @asset/@threat/@control.
 */
export interface ActorAnnotation extends BaseAnnotation {
  verb: 'actor';
  name: string;
  canonical_name: string;
  id?: string;
}

export interface MitigatesAnnotation extends BaseAnnotation {
  verb: 'mitigates';
  asset: string;
  threat: string;
  control?: string;
}

export interface ExposesAnnotation extends BaseAnnotation {
  verb: 'exposes';
  asset: string;
  threat: string;
  severity?: Severity;
  external_refs: string[];
}

export interface ConfirmedAnnotation extends BaseAnnotation {
  verb: 'confirmed';
  threat: string;
  asset: string;
  severity?: Severity;
  external_refs: string[];
}

/**
 * "This threat on this asset was attacked and the guard held."
 *
 * The counterpart of `@confirmed` for a refuted test. Only `guardlink
 * hypothesis refute --write` writes one, from a ledger outcome, so the line
 * mirrors the ledger and never stands on its own: `validate` warns when the
 * ledger no longer holds a current refutation behind it.
 */
export interface VerifiedAnnotation extends BaseAnnotation {
  verb: 'verified';
  threat: string;
  asset: string;
  external_refs: string[];
}

/**
 * "This threat on this asset has an open ticket in our tracker."
 *
 * GuardLink never talks to the tracker: the line is the whole record. Presence
 * means open; closing the ticket is removing the line. `sla` is the company's
 * own priority label, kept verbatim — it is not mapped onto GuardLink severity,
 * which stays on the threat and the exposure.
 */
export interface TicketAnnotation extends BaseAnnotation {
  verb: 'ticket';
  threat: string;
  asset: string;
  /** The ticket id or URL, as written: `SEC-42`, `jira:SEC-42`, `https://…`. */
  ref: string;
  /** `sla "<label>"` — the tracker's own priority wording. */
  sla?: string;
  /** `by <assignee>` — who the ticket is assigned to. */
  assignee?: string;
  /** `until <YYYY-MM-DD>` — the SLA due date. */
  due?: string;
}

/**
 * A human signing for a risk no control answers.
 *
 * `accepted_by` and `expires` are what separate a decision from a deletion, and
 * both are optional in the grammar for one reason: an acceptance written before
 * they existed must still parse, so that the gate can NAME it rather than the
 * parser dropping it. See `src/parser/acceptance.ts` for what a missing one
 * costs.
 */
export interface AcceptsAnnotation extends BaseAnnotation {
  verb: 'accepts';
  threat: string;
  asset: string;
  /** `by <who>` — the human whose name is on this decision. */
  accepted_by?: string;
  /** `until <YYYY-MM-DD>` — the last day this acceptance covers anything. */
  expires?: string;
}

/**
 * States that an actor is legitimately entitled to a capability — i.e. the
 * privilege required to trigger an effect is a privilege that already grants
 * that effect by design.
 *
 * Carries NO export semantics: unlike @mitigates/@accepts it never removes an
 * exposure from SARIF and never gates testing. It only informs downstream
 * triage. See docs/prd/actor-entitlement-design.md §3.2.
 */
export interface EntitlesAnnotation extends BaseAnnotation {
  verb: 'entitles';
  /** Actor ref — `#id` or a declared actor name */
  actor: string;
  /** Capability as written (single normalised identifier, never prose) */
  capability: string;
  /**
   * §2.10-normalised capability. NOT a join key (§9.3): nothing on the finding
   * side carries a capability, so there is nothing for it to match against. It
   * is the justification — the operation a reviewer reads to judge whether the
   * claim is honest — plus a stable label to group claims by.
   */
  canonical_capability: string;
  /** `on <asset>` — half of the `(actor, asset, threat)` join (§9.3) */
  asset?: string;
  /** `against <threat>` — the other half. Absent means the claim joins nothing. */
  threat?: string;
}

/**
 * The closed set of things code can do to an asset, for `@effects`.
 *
 * Closed for the reason `DataClassification` is: an open string cannot be
 * compared across repositories or drive a mechanical query. `delete`, `spend`
 * (money or quota) and `notify` (an outbound message) are kept apart from
 * `write` because they are the irreversible actions a reviewer looks for first.
 * Egress is not here: `@flows X -> External.Y` already says it.
 */
export type EffectClass = 'read' | 'write' | 'delete' | 'execute' | 'spend' | 'notify';

/**
 * "This principal can invoke this capability." Written where the capability is
 * handed out — a tool registration, an MCP server mount, a job's credentials.
 *
 * Two verbs share this shape. `@agents` names an LLM agent, and writing it is
 * what marks the actor as one; `@reaches` names any other principal (a CI
 * runner, a service account). One actor under both is a validation error.
 *
 * The factual twin of `@entitles`: that says an actor *may* (a human's
 * decision), this says it *can* (an observation an agent may write). The
 * capability id is shared, so "can minus may" — a reach no entitlement covers —
 * is a join. Like `@entitles` it has no export semantics: it removes nothing
 * from SARIF and closes no finding.
 */
export interface ReachesAnnotation extends BaseAnnotation {
  verb: 'agents' | 'reaches';
  /** Actor ref — `#id` or a declared actor name. */
  actor: string;
  /** Capability as written: one identifier, the same token `@entitles` uses. */
  capability: string;
  /** §2.10-normalised capability: the label a reach and an entitlement join on. */
  canonical_capability: string;
  /** `on <asset>` — the surface the capability is exposed on. */
  asset?: string;
  /** `as <identity>` — the identity the caller presents. An asset ref. */
  identity?: string;
}

/**
 * "Running this code does <effect> to <asset>." Written on the code that acts.
 * `as <identity>` is whose credentials the effect runs under; when that differs
 * from the caller's `@agents … as <identity>` with no `@gates` between them, the
 * code is a confused deputy.
 */
export interface EffectsAnnotation extends BaseAnnotation {
  verb: 'effects';
  effect: EffectClass;
  asset: string;
  /** `as <identity>` — the execution identity. An asset ref. */
  identity?: string;
}

/**
 * "A named principal decides here before effects on <asset> land." Written on
 * the approval step. It suppresses nothing: a gate is a node on a path, not a
 * control keyed on (asset, threat), so it is not a `@mitigates`.
 */
export interface GatesAnnotation extends BaseAnnotation {
  verb: 'gates';
  /** The asset whose effects this gate stands in front of. */
  asset: string;
  /** `by <actor>` — whose decision is required. */
  approver: string;
  /** `for <capability>` — narrows the gate to one capability. Absent: every route to the asset. */
  capability?: string;
  /** §2.10-normalised capability, when present. */
  canonical_capability?: string;
}

export interface TransfersAnnotation extends BaseAnnotation {
  verb: 'transfers';
  threat: string;
  source: string;
  target: string;
}

export interface FlowsAnnotation extends BaseAnnotation {
  verb: 'flows';
  source: string;
  target: string;
  mechanism?: string;
}

export interface BoundaryAnnotation extends BaseAnnotation {
  verb: 'boundary';
  asset_a: string;
  asset_b: string;
  id?: string;
  /** Written `from <outer> to <inner>`: `asset_a` is the outer side, `asset_b` the inner. Absent for `between`. */
  directed?: true;
}

export interface ValidatesAnnotation extends BaseAnnotation {
  verb: 'validates';
  control: string;
  asset: string;
}

export interface AuditAnnotation extends BaseAnnotation {
  verb: 'audit';
  asset: string;
}

export interface OwnsAnnotation extends BaseAnnotation {
  verb: 'owns';
  owner: string;
  asset: string;
}

export interface HandlesAnnotation extends BaseAnnotation {
  verb: 'handles';
  classification: DataClassification;
  asset: string;
}

export interface AssumesAnnotation extends BaseAnnotation {
  verb: 'assumes';
  asset: string;
}

export interface ShieldAnnotation extends BaseAnnotation {
  verb: 'shield' | 'shield:begin' | 'shield:end';
}

export interface FeatureAnnotation extends BaseAnnotation {
  verb: 'feature';
  feature: string;
}

export type ArtifactFormat = 'gguf' | 'safetensors' | 'openvino';

export interface ArtifactAnnotation extends BaseAnnotation, ThreatModelArtifact {
  verb: 'artifact';
}

export interface CommentAnnotation extends BaseAnnotation {
  verb: 'comment';
}

export type Annotation =
  | AssetAnnotation
  | ThreatAnnotation
  | ControlAnnotation
  | ActorAnnotation
  | MitigatesAnnotation
  | ExposesAnnotation
  | ConfirmedAnnotation
  | VerifiedAnnotation
  | TicketAnnotation
  | AcceptsAnnotation
  | EntitlesAnnotation
  | ReachesAnnotation
  | EffectsAnnotation
  | GatesAnnotation
  | TransfersAnnotation
  | FlowsAnnotation
  | BoundaryAnnotation
  | ValidatesAnnotation
  | AuditAnnotation
  | OwnsAnnotation
  | HandlesAnnotation
  | AssumesAnnotation
  | FeatureAnnotation
  | ArtifactAnnotation
  | CommentAnnotation
  | ShieldAnnotation;

// ─── Report Metadata ─────────────────────────────────────────────────

/**
 * Provenance metadata embedded in every report JSON.
 * Enables merge to verify sources and diff to track history.
 */
export interface ReportMetadata {
  /** Schema version for the report JSON format (semver) */
  schema_version: string;
  /** GuardLink CLI version that generated this report */
  guardlink_version: string;
  /** Repository name (from workspace.yaml this_repo, or project name) */
  repo: string;
  /** Git commit SHA at generation time (null if not a git repo) */
  commit_sha: string | null;
  /** Git branch at generation time (null if not a git repo) */
  branch: string | null;
  /** ISO 8601 timestamp of report generation */
  generated_at: string;
  /** Workspace name if this repo is part of a workspace */
  workspace?: string;
  /**
   * Content hash of the annotation set (GL-101), as `sha256-v<n>:<hex>`.
   *
   * Stable across annotation modes, file order and cosmetic code edits — it moves
   * only when an annotation is added, edited or deleted. Use it to tell whether a
   * derived artifact still describes the current model.
   */
  annotation_hash?: string;
  /**
   * What the parse that produced this report could not read.
   *
   * Optional, and its ABSENCE is a third state rather than a zero. A report cut
   * by a GuardLink that predates this field says nothing about its own parse,
   * and a consumer that reads that silence as "clean" has invented the answer —
   * which is the whole failure this field exists to close one level up. `merge`
   * reports such a repository as "parse state unknown" and never folds it into
   * a clean estate.
   *
   * `ci` already reports the same three numbers for a single repository; this
   * is how they survive `report --format json` and reach an estate-wide merge,
   * where nothing else can see them.
   */
  parse?: ReportParseState;
}

/**
 * Diagnostics from the parse behind a report, carried into the report itself.
 *
 * ── What this counts, and what it has never counted ────────────────
 *
 * Every number here is about a file the parser OPENED and could not fully read.
 * A file in a language the parser did not scan produced no diagnostic at all —
 * it was never opened to be asked — so it contributed nothing here rather than
 * being counted as malformed. Measured across the scan-set widening (34 → 73
 * file types) on a probe carrying a well-formed annotation and a malformed one
 * in a newly-read language: before, both were invisible and the model was empty;
 * after, the well-formed one became an EXPOSURE and only the malformed one
 * became a diagnostic.
 *
 * So the count's scope widens with the scan set while its meaning does not: a
 * reader chasing `unparsed_annotations` after an upgrade is chasing annotations
 * that are genuinely unreadable in files that are genuinely read, never files
 * that were merely unsupported. The two were never conflated because
 * "unsupported" was never a diagnostic — it was silence, which is the defect
 * the widening closed.
 */
export interface ReportParseState {
  /** Diagnostics at level `error` or `fatal`. */
  errors: number;
  /** Diagnostics at level `warning`. */
  warnings: number;
  /**
   * Annotation lines those diagnostics stand for — `occurrences` where the
   * parser collapsed repeats, one otherwise. Not the same number as
   * `errors + warnings`, and the one that says how much of the model is missing.
   */
  unparsed_annotations: number;
}

// ─── External References ─────────────────────────────────────────────

/**
 * A tag reference that points to a definition in another repo.
 * Detected in linked members when a relationship references an id not defined locally.
 * Flat ids are canonical; dotted ids remain readable as legacy references.
 */
export interface ExternalRef {
  /** The referenced tag (e.g. "#auth-token-verify") */
  tag: string;
  /** The verb context where this ref appears (e.g. "mitigates", "flows") */
  context_verb: AnnotationVerb;
  /** Where the reference was found */
  location: SourceLocation;
  /** Inferred target repo from tag prefix (e.g. "auth-lib") */
  inferred_repo?: string;
  /** Legacy dotted syntax is readable but never required. */
  legacy?: boolean;
  /** Resolution against available linked checkouts; absence means an older report did not check. */
  resolution?: 'resolved' | 'unresolved' | 'not_checked';
  defined_in?: string[];
  definition_kinds?: string[];
  unchecked_members?: string[];
}

// ─── Agent configuration (SPEC §5.6) ────────────────────────────────

/** Where a model row came from. Absent means an annotation; the only other value is generated from agent configuration. */
export type RowOrigin = 'agent-config';

/**
 * `root` and `nested` configuration is what this repository's own agents load.
 * `packaged` ships to others (templates, plugins, product assets) and creates
 * no reach here. `fixture` is test data.
 */
export type AgentConfigScope = 'root' | 'nested' | 'packaged' | 'fixture';

/** When a harness honours a file or key: always, only after the folder is trusted, or in a headless run. */
export type AgentConfigLoadedWhen = 'always' | 'after-trust' | 'headless';

/** The harness semantics that interpreted one key (`harness/<harness>.json`). */
export interface AgentConfigSemantics {
  /** `<table>@<version>`, e.g. `claude-code@2026-10`. */
  table: string;
  /** The rule in that table, e.g. `bash-prefix`. */
  rule: string;
  /** What the key admits beyond its own name, e.g. `network-write`. */
  admits?: string[];
  /** The vendor documentation the rule was read from. */
  doc: string;
}

/** The provenance of a generated row: who granted it, and how GuardLink read it. */
export interface AgentConfigSource {
  harness: string;
  file_kind: string;
  /** RFC 6901 pointer to the granting value in the file (for markdown, the frontmatter key). */
  pointer: string;
  /** The value as written, e.g. `Bash(gh api:*)`. */
  raw: string;
  scope: AgentConfigScope;
  /** Whether the harness asks the developer before using it. */
  gated: boolean;
  loaded_when: AgentConfigLoadedWhen[];
  semantics: AgentConfigSemantics;
}

export interface AgentConfigFile {
  path: string;
  kind: string;
  harnesses: string[];
  scope: AgentConfigScope;
  /** Symlinked paths that reach the same file, as `link -> target`. */
  via?: string[];
}

export interface AgentConfigMcpServer {
  name: string;
  harness: string;
  file: string;
  line: number;
  scope: AgentConfigScope;
  transport: 'stdio' | 'http';
  /** stdio: what starts. Never env values. */
  launch?: { command: string; args: string[] };
  /** http: the host only. */
  host?: string;
  /** This repository's own code starts it: a bin of its own package, or a source file in it. */
  resolves_to?: { kind: 'own-bin' | 'repo-file'; file: string; package?: string; bin?: string };
  /** For a package runner (npx, uvx, …): the package and whether its version is pinned. */
  package?: { spec: string; pinned: boolean; auto_yes: boolean };
  /** Names of env vars and headers that look like credentials; never their values. */
  credential_env: string[];
  /** It reads content from a third-party service an attacker can write to. */
  returns_third_party_content: boolean;
  disabled: boolean;
}

export interface AgentConfigHook {
  harness: string;
  event: string;
  matcher?: string;
  file: string;
  line: number;
  scope: AgentConfigScope;
  command: string;
  /** Files in this repository the command runs. */
  runs: string[];
  /** What the command (and the scripts it runs) does: `package-install`, `net-fetch`, … */
  does: string[];
}

/** What a skill's own front matter says about how it is invoked (SPEC §5.6). Present on `kind: "skill"` instruction files only. */
export interface AgentConfigSkill {
  /** False only when the front matter sets `disable-model-invocation: true`; a skill the model may start on its own is the default. */
  model_invocable: boolean;
  /** Line of the `disable-model-invocation` key, when the front matter has one. */
  disable_model_invocation_line?: number;
  /** Line of the `allowed-tools` key, when the front matter has one. */
  allowed_tools_line?: number;
}

/** A file in a skill's own directory, beside `SKILL.md`: what the skill can run or hand to what it runs. */
export interface AgentConfigBundledFile {
  /** Repository-relative POSIX path, under the skill's directory as `path` names it. */
  path: string;
  /** `script` (shell), `code` (a language runtime runs it) or `asset` (anything else). By file name; the content is not read for it. */
  kind: 'script' | 'code' | 'asset';
  bytes: number;
  /**
   * `sha256-v1:<hex>` of the content, so an edit that keeps the length still moves the hash and shows in `diff`.
   * Absent for a file above the reader's size cap: it is listed, and its length alone is compared.
   */
  sha256?: string;
}

export interface AgentConfigInstructionFile {
  path: string;
  kind: string;
  harnesses: string[];
  scope: AgentConfigScope;
  bytes: number;
  /** Present when `kind` is `skill`. */
  skill?: AgentConfigSkill;
  /**
   * Present when `kind` is `skill` and the reader looked beside it (never for a fixture skill, or one whose
   * directory is the repository root): the files in the skill's own directory, sorted by path. Empty is a
   * skill with nothing beside `SKILL.md`; absent is a skill nobody looked beside.
   */
  bundled?: AgentConfigBundledFile[];
  /** The GuardLink block in it, when it has one. */
  guardlink_block?: {
    /** Line of the `<!-- guardlink:begin -->` marker. */
    line: number;
    /** The `annotation_hash` the block was written from; null when it carries no stamp. */
    stamp: string | null;
    /** The `agent_config_hash` the block was written from; null when it carries no stamp. */
    agent_config_stamp: string | null;
    /** Both stamps match the model this block sits beside. */
    current: boolean;
  };
  hidden_unicode: { line: number; column: number; kind: string; count: number; severity: 'error' | 'warning'; decoded?: string }[];
}

/** Static family inventory; a review item, never a proof that a payload runs. */
export interface AgentConfigSurface {
  family: 'ci-agent-workflow' | 'trust-spoofing' | 'pre-trust-toolchain' | 'deeplink';
  harness: string;
  file: string;
  line: number;
  pointer: string;
  scope: AgentConfigScope;
  names: string[];
  details: Record<string, string | boolean | string[]>;
  claim_keys?: string[];
}

export interface AgentConfigBlock {
  surfaces?: AgentConfigSurface[];
  version: 1;
  /** `sha256:<hex>` over the configuration's reach, servers, hooks and file list. Moves independently of `annotation_hash`. */
  agent_config_hash: string;
  /** Harness → semantics table version that read it. */
  semantics: Record<string, string>;
  files: AgentConfigFile[];
  mcp_servers: AgentConfigMcpServer[];
  hooks: AgentConfigHook[];
  instruction_files: AgentConfigInstructionFile[];
  /** Assets the generated rows name, with what each is. */
  assets: { id: string; description: string }[];
  /** Rules that narrow this repository's agents' reach (deny lists in root and nested configuration), for review; they generate no row. */
  denies: { harness: string; file: string; line: number; raw: string }[];
  /**
   * Places untrusted text enters an agent's context: instruction files, skills
   * and commands the agent loads, and MCP servers that return third-party
   * content. Each entry names the agents it reaches.
   */
  untrusted_sources: { source: string; kind: 'instruction-file' | 'mcp-server'; file: string; line: number; agents: string[] }[];
  /** Files that could not be read, with why. A file that cannot be read is reported, never skipped silently. */
  unreadable: { file: string; line: number; message: string }[];
}

// ─── Threat Model (§5.1) ─────────────────────────────────────────────

/** Scanned files outside the annotation scope (`ThreatModel.annotation_scope`). */
export interface AnnotationScopeRecord {
  /** `git` when `.gitignore` and `.gitattributes` were consulted; `walk` outside a work tree. */
  view: 'git' | 'walk';
  excluded: Array<{ file: string; reason: string; detail: string }>;
}

export interface ThreatModel {
  /** Selected-set semantic view; absent on legacy/repository-only models. */
  member_snapshot?: import('../workspace/application-types.js').ApplicationMemberSnapshot;
  application?: import('../workspace/application-types.js').ApplicationModelData;
  version: string;
  project: string;
  generated_at: string;
  source_files: number;
  annotations_parsed: number;
  annotated_files: string[];
  /** Scanned files in the annotation scope that carry no annotation: the annotation worklist. */
  unannotated_files: string[];
  /**
   * Scanned files left out of the annotation scope, each with why — gitignored,
   * `.gitattributes` generated or vendored, `.guardlink/config.json` exclude, a
   * minified bundle, an asset SVG (`parser/annotation-scope.ts`). They are
   * still parsed: an annotation already written in one is in the model and its
   * file is in `annotated_files`. Optional so report JSON written before it
   * still satisfies the schema.
   */
  annotation_scope?: AnnotationScopeRecord;

  /** Report provenance — always populated in report JSON output */
  metadata?: ReportMetadata;

  /** Cross-repo tag references detected during parsing */
  external_refs?: ExternalRef[];

  /** User-provided project description / threat model prompt (from .guardlink/prompt.md) */
  prompt?: string;

  /** Feature names this model was narrowed to, when it is the result of
   *  filterByFeature. Absent on an unfiltered model. */
  filtered_by_features?: string[];

  assets: ThreatModelAsset[];
  threats: ThreatModelThreat[];
  controls: ThreatModelControl[];
  /** Declared principals (@actor). Optional so report JSON written before
   *  v1.6 still satisfies the schema — always populated by parseProject. */
  actors?: ThreatModelActor[];
  /** Entitlement claims (@entitles). Optional for the same reason as `actors`. */
  entitlements?: ThreatModelEntitlement[];
  /** Capability grants (@agents and @reaches). Optional for the same reason as `actors`. */
  reaches?: ThreatModelReach[];
  /** What code does to an asset (@effects). */
  effects?: ThreatModelEffect[];
  /** Approval steps (@gates). */
  gates?: ThreatModelGate[];
  mitigations: ThreatModelMitigation[];
  exposures: ThreatModelExposure[];
  confirmed: ThreatModelConfirmed[];
  /** Open tracker tickets (@ticket). Optional so report JSON written before it still satisfies the schema. */
  tickets?: ThreatModelTicket[];
  /** `@verified` lines: a refuted test written back beside its claim. */
  verified?: ThreatModelVerified[];
  /** File digest declarations. Absent in older models and projects with no declarations. */
  artifacts?: ThreatModelArtifact[];
  acceptances: ThreatModelAcceptance[];
  transfers: ThreatModelTransfer[];
  flows: ThreatModelFlow[];
  boundaries: ThreatModelBoundary[];
  validations: ThreatModelValidation[];
  audits: ThreatModelAudit[];
  ownership: ThreatModelOwnership[];
  data_handling: ThreatModelDataHandling[];
  assumptions: ThreatModelAssumption[];
  shields: ThreatModelShield[];
  features: ThreatModelFeature[];
  comments: ThreatModelComment[];

  coverage: CoverageStats;

  /**
   * Derived on export (SPEC §5.5): unentitled reaches and the gating of each
   * mutating effect. Written by `withReachAnalysis` only when the model declares
   * a reach, effect or gate; never read back as input.
   */
  observed_reach?: import('../attest/types.js').ObservedReach;
  tool_pins?: import('../attest/types.js').ToolPins;
  reach_attestation?: import('../attest/index.js').ReachAttestation;
  reach_analysis?: import('../parser/reach.js').ReachAnalysis;

  /**
   * The repository's coding-agent configuration, read as data (SPEC §5.6).
   * Present when the reader ran, absent when it is switched off. The rows it
   * generates sit in `actors`, `reaches`, `effects` and `gates` with
   * `origin: "agent-config"`; this block is the inventory behind them.
   */
  agent_config?: AgentConfigBlock;
}

export interface ThreatModelAsset {
  path: string[];
  id?: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelThreat {
  name: string;
  canonical_name: string;
  id?: string;
  severity?: Severity;
  external_refs: string[];
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelControl {
  name: string;
  canonical_name: string;
  id?: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelActor {
  name: string;
  canonical_name: string;
  id?: string;
  description?: string;
  location: SourceLocation;
  /** Absent on an annotation. `agent-config` on an actor the config reader declared (SPEC §5.6). */
  origin?: RowOrigin;
}

/** One `@agents` or `@reaches` claim: this actor can invoke this capability. */
export interface ThreatModelReach {
  actor: string;
  /** True when written `@agents`: the actor is an LLM agent. False for `@reaches`. */
  agent: boolean;
  capability: string;
  canonical_capability: string;
  asset?: string;
  /** Caller identity the actor presents. */
  identity?: string;
  description?: string;
  location: SourceLocation;
  /** Absent on an annotation; `agent-config` on a row generated from configuration (SPEC §5.6). */
  origin?: RowOrigin;
  /** On a generated row: the harness, file, key and semantics that granted it. */
  source?: AgentConfigSource;
}

/** One `@effects` claim: running this code does <effect> to <asset>. */
export interface ThreatModelEffect {
  effect: EffectClass;
  asset: string;
  /** Execution identity: whose credentials the effect runs under. */
  identity?: string;
  description?: string;
  location: SourceLocation;
  /** See ThreatModelReach.origin. */
  origin?: RowOrigin;
  source?: AgentConfigSource;
}

/** One `@gates` claim: <approver> decides before effects on <asset> land. */
export interface ThreatModelGate {
  asset: string;
  approver: string;
  capability?: string;
  canonical_capability?: string;
  description?: string;
  location: SourceLocation;
  /** See ThreatModelReach.origin. */
  origin?: RowOrigin;
  source?: AgentConfigSource;
}

/**
 * A file:line pointer, extracted from an @entitles description, at the
 * authorization code that grants the entitlement. §3.4: no citation, no effect.
 */
export interface EntitlementCitation {
  /** Path as written in the description (e.g. "common/api/metadata.go") */
  file: string;
  /** Line number if the citation carried one */
  line?: number;
  /** The citation token verbatim, for display */
  raw: string;
}

/**
 * Why an entitlement may not demote a finding. `uncited` (§3.4) and the two
 * halves of the join (§9.3) are independent conditions, reported separately
 * because a reviewer fixing the claim needs to know which one is missing (§9.8).
 */
export type EntitlementDemotionBlocker = 'uncited' | 'no-asset' | 'no-threat';

export interface ThreatModelEntitlement {
  actor: string;
  capability: string;
  /**
   * §2.10-normalised capability. NOT the join key — the join is
   * `(actor, asset, threat)` (§9.3). Triage holds an `(asset, threat)` pair and
   * a measured role; no capability is recorded anywhere on the finding side, so
   * a capability-keyed join could never match. What this field carries is the
   * justification a reviewer reads, and a label to group claims by.
   */
  canonical_capability: string;
  /** `on <asset>` — half of the join key (§9.3) */
  asset?: string;
  /** `against <threat>` — the other half of the join key (§9.3) */
  threat?: string;
  description?: string;
  /** Extracted from `description`; absent when the claim is uncited */
  citation?: EntitlementCitation;
  /**
   * True when no citation could be extracted. An inert entitlement is parsed
   * and carried in the model but MUST NOT demote a finding (§3.4).
   */
  inert: boolean;
  /**
   * True when `asset` or `threat` is missing, so the claim joins nothing and
   * MUST NOT demote a finding (§9.3). Stored rather than left to the reader for
   * the same reason `inert` is: the imprecise form is deliberately not an error
   * and not a warning, so nothing else warns a consumer about it. Independent of
   * `inert` — a claim can be cited and imprecise, or precise and uncited. Use
   * `canEntitlementDemote` rather than ANDing these two by hand.
   */
  imprecise: boolean;
  location: SourceLocation;
}

export interface ThreatModelMitigation {
  asset: string;
  threat: string;
  control?: string;
  description?: string;
  location: SourceLocation;
  /**
   * Git attribution, present only after `attachBlame` (CLI `--blame`). Like
   * `anchor` it describes history, not the claim: excluded from the annotation
   * hash and stripped from the committed model.json.
   */
  blame?: import('../blame/types.js').MitigationBlame;
}

export interface ThreatModelExposure {
  asset: string;
  threat: string;
  severity?: Severity;
  external_refs: string[];
  description?: string;
  location: SourceLocation;
  /** Git attribution, present only after `attachBlame` (CLI `--blame`). See ThreatModelMitigation.blame. */
  blame?: import('../blame/types.js').ExposureBlame;
  /**
   * What happened when this exposure was tested, present only after
   * `attachHypotheses` (read from .guardlink/hypotheses.json). Like `anchor`
   * and `blame` it describes the world, not the claim: invisible to the
   * annotation hash and stripped from the committed model.json.
   */
  hypothesis?: ExposureHypothesis;
}

/** The tested state of an exposure. `untested` is the absence of a ledger entry. */
export interface ExposureHypothesis {
  state: 'untested' | 'confirmed' | 'refuted' | 'retest';
  evidence: string | null;
  by: string | null;
  at: string | null;
  /** The recorded outcome no longer applies: the code beneath the claim changed. */
  expired: boolean;
  previous_outcome: 'confirmed' | 'refuted' | null;
}

export interface ThreatModelConfirmed {
  threat: string;
  asset: string;
  severity?: Severity;
  external_refs: string[];
  description?: string;
  location: SourceLocation;
  /** Git attribution, present only after `attachBlame` (CLI `--blame`). See ThreatModelMitigation.blame. */
  blame?: import('../blame/types.js').ExposureBlame;
}

/** One `@verified` line: the guard on <threat> for <asset> held when tested. */
export interface ThreatModelVerified {
  threat: string;
  asset: string;
  external_refs: string[];
  description?: string;
  location: SourceLocation;
}

/** One `@ticket` claim: an open tracker ticket for <threat> on <asset>. */
export interface ThreatModelTicket {
  threat: string;
  asset: string;
  ref: string;
  sla?: string;
  assignee?: string;
  due?: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelAcceptance {
  threat: string;
  asset: string;
  description?: string;
  /** `by <who>` — the human whose name is on this decision. See AcceptsAnnotation. */
  accepted_by?: string;
  /** `until <YYYY-MM-DD>` — the last day this acceptance covers anything. */
  expires?: string;
  location: SourceLocation;
}

export interface ThreatModelTransfer {
  threat: string;
  source: string;
  target: string;
  description?: string;
  location: SourceLocation;
}

/** An HTTP route declared by a `@flows … via METHOD./path` mechanism (SPEC §3.2, `@flows` route channels). */
export interface HttpRoute {
  /** Upper-cased: GET, POST, PUT, DELETE, PATCH, HEAD or OPTIONS. */
  method: string;
  /** Starts with `/`, verbatim from the annotation, query hint and `(…)` notes removed. */
  path: string;
}

export interface ThreatModelFlow {
  source: string;
  target: string;
  mechanism?: string;
  /**
   * The route the mechanism declares, read by `parseRouteChannel` — null when
   * the mechanism is absent or is not a route channel. Derived from `mechanism`,
   * so it is not part of the annotation hash or the claim key. Absent on models
   * written before it existed; readers fall back to parsing `mechanism`.
   */
  route?: HttpRoute | null;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelBoundary {
  asset_a: string;
  asset_b: string;
  id?: string;
  /**
   * The annotation declared a direction (`@boundary from <outer> to <inner>`,
   * SPEC §3.2): `asset_a` is the outer, less-trusted side and `asset_b` the
   * inner side. Absent — never `false` — for the undirected `between` and `|`
   * forms, whose side order carries no meaning.
   */
  directed?: true;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelValidation {
  control: string;
  asset: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelAudit {
  asset: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelOwnership {
  owner: string;
  asset: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelDataHandling {
  classification: DataClassification;
  asset: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelAssumption {
  asset: string;
  description?: string;
  location: SourceLocation;
}

export interface ThreatModelShield {
  reason?: string;
  location: SourceLocation;
}

export interface ThreatModelFeature {
  feature: string;
  description?: string;
  location: SourceLocation;
}

/** Expected content and declared lineage of one file. Verification is a separate operation. */
export interface ThreatModelArtifact {
  /** Project-local definition ID, without `#`. */
  id: string;
  name: string;
  /** Forward-slash path relative to the project root. */
  path: string;
  /** Expected SHA-256 as 64 lowercase hexadecimal characters. */
  sha256: string;
  format?: ArtifactFormat;
  /** Reference to the parent artifact as `#id`. */
  parent?: string;
  description?: string;
  /** The declaring code location, independent of the artifact's path. */
  location: SourceLocation;
}

export interface ThreatModelComment {
  description?: string;
  location: SourceLocation;
}

export interface CoverageStats {
  /**
   * Annotations parsed across the project.
   *
   * Was `annotated_symbols` through model version 1.1.0. It never counted
   * symbols — GuardLink does no per-symbol parsing — and the name is what led
   * three consumers to divide it by a denominator that did not exist. Renamed
   * with the 1.2.0 model bump.
   */
  annotation_count: number;
  /**
   * Percentage of scanned source files carrying at least one annotation.
   *
   * D14: this was hardcoded 0 and never computed for a single repo, while three
   * consumers displayed it — the dashboard showed "0% coverage" on a fully
   * annotated project. It is real now, and comparable across annotation modes
   * because GL-502 made both sides of the ratio mode-invariant.
   */
  coverage_percent: number;
}

// `total_symbols` (permanently 0) and `unannotated_critical` (permanently [])
// were removed in model version 1.2.0 along with the `UnannotatedSymbol` type
// that existed only to describe the latter. Both were hardcoded constants in a
// schema presented as public, so a consumer could not distinguish "not
// computed" from "computed, and it is zero". Absent says the first; 0 said the
// second. Per-symbol coverage would need a real implementation, not a field.

// ─── Parse Diagnostics ───────────────────────────────────────────────

/**
 * A parse-time issue surfaced by the annotation pipeline. Severity tiers:
 *
 * - `'warning'`: informational only; never blocks. Use for stylistic
 *   concerns, deprecation notices, or non-actionable observations.
 * - `'error'`: a specific annotation could not be parsed or resolved.
 *   The affected annotation is skipped; the rest of the model still
 *   renders. This is the default tier for malformed `@<verb>` lines,
 *   dangling refs, and similar localized failures.
 * - `'fatal'`: the model as a whole is unsafe to consume — e.g. an
 *   entirely unparseable `definitions.ts`, an unrecoverable schema
 *   version mismatch on a saved report, or any condition where
 *   continuing would produce a structurally invalid threat model.
 *   Consumers seeing a fatal MUST abort rather than render partial
 *   results.
 *
 * `'fatal'` is reserved vocabulary: it is declared here and nothing in
 * `src/` emits it. That is deliberate, and it carries a trap for whoever
 * emits the first one.
 *
 * Every gate in this codebase tests `d.level === 'error'` exactly. None
 * of them tests for `'fatal'`. A diagnostic that is more severe than an
 * error would therefore pass straight through the checks an error fails
 * — `guardlink parse` and `guardlink validate` would exit 0 on a model
 * they had just declared unsafe to consume. The tier is inert today
 * precisely because nothing emits it, so this is latent, not live.
 *
 * The invariant to restore before the first emission: **anything that
 * blocks on `'error'` must also block on `'fatal'`.** The filters, by
 * file — verified at the 2.0.0 freeze, treat as a starting point rather
 * than a closed list:
 *
 *     src/cli/index.ts        9
 *     src/tui/commands.ts     3
 *     src/workspace/merge.ts  2
 *     src/types/index.ts      2   (this doc block)
 *     src/mcp/server.ts       1
 *
 * Deleting the `'fatal'` member instead is a legitimate resolution — it
 * has never been used, and a tier no consumer can receive is not a tier.
 */
/**
 * Machine-readable diagnostic kinds.
 *
 * Added for D29 so consumers can group and filter without matching on message
 * prose. A renderer that greps the human-readable text is a renderer that
 * breaks when the text is reworded.
 */
export type DiagnosticCode =
  /** An `@verified` with no current refuted ledger outcome on its pair. */
  | 'verified-stale'
  // ── Parse-time (src/parser/parse-line.ts, parse-project.ts) ──
  /** Line starts with a known verb, carries structural evidence, and failed to parse. */
  | 'malformed-annotation'
  /** Line starts with a known verb but has no structural evidence — prose about GuardLink. */
  | 'prose-like'
  /** Line starts with an unknown `@verb` that is one or two edits from a known one. */
  | 'unknown-verb'
  /** A comment whose marker this parser could not fully consume, hiding a known verb. */
  | 'unrecognised-comment-form'
  /** A known verb with annotation structure on a line carrying no comment marker. */
  | 'uncommented-annotation'
  /** Two definitions claim the same `(#id)`. */
  | 'duplicate-id'
  // ── Validation-time (src/parser/validate.ts) ──
  /** A `#id` reference resolves to no definition. */
  | 'dangling-ref'
  | 'linked-ref'
  | 'workspace-incomplete'
  | 'workspace-config-invalid'
  /** A directed `@boundary from <outer> to <inner>` names a side that is no declared asset and no `@flows` endpoint. */
  | 'unresolved-boundary-side'
  /** `@entitles`, `@agents`, `@reaches` or `@gates` names an actor never declared with `@actor`. */
  | 'undeclared-actor'
  /** One actor is named under both `@agents` and `@reaches`: it is an agent or it is not. */
  | 'agent-reach-conflict'
  /** `@entitles` cites no authz code, so it can never demote a finding. */
  | 'inert-entitlement'
  /** `@entitles` cites authz code too imprecisely to be checked. */
  | 'imprecise-entitlement'
  /** `@accepts` with no paired `@audit` — acceptance without a traceable review. */
  | 'accepted-without-audit'
  /**
   * A `@mitigates` at the same site as the `@exposes` it covers, whose own text
   * says it covers only part of it, so the exposure reads as mitigated.
   */
  | 'partial-mitigation'
  /**
   * `@accepts` that does not meet the project's acceptance policy: no `by`, no
   * `until`, a justification too short to be a reason, or a horizon that has
   * passed. A warning here and an exit code in `guardlink ci --strict` — an
   * acceptance that fails this does not count as an acceptance there.
   */
  | 'acceptance-unqualified'
  /** `@ticket … until <date>` names a day that does not exist (2026-02-30), so no SLA can be read from it. */
  | 'ticket-malformed-due'
  /** `@ticket` names a threat/asset pair no `@exposes` or `@confirmed` declares: the ticket tracks a risk the model does not hold. */
  | 'ticket-without-exposure'
  /** An artifact's parent chain leads back to the artifact. */
  | 'artifact-parent-cycle'
  /** A `.gal` sidecar sits somewhere other than its conventional path. */
  | 'off-convention-gal'
  /** An on-convention `.gal` sidecar carries `@source` blocks for other files. */
  | 'stray-gal-source'
  /** A `.gal` sidecar exists and holds nothing at all. */
  | 'empty-gal'
  /** A `.gal` sidecar holds text, no annotation, and no other diagnostic explaining why. */
  | 'unrecognised-gal'
  /** A `.gal` sidecar's `@source` names a file that is not on disk. */
  | 'missing-gal-source'
  // ── Agent configuration (src/parser/validate.ts, SPEC §5.6) ──
  /** Invisible characters in an instruction file, skill or command; an error when they decode to text. */
  | 'hidden-unicode'
  /** A GuardLink block in an instruction file carries no provenance stamp. */
  | 'agent-block-unstamped'
  /** A GuardLink block's stamp names another annotation or configuration hash than the current model's. */
  | 'agent-block-stale'
  /** A GuardLink block's contributed pre-PR lines differ from `pre_pr` in `.guardlink/config.json` (src/init/pre-pr.ts). */
  | 'agent-block-pre-pr-stale'
  /** The file named by config.json definitions is absent. */
  | 'definitions-file-missing'
  /** The configured definitions path is invalid or cannot be checked safely. */
  | 'definitions-file-invalid'
  /** An agent configuration file could not be read. */
  | 'agent-config-unreadable'
  /** An annotation claims reach for a coding agent whose reach is generated from configuration. */
  | 'hand-written-coding-agent-reach'
  // ── Verification ledger (src/parser/ledger.ts) ──
  /** `.guardlink/verified.json` exists but does not parse or fails shape validation. */
  | 'ledger-corrupt'
  // ── Governance (src/review/entitlements.ts) ──
  /** An `@entitles` in source with no accepted proposal behind it. */
  | 'entitlement-provenance'
  // ── Boundary checks against a code graph (src/codegraph/boundary-check.ts) ──
  /** A boundary's description states an access level a route on its inner side is classified below. */
  | 'boundary-access-contradicted'
  /** A boundary states an access level, and the graph could not decide a route on its inner side. */
  | 'boundary-access-unknown'
  /** A route handler reaches a classified sink, and no asset its file names has a boundary to the outside. */
  | 'boundary-missing'
  /** No declared flow crosses a boundary, and no recognised entry point reaches either side. */
  | 'boundary-unused'
  // ── Reach checks against a code graph (src/codegraph/reach-check.ts) ──
  /** An effect the annotations call gated, and the graph measured a route to it that passes through no gate. */
  | 'gate-not-on-route'
  /** A declared mutating effect that no declared agent reach leads to. */
  | 'effect-unreached-by-agent'
  /** A tool registration the graph finds that no `@agents` or `@reaches` covers. */
  | 'agent-tool-undeclared';

export interface ParseDiagnostic {
  level: 'error' | 'warning' | 'fatal';
  message: string;
  file: string;
  line: number;
  raw?: string;
  /** Present on diagnostics that have a defined kind; absent on ad-hoc ones. */
  code?: DiagnosticCode;
  /**
   * How many annotation lines this one diagnostic stands for.
   *
   * Present only where the parser collapsed repeats (`collapsePerFileToken`),
   * and then always > 1; absent means one line, which is why every existing
   * consumer keeps working and why a clean parse serializes exactly as before.
   *
   * It exists because the collapsed count was reachable only by reading English
   * out of `message`. A repository with one house convention the parser cannot
   * read reported "1 warning" for 1,340 dropped annotations, and no consumer —
   * `ci`'s JSON included — could recover the real number. A diagnostic count and
   * an annotations-dropped count are different numbers and the second is the one
   * that says how much of the model is missing.
   */
  occurrences?: number;
}

export interface ParseResult {
  annotations: Annotation[];
  diagnostics: ParseDiagnostic[];
  files_parsed: number;
}
