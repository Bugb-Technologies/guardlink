/**
 * GuardLink Dashboard — what every page renderer receives, and the unified
 * claim view the tables and the drawer share.
 *
 * `buildClaims` joins three things onto each exposure, confirmed finding and
 * mitigation: its coverage status, its ledger state (verified / stale /
 * unverified, when a ledger exists), and its attribution (when the model went
 * through `attachBlame`). Every claim gets the URL of its file on the repo
 * host when one is known, so the tables and the drawer never build links.
 *
 * @flows ThreatModel -> #dashboard via buildClaims -- "Records joined with coverage, ledger state and attribution into table rows"
 * @handles pii on #dashboard -- "Author identities from attribution, already in the configured identity mode"
 * @comment -- "Pure; every string here is raw and is escaped by the page that renders it"
 */
import type { ReachSummary } from '../../reach/index.js';
import { applicationSourceLink } from '../../workspace/application.js';
import type { MeasuredRouteRow } from '../../codegraph/reach-check.js';
import type { ExposureHypothesis, ThreatModel } from '../../types/index.js';
import type { ClaimState, VerificationReport } from '../../parser/verification.js';
import { buildCoverageIndex } from '../../parser/coverage.js';
import { claimTitles } from '../../parser/claim-title.js';
import type { CommitRef, IntroducedBy } from '../../blame/types.js';
import type { ThreatReportWithContent } from '../../analyze/index.js';
import { linksFromRemote, type RepoLinks } from '../links.js';
import { buildAssetIndex, worstSeverity } from '../analytics.js';
import type { ChangeSummary, FileRisk } from '../analytics.js';
import type { DashboardStats, SeverityBreakdown, ExposureRow, ConfirmedRow, AssetHeatmapEntry, AttributionData, DashboardAction, TicketRow } from '../data.js';
import { gateState, testedConfirmed } from '../data.js';
import type { FileAnnotationGroup } from '../annotations.js';

export type ClaimStatus = 'open' | 'mitigated' | 'accepted' | 'confirmed' | 'control' | 'refuted';

export interface DrawerRef {
  sha: string;
  url: string | null;
  /** YYYY-MM-DD */
  date: string;
  author: string;
  co: string[];
  /** `tool (model)` labels. */
  ai: string[];
}

export interface DrawerBlame {
  status: string;
  introduced: DrawerRef | null;
  declared: DrawerRef | null;
  fixed: DrawerRef | null;
  days: number | null;
  lowerBound: boolean;
}

export interface ClaimView {
  idx: number;
  memberId?: string;
  nativeClaimKey?: string;
  verb: 'exposes' | 'confirmed' | 'mitigates';
  status: ClaimStatus;
  statusLabel: string;
  asset: string;
  threat: string;
  severity: string;
  /** What goes wrong in this place, in plain words; null when neither the claim nor its threat says. */
  title: string | null;
  /** The description without the claim's own title. */
  description: string;
  control: string | null;
  refs: string[];
  file: string;
  line: number;
  url: string | null;
  state: ClaimState | null;
  /** Teams recorded with @owns for the asset. */
  owners: string[];
  /** Data classifications recorded with @handles for the asset. */
  handles: string[];
  /** 'new' when the claim was added since the --since ref. */
  change: 'new' | null;
  /** The tested state from the hypothesis ledger, when one exists. */
  hypothesis: ExposureHypothesis | null;
  /** What stands behind a confirmed row: a test result in the hypothesis ledger, or only the @confirmed line. Null when not confirmed. */
  confirmedBy: 'ledger' | 'annotation' | null;
  /** The worst severity among this @exposes and the @confirmed lines that reach it; null when none does. */
  confirmedSeverity: string | null;
  /** For a @confirmed: the `idx` of each @exposes it reaches. Not empty means one threat in one place, so counts of exposures skip it. */
  restates: number[];
  /** Who locked the claim in the ledger, and when (ISO date), when the ledger holds it. */
  verifiedBy: string | null;
  verifiedAt: string | null;
  /** Identity tokens the `who` filter matches: every person and AI credited on any of its commits, plus `ai` when any AI is. */
  who: string[];
  blame: DrawerBlame | null;
  /** Lowercased text the search box matches. */
  search: string;
}

export interface PageContext {
  model: ThreatModel;
  scope: string[] | null;
  scopeFiles: number;
  links: RepoLinks | null;
  hostLabel: string;
  stats: DashboardStats;
  severity: SeverityBreakdown;
  exposures: ExposureRow[];
  confirmed: ConfirmedRow[];
  unmitigated: ExposureRow[];
  mitigatedCount: number;
  mitigationCoveragePercent: number;
  risk: { grade: string; label: string; summary: string };
  claims: ClaimView[];
  ledger: { report: VerificationReport; byLocation: Map<object, ClaimState>; entryByLocation: Map<object, { verified_by: string; verified_at: string }> } | null;
  attribution: AttributionData | null;
  actions: DashboardAction[];
  heatmap: AssetHeatmapEntry[];
  fileAnnotations: FileAnnotationGroup[];
  analyses: ThreatReportWithContent[];
  /** What changed since --since <ref>, or null without the flag. */
  changes: ChangeSummary | null;
  /** Per annotated file: what it carries, for the Code page order and badges. */
  fileRisk: Map<string, FileRisk>;
  /** What agents and other principals can reach (src/reach). */
  reach: ReachSummary;
  /** Open tracker tickets (@ticket); empty when none are written, and then no Tickets page is rendered. */
  tickets: TicketRow[];
  /** What a code graph measured for each declared reach; absent unless the dashboard was given an answer (`--code-graph`). */
  measured?: MeasuredRouteRow[];
}

const aiLabel = (ref: CommitRef): string[] => ref.assisted_by.map(a => (a.model ? `${a.tool} (${a.model})` : a.tool));
const agentKeys = (ref: CommitRef): string[] => ref.assisted_by.flatMap(a => [a.tool, `${a.tool} ${a.model ?? ''}`.trim()]);

function toRef(ref: CommitRef | IntroducedBy | null, links: RepoLinks | null): DrawerRef | null {
  if (!ref) return null;
  return { sha: ref.sha, url: links ? links.commit(ref.sha) : null, date: ref.date.slice(0, 10), author: ref.author, co: ref.co_authors, ai: aiLabel(ref) };
}

function whoTokens(refs: (CommitRef | null | undefined)[]): string[] {
  const out = new Set<string>();
  let ai = false;
  for (const r of refs) {
    if (!r) continue;
    out.add(r.author);
    for (const c of r.co_authors) out.add(c);
    for (const k of agentKeys(r)) out.add(k);
    if (r.assisted_by.length > 0) ai = true;
  }
  if (ai) out.add('ai');
  return [...out];
}

export interface BuildClaimsOptions {
  /** `verb@file:line` keys of claims added since the --since ref. */
  newKeys?: Set<string>;
}

export function buildClaims(model: ThreatModel, links: RepoLinks | null, ledger: PageContext['ledger'], opts: BuildClaimsOptions = {}): ClaimView[] {
  const ix = buildAssetIndex(model);
  const change = (verb: string, file: string, line: number): 'new' | null => (opts.newKeys?.has(`${verb}@${file}:${line}`) ? 'new' : null);
  const coverage = buildCoverageIndex(model);
  const claims: ClaimView[] = [];
  const titles = claimTitles(model);
  const state = (loc: object): ClaimState | null => ledger?.byLocation.get(loc) ?? null;
  const entry = (loc: object): { verifiedBy: string | null; verifiedAt: string | null } => {
    const e = ledger?.entryByLocation.get(loc);
    return { verifiedBy: e?.verified_by ?? null, verifiedAt: e?.verified_at ?? null };
  };
  const url = (file: string, line: number): string | null => (model.application ? applicationSourceLink(model, file, line) : links ? links.file(file, line) : null);

  const ownerLinks = (file: string): RepoLinks | null => {
    if (!model.application) return links;
    const member = model.application.receipt.members.find(m => file.startsWith(m.relativePath + '/'));
    return member?.repositoryUri ? linksFromRemote(member.repositoryUri) : null;
  };
  type Optional = 'confirmedBy' | 'confirmedSeverity' | 'restates';
  const push = (row: Omit<ClaimView, 'idx' | 'search' | Optional> & Partial<Pick<ClaimView, Optional>>): void => {
    const c = { confirmedBy: null, confirmedSeverity: null, restates: [], ...row };
    const search = [c.verb, c.status, c.hypothesis?.state ?? '', c.asset, c.threat, c.severity, c.title ?? '', c.description, c.control ?? '', c.file, c.state ?? '', c.change ?? '', ...c.owners, ...c.handles, ...c.who, ...c.refs].join(' ').toLowerCase();
    const occurrence = model.application?.occurrences.find(o => o.location.file === c.file && o.line === c.line && o.verb === c.verb);
    claims.push({ ...c, ...(occurrence ? { memberId: occurrence.memberId, nativeClaimKey: occurrence.claimKey } : {}), idx: claims.length, search });
  };

  /** The @confirmed lines that reach an @exposes: which rows, and whether a recorded test result confirms any of them. */
  const reaching = new Map<object, { rows: number[]; tested: boolean }>();
  for (const e of model.exposures) {
    const inCode = coverage.confirmationsFor(e);
    const tested = testedConfirmed(e.hypothesis);
    for (const c of inCode) {
      const seen = reaching.get(c);
      reaching.set(c, { rows: [...(seen?.rows ?? []), claims.length], tested: tested || seen?.tested === true });
    }
    // A claim the ledger holds confirmed, or due a retest, is open work whatever control or acceptance is declared
    // beside it: a pre-PR gate reading the ledger blocks on it. Otherwise tested and not exploitable outranks
    // 'open': the ledger holds the evidence. It never outranks a control or an acceptance.
    const gate = gateState(e.hypothesis, coverage.isConfirmed(e));
    const status: ClaimStatus = gate === 'confirmed' ? 'confirmed' : gate === 'retest' ? 'open'
      : coverage.isMitigated(e) ? 'mitigated' : coverage.isAccepted(e) ? 'accepted' : e.hypothesis?.state === 'refuted' ? 'refuted' : 'open';
    const b = e.blame;
    const t = titles(e);
    push({
      verb: 'exposes', status,
      confirmedBy: tested ? 'ledger' : inCode.length > 0 ? 'annotation' : null,
      confirmedSeverity: inCode.length > 0 ? worstSeverity([e.severity, ...inCode.map(c => c.severity)]) : null,
      // Both non-open, non-mitigated states name the register they were read
      // from, because they now sit side by side and their guarantees are not
      // the same. `refuted` comes from the hypothesis ledger and carries
      // evidence, an author recorded at the time and a code hash. `accepted`
      // comes from an @accepts comment whose signer is free text nobody
      // verified. A reader who cannot tell them apart reads the weaker one as
      // the stronger.
      statusLabel: gate === 'confirmed' ? 'Confirmed exploitable (hypothesis ledger); a declared control does not close it until a retest refutes it'
        : gate === 'retest' ? 'Open — retest due: confirmed exploitable, then the code changed; not yet re-tested'
        : status === 'open' ? 'Open — no mitigation'
        : status === 'mitigated' ? 'Mitigated'
        : status === 'refuted' ? 'Refuted — tested, not exploitable (evidence in the hypothesis ledger)'
        : 'Accepted (@accepts in code)',
      hypothesis: e.hypothesis ?? null,
      asset: e.asset, threat: e.threat, severity: e.severity || 'unset', title: t.title, description: t.text, control: null,
      refs: e.external_refs || [], file: e.location.file, line: e.location.line, url: url(e.location.file, e.location.line),
      state: state(e.location), ...entry(e.location), owners: ix.ownersOf(e.asset), handles: ix.handlesOf(e.asset), change: change('exposes', e.location.file, e.location.line),
      who: b ? whoTokens([b.introduced_by, b.found_by, b.fixed_by]) : [],
      blame: b ? { status: b.status, introduced: toRef(b.introduced_by, ownerLinks(e.location.file)), declared: toRef(b.found_by, ownerLinks(e.location.file)), fixed: toRef(b.fixed_by, ownerLinks(e.location.file)), days: b.time_to_fix_days, lowerBound: b.introduced_by?.lower_bound === true } : null,
    });
  }
  for (const c of model.confirmed || []) {
    const b = c.blame;
    const t = titles(c, 'confirmed');
    const reach = reaching.get(c);
    push({
      verb: 'confirmed', status: 'confirmed', hypothesis: null,
      confirmedBy: reach?.tested ? 'ledger' : 'annotation', restates: reach?.rows ?? [],
      statusLabel: reach?.tested ? 'Confirmed exploitable (hypothesis ledger)' : 'Marked @confirmed in the code; no test result on record',
      asset: c.asset, threat: c.threat, severity: c.severity || 'unset', title: t.title, description: t.text, control: null,
      refs: c.external_refs || [], file: c.location.file, line: c.location.line, url: url(c.location.file, c.location.line),
      state: state(c.location), ...entry(c.location), owners: ix.ownersOf(c.asset), handles: ix.handlesOf(c.asset), change: change('confirmed', c.location.file, c.location.line),
      who: b ? whoTokens([b.introduced_by, b.found_by, b.fixed_by]) : [],
      blame: b ? { status: b.status, introduced: toRef(b.introduced_by, ownerLinks(c.location.file)), declared: toRef(b.found_by, ownerLinks(c.location.file)), fixed: toRef(b.fixed_by, ownerLinks(c.location.file)), days: b.time_to_fix_days, lowerBound: b.introduced_by?.lower_bound === true } : null,
    });
  }
  for (const m of model.mitigations) {
    const b = m.blame;
    push({
      verb: 'mitigates', status: 'control', statusLabel: 'Control declared', hypothesis: null,
      asset: m.asset, threat: m.threat, severity: 'unset', title: null, description: m.description || '', control: m.control ?? null,
      refs: [], file: m.location.file, line: m.location.line, url: url(m.location.file, m.location.line),
      state: state(m.location), ...entry(m.location), owners: ix.ownersOf(m.asset), handles: ix.handlesOf(m.asset), change: null,
      who: b ? whoTokens([b.declared_by]) : [],
      blame: b ? { status: b.status, introduced: null, declared: toRef(b.declared_by, ownerLinks(m.location.file)), fixed: null, days: null, lowerBound: false } : null,
    });
  }
  return claims;
}
