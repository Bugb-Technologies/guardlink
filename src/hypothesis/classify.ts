/**
 * GuardLink Hypotheses — the state of every claim, and the queue.
 *
 * Untested is the absence of an entry. An outcome holds while the claim's
 * anchor hash is the one it was recorded against; when the code beneath the
 * claim moves, a refutation lapses to untested (with the old outcome
 * attached) and a confirmation asks for a retest. A source `@confirmed` is a
 * confirmation with no ledger entry.
 *
 * @flows ThreatModel -> #cli via classifyHypotheses -- "Claims joined to the ledger by key"
 * @flows #cli -> ThreatModel via attachHypotheses -- "The state stamped onto each exposure for the dashboard, the report and the lint"
 * @comment -- "Pure over the model and a ledger read; no clock, no file, no git — ranking is arithmetic on facts the model already holds"
 */
import type { ThreatModel, ThreatModelExposure, ExposureHypothesis, SourceLocation, ParseDiagnostic } from '../types/index.js';
import { relationRecords, withCurrentClaimKeys } from '../parser/claim-key.js';
import { buildCoverageIndex } from '../parser/coverage.js';
import { isExposureEntry, type HypothesesRead, type HypothesisEntry, type HypothesisOutcomeRecord } from './ledger.js';

export type HypothesisState = 'untested' | 'confirmed' | 'refuted' | 'retest';

export interface HypothesisRecord {
  key: string;
  verb: 'exposes' | 'confirmed';
  claim: string;
  asset: string;
  threat: string;
  severity: string;
  /** The exposure's external references (cwe:, owasp:), for the offered @confirmed line. */
  refs: string[];
  file: string;
  line: number;
  location: SourceLocation;
  state: HypothesisState;
  entry: HypothesisEntry | null;
  /** The entry no longer applies because the code beneath the claim changed. */
  expired: boolean;
  /** The lapsed outcome, when `expired`. */
  previous: HypothesisOutcomeRecord | null;
}

export interface HypothesisSummary { untested: number; confirmed: number; refuted: number; retest: number }

export interface HypothesisClassification {
  records: HypothesisRecord[];
  summary: HypothesisSummary;
  ledger: HypothesesRead['status'];
}

export function classifyHypotheses(model: ThreatModel, read: HypothesesRead): HypothesisClassification {
  // Re-keyed when written under an earlier claim-key scheme, so an outcome follows its claim.
  read = withCurrentClaimKeys(model.application?.hypotheses ?? read, model);
  const entries = new Map<string, HypothesisEntry>();
  for (const e of read.ledger?.entries ?? []) if (isExposureEntry(e)) entries.set(e.key, e);
  const records: HypothesisRecord[] = [];
  const summary: HypothesisSummary = { untested: 0, confirmed: 0, refuted: 0, retest: 0 };

  // @comment -- "One claim can carry both an @exposes (the hypothesis) and an @confirmed (the verification) on the SAME (asset, threat) pair. The two get DIFFERENT claim keys — the key digest is per-verb (claim-key.ts identity()), so a source @confirmed can never join an @exposes by key, and the hypothesis ledger is written against the @exposes key. The @exposes is the primary carrier of a claim's tested state, so a source @confirmed beside it must take it out of 'untested' and off the next-queue (GAP-GL-CONFIRMED-NOT-TESTED). Joined by place, through the coverage index's confirmationsFor (same pair, same file, anchors that agree), not by pair alone: a reproduction of one handler said nothing about another handler or another file with the same threat, and the pair join showed those untested claims as confirmed. Not provenance-gated, so a @confirmed that predates the ledger reconciles exactly like one written through hypothesis confirm. A holding ledger outcome still wins over a source @confirmed: it is an evidence-and-anchor-bearing record, so staleness/retest keeps working. The @confirmed record itself is ALWAYS emitted and counted (pass 2) and is never merged away — sarif-pentest.ts stamps the confirmed-exploitable result by that record's own location, so dropping it would strip the stamp"
  const coverage = buildCoverageIndex(model);

  // Pass 1 — @exposes: a holding ledger outcome wins; else a source @confirmed at
  // its place confirms it; else untested.
  for (const src of relationRecords(model)) {
    if (src.verb !== 'exposes') continue;
    const rec = model.exposures.find(r => r.location === src.location);
    if (!rec) continue;
    const base = {
      key: src.key, verb: src.verb, claim: src.claim, asset: rec.asset, threat: rec.threat, severity: rec.severity || 'unset', refs: rec.external_refs ?? [],
      file: src.location.origin_file ?? src.location.file, line: src.location.origin_line ?? src.location.line, location: src.location,
    };
    const entry = entries.get(src.key) ?? null;
    if (!entry) {
      if (coverage.isConfirmed(rec)) {
        records.push({ ...base, state: 'confirmed', entry: null, expired: false, previous: null });
        summary.confirmed++;
      } else {
        records.push({ ...base, state: 'untested', entry: null, expired: false, previous: null });
        summary.untested++;
      }
      continue;
    }
    const hashNow = src.location.anchor?.hash ?? null;
    const holds = entry.anchor !== null && hashNow !== null && entry.anchor.hash === hashNow;
    if (holds) {
      records.push({ ...base, state: entry.outcome, entry, expired: false, previous: null });
      summary[entry.outcome]++;
      continue;
    }
    const state: HypothesisState = entry.outcome === 'confirmed' ? 'retest' : 'untested';
    const { history: _h, key: _k, claim: _c, file: _f, line: _l, ...previous } = entry;
    records.push({ ...base, state, entry, expired: true, previous });
    summary[state]++;
  }

  // Pass 2 — @confirmed: every source @confirmed is its own record, stamped and
  // counted (a consumer stamps the confirmed-exploitable result by this location).
  for (const src of relationRecords(model)) {
    if (src.verb !== 'confirmed') continue;
    const rec = (model.confirmed ?? []).find(r => r.location === src.location);
    if (!rec) continue;
    records.push({
      key: src.key, verb: src.verb, claim: src.claim, asset: rec.asset, threat: rec.threat, severity: rec.severity || 'unset', refs: rec.external_refs ?? [],
      file: src.location.origin_file ?? src.location.file, line: src.location.origin_line ?? src.location.line, location: src.location,
      state: 'confirmed', entry: null, expired: false, previous: null,
    });
    summary.confirmed++;
  }
  return { records, summary, ledger: read.status };
}

/** Stamp the state onto each exposure so surfaces that only see the model can read it. */
export function attachHypotheses(model: ThreatModel, c: HypothesisClassification): void {
  const byLoc = new Map<object, HypothesisRecord>();
  for (const r of c.records) byLoc.set(r.location, r);
  for (const e of model.exposures) {
    const r = byLoc.get(e.location);
    if (!r) continue;
    const src = r.entry ?? null;
    const h: ExposureHypothesis = {
      state: r.state,
      evidence: src?.evidence ?? null,
      by: src?.by ?? null,
      at: src?.at ?? null,
      expired: r.expired,
      previous_outcome: r.previous?.outcome ?? null,
    };
    (e as ThreatModelExposure).hypothesis = h;
  }
}

const SEV_RANK: Record<string, number> = { critical: 0, p0: 0, high: 1, p1: 1, medium: 2, p2: 2, low: 3, p3: 3 };
const sev = (s: string): number => SEV_RANK[s.toLowerCase()] ?? 4;
const bare = (r: string): string => r.trim().replace(/^#/, '').toLowerCase();

export interface RankedHypothesis extends HypothesisRecord {
  /** The asset sits on an undefended source-to-sink path. */
  onPath: boolean;
  /** No @owns names the asset. */
  unowned: boolean;
  rank: number;
}

/**
 * What to test next. `retest` first (a confirmed finding whose code changed),
 * then `untested`; within each: severity, then on an undefended path, then
 * unowned, then file and line. `pathAssets` is the set of asset refs on
 * unmitigated paths (`findUnmitigatedPaths(...).assetsOnPath`), in any form.
 */
export function rankUntested(records: HypothesisRecord[], model: ThreatModel, pathAssets: Set<string> = new Set()): RankedHypothesis[] {
  const canon = new Map<string, string>();
  for (const a of model.assets) {
    const c = a.id ? a.id.toLowerCase() : a.path.join('.').toLowerCase();
    canon.set(a.path.join('.').toLowerCase(), c);
    canon.set(a.path[a.path.length - 1].toLowerCase(), c);
    if (a.id) canon.set(a.id.toLowerCase(), c);
  }
  const of = (r: string): string => canon.get(bare(r)) ?? bare(r);
  const onPath = new Set([...pathAssets].map(of));
  const owned = new Set(model.ownership.map(o => of(o.asset)));
  const queue = records.filter(r => r.state === 'untested' || r.state === 'retest').map(r => ({
    ...r, onPath: onPath.has(of(r.asset)), unowned: !owned.has(of(r.asset)), rank: 0,
  }));
  queue.sort((a, b) => (a.state === 'retest' ? 0 : 1) - (b.state === 'retest' ? 0 : 1)
    || sev(a.severity) - sev(b.severity)
    || (a.onPath ? 0 : 1) - (b.onPath ? 0 : 1)
    || (a.unowned ? 0 : 1) - (b.unowned ? 0 : 1)
    || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  queue.forEach((r, i) => { r.rank = i + 1; });
  return queue;
}

/**
 * `@verified` lines the ledger no longer stands behind. An `@verified` mirrors a
 * refuted outcome; when no `@exposes` on its pair is refuted now (the code under
 * the claim changed and the outcome lapsed, or none was ever recorded), the line
 * says more than is known and is reported so it is retested or removed.
 */
// @comment -- "The staleness rule for @verified: the line is only as good as a current refuted ledger outcome on its pair, the same anchor-and-digest rule that sends a refutation back to untested when the code changes. A warning, not an error: the source still parses; it overstates."
export function findStaleVerified(model: ThreatModel, classification: HypothesisClassification): ParseDiagnostic[] {
  const refuted = new Set(classification.records
    .filter(r => r.verb === 'exposes' && r.state === 'refuted')
    .map(r => `${r.asset}\u0000${r.threat}`));
  return (model.verified ?? [])
    .filter(v => !refuted.has(`${v.asset}\u0000${v.threat}`))
    .map(v => ({
      level: 'warning' as const,
      code: 'verified-stale' as const,
      message: `@verified ${v.threat} on ${v.asset} has no current refuted test behind it (the code changed since, or none was recorded). Retest it: hypothesis refute --write re-states it; a confirmation replaces it`,
      file: v.location.origin_file ?? v.location.file,
      line: v.location.origin_line ?? v.location.line,
    }));
}
