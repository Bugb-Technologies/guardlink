/**
 * GuardLink Hypotheses — the ledger file.
 *
 * `.guardlink/hypotheses.json` records what happened when an exposure was
 * tested against reality: confirmed or refuted, with the evidence, by whom,
 * when, and the code hash beneath the claim at that moment. It is the sibling
 * of `verified.json`, which records that a claim matches its code; this one
 * records that a claim was checked against the world.
 *
 * Two kinds of claim are tested. An exposure is confirmed (exploitable) or
 * refuted. A declared boundary is supported (a probe from the outer side was
 * refused where the boundary says it should be) or contradicted (it got
 * through). Both live in one `entries` list keyed by claim key; the outcome
 * says which kind an entry is, and one entry never mixes the two. A reader
 * that predates boundary outcomes rejects a ledger holding one as corrupt
 * rather than dropping it on its next write.
 *
 * @exposes #cli to #arbitrary-write [low] cwe:CWE-73 -- "writeHypotheses() writes .guardlink/hypotheses.json under the root the caller resolved"
 * @mitigates #cli against #arbitrary-write using #path-validation -- "The path is fixed relative to the project root (HYPOTHESES_FILE); nothing in an entry chooses where the file goes"
 * @flows LedgerFile -> #cli via readHypotheses -- "Outcomes read back for classification"
 * @flows #cli -> LedgerFile via writeHypotheses -- "Outcomes recorded"
 * @handles internal on #cli -- "Evidence strings from tests and scans; scan evidence is redacted before it is written"
 * @comment -- "A corrupt file is reported, never rebuilt in place: an outcome ledger that quietly emptied itself would turn refuted findings back into open ones"
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { AnchorScope } from '../types/index.js';
import { ANCHOR_HASH_VERSION } from '../structure/hash.js';
import { CLAIM_KEY_VERSION } from '../parser/claim-key.js';

export const HYPOTHESES_FILE = '.guardlink/hypotheses.json';
export const HYPOTHESES_SCHEMA = 'guardlink.hypotheses/v1';

export type HypothesisOutcome = 'confirmed' | 'refuted';
/** What testing a declared boundary found: the line held, or it did not. */
export type BoundaryOutcome = 'supported' | 'contradicted';
export type LedgerOutcome = HypothesisOutcome | BoundaryOutcome;

/**
 * Which identity joined a scan finding to its claim. `claim-key` is the only one
 * that names the claim itself; `location`, `asset-threat` and `cwe` match
 * something the claim merely sits at or near, so a claim that moved onto the
 * tested line satisfies them. Recorded so a reader can tell a key-verified
 * confirmation from one taken on the weaker match — an unmarked pair of those is
 * the failure GAP-58 describes.
 *
 * `claim-key-contested` is a key-verified join whose report carried MORE THAN
 * ONE well-formed key, naming different claims: the winner came from a
 * deterministic precedence tiebreak, not from agreement. It is its own value
 * rather than a flag beside `claim-key` because "key-verified" is a claim about
 * what happened, and a tiebreak establishes less than an uncontested stamp. A
 * label that overstates the verification actually performed is the same species
 * as every other false claim this subsystem exists to prevent.
 */
export type JoinedBy = 'claim-key' | 'claim-key-contested' | 'location' | 'asset-threat' | 'cwe';

export type HypothesisSource =
  | { kind: 'manual' }
  /** `joined_by` is absent on entries written before it existed; treat that as unknown, not as verified. */
  | { kind: 'scan'; scan_id: string; template_id: string; confidence: number | string | null; joined_by?: JoinedBy };

export interface HypothesisAnchor { scope: AnchorScope; symbol: string | null; hash: string }

export interface HypothesisOutcomeRecord<O extends LedgerOutcome = HypothesisOutcome> {
  outcome: O;
  evidence: string;
  /** `human:<name>` or `cxg:<template>`. */
  by: string;
  /** ISO 8601, UTC. */
  at: string;
  /** The claim's anchor when the outcome was recorded; null when the claim had none. */
  anchor: HypothesisAnchor | null;
  source: HypothesisSource;
}

export interface HypothesisEntry<O extends LedgerOutcome = HypothesisOutcome> extends HypothesisOutcomeRecord<O> {
  /** Stable claim key from `relationRecords`. */
  key: string;
  /** Display only; never matched on. */
  claim: string;
  file: string;
  line: number;
  /** Earlier outcomes for the same key, newest first. */
  history: HypothesisOutcomeRecord<O>[];
}

/** An outcome recorded against a declared boundary's claim key. */
export type BoundaryEntry = HypothesisEntry<BoundaryOutcome>;
export type LedgerEntry = HypothesisEntry | BoundaryEntry;

export interface HypothesesLedger {
  schema: typeof HYPOTHESES_SCHEMA;
  anchor_hash_version: number;
  /** The claim-key scheme the entries are keyed under; absent means 1 (see migrateClaimKeys). */
  claim_key_version?: number;
  entries: LedgerEntry[];
}

export type HypothesesStatus = 'present' | 'absent' | 'corrupt';

export interface HypothesesRead {
  status: HypothesesStatus;
  ledger: HypothesesLedger | null;
  error?: string;
}

export function emptyHypotheses(): HypothesesLedger {
  return { schema: HYPOTHESES_SCHEMA, anchor_hash_version: ANCHOR_HASH_VERSION, claim_key_version: CLAIM_KEY_VERSION, entries: [] };
}

const EXPOSURE_OUTCOMES = new Set<string>(['confirmed', 'refuted']);
const BOUNDARY_OUTCOMES = new Set<string>(['supported', 'contradicted']);
const OUTCOMES = new Set<string>([...EXPOSURE_OUTCOMES, ...BOUNDARY_OUTCOMES]);

export const isBoundaryOutcome = (o: string): o is BoundaryOutcome => BOUNDARY_OUTCOMES.has(o);
export const isBoundaryEntry = (e: LedgerEntry): e is BoundaryEntry => isBoundaryOutcome(e.outcome);
export const isExposureEntry = (e: LedgerEntry): e is HypothesisEntry => EXPOSURE_OUTCOMES.has(e.outcome);

function isOutcomeRecord(v: unknown): v is HypothesisOutcomeRecord<LedgerOutcome> {
  if (!v || typeof v !== 'object') return false;
  const o = v as Record<string, unknown>;
  const anchor = o.anchor as Record<string, unknown> | null | undefined;
  const source = o.source as Record<string, unknown> | undefined;
  return OUTCOMES.has(String(o.outcome)) && typeof o.evidence === 'string' && typeof o.by === 'string' && typeof o.at === 'string'
    && (anchor === null || (!!anchor && typeof anchor === 'object' && typeof anchor.hash === 'string' && typeof anchor.scope === 'string'))
    && !!source && typeof source === 'object' && (source.kind === 'manual' || (source.kind === 'scan' && typeof source.scan_id === 'string' && typeof source.template_id === 'string'));
}

function isEntry(v: unknown): v is LedgerEntry {
  if (!isOutcomeRecord(v)) return false;
  const o = v as unknown as Record<string, unknown>;
  // One entry is one kind of claim: its history may not mix exposure and boundary outcomes.
  const family = isBoundaryOutcome(v.outcome);
  return typeof o.key === 'string' && typeof o.claim === 'string' && typeof o.file === 'string' && typeof o.line === 'number'
    && Array.isArray(o.history) && o.history.every(h => isOutcomeRecord(h) && isBoundaryOutcome(h.outcome) === family);
}

export function readHypotheses(root: string): HypothesesRead {
  const path = join(root, HYPOTHESES_FILE);
  if (!existsSync(path)) return { status: 'absent', ledger: null };
  let raw: string;
  try { raw = readFileSync(path, 'utf-8'); } catch (e) { return { status: 'corrupt', ledger: null, error: `unreadable: ${(e as Error).message}` }; }
  let data: unknown;
  try { data = JSON.parse(raw); } catch (e) { return { status: 'corrupt', ledger: null, error: `not JSON: ${(e as Error).message}` }; }
  if (!data || typeof data !== 'object') return { status: 'corrupt', ledger: null, error: 'not an object' };
  const o = data as Record<string, unknown>;
  if (o.schema !== HYPOTHESES_SCHEMA) return { status: 'corrupt', ledger: null, error: `schema ${JSON.stringify(o.schema ?? null)}, expected ${HYPOTHESES_SCHEMA}` };
  if (typeof o.anchor_hash_version !== 'number' || !Array.isArray(o.entries) || !o.entries.every(isEntry)) return { status: 'corrupt', ledger: null, error: 'entries do not match the schema' };
  if (o.claim_key_version !== undefined && typeof o.claim_key_version !== 'number') return { status: 'corrupt', ledger: null, error: 'claim_key_version is not a number' };
  return { status: 'present', ledger: { schema: HYPOTHESES_SCHEMA, anchor_hash_version: o.anchor_hash_version, ...(typeof o.claim_key_version === 'number' ? { claim_key_version: o.claim_key_version } : {}), entries: o.entries as LedgerEntry[] } };
}

/** Deterministic serialisation: entries by file, line, key. */
export function serializeHypotheses(ledger: HypothesesLedger): string {
  const entries = [...ledger.entries].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0)));
  const version = ledger.claim_key_version === undefined ? {} : { claim_key_version: ledger.claim_key_version };
  return JSON.stringify({ schema: ledger.schema, anchor_hash_version: ledger.anchor_hash_version, ...version, entries }, null, 2) + '\n';
}

export function writeHypotheses(root: string, ledger: HypothesesLedger): void {
  const path = join(root, HYPOTHESES_FILE);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, serializeHypotheses(ledger));
}
