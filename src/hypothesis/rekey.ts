/**
 * GuardLink — rewrite both ledgers under the current claim-key scheme.
 *
 * Readers re-key a ledger from an earlier scheme in memory (migrateClaimKeys),
 * and every write saves it re-keyed, so most repositories never need this.
 * It exists for the one case a reader cannot recover: a version-1 key is a
 * digest over every external ref, so once a pointer ref on a claim is edited
 * the claim's old key can no longer be recomputed, and an entry still stored
 * under it reads as an orphan. Running this BEFORE pointer refs are edited
 * moves every entry to a key that the edit does not change.
 *
 * It changes keys and the version stamp only: no entry is added, dropped,
 * re-verified or re-dated, and a ledger already at the current version, an
 * absent one, or a corrupt one is left exactly as it is.
 *
 * @exposes #cli to #arbitrary-write [low] cwe:CWE-73 -- "rekeyLedgers() rewrites .guardlink/verified.json and .guardlink/hypotheses.json under the root the caller resolved; low because both paths are fixed and only claim keys and the version stamp change"
 * @mitigates #cli against #arbitrary-write using #path-validation -- "Both paths are the fixed LEDGER_FILE and HYPOTHESES_FILE joined to root; nothing in an entry chooses where a file goes"
 * @flows LedgerFile -> #cli via rekeyLedgers -- "Both ledgers read for re-keying"
 * @flows #cli -> LedgerFile via rekeyLedgers -- "Both ledgers written back with keys and version changed, nothing else"
 * @comment -- "A corrupt ledger is reported and skipped, never rebuilt: the same rule verify and the hypothesis writers follow"
 */
import type { ThreatModel } from '../types/index.js';
import { CLAIM_KEY_VERSION, migrateClaimKeys } from '../parser/claim-key.js';
import { readLedger, writeLedger, LEDGER_FILE } from '../parser/ledger.js';
import { readHypotheses, writeHypotheses, HYPOTHESES_FILE } from './ledger.js';

export interface RekeyResult {
  file: string;
  /** `current`: already at CLAIM_KEY_VERSION. `rekeyed`: rewritten (or would be, on a dry run). */
  status: 'absent' | 'corrupt' | 'current' | 'rekeyed';
  /** The version the file was keyed under before; null when absent or corrupt. */
  from: number | null;
  /** Entries whose key changed. */
  changed: number;
  entries: number;
}

function result(file: string, status: RekeyResult['status'], from: number | null = null, changed = 0, entries = 0): RekeyResult {
  return { file, status, from, changed, entries };
}

function count(before: { key: string }[], after: { key: string }[]): number {
  const kept = new Set(before.map(e => e.key));
  return after.filter(e => !kept.has(e.key)).length;
}

/** Re-key verified.json and hypotheses.json against `model`; writes nothing when `dryRun`. */
export function rekeyLedgers(root: string, model: ThreatModel, dryRun = false): RekeyResult[] {
  const out: RekeyResult[] = [];

  const v = readLedger(root);
  if (v.status !== 'present') out.push(result(LEDGER_FILE, v.status));
  else {
    const from = v.ledger!.claim_key_version ?? 1;
    if (from >= CLAIM_KEY_VERSION) out.push(result(LEDGER_FILE, 'current', from, 0, v.ledger!.entries.length));
    else {
      const next = migrateClaimKeys(v.ledger!, model);
      if (!dryRun) writeLedger(root, next);
      out.push(result(LEDGER_FILE, 'rekeyed', from, count(v.ledger!.entries, next.entries), next.entries.length));
    }
  }

  const h = readHypotheses(root);
  if (h.status !== 'present') out.push(result(HYPOTHESES_FILE, h.status));
  else {
    const from = h.ledger!.claim_key_version ?? 1;
    if (from >= CLAIM_KEY_VERSION) out.push(result(HYPOTHESES_FILE, 'current', from, 0, h.ledger!.entries.length));
    else {
      const next = migrateClaimKeys(h.ledger!, model);
      if (!dryRun) writeHypotheses(root, next);
      out.push(result(HYPOTHESES_FILE, 'rekeyed', from, count(h.ledger!.entries, next.entries), next.entries.length));
    }
  }
  return out;
}
