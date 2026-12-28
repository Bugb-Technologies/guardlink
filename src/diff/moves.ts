/**
 * GuardLink Diff — a claim that moved with its file.
 *
 * The site-level comparisons a pull request gate runs key a claim by its file:
 * the unmitigated delta (`unmitigatedKey`, read by `diff --fail-on-new` and the
 * guardlink_diff tool) and the claim key `lint --since` diffs. Moving a file
 * therefore read as one site resolved and one new, and a pull request that
 * only moved a file was blocked for an exposure that was already there, tested
 * and reviewed.
 *
 * A move is the one change these keys cannot see through, and it is also the
 * shape a new exposure could hide behind. So a claim follows its file only
 * when all of this holds, and is reported as before otherwise:
 *
 *   - the file was renamed, as git or the bytes prove it (`getRenamedFiles`):
 *     never a copy, never two files that swapped places;
 *   - one old claim pairs with one new claim, never more: a second exposure of
 *     the same pair in the new file is new;
 *   - the same asset, threat and enclosing symbol;
 *   - the same code at the claim, both anchors read: for a claim on a
 *     declaration, equal anchor hashes (the declaration's tokens, not its
 *     comments); for a claim on the whole file, the whole file's code, its
 *     relative imports read as the modules they name (diff/module-code.ts);
 *   - the same controls: the file's claims on that pair — mitigations,
 *     acceptances, reproductions — are the same before and after, site for site;
 *   - a severity that did not go up.
 *
 * @comment -- "Pure functions over two models and a rename map; no I/O. The rename map is the only evidence that a file moved, and it comes from git or from identical bytes (diff/git.ts getRenamedFiles)"
 */
import type { ThreatModel, ThreatModelExposure, SourceLocation, Severity } from '../types/index.js';
import { normalizeRef } from '../parser/coverage.js';
import { relationRecords } from '../parser/claim-key.js';

/**
 * One renamed file: where it went, and whether its code is the same code
 * (diff/module-code.ts: every token alike once relative imports are read as
 * the modules they name). `sameCode` is what lets a claim on the whole file
 * follow it; a claim on one declaration needs only that declaration unchanged.
 */
export interface MovedFile { to: string; sameCode: boolean }

/** Old path → the file it became, relative to the project root, as the model's locations are. */
export type Renames = ReadonlyMap<string, MovedFile>;

/** The enclosing symbol a claim is sited at, or null for a file-level claim. */
export function siteSymbol(loc: SourceLocation): string | null {
  return loc.parent_symbol ?? loc.anchor?.symbol ?? null;
}

/**
 * True when `after` is the claim at `before`'s site, carried by a rename: the
 * file moved, the symbol is the same, and the code under the claim did not
 * change — the declaration's anchor hash for a claim on a declaration, the
 * whole file's code for a claim on the file. A claim with no readable anchor
 * on either side has no code to compare, so it never moves.
 */
export function sameCodeAcrossMove(before: SourceLocation, after: SourceLocation, renames: Renames): boolean {
  const moved = renames.get(before.file);
  if (!moved || moved.to !== after.file) return false;
  if (!before.anchor || !after.anchor || before.anchor.scope !== after.anchor.scope) return false;
  if (siteSymbol(before) !== siteSymbol(after)) return false;
  return before.anchor.hash === after.anchor.hash || (before.anchor.scope === 'file' && moved.sameCode);
}

const RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

/** The same severity, or a lower one. Unset to set, or set to unset, is a change. */
function notRaised(before: Severity | undefined, after: Severity | undefined): boolean {
  if (before === after) return true;
  return !!before && !!after && RANK[after] < RANK[before];
}

/**
 * What answers for one pair in one file: each mitigation, acceptance and
 * reproduction of that pair there, with its control, its site and the code it
 * is anchored to. Compared as a sorted list, so a control removed, added,
 * rewritten or moved to another handler during the move shows.
 */
function controlsInFile(model: ThreatModel, file: string, asset: string, threat: string, sameCode: boolean): string {
  const same = (r: { asset: string; threat: string; location: SourceLocation }) =>
    r.location.file === file && normalizeRef(r.asset) === normalizeRef(asset) && normalizeRef(r.threat) === normalizeRef(threat);
  // A control on the whole file is judged by the whole file's code, as a claim on it is.
  const code = (loc: SourceLocation) => (loc.anchor?.scope === 'file' && sameCode ? 'file' : loc.anchor?.hash ?? 'none');
  const at = (loc: SourceLocation) => `${siteSymbol(loc) ?? ''}@${code(loc)}`;
  return [
    ...(model.mitigations ?? []).filter(same).map(m => `mitigates ${normalizeRef(m.control ?? '')} ${at(m.location)}`),
    ...(model.acceptances ?? []).filter(same).map(a => `accepts ${a.accepted_by ?? ''} ${a.expires ?? ''} ${at(a.location)}`),
    ...(model.confirmed ?? []).filter(same).map(c => `confirmed ${at(c.location)}`),
  ].sort().join('\n');
}

export interface ExposureMatch {
  /** In `after` with no counterpart in `before`. */
  added: ThreatModelExposure[];
  /** In `before` with no counterpart in `after`. */
  removed: ThreatModelExposure[];
  /** Carried by a rename: the same exposure at its new path. */
  moved: { from: ThreatModelExposure; to: ThreatModelExposure }[];
}

/**
 * Match two lists of exposures site by site, one to one. `siteKey` is the
 * in-place identity (it names the file); an exposure it leaves unmatched may
 * then pair across a rename under the rules above. With no renames, this is
 * a one-to-one comparison by `siteKey` alone.
 */
export function matchExposures(
  beforeModel: ThreatModel, afterModel: ThreatModel,
  before: ThreatModelExposure[], after: ThreatModelExposure[],
  siteKey: (e: ThreatModelExposure) => string,
  renames?: Renames,
): ExposureMatch {
  // One to one: two exposures at one site are two, and a third one added there is new.
  const pool = new Map<string, ThreatModelExposure[]>();
  for (const e of before) pool.set(siteKey(e), [...(pool.get(siteKey(e)) ?? []), e]);
  const unmatched: ThreatModelExposure[] = [];
  for (const e of after) {
    const bucket = pool.get(siteKey(e));
    if (bucket && bucket.length > 0) bucket.shift(); else unmatched.push(e);
  }
  let left = [...pool.values()].flat();
  const moved: ExposureMatch['moved'] = [];
  const added: ThreatModelExposure[] = [];
  for (const e of unmatched) {
    const i = !renames || renames.size === 0 ? -1 : left.findIndex(b =>
      normalizeRef(b.asset) === normalizeRef(e.asset)
      && normalizeRef(b.threat) === normalizeRef(e.threat)
      && sameCodeAcrossMove(b.location, e.location, renames)
      && notRaised(b.severity, e.severity)
      && controlsInFile(beforeModel, b.location.file, b.asset, b.threat, renames.get(b.location.file)!.sameCode)
        === controlsInFile(afterModel, e.location.file, e.asset, e.threat, renames.get(b.location.file)!.sameCode));
    if (i < 0) { added.push(e); continue; }
    moved.push({ from: left[i], to: e });
    left = [...left.slice(0, i), ...left.slice(i + 1)];
  }
  return { added, removed: left, moved };
}

/**
 * Claim keys in `after` that are a claim of `before` carried by a rename: the
 * same claim key once the old file is read at its new path, the same verb, and
 * the same code under it (`sameCodeAcrossMove`). Keys are unique per model, so
 * each old claim carries to one new claim at most. `lint --since` leaves these
 * out of what the change added: a moved claim was written, reviewed and checked
 * before, and moving it writes nothing new.
 */
export function carriedClaimKeys(before: ThreatModel, after: ThreatModel, renames: Renames): Set<string> {
  const carried = new Set<string>();
  if (renames.size === 0) return carried;
  const atNewPath = new Map(relationRecords(before, file => renames.get(file)?.to ?? file)
    .filter(r => renames.has(r.location.file))
    .map(r => [r.key, r]));
  for (const r of relationRecords(after)) {
    const from = atNewPath.get(r.key);
    if (from && from.verb === r.verb && sameCodeAcrossMove(from.location, r.location, renames)) carried.add(r.key);
  }
  return carried;
}
