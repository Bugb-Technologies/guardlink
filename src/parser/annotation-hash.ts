/**
 * GuardLink — Annotation content hash (GL-101).
 *
 * A stable fingerprint of *what the annotations say*, so any consumer of a
 * derived artifact — an emitted .mmd, a synced CLAUDE.md block, an MCP response,
 * a cached model — can tell whether it still describes the current code.
 *
 * The hash covers annotation content and nothing else. Three exclusions carry
 * the design:
 *
 *   - **Line numbers.** Moving a function changes every line below it. A hash
 *     that flipped on reformatting would be warned about constantly and then
 *     ignored, which is worse than not having one.
 *   - **`origin_file` / `origin_line`.** These record *where the annotation was
 *     written* (the .gal sidecar) rather than what it says. Including them would
 *     make inline and external authoring of the same model hash differently,
 *     and that equality is the correctness test for the GL-507 migration.
 *   - **`parent_symbol`.** Captured only in external mode today, so including it
 *     would break the same equality.
 *
 * `location.file` *is* included: the same claim about a different file is a
 * different claim, and it resolves to the logical source path in both modes.
 *
 * Records are sorted before hashing, so reordering annotations within a file
 * does not change the result. They are sorted as a multiset — duplicates are
 * kept — so deleting one of two identical annotations still changes the hash.
 *
 * @flows ThreatModel -> #parser via computeAnnotationHash -- "Model content read for hashing"
 * @comment -- "Pure function; no I/O; deterministic across machines and annotation modes"
 * @assumes #parser -- "location.file is the logical source path in both inline and external mode (parse-file.ts resolves @source before the model is assembled)"
 * @comment -- "Excludes line, origin_file, origin_line and parent_symbol so inline and external authoring of the same model hash identically"
 * @comment -- "v2 adds @actor and @entitles records. Before that a migration could drop or rewrite every entitlement in a repo and the hash gate would still report the model unchanged — a silent all-clear, which is the failure mode the entitlement design exists to prevent (actor-entitlement design §2)"
 * @comment -- "Rows generated from agent configuration carry origin and are excluded: they have their own agent_config_hash, so config edits and annotation edits are judged stale independently"
 * @comment -- "v3 adds an acceptance's accepted_by and expires. Those two fields decide whether an acceptance still covers anything, so a hash that could not see them would call a renewed or re-signed governance decision 'unchanged'"
 */

import { createHash } from 'node:crypto';
import type { ThreatModel, SourceLocation } from '../types/index.js';

/**
 * Bump when the set of hashed fields changes. Two hashes are only comparable at
 * the same algorithm version, so it is part of the emitted string.
 */
export const ANNOTATION_HASH_VERSION = 3;

// Control characters, so that a description containing a pipe, a newline or any
// other printable byte cannot forge a boundary. Without a real field separator
// the fields (ab, c) and (a, bc) would produce the same record.
const FIELD_SEP = String.fromCharCode(1);
const RECORD_SEP = String.fromCharCode(2);

/** Normalize an optional string field to a stable representation. */
const s = (v: unknown): string => (v === undefined || v === null ? '' : String(v));

/** Path separators differ by platform; the annotation does not. */
const f = (file: string): string => s(file).replaceAll('\\', '/');

/** External refs are a set, not a sequence — order of `cwe:` tags is not content. */
const refs = (v: string[] | undefined): string => (v ? [...v].map(s).sort().join(',') : '');

function record(kind: string, ...fields: string[]): string {
  return [kind, ...fields].join(FIELD_SEP);
}

/**
 * Every `location` the model holds, across every relation.
 *
 * Listed by iterating the same collections `canonicalAnnotationRecords` does, so
 * a new relation added to the model shows up in both or neither.
 */
function everyLocation(model: ThreatModel): SourceLocation[] {
  // `?? []` throughout, for the reason `canonicalAnnotationRecords` states.
  return [
    ...(model.assets ?? []), ...(model.threats ?? []), ...(model.controls ?? []),
    ...(model.mitigations ?? []), ...(model.exposures ?? []), ...(model.confirmed ?? []), ...(model.verified ?? []),
    ...(model.acceptances ?? []), ...(model.transfers ?? []), ...(model.flows ?? []),
    ...(model.boundaries ?? []), ...(model.validations ?? []), ...(model.audits ?? []),
    ...(model.ownership ?? []), ...(model.data_handling ?? []), ...(model.assumptions ?? []),
    // MERGE: @actor and @entitles are anchored like any other annotation, so
    // they belong here too. `canonicalAnnotationRecords` gained them in v2;
    // this list is the D48 anchor hash and is separate, so it had to be told
    // as well. Without them a `@source … symbol:x` block holding only
    // entitlement rows contributed no anchor, and `migrate --to inline` would
    // have discarded it without counting it in what it refuses over.
    ...(model.actors ?? []), ...(model.entitlements ?? []), ...(model.tickets ?? []),
    ...(model.shields ?? []), ...(model.features ?? []), ...(model.comments ?? []),
    ...(model.artifacts ?? []),
  ].filter(r => !(r as { origin?: unknown }).origin).map(r => r?.location).filter(Boolean);
}

/**
 * Canonical, order-independent list of every annotation in the model.
 * Exported for tests and for callers that want to diff two models field by field.
 */
export function canonicalAnnotationRecords(model: ThreatModel): string[] {
  const out: string[] = [];
  // Every collection is read through `?? []`.
  //
  // `ThreatModel` declares most of them required, and `parseProject` always
  // populates them — but this function is now called from `generateSarif`, which
  // is a pure transform that callers hand hand-built models to, and half of them
  // carry only the two collections the case is about. A hash that throws on a
  // partial model would make stamping the export (R10) a crash risk in exactly
  // the places a partial model is legitimate. An absent collection contributes
  // no records, which is the same answer an empty one gives.

  for (const a of model.assets ?? []) {
    out.push(record('asset', s(a.id), (a.path ?? []).join('.'), s(a.description), f(a.location.file)));
  }
  for (const t of model.threats ?? []) {
    out.push(record('threat', s(t.id), s(t.canonical_name), s(t.severity), refs(t.external_refs), s(t.description), f(t.location.file)));
  }
  for (const c of model.controls ?? []) {
    out.push(record('control', s(c.id), s(c.canonical_name), s(c.description), f(c.location.file)));
  }
  for (const m of model.mitigations ?? []) {
    out.push(record('mitigates', s(m.asset), s(m.threat), s(m.control), s(m.description), f(m.location.file)));
  }
  for (const e of model.exposures ?? []) {
    out.push(record('exposes', s(e.asset), s(e.threat), s(e.severity), refs(e.external_refs), s(e.description), f(e.location.file)));
  }
  for (const c of model.confirmed ?? []) {
    out.push(record('confirmed', s(c.asset), s(c.threat), s(c.severity), refs(c.external_refs), s(c.description), f(c.location.file)));
  }
  // Like tickets, @verified records exist only where one is written, so a model
  // without one hashes as it did before the verb existed.
  for (const v of model.verified ?? []) {
    out.push(record('verified', s(v.asset), s(v.threat), refs(v.external_refs), s(v.description), f(v.location.file)));
  }
  // Ticket records exist only where @ticket is written, so a model without one
  // hashes exactly as it did before the verb existed. Moving a due date or
  // reassigning a ticket is an annotation change and moves the hash.
  for (const t of model.tickets ?? []) {
    out.push(record('ticket', s(t.asset), s(t.threat), s(t.ref), s(t.sla), s(t.assignee), s(t.due), s(t.description), f(t.location.file)));
  }
  // v3: `accepted_by` and `expires`. Without them, editing an acceptance's
  // signatory or pushing its expiry out by a year moved nothing the staleness
  // gate could see — and those two fields are the entire difference between a
  // decision and a deletion. Same failure the v2 note describes for @entitles,
  // on the verb that removes exposures from the export.
  for (const a of model.acceptances ?? []) {
    out.push(record('accepts', s(a.asset), s(a.threat), s(a.accepted_by), s(a.expires), s(a.description), f(a.location.file)));
  }
  for (const t of model.transfers ?? []) {
    out.push(record('transfers', s(t.threat), s(t.source), s(t.target), s(t.description), f(t.location.file)));
  }
  for (const fl of model.flows ?? []) {
    out.push(record('flows', s(fl.source), s(fl.target), s(fl.mechanism), s(fl.description), f(fl.location.file)));
  }
  // A declared direction is content: `from A to B` says which side is outside,
  // and `between A and B` does not. The marker is appended only to a directed
  // record, so every undirected boundary hashes exactly as it did before the
  // directed form existed and no version bump re-hashes existing models.
  for (const b of model.boundaries ?? []) {
    out.push(record('boundary', s(b.asset_a), s(b.asset_b), s(b.id), s(b.description), f(b.location.file), ...(b.directed ? ['directed'] : [])));
  }
  for (const v of model.validations ?? []) {
    out.push(record('validates', s(v.control), s(v.asset), s(v.description), f(v.location.file)));
  }
  for (const a of model.audits ?? []) {
    out.push(record('audit', s(a.asset), s(a.description), f(a.location.file)));
  }
  for (const o of model.ownership ?? []) {
    out.push(record('owns', s(o.owner), s(o.asset), s(o.description), f(o.location.file)));
  }
  for (const d of model.data_handling ?? []) {
    out.push(record('handles', s(d.classification), s(d.asset), s(d.description), f(d.location.file)));
  }
  // Rows generated from agent configuration (`origin`, SPEC §5.6) are not
  // annotations: they are hashed into `agent_config.agent_config_hash`, so the
  // two kinds of freshness are judged independently and editing a settings
  // file never reads as an annotation change.
  const annotated = <T extends { origin?: unknown }>(xs: T[] | undefined): T[] => (xs ?? []).filter(x => !x.origin);
  for (const ac of annotated(model.actors)) {
    out.push(record('actor', s(ac.id), s(ac.canonical_name), s(ac.description), f(ac.location.file)));
  }
  // An entitlement is hashed on its authored fields only. `inert` and `imprecise`
  // are derived (from citation, asset and threat) and `citation` is derived from
  // the description, so hashing them would double-count rather than detect more.
  for (const en of model.entitlements ?? []) {
    out.push(record('entitles', s(en.actor), s(en.canonical_capability), s(en.asset), s(en.threat), s(en.description), f(en.location.file)));
  }
  // Reach, effect and gate records exist only where those verbs are written, so
  // a model without them hashes exactly as it did before they existed.
  for (const r of annotated(model.reaches)) {
    out.push(record(r.agent ? 'agents' : 'reaches', s(r.actor), s(r.canonical_capability), s(r.asset), s(r.identity), s(r.description), f(r.location.file)));
  }
  for (const ef of annotated(model.effects)) {
    out.push(record('effects', s(ef.effect), s(ef.asset), s(ef.identity), s(ef.description), f(ef.location.file)));
  }
  for (const g of annotated(model.gates)) {
    out.push(record('gates', s(g.asset), s(g.approver), s(g.canonical_capability), s(g.description), f(g.location.file)));
  }
  for (const a of model.assumptions ?? []) {
    out.push(record('assumes', s(a.asset), s(a.description), f(a.location.file)));
  }
  for (const sh of model.shields ?? []) {
    out.push(record('shield', s(sh.reason), f(sh.location.file)));
  }
  for (const ft of model.features ?? []) {
    out.push(record('feature', s(ft.feature), s(ft.description), f(ft.location.file)));
  }
  for (const a of model.artifacts ?? []) {
    out.push(record('artifact', s(a.id), s(a.name), s(a.path), s(a.sha256), s(a.format), s(a.parent), s(a.description), f(a.location.file)));
  }
  for (const c of model.comments ?? []) {
    out.push(record('comment', s(c.description), f(c.location.file)));
  }

  // Multiset sort: duplicates survive, so deleting one of two identical
  // annotations still moves the hash.
  return out.sort();
}

/**
 * Content hash of the annotation set, as `sha256-v<version>:<hex>`.
 *
 * Identical for the same logical model regardless of authoring mode, file order,
 * annotation order within a file, or surrounding code.
 */
export function computeAnnotationHash(model: ThreatModel): string {
  const digest = createHash('sha256')
    .update(canonicalAnnotationRecords(model).join(RECORD_SEP))
    .digest('hex');
  return `sha256-v${ANNOTATION_HASH_VERSION}:${digest}`;
}

// ─── The anchoring, hashed separately (D48) ──────────────────────────

/**
 * D48 — the second hash, and why there has to be one.
 *
 * `computeAnnotationHash` excludes `parent_symbol` on purpose, and that
 * exclusion is load-bearing: it is what makes inline and external authoring of
 * the same model hash identically, which is GL-507's migration gate.
 *
 * The cost showed up as a defect. `guardlink migrate --to inline --to external`
 * on a repo that was born external discards every `symbol:` anchor — inline mode
 * has nowhere to keep one, and `serialiseGal` correctly refuses to invent one on
 * the way back. Measured on the expense-api corpus: 21 anchors before, 0 after.
 * The migration printed `✓ annotation_hash unchanged` both ways, truthfully,
 * because the hash cannot see the field the migration deleted. The safety net
 * had a hole in exactly the place the operation it guards operates.
 *
 * So the anchoring gets its own hash instead of being folded into that one.
 * Two hashes, two questions:
 *
 *   annotation_hash   what do the annotations SAY?   mode-invariant, by design
 *   anchor_hash       where are they ANCHORED?       mode-dependent, by nature
 *
 * Keeping them separate is what lets both be honest. Folding anchors into
 * `annotation_hash` would make a mode migration always look like a model change
 * and would break GL-507; leaving anchors unhashed makes their destruction
 * invisible. Neither is acceptable, and neither is necessary.
 *
 * This also fixes the class rather than the instance: any future field that a
 * migration can drop, and that `annotation_hash` deliberately ignores, belongs
 * here and becomes visible the moment it is added.
 */
export const ANCHOR_HASH_VERSION = 1;

/**
 * Every anchored SITE in the model, as `file:symbol`, sorted and deduplicated.
 *
 * A set rather than a multiset, which is the one place this differs from
 * `canonicalAnnotationRecords`. An anchor is a fact about a site, not about an
 * annotation: five annotations under one `@source … symbol:find_expenses` are
 * five annotations at one anchor. Counting them five times would report a
 * corpus with 21 `symbol:` headers as having lost 105 anchors, and would also
 * make a D41 duplicate header read as a second anchor rather than a duplicate.
 */
export function canonicalAnchorRecords(model: ThreatModel): string[] {
  const out = new Set<string>();
  for (const loc of everyLocation(model)) {
    if (!loc.parent_symbol) continue;
    out.add(record('anchor', f(loc.file), s(loc.parent_symbol)));
  }
  return [...out].sort();
}

/** How many `@source` blocks carry a symbol anchor. */
export function countAnchors(model: ThreatModel): number {
  return canonicalAnchorRecords(model).length;
}

/**
 * Hash of the anchoring, as `anchor-v<version>:<hex>`.
 *
 * Deliberately NOT comparable across annotation modes — an inline repo has no
 * anchors and hashes the empty set. That is the point: a change here across a
 * migration is a real loss, not noise.
 */
export function computeAnchorHash(model: ThreatModel): string {
  const digest = createHash('sha256')
    .update(canonicalAnchorRecords(model).join(RECORD_SEP))
    .digest('hex');
  return `anchor-v${ANCHOR_HASH_VERSION}:${digest}`;
}

/** The anchors present in `before` and absent from `after`, as `file:symbol`. */
export function lostAnchors(before: ThreatModel, after: ThreatModel): string[] {
  const kept = new Set(canonicalAnchorRecords(after));
  return canonicalAnchorRecords(before)
    .filter(r => !kept.has(r))
    .map(r => r.split(FIELD_SEP).slice(1).join(':'));
}
