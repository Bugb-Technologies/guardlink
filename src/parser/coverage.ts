/**
 * GuardLink — is this exposure covered? (D36)
 *
 * One predicate, called by every surface that answers that question. Before this
 * module there were seven independent copies of `${asset}::${threat}` — in
 * `validate.ts` (twice), `diff/engine.ts`, `workspace/merge.ts`, `mcp/context.ts`
 * and `mcp/lookup.ts` (twice) — four of which did not normalise `#` off a ref, so
 * `#db` and `db` were different assets in `diff` and agreed in `validate`. A diff
 * that disagrees with validate about what is covered is its own bug.
 *
 * ── The rule ────────────────────────────────────────────────────────
 *
 * A mitigation (or acceptance) covers an exposure when they name the same asset
 * and the same threat, UNLESS the two records are sited in the same file and
 * either both carry a sidecar `symbol:` and those differ, or both are sited
 * and the mitigation's site does not enclose the exposure's (SPEC §3.6.1,
 * `handler-scope.ts` `coverageSite`). A mitigation on `update_order` does not
 * answer for the same pair on `get_order` and `delete_order` beside it, and
 * the safe branch of a handler does not answer for its vulnerable branch.
 *
 * A mitigation in a DIFFERENT FILE covers, because that is the shape a real
 * control has: the filter lives at the trust boundary and the exposure lives
 * downstream of it — with one exception, where the exposure's own file shows
 * otherwise: every same-pair `@mitigates` in that file sits at a sibling
 * handler, none at this one (see "Per-handler evidence" below).
 *
 * ── The one asymmetry: an acceptance is not a mitigation ────────────
 *
 * An acceptance additionally has to be sited in the SAME FILE as the exposure,
 * and must not have expired. Both rules live in `acceptance.ts` and are applied
 * here, at the single predicate, so `ci`, `validate`, `sarif`, the dashboard and
 * MCP cannot disagree about what an acceptance reaches.
 *
 * The asymmetry is deliberate and it is the whole of it. A control is code: it
 * runs, and it really can defend a handler in another file — the measured
 * argument below is against tightening that, 6 of 6. An acceptance is a person
 * saying "I read this risk here and I sign for it", and that claim does not
 * travel to a file they never opened. Measured on NodeGoat: one `@accepts` at
 * `app/data/user-dao.js:17` silenced the identical pair at
 * `artifacts/db-reset.js:12` as well, in the gate and in the SARIF cxg probes
 * from. Scoping it can only ever RE-OPEN a finding, never hide one.
 *
 * ── Why not simply add the symbol to the key ────────────────────────
 *
 * Because it cries wolf, and an alarm that cries wolf gets ignored. Measured on
 * this repo, simulated as migrated to external mode (61 `@source` blocks):
 * requiring symbol equality moves 16 unmitigated exposures to 22, and ALL SIX of
 * the newly-flagged are cross-file controls that genuinely cover their exposure —
 *
 *   #parser → #path-traversal   parse-file.ts   ← #glob-filtering  parse-project.ts
 *   #tui    → #api-key-exposure tui/index.ts    ← #key-redaction   tui/config.ts
 *   #diff   → #cmd-injection    diff/index.ts   ← #input-sanitize  diff/git.ts
 *
 * — a 6-of-6 false-positive rate on exactly the class the tightening would add.
 * The glob filter in `parse-project.ts` really does run upstream of `parse-file.ts`.
 *
 * ── Why same-file-different-symbol is the honest discriminator ──────
 *
 * It is the only configuration in which the author has demonstrably distinguished
 * two sites and attached the control to one of them. An author annotating one
 * file, who anchors `@exposes` to `find_expenses` and `@mitigates` to
 * `insert_expense`, has said in the model that these are different places. Today
 * the second silently answers for the first. Cross-file carries no such evidence:
 * "the control is over there and reaches here" is the normal reading, and we must
 * not guess otherwise without a call graph, which GuardLink does not have.
 *
 * The narrowing is therefore evidence-driven, not a granularity change. It can
 * only ever REMOVE coverage, never add it, and only where the author's own
 * anchors contradict the claim.
 *
 * ── What this does NOT fix ──────────────────────────────────────────
 *
 * A cross-file mitigation still covers every exposure on its asset and threat in
 * a file that claims the pair nowhere else. If expense-api's bound INSERT lived
 * in `queries.py` rather than beside the injectable SELECT, `find_expenses`
 * would still read as mitigated. Closing that needs to know whether a control
 * actually reaches a site, which is a call graph, which is a different and much
 * larger design. This rule fixes the class where the model already contains the
 * evidence, and no more. Said plainly here so nobody reads D36 as fully closed.
 *
 * ── Per-handler evidence in the exposure's own file ─────────────────
 *
 * The one place a cross-file claim yields. A class-booking API carried
 * `@mitigates #classes against #role using #staff-only` on `create_class`,
 * `update_class` and `roster`, each of which depends on `require_staff`, and
 * `@exposes` on `delete_class`, which does not; `require_staff` itself in
 * `auth.py` carried a `@mitigates` for the same pair. That last claim covered
 * `delete_class` from another file, and a planted missing role check left the
 * open list. The author had already shown, in `classes.py`, that the control is
 * applied handler by handler there — and not at `delete_class`.
 *
 * So: when every same-pair `@mitigates` in the exposure's file sits at a
 * SIBLING — its anchor contradicts the exposure's, and it is not inside the
 * exposure's own handler — no claim from another file covers the exposure
 * either. Any control counts as that evidence, not only the cross-file one's:
 * the author has placed the pair handler by handler in this file. A mitigation
 * inside the exposure's own handler does not count: it is part of that handler,
 * not a sign that the control lives elsewhere.
 *
 * Chosen by measurement, open exposures on 32 local corpora (inline and
 * external, 27 with exposures), before → after, every newly open one read:
 *
 *   the rule as first stated (any same-file claim elsewhere)   +34, 2 wrong
 *   this rule (siblings only, nested excluded)                 +33, 0 wrong
 *   same control only                                          +10, and 22 of
 *                                                              the right ones
 *                                                              stay hidden
 *
 * The two the first statement got wrong carried the same control's `@mitigates`
 * on a statement inside the exposed handler; both are mitigated. The 33 this
 * rule opens include controls their own authors call absent or off by default,
 * present defects that only an unrelated control in another crate covered, a
 * read-any-report BOLA covered by another view file's owner check, and the
 * planted role check above. This repository: 21 → 21.
 *
 * ── Exposed and mitigated at one site ───────────────────────────────
 *
 * An `@exposes` and a `@mitigates` for one pair at one site — one doc block,
 * one `@source` block — stays covered. It is the documented way to say "exposed
 * here, and defended here": 641 such pairs on the same corpora, 163 of the 178
 * exposures in this repository. Re-opening them would be 641 false alarms; a
 * warning on each, 641 warnings. What makes one of them a contradiction is only
 * the mitigation's own words ("Covers title and starts_at only, not ref"), and
 * coverage never reads prose, so `validate` warns instead
 * (`findPartialMitigations`, `partial-mitigation`): 10 hits on those corpora,
 * each a mitigation its author called partial.
 *
 * ── Confirmations follow the place ──────────────────────────────────
 *
 * A `@confirmed` reaches the exposure it sits beside: same pair, same file and
 * anchors that agree (`confirmationsFor`) — the acceptance's place rule, since a
 * reproduction, like a signature, is a record of the code it was run against.
 * It used to reach every exposure of its pair, so one reproduced IDOR showed an
 * untested IDOR in another handler, or another file, as confirmed, and one
 * `@confirmed` in a large model marked 36 others confirmed. It is not coverage:
 * a confirmed exposure stays open until a control covers it.
 *
 * ── How an author says "this covers the whole asset" ────────────────
 *
 * Write the `@mitigates` in the file's module header inline, or omit `symbol:`
 * from the `@source` header in a sidecar — a file-level mitigation is an
 * asset-level statement and is never narrowed. No new syntax was needed, which is
 * why none was added.
 *
 * ── Handler scope, inline ───────────────────────────────────────────
 *
 * Inline annotations carry no `parent_symbol`, so until handler scope this rule
 * was inert in every inline repository, and one `@mitigates` on one handler
 * cleared the same pair on every sibling handler in the file — in `validate`,
 * `ci` and the SARIF a scanner probes from. The structure layer already anchors
 * every inline annotation to the code beneath it; handler scope reads that
 * anchor. Measured before landing: 0 exposures change state on this repository
 * (16 → 16) and 0 on the external-mode expense-api fixture (11 → 11), because
 * every same-pair exposure and mitigation in both sits in a module header or a
 * different file.
 *
 * ── Sidecar statements: two branches of one handler ─────────────────
 *
 * Reported from Bravos's SDR flow on VAmPI (external mode): `get_by_title`
 * carries `@exposes #books to <threat>` on the vulnerable branch (title-only
 * lookup, `@source line:53 symbol:get_by_title`) and `@mitigates` for the same
 * pair on the safe branch (owner-scoped lookup, `line:65`, same symbol). Both
 * anchored to the whole function, so the handler-scope check saw one site and
 * the safe branch covered the leak — in validate, diff's
 * newUnmitigatedExposures, ci, SARIF, MCP and the dashboard.
 *
 * An inline comment in a handler is already anchored to the statement beneath
 * it, so the inline form of that file was never wrong; only the sidecar lost the
 * line. The fix sites a sidecar claim at the statement its `line:` names inside
 * its `symbol:` (`location.statement`, structure layer), for coverage only. The
 * rule is the one inline already applied, not a new one, and like everything
 * else here it can only subtract coverage.
 *
 * Chosen by measurement over two candidates. The other — compare the BRANCH a
 * claim sits in (the statement list enclosing it) rather than the statement —
 * would forgive a guard written at the top of a handler, but measured on the
 * inline corpora below it re-covers juice-shop server.ts:464 (anonymous POST
 * /api/Feedbacks binds a caller-chosen UserId) with the `/api/Feedbacks/:id`
 * authorisation beside it in the same route-registration function — a real,
 * reachable break that the statement rule correctly keeps open. Measured
 * before landing, unmitigated before → after:
 *
 *   corpus (mode)                     sited  unmitigated
 *   guardlink (inline)                    0   21 → 21
 *   account-bugb (external)               2    0 → 0
 *   bugb-black-marketing-webapp (ext)    18    1 → 1
 *   bugb-web-sso (external)              18    1 → 1
 *   dungbeetle-bravos-demo (external)     0   21 → 21
 *   expense-api fixture (external)        0   11 → 11
 *   bravos_observability (external)       0   36 → 36
 *   joseph / joseph-cs (inline)           0    6 → 6, 3 → 3
 *   temporal (inline)                     0  141 → 141
 *   juice-shop (inline)                   0  118 → 118
 *   specter-v1 (inline)                   0    7 → 7
 *   DVWA (inline) / VAmPI (inline)        0  149 → 149, 14 → 14
 *   vampi-branches fixture (external)     2    0 → 1   the reported break
 *
 * And the rule's false-alarm rate where it already ran: across every inline
 * corpus above, exactly two exposures are open only because a same-pair
 * control sits at another statement of the same handler (juice-shop
 * server.ts:464 above, and routes/login.ts:19, where TOTP for 2FA accounts does
 * not stop the SQL-injection login as an account without it). Both are real.
 *
 * @flows ThreatModel -> #parser via isCovered -- "Every unmitigated-exposure answer in the product routes through this predicate"
 * @comment -- "Inline annotations never carry parent_symbol (parse-file.ts populates it only from @source); they are sited by handler scope instead, read from the structure-layer anchor, so the rule now applies in inline repos too"
 * @comment -- "A location with no anchor (anchors: false, an unreadable file, a model from before anchors) is file-level and never narrowed — unknown can only fail to narrow, never invent a site"
 * @comment -- "ticketStatusResolver joins a @ticket to its pair's sites here, beside the coverage predicate, so the ticket state every surface shows comes from the one coverage answer"
 * @comment -- "Sidecar claims are sited at location.statement when their line: points inside their symbol:, so two branches of one handler are two sites in external mode as they already were inline; measured 0 state changes on 16 real corpora before landing"
 * @comment -- "Narrowing is one-directional by construction: coversExposure starts from the (asset, threat) match the old key computed and only ever subtracts. A refactor that made it additive would be a silent-wrong-answer path in the opposite direction"
 * @comment -- "Per-handler evidence also only subtracts: mitigationsFor drops cross-file claims when every same-pair claim in the exposure's file sits at a sibling handler; it never adds one. Measured +33 open on 32 corpora, every one read and right"
 * @comment -- "confirmationsFor joins a @confirmed to the exposures it sits beside (same pair, same file, agreeing anchors), so hypothesis, MCP lookup and the dashboard stop showing an untested exposure as confirmed because its pair was reproduced elsewhere"
 */

import type {
  ThreatModel, ThreatModelExposure, ThreatModelMitigation, ThreatModelAcceptance,
  ThreatModelConfirmed, ThreatModelTicket, SourceLocation, CoverageStats,
} from '../types/index.js';
import { canonicaliser } from './canonical-ref.js';
import { acceptanceCovers, isQualified, sameFile, type AcceptancePolicy } from './acceptance.js';
import { countAnnotations } from './feature-filter.js';
import { coverageSite, scopeEncloses } from './handler-scope.js';

/** Strip a leading `#` and case so `#sqli`, `sqli` and `SQLi` compare equal. */
export function normalizeRef(ref: string): string {
  return (ref ?? '').replace(/^#/, '').toLowerCase();
}

/** The shape every coverage participant shares: an asset, a threat, a site. */
export interface SitedRelation {
  asset: string;
  threat: string;
  location: SourceLocation;
}

/**
 * True when `cover`'s anchor contradicts `exposure`'s — the one configuration in
 * which a same-(asset, threat) statement does not answer for this site.
 *
 * Same file only, and BOTH sides must be sited. Two ways to be sited:
 *
 *   - a `@source … symbol:` name (`parent_symbol`), external mode — the names
 *     must differ;
 *   - a handler scope (SPEC §3.7, `handler-scope.ts`) — the code the annotation
 *     is attached to, resolved by the structure layer in BOTH modes. The cover's
 *     handler must enclose the exposure's: the same handler, or a class around
 *     the method. A sibling handler does not.
 *
 * A pair where only one side is sited carries no evidence that the author
 * distinguished the sites, so it stays covered. That is the conservative
 * reading, and it is what keeps a module-header mitigation, a partially-migrated
 * or hand-written sidecar, and a model loaded without anchors from producing a
 * flood.
 */
function anchorsContradict(cover: SitedRelation, exposure: SitedRelation): boolean {
  if (cover.location.file !== exposure.location.file) return false;
  const a = cover.location.parent_symbol;
  const b = exposure.location.parent_symbol;
  if (a && b && a !== b) return true;
  // Sites, not just handlers: a sidecar claim whose `line:` points inside its
  // `symbol:` is sited at that statement, as the inline comment would be.
  const outer = coverageSite(cover.location);
  const inner = coverageSite(exposure.location);
  return !!outer && !!inner && !scopeEncloses(outer, inner);
}

/**
 * True when `m`, a same-pair claim in the exposure's own file, sits at a SIBLING
 * of the exposure: the author placed it at another handler (its anchor
 * contradicts the exposure's) and not inside the exposure's own handler. A
 * mitigation on a statement inside the exposure's handler is part of that
 * handler — it narrows nothing about where a control lives — so it is no
 * evidence that the author applied the control handler by handler.
 */
function atSibling(m: SitedRelation, exposure: SitedRelation): boolean {
  if (!anchorsContradict(m, exposure)) return false;
  const inner = coverageSite(m.location);
  const outer = coverageSite(exposure.location);
  return !(inner && outer && scopeEncloses(outer, inner));
}

/**
 * Does this mitigation or acceptance cover this exposure?
 *
 * `assetKey` canonicalises the asset dimension (D47). Pass the model's
 * canonicaliser to resolve a dotted path to its `#id`; omit it and asset refs
 * compare on `normalizeRef` alone, which is the pre-D47 behaviour and is what
 * a caller holding two relations but no model gets.
 *
 * Pairwise only: the per-handler evidence rule needs every claim in the
 * exposure's file, so a caller holding a model asks `buildCoverageIndex`, which
 * is the answer every surface reports.
 */
export function coversExposure(
  cover: SitedRelation,
  exposure: SitedRelation,
  assetKey: (ref: string) => string = normalizeRef,
): boolean {
  return assetKey(cover.asset) === assetKey(exposure.asset)
    && normalizeRef(cover.threat) === normalizeRef(exposure.threat)
    && !anchorsContradict(cover, exposure);
}

/**
 * Does this `@confirmed` reach this exposure? The pairwise form of the index's
 * `confirmationsFor`, for a caller holding two records and no model: the same
 * pair, anchors that agree, and the same file.
 */
export function confirmsExposure(
  confirmed: SitedRelation,
  exposure: SitedRelation,
  assetKey: (ref: string) => string = normalizeRef,
): boolean {
  return coversExposure(confirmed, exposure, assetKey) && sameFile(confirmed.location, exposure.location);
}

/**
 * Coverage answers for one model, computed once.
 *
 * Callers used to build a `Set` of pair keys; a Set cannot express a rule that
 * depends on both sides, so this returns predicates instead. The pair index is
 * still used to keep the common case linear — only candidates that already match
 * on (asset, threat) are ever compared site by site.
 */
export interface CoverageIndex {
  isMitigated(exposure: SitedRelation): boolean;
  isAccepted(exposure: SitedRelation): boolean;
  /** Mitigated OR accepted — what "not in the unmitigated list" means. */
  isCovered(exposure: SitedRelation): boolean;
  /** The mitigations that actually cover this exposure, for reporting controls. */
  mitigationsFor(exposure: SitedRelation): ThreatModelMitigation[];
  /** The acceptances that actually cover this exposure: same file, not expired. */
  acceptancesFor(exposure: SitedRelation): ThreatModelAcceptance[];
  /**
   * The `@confirmed` records that reach this exposure: same pair, same file,
   * and anchors that do not contradict — the acceptance's place rule, because a
   * reproduction, like a signature, is a record of the code it sits beside.
   * Not coverage: a confirmed exposure is still open until a control covers it.
   */
  confirmationsFor(exposure: SitedRelation): ThreatModelConfirmed[];
  isConfirmed(exposure: SitedRelation): boolean;
}

/**
 * True when two claims are sited at one and the same place: the same file and
 * the same coverage site (SPEC §3.6.1), or both file-level in that file. The
 * `@exposes` + `@mitigates` written together in one doc block or one `@source`
 * block is this shape — the documented way to say "exposed here, and defended
 * here" — so it is a reading aid for diagnostics, never a coverage rule.
 */
export function sameSite(a: SitedRelation, b: SitedRelation): boolean {
  if (!sameFile(a.location, b.location)) return false;
  const sa = coverageSite(a.location);
  const sb = coverageSite(b.location);
  if (!sa || !sb) return !sa && !sb;
  return sa.start_line === sb.start_line && sa.end_line === sb.end_line;
}

/** No namespace — the single-repo answer, and the default everywhere but merge. */
const NO_SCOPE = (): string => '';

function pairKey(
  r: SitedRelation,
  assetKey: (ref: string) => string,
  scope: (r: SitedRelation) => string,
): string {
  return `${scope(r)} ${assetKey(r.asset)}::${normalizeRef(r.threat)}`;
}

function indexByPair<T extends SitedRelation>(
  rows: T[],
  assetKey: (ref: string) => string,
  scope: (r: SitedRelation) => string,
): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const r of rows) {
    const key = pairKey(r, assetKey, scope);
    const bucket = map.get(key);
    if (bucket) bucket.push(r); else map.set(key, [r]);
  }
  return map;
}

export interface CoverageOptions {
  /**
   * The clock the expiry check reads. A parameter rather than a call to
   * `new Date()` inside the predicate so a test can pin it, and so one `ci` run
   * cannot classify two acceptances against two different midnights.
   */
  now?: Date;
  /**
   * A namespace two relations must share before they are allowed to join.
   *
   * Empty string for every relation in a single-repo model, which is why the
   * default is a constant and why nothing outside `workspace/merge.ts` passes
   * it. It exists for the one model that is not one repository: after
   * `combineModels`, two teams' independently declared `#listing` are the same
   * string, and a `@mitigates` naming one of them answered for both — a real
   * finding disappearing because two teams picked the same word (mark 8).
   *
   * Expressed as a key rather than a predicate so the pair index stays linear.
   * Like the anchor rule above it can only ever REMOVE coverage, never add it.
   */
  scope?: (r: SitedRelation) => string;
  /**
   * When set, an acceptance that fails this policy stops covering anything.
   *
   * Off by default, and that default is the design. Scope and expiry are facts
   * about an annotation and are always applied; QUALITY is policy, and policy
   * driving the SARIF export would mean raising `min_justification` by ten
   * characters silently re-opens findings in someone's pentest queue. So the
   * gate — and only the gate — passes this, which is where R2c puts it:
   * `guardlink ci` refuses to count an acceptance that fails the rule.
   */
  policy?: AcceptancePolicy;
}

export function buildCoverageIndex(model: ThreatModel, opts: CoverageOptions = {}): CoverageIndex {
  // D47: `#db` and `Svc.Db` are one asset when the model declares
  // `@asset Svc.Db (#db)`. `guardlink_graph` resolved both to one node and
  // coverage did not, so a mitigation written in dotted form left its exposure
  // reading unmitigated and the two tools disagreed about the same model.
  //
  // This is the ONE direction of change that can hide a vulnerability, so it is
  // deliberately the narrowest resolver that fixes it: built from DECLARED
  // assets only, two keys each (id and dotted path), and any unknown ref falls
  // through to its bare form — exactly the pre-D47 behaviour. Two refs collapse
  // only where the model itself says they name the same declared asset.
  //
  // Measured before landing: 0 exposures change state on expense-api (11 → 11),
  // guardlink (16 → 16) or specter-v1 (1 → 1). It adds no coverage on any real
  // corpus; it removes a disagreement.
  const assetKey = canonicaliser(model);
  const scope = opts.scope ?? NO_SCOPE;
  const now = opts.now ?? new Date();
  const mitigations = indexByPair(model.mitigations as unknown as SitedRelation[] as ThreatModelMitigation[], assetKey, scope);
  // An acceptance the gate has already refused never reaches the index, so
  // "does this cover?" and "does this count?" cannot answer differently.
  const eligible = opts.policy
    ? model.acceptances.filter(a => isQualified(a, opts.policy, now))
    : model.acceptances;
  const acceptances = indexByPair(eligible as unknown as SitedRelation[] as ThreatModelAcceptance[], assetKey, scope);
  const confirmations = indexByPair((model.confirmed ?? []) as unknown as SitedRelation[] as ThreatModelConfirmed[], assetKey, scope);

  const matching = <T extends SitedRelation>(index: Map<string, T[]>, e: SitedRelation): T[] => {
    const bucket = index.get(pairKey(e, assetKey, scope));
    if (!bucket) return [];
    const ambiguous = new Set((model.application?.conflicts ?? []).map(c => c.id.toLowerCase()));
    if ([e.asset, e.threat].some(ref => ambiguous.has(normalizeRef(ref)))) return [];
    return bucket.filter(c => !anchorsContradict(c, e) && !('control' in c && typeof c.control === 'string' && ambiguous.has(normalizeRef(c.control))));
  };

  // A control the author applied handler by handler in this exposure's own
  // file, at sibling sites only, does not reach it from another file either:
  // see "Per-handler evidence in the exposure's own file" above.
  const mitigationsFor = (e: SitedRelation): ThreatModelMitigation[] => {
    const found = matching(mitigations, e);
    if (found.length === 0 || found.some(m => sameFile(m.location, e.location))) return found;
    const local = (mitigations.get(pairKey(e, assetKey, scope)) ?? []).filter(m => sameFile(m.location, e.location));
    return local.length > 0 && local.every(m => atSibling(m, e)) ? [] : found;
  };

  const isMitigated = (e: SitedRelation) => mitigationsFor(e).length > 0;
  // Same (asset, threat) match as a mitigation, then the two rules that are only
  // an acceptance's: it must be sited in this exposure's file, and it must not
  // have lapsed. See `acceptance.ts` for why the file and not the pair.
  const acceptancesFor = (e: SitedRelation) => matching(acceptances, e)
    .filter(a => acceptanceCovers(a, e.location, now));
  const isAccepted = (e: SitedRelation) => acceptancesFor(e).length > 0;
  const confirmationsFor = (e: SitedRelation) => matching(confirmations, e)
    .filter(c => sameFile(c.location, e.location));

  return {
    isMitigated,
    isAccepted,
    isCovered: e => isMitigated(e) || isAccepted(e),
    mitigationsFor,
    acceptancesFor,
    confirmationsFor,
    isConfirmed: e => confirmationsFor(e).length > 0,
  };
}

/** Exposures with no covering `@mitigates` and no covering `@accepts`. */
export function findUnmitigatedExposures(model: ThreatModel, opts: CoverageOptions = {}): ThreatModelExposure[] {
  const index = buildCoverageIndex(model, opts);
  return model.exposures.filter(e => !index.isCovered(e));
}

/**
 * Where the risk behind a `@ticket` stands now.
 *
 * `open` while any `@exposes` or `@confirmed` site of the pair is uncovered;
 * `mitigated` once every site is covered and at least one by a control;
 * `accepted` when every site is covered by acceptances alone; `unexposed` when
 * the model declares no site for the pair at all. `confirmed` is reported
 * beside the state rather than folded into it: a ticket's question is "is the
 * work done?", and a reproduced finding that has since gained a control is
 * exactly the ticket a developer should be asked about closing.
 */
export type TicketState = 'open' | 'mitigated' | 'accepted' | 'unexposed';

export interface TicketStatus {
  state: TicketState;
  /** The pair carries a `@confirmed`: someone reproduced it. */
  confirmed: boolean;
  /** How many `@exposes`/`@confirmed` sites the pair has. */
  sites: number;
}

/**
 * One resolver for every ticket in the model. A ticket names a PAIR, not a
 * site, so it is matched to every site of the pair whatever file it sits in —
 * tickets are often collected in one place, away from the code they track.
 */
export function ticketStatusResolver(
  model: ThreatModel, opts: CoverageOptions = {},
): (ticket: Pick<ThreatModelTicket, 'asset' | 'threat'>) => TicketStatus {
  const assetKey = canonicaliser(model);
  const index = buildCoverageIndex(model, opts);
  const key = (r: { asset: string; threat: string }) => `${assetKey(r.asset)}::${normalizeRef(r.threat)}`;
  const sites = new Map<string, { site: SitedRelation; confirmed: boolean }[]>();
  const add = (site: SitedRelation, confirmed: boolean) => {
    const k = key(site);
    const bucket = sites.get(k);
    if (bucket) bucket.push({ site, confirmed }); else sites.set(k, [{ site, confirmed }]);
  };
  for (const e of model.exposures ?? []) add(e, false);
  for (const c of model.confirmed ?? []) add(c, true);

  return (ticket) => {
    const bucket = sites.get(key(ticket)) ?? [];
    const confirmed = bucket.some(b => b.confirmed);
    if (bucket.length === 0) return { state: 'unexposed', confirmed, sites: 0 };
    if (bucket.some(b => !index.isCovered(b.site))) return { state: 'open', confirmed, sites: bucket.length };
    const state = bucket.some(b => index.isMitigated(b.site)) ? 'mitigated' : 'accepted';
    return { state, confirmed, sites: bucket.length };
  };
}

/**
 * The tickets recorded against a site's pair — the other direction of the same
 * join, for surfaces that start from a finding (SARIF, the exposures page).
 */
export function ticketsForResolver(
  model: ThreatModel,
): (site: Pick<SitedRelation, 'asset' | 'threat'>) => ThreatModelTicket[] {
  const assetKey = canonicaliser(model);
  const key = (r: { asset: string; threat: string }) => `${assetKey(r.asset)}::${normalizeRef(r.threat)}`;
  const byPair = new Map<string, ThreatModelTicket[]>();
  for (const t of model.tickets ?? []) {
    const bucket = byPair.get(key(t));
    if (bucket) bucket.push(t); else byPair.set(key(t), [t]);
  }
  return (site) => byPair.get(key(site)) ?? [];
}

/**
 * Exposures covered ONLY by `@accepts` — the risk is real and no control is in
 * place, a human simply signed for it.
 */
export function findAcceptedExposures(model: ThreatModel, opts: CoverageOptions = {}): ThreatModelExposure[] {
  const index = buildCoverageIndex(model, opts);
  return model.exposures.filter(e => index.isAccepted(e) && !index.isMitigated(e));
}

// ─── What "coverage" means, said once (D42, D49) ─────────────────────

/**
 * D42/D49 — the coverage numbers, described rather than inferred.
 *
 * `CoverageStats` used to hold three fields whose names invited a reading the
 * data did not support: `total_symbols` was never computed and was permanently
 * 0, `annotated_symbols` counted ANNOTATIONS not symbols, and `coverage_percent`
 * is FILE coverage with no arithmetic relationship to either. `types/index.ts`
 * documented all three correctly — and those doc comments do not travel with
 * the JSON, so every consumer that believed the field names got it wrong:
 *
 *   tui/commands.ts   printed `Coverage: 105/0 symbols (100%)`
 *   workspace/merge.ts recomputed percent as annotated/total, and since total is
 *                      always 0 the `: 0` fallback was the only branch that ever
 *                      ran — two repos at 89% merged to a workspace at 0%
 *
 * A contract expressed only where the consumer cannot see it is not a contract.
 * This is that contract as a function: it names the numerator, the denominator
 * and the unit, so nothing downstream has to infer a denominator.
 *
 * Model version 1.2.0 has since done the reshaping this paragraph used to
 * defer: `total_symbols` and `unannotated_critical` are gone rather than
 * shipped as fabricated constants, and `annotated_symbols` is now
 * `annotation_count`. This function stays, because naming the numerator, the
 * denominator and the unit is still worth doing at the point of render.
 */
export interface CoverageDescription {
  /** The only coverage GuardLink actually computes. */
  kind: 'file';
  annotatedFiles: number;
  sourceFiles: number;
  /** annotatedFiles / sourceFiles, as a whole percent. 0 when there are no files. */
  percent: number;
  /** Annotations parsed. NOT a numerator for `percent` — a separate quantity. */
  annotations: number;
}

/** File coverage as a whole percent. The one place this division happens. */
export function fileCoveragePercent(annotatedFiles: number, sourceFiles: number): number {
  return sourceFiles > 0 ? Math.round((annotatedFiles / sourceFiles) * 100) : 0;
}

/** Coverage as something a caller can render without guessing what it counts. */
export function describeCoverage(model: ThreatModel): CoverageDescription {
  const annotatedFiles = model.annotated_files.length;
  const sourceFiles = model.source_files;
  return {
    kind: 'file',
    annotatedFiles,
    sourceFiles,
    percent: fileCoveragePercent(annotatedFiles, sourceFiles),
    annotations: annotationCount(model),
  };
}

/**
 * The same description, narrowed to a set of root-relative path prefixes.
 *
 * `guardlink ci --scope services/api` says "this pipeline owns services/api",
 * and a coverage floor that answered for the whole monorepo would let a fully
 * annotated `web/` carry an untouched `services/api/` over the bar — the
 * vacuous pass the floor exists to close, reappearing one level up.
 *
 * An empty or absent `scope` delegates to {@link describeCoverage} rather than
 * recomputing, so an unscoped run reports the model's own number and cannot
 * disagree with the dashboard, the report or `status` about it.
 *
 * The scoped denominator is `annotated_files ∪ unannotated_files`, which is
 * every file the parser placed. It can be a hair under `source_files`, whose
 * set also carries scanned files inside `.guardlink/` that carry no
 * annotations; those are never under a caller's scope prefix anyway, and the
 * division itself still happens in exactly one place.
 */
export function describeCoverageUnder(
  model: ThreatModel,
  scope: string[] | null | undefined,
  matches: (file: string, scope: string[]) => boolean,
): CoverageDescription {
  if (!scope || scope.length === 0) return describeCoverage(model);
  const annotated = model.annotated_files.filter(f => matches(f, scope));
  const placed = new Set([...annotated, ...model.unannotated_files.filter(f => matches(f, scope))]);
  return {
    kind: 'file',
    annotatedFiles: annotated.length,
    sourceFiles: placed.size,
    percent: fileCoveragePercent(annotated.length, placed.size),
    // Annotations, not files. `annotations_parsed` is a project-wide scalar
    // with no per-file breakdown, so it would report the whole repository's
    // total under any narrowing; `countAnnotations` finds the rows by shape,
    // which is the same counter `filterByFeature` uses for the same reason.
    annotations: countAnnotations(model, new Set(annotated)),
  };
}

// ─── Reading a model that predates the 1.2.0 coverage reshape ────────

/**
 * The pre-1.2.0 `coverage` block, as it still exists in report JSON on disk.
 *
 * Model version 1.1.0 spelled the annotation count `annotated_symbols` and
 * shipped two permanently-constant fields beside it. A 1.5.0 binary reading a
 * 1.4.5 repo's `threat-model.json` gets this shape, and nothing about the JSON
 * announces which it is — `version` is on the model, and no consumer reads it.
 */
interface LegacyCoverage {
  annotated_symbols?: unknown;
  total_symbols?: unknown;
  unannotated_critical?: unknown;
}

/**
 * The annotation count from any model, whichever coverage shape it carries.
 *
 * Reads the current field, then the 1.1.0 spelling, then falls back to the
 * count of annotations the model itself reports. Only a model carrying none of
 * the three yields 0 — which is the one case where 0 is the truth rather than
 * a fabrication.
 *
 * This exists because `+= undefined` is `NaN` and `JSON.stringify(NaN)` is
 * `null`: merging one pre-1.2.0 report produced `"annotation_count": null` in
 * the workspace output, silently, exit 0. Coalescing to 0 at the arithmetic
 * would have stopped the NaN by inventing a zero for a repo that had a real
 * count — swapping a loud wrong number for a quiet one.
 */
export function annotationCount(model: Pick<ThreatModel, 'coverage' | 'annotations_parsed'>): number {
  const coverage = (model.coverage ?? {}) as CoverageStats & LegacyCoverage;
  if (typeof coverage.annotation_count === 'number' && Number.isFinite(coverage.annotation_count)) {
    return coverage.annotation_count;
  }
  if (typeof coverage.annotated_symbols === 'number' && Number.isFinite(coverage.annotated_symbols)) {
    return coverage.annotated_symbols;
  }
  return Number.isFinite(model.annotations_parsed) ? model.annotations_parsed : 0;
}

/**
 * Rewrite a model's `coverage` into the current shape, in place.
 *
 * Applied at the one point where a model arrives from disk rather than from
 * the parser (`loadReportJson`), so every downstream consumer — combine,
 * totals, both dashboards, the diff markdown — sees one shape and none of them
 * needs to know the old one existed.
 */
export function normalizeCoverage<T extends ThreatModel>(model: T): T {
  const count = annotationCount(model);
  const percent = model.coverage?.coverage_percent;
  model.coverage = {
    annotation_count: count,
    coverage_percent: typeof percent === 'number' && Number.isFinite(percent)
      ? percent
      : fileCoveragePercent((model.annotated_files ?? []).length, model.source_files ?? 0),
  };
  return model;
}
