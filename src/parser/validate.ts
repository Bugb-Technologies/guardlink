/**
 * GuardLink — Shared validation helpers.
 *
 * Extracted from cli/index.ts and tui/commands.ts to eliminate duplication
 * and ensure consistent validation logic across all entry points.
 *
 * @mitigates #parser against #tag-collision using #prefix-ownership -- "findDanglingRefs ensures #id refs resolve to definitions"
 * @comment -- "@confirmed refs validated same as @exposes for asset and threat"
 * @comment -- "findUnresolvedBoundarySides errors on a directed @boundary whose outer or inner side names no declared asset and no @flows endpoint, so a declared direction cannot point consumers at nothing"
 * @comment -- "findUndeclaredActors / findInertEntitlements implement the two mechanical @entitles checks from docs/prd/actor-entitlement-design.md §3.7 — both typo-class; entitlement intent is not machine-checkable"
 * @comment -- "findTicketDiagnostics errors on a @ticket due date that is no calendar day and warns on a ticket whose pair the model never declares exposed — a typo in the threat or asset would otherwise track nothing"
 * @comment -- "findUndeclaredActors also covers the actor on @agents/@reaches and the approver on @gates; findAgentReachConflicts errors when one actor is written under both @agents and @reaches, because which verb names an actor is what says whether it is an agent"
 * @comment -- "findPartialMitigations reads a description, as lint's evidence check does, and only to warn: coverage never reads prose, so no wording can open or close a finding in ci, SARIF or the gate"
 */

import {
  isConventionalGalPath, sourceFileForGal, galPathFor, offConventionMessage,
} from './gal-path.js';
// MERGE: `ThreatModelExposure` left with main's findUnmitigatedExposures /
// findAcceptedExposures — those were the old pair-keyed pair, and D36/D57 moved
// both to parser/coverage.ts, which this file now re-exports from (below).
import { computeAnnotationHash } from './annotation-hash.js';
import { describeHiddenUnicode, type HiddenUnicodeHit } from '../agentconfig/hidden-unicode.js';
import type { ThreatModel, ParseDiagnostic, SourceLocation } from '../types/index.js';
import { normalizeName } from './normalize.js';
import { canonicaliser } from './canonical-ref.js';
import { entitlementDemotionBlockers } from './parse-project.js';
import { actorResolver } from './reach.js';
import { parseExpiry } from './acceptance.js';
import { ticketStatusResolver, buildCoverageIndex, sameSite } from './coverage.js';

/**
 * Find all dangling #id references in the threat model.
 * A dangling ref is a #id used in a relationship/lifecycle annotation
 * that was never defined via @asset, @threat, @control, or @boundary.
 */
export function findDanglingRefs(model: ThreatModel): ParseDiagnostic[] {
  const diagnostics: ParseDiagnostic[] = [];
  if (model.application && !model.application.receipt.currency?.reasonCodes.includes('legacy-provenance-missing')) {
    return model.application.references.filter(r => r.state !== 'resolved').map(r => ({
      level: r.state === 'ambiguous' ? 'error' : 'warning', code: r.state === 'unchecked' ? 'linked-ref' : 'dangling-ref',
      file: `${model.application!.receipt.members.find(m => m.id === r.memberId)?.relativePath ?? r.memberId}/${r.file}`, line: r.line,
      message: r.state === 'unchecked' ? `Linked reference ${r.tag}: not checked because selected member data is unavailable.` : r.state === 'ambiguous' ? `Ambiguous reference ${r.tag}: conflicting declarations in ${r.owners.join(', ')}; no definition was selected.` : `Dangling reference ${r.tag}: not defined in any selected member.`,
    }));
  }

  // Collect all defined IDs
  const definedIds = new Set<string>();
  for (const a of model.assets) if (a.id) definedIds.add(a.id);
  for (const t of model.threats) if (t.id) definedIds.add(t.id);
  for (const c of model.controls) if (c.id) definedIds.add(c.id);
  for (const b of model.boundaries) if (b.id) definedIds.add(b.id);
  for (const ac of model.actors || []) if (ac.id) definedIds.add(ac.id);
  // Assets the config reader declares for its generated rows (SPEC §5.6). The
  // entitlement that closes a coding agent's reach names them.
  for (const a of model.agent_config?.assets || []) definedIds.add(a.id.replace(/^#/, ''));

  const checkedRefs = new Set<string>();
  const checkRef = (ref: string, loc: { file: string; line: number }) => {
    checkedRefs.add(`${ref}:${loc.file}:${loc.line}`);
    if (ref.startsWith('#')) {
      const id = ref.slice(1);
      if (!definedIds.has(id)) {
        const linked = model.external_refs?.find(r => r.tag === ref && r.location.file === loc.file && r.location.line === loc.line);
        const resolved = linked?.resolution === 'resolved';
        const unchecked = linked && linked.resolution !== 'unresolved' && !resolved;
        diagnostics.push({
          level: 'warning',
          code: resolved || unchecked ? 'linked-ref' : 'dangling-ref',
          message: resolved
            ? `Linked reference: #${id} is defined in sibling ${linked.defined_in?.join(', ')}; resolved at merge, coverage is not checked here.`
            : unchecked
              ? `Linked reference: #${id} is not defined locally; sibling resolution not checked for ${linked.unchecked_members?.join(', ') || linked.inferred_repo || 'linked members'}. Run guardlink validate --workspace with sibling checkouts present.`
              : `Dangling reference: #${id} is never defined${linked ? ' in any linked member checked' : ''}`,
          file: loc.file,
          line: loc.line,
        });
      }
    }
  };

  // Relationship annotations — check both threat/control AND asset refs
  for (const m of model.mitigations) {
    checkRef(m.asset, m.location);
    checkRef(m.threat, m.location);
    if (m.control) checkRef(m.control, m.location);
  }
  for (const e of model.exposures) {
    checkRef(e.asset, e.location);
    checkRef(e.threat, e.location);
  }
  for (const c of model.confirmed || []) {
    checkRef(c.asset, c.location);
    checkRef(c.threat, c.location);
  }
  for (const v of model.verified || []) {
    checkRef(v.asset, v.location);
    checkRef(v.threat, v.location);
  }
  for (const t of model.tickets || []) {
    checkRef(t.asset, t.location);
    checkRef(t.threat, t.location);
  }
  for (const a of model.acceptances) {
    checkRef(a.asset, a.location);
    checkRef(a.threat, a.location);
  }
  for (const t of model.transfers) {
    checkRef(t.threat, t.location);
    checkRef(t.source, t.location);
    checkRef(t.target, t.location);
  }
  for (const f of model.flows) {
    checkRef(f.source, f.location);
    checkRef(f.target, f.location);
  }
  for (const b of model.boundaries) {
    checkRef(b.asset_a, b.location);
    checkRef(b.asset_b, b.location);
  }

  // Entitlements — the actor ref is checked by findUndeclaredActors (an error,
  // not a warning), so only the two join clauses are checked here. `against
  // <threat>` is checked for the same reason every other threat ref is: a claim
  // naming a threat nobody declared joins no finding, and a typo in that slot is
  // the silent miss §9 exists to prevent. Omitting the clause is fine (§9.3);
  // naming a threat that does not exist is not.
  for (const en of model.entitlements || []) {
    if (en.asset) checkRef(en.asset, en.location);
    if (en.threat) checkRef(en.threat, en.location);
  }

  // Reach, effect and gate. Actors (the reaching actor, the approver) are
  // checked by findUndeclaredActors, as on @entitles; assets and identities here.
  // Rows generated from agent configuration name the assets the config reader
  // declares in `agent_config.assets` (SPEC §5.6), not annotations: nobody
  // wrote them, so nobody can fix them, and they are not checked here.
  for (const r of (model.reaches || []).filter(x => !x.origin)) {
    if (r.asset) checkRef(r.asset, r.location);
    if (r.identity) checkRef(r.identity, r.location);
  }
  for (const ef of (model.effects || []).filter(x => !x.origin)) {
    checkRef(ef.asset, ef.location);
    if (ef.identity) checkRef(ef.identity, ef.location);
  }
  for (const g of (model.gates || []).filter(x => !x.origin)) checkRef(g.asset, g.location);

  // Lifecycle annotations — check asset refs
  for (const v of model.validations) {
    checkRef(v.control, v.location);
    checkRef(v.asset, v.location);
  }
  for (const a of model.audits) checkRef(a.asset, a.location);
  for (const o of model.ownership) checkRef(o.asset, o.location);
  for (const h of model.data_handling) checkRef(h.asset, h.location);
  for (const a of model.assumptions) checkRef(a.asset, a.location);

  for (const ref of model.external_refs ?? []) {
    if (!checkedRefs.has(`${ref.tag}:${ref.location.file}:${ref.location.line}`)) checkRef(ref.tag, ref.location);
  }
  return diagnostics;
}

/**
 * Find directed `@boundary from <outer> to <inner>` annotations naming a side the
 * model cannot place.
 *
 * A direction is only worth declaring if a reader can act on it: a test probes
 * the inner side from the outer one, and the SARIF export states both as graph
 * nodes. A side that names nothing — a typo, a renamed asset — still parses and
 * still exports as `basis: "declared"`, so consumers would trust a direction
 * pointing at no component. That is why this is an error, where a dangling ref
 * on an undirected boundary is a warning: the undirected form claims no side.
 *
 * A side resolves when it is:
 *   - a `#tag` that a declared `@asset` defines as its id;
 *   - any other name that is a declared asset's path, or an endpoint some `@flows`
 *     names (an undeclared endpoint such as `Client` is how the model writes the
 *     outside, SPEC §3.2).
 * A repository-qualified `#repo.tag` belongs to another repository and is
 * resolved by `guardlink merge`, not here. Undirected boundaries are not checked.
 */
export function findUnresolvedBoundarySides(model: ThreatModel): ParseDiagnostic[] {
  const key = canonicaliser(model);
  const assetIds = new Set<string>();
  const names = new Set<string>();
  for (const a of model.assets ?? []) {
    if (a.id) assetIds.add(a.id.toLowerCase());
    names.add(key(a.path.join('.')));
  }
  for (const f of model.flows ?? []) {
    names.add(key(f.source));
    names.add(key(f.target));
  }
  const resolves = (ref: string): boolean => {
    if (ref.startsWith('#')) {
      const id = ref.slice(1);
      const external = model.external_refs?.find(r => r.tag === ref);
      return id.includes('.') || assetIds.has(id.toLowerCase()) || !!(external && (external.resolution === 'not_checked' || (external.resolution === 'resolved' && external.definition_kinds?.includes('asset'))));
    }
    return names.has(key(ref));
  };

  const diagnostics: ParseDiagnostic[] = [];
  for (const b of model.boundaries ?? []) {
    if (!b.directed) continue;
    const unresolved = [['outer', b.asset_a], ['inner', b.asset_b]].filter(([, ref]) => !resolves(ref));
    if (unresolved.length === 0) continue;
    diagnostics.push({
      level: 'error',
      code: 'unresolved-boundary-side',
      message: `@boundary from ${b.asset_a} to ${b.asset_b}${b.id ? ` (#${b.id})` : ''} declares a direction, but its `
        + `${unresolved.map(([role, ref]) => `${role} side ${ref}`).join(' and ')} `
        + `${unresolved.length === 1 ? 'resolves' : 'resolve'} to no declared @asset and no @flows endpoint. `
        + 'Declare it with @asset, name it in the @flows that crosses the boundary, or correct the reference.',
      file: b.location.file,
      line: b.location.line,
    });
  }
  return diagnostics;
}

/**
 * Coverage lives in `coverage.ts` — one predicate for the whole product (D36).
 * Re-exported here because every existing caller imports it from this module.
 */
export { findUnmitigatedExposures, findAcceptedExposures, normalizeRef } from './coverage.js';
import { normalizeRef } from './coverage.js';

/**
 * Find annotations naming an actor that was never declared with @actor: the
 * actor on `@entitles`, `@agents` and `@reaches`, and the approver on `@gates`.
 *
 * This is one of the two mechanical checks §3.7 of the actor/entitlement design
 * calls for — both are typo-class. Neither can verify *intent*: whether an actor
 * really is entitled to a capability is a statement about purpose that no check
 * can derive from the code. It is an error rather than a warning because an
 * entitlement pointing at a non-existent principal can never be joined
 * downstream, so it is silently inoperative — the failure mode this design is
 * built to avoid. The same holds for a reach: one naming a misspelt actor joins
 * no entitlement and reads as unentitled for a principal that does not exist,
 * and a gate whose approver is nobody is not a gate.
 */
export function findUndeclaredActors(model: ThreatModel): ParseDiagnostic[] {
  const diagnostics: ParseDiagnostic[] = [];

  const declared = new Set<string>();
  for (const ac of model.actors || []) {
    if (ac.id) declared.add(ac.id);
    declared.add(ac.canonical_name);
  }

  const check = (actor: string, claim: string, location: SourceLocation) => {
    const bare = normalizeRef(actor);
    if (declared.has(bare) || declared.has(normalizeName(bare))) return;
    const external = model.external_refs?.find(r => r.tag === actor);
    if (external && (external.resolution === 'not_checked' || (external.resolution === 'resolved' && external.definition_kinds?.includes('actor')))) return;
    diagnostics.push({
      level: 'error',
      code: 'undeclared-actor',
      message: `${claim} names actor ${actor} which is never declared with @actor`,
      file: location.file,
      line: location.line,
    });
  };

  for (const en of model.entitlements || []) check(en.actor, '@entitles', en.location);
  for (const r of model.reaches || []) check(r.actor, r.agent ? '@agents' : '@reaches', r.location);
  for (const g of model.gates || []) check(g.approver, '@gates', g.location);

  return diagnostics;
}

/**
 * Find actors named under both `@agents` and `@reaches`.
 *
 * Writing `@agents` about an actor is what marks it as an LLM agent; `@reaches`
 * is the same claim for every other principal. An actor under both verbs is
 * therefore both an agent and not one, and every check that keys on agents
 * (the injection-to-tool routes among them) would answer differently depending
 * on which line it read. It is an error, reported on each `@reaches` line,
 * because the fix is to choose one verb for the actor.
 */
export function findAgentReachConflicts(model: ThreatModel): ParseDiagnostic[] {
  const actorKey = actorResolver(model);
  const agentLines = new Map<string, SourceLocation>();
  for (const r of model.reaches || []) {
    const key = actorKey(r.actor);
    if (r.agent && !agentLines.has(key)) agentLines.set(key, r.location);
  }

  const diagnostics: ParseDiagnostic[] = [];
  for (const r of model.reaches || []) {
    if (r.agent) continue;
    const agentAt = agentLines.get(actorKey(r.actor));
    if (!agentAt) continue;
    diagnostics.push({
      level: 'error',
      code: 'agent-reach-conflict',
      message: `@reaches names ${r.actor}, which @agents marks as an agent at ${agentAt.file}:${agentAt.line}. `
        + 'An actor is an agent or it is not: write @agents for an LLM agent and @reaches for every other principal.',
      file: r.location.file,
      line: r.location.line,
    });
  }
  return diagnostics;
}

/**
 * Find @entitles annotations that cite no authorization code (§3.4).
 *
 * These are inert: parsed, exported, and ignored by downstream triage. Reported
 * as a warning rather than an error — the annotation is well-formed, it simply
 * has no effect until someone points it at the code that grants the privilege.
 */
export function findInertEntitlements(model: ThreatModel): ParseDiagnostic[] {
  const diagnostics: ParseDiagnostic[] = [];

  for (const en of model.entitlements || []) {
    if (!en.inert) continue;
    diagnostics.push({
      level: 'warning',
      code: 'inert-entitlement',
      message: `@entitles ${en.actor} to ${en.capability} cites no authorization code — inert, will not demote any finding. Add a file:line pointer to the authz check in the description.`,
      file: en.location.file,
      line: en.location.line,
    });
  }

  return diagnostics;
}

/**
 * Find @entitles annotations that join nothing, because `on <asset>` or
 * `against <threat>` is missing (§9.3).
 *
 * Reported for the same reason `findInertEntitlements` reports an uncited claim:
 * it parses, it looks like it works, and it does nothing. Triage holds an
 * (asset, threat) pair, so a claim missing either half can never match one —
 * writing it is wasted effort the author has no other way to discover. Kept
 * separate from the inert check so the message can name the missing half rather
 * than saying "ineffective" and leaving the author to guess which.
 */
export function findImpreciseEntitlements(model: ThreatModel): ParseDiagnostic[] {
  const diagnostics: ParseDiagnostic[] = [];
  // An entitlement whose only job is to close a coding agent's configured reach
  // (SPEC §5.6) has no finding to demote: a missing threat is not a defect there.
  const configReach = new Set((model.reaches || []).filter(r => r.origin)
    .map(r => `${normalizeRef(r.actor)}::${r.canonical_capability}`));

  for (const en of model.entitlements || []) {
    const missing = entitlementDemotionBlockers(en).filter(b => b !== 'uncited')
      .filter(b => !(b === 'no-threat' && configReach.has(`${normalizeRef(en.actor)}::${en.canonical_capability}`)));
    if (missing.length === 0) continue;
    const needs = missing
      .map(b => (b === 'no-asset' ? 'on <asset>' : 'against <threat>'))
      .join(' and ');
    diagnostics.push({
      level: 'warning',
      code: 'imprecise-entitlement',
      message:
        `@entitles ${en.actor} to ${en.capability} is missing ${needs}, so it joins no finding `
        + 'and will not demote anything. Triage matches on (actor, asset, threat).',
      file: en.location.file,
      line: en.location.line,
    });
  }

  return diagnostics;
}

/**
 * The words with which a mitigation says it covers only part of what it sits
 * beside: "Partial: …", "partial control", "partially mitigates", "covers X
 * only, not Y", "does not cover". Deliberately narrow — "not only", "only
 * partly read" and a description that merely mentions incomplete DATA are not
 * a mitigation describing itself. Measured on 32 local corpora, 641 same-site
 * exposed-and-mitigated pairs: 10 hits, each a mitigation its author called
 * partial, and none in this repository. A looser word list ("only", "partly",
 * "not covered") read 255 and 14, with three of the 14 not self-descriptions.
 */
const PARTIAL_MITIGATION = /^\W*partial(?:ly)?\b|\bpartial (?:control|fix|mitigation|coverage|defen[cs]e)\b|\bpartially (?:mitigat|cover|address|fix)|\bonly,? not\b|\bdoes(?: not|n['’]t) cover\b/i;

/**
 * A `@mitigates` that sits at the same site as an `@exposes` it covers, and
 * whose own text says it covers only part of it (SPEC §3.6.1).
 *
 * An `@exposes` and a `@mitigates` for one pair written together — one doc
 * block, one `@source` block — is the documented way to say "exposed here, and
 * defended here", and it is how almost every such pair in real models reads, so
 * the site alone proves nothing and coverage keeps it covered. When the
 * mitigation's own words say it is partial, the model contradicts itself and the
 * exposure reads as mitigated while its author says it is not. That is said
 * here, at the mitigation, rather than decided in coverage, because coverage
 * never reads prose: a description cannot open or close a finding in `ci`.
 */
export function findPartialMitigations(model: ThreatModel): ParseDiagnostic[] {
  const coverage = buildCoverageIndex(model);
  const seen = new Set<object>();
  const diagnostics: ParseDiagnostic[] = [];
  for (const e of model.exposures) {
    for (const m of coverage.mitigationsFor(e)) {
      if (seen.has(m) || !sameSite(m, e) || !PARTIAL_MITIGATION.test(m.description ?? '')) continue;
      seen.add(m);
      diagnostics.push({
        level: 'warning',
        code: 'partial-mitigation',
        message: `@mitigates ${m.asset} against ${m.threat} says it covers only part of the @exposes beside it, yet it makes that exposure read as mitigated. `
          + 'Until the control covers all of it, replace this @mitigates with an @audit that names what it leaves open',
        file: m.location.file,
        line: m.location.line,
      });
    }
  }
  return diagnostics;
}

/**
 * Find @accepts annotations where the accepted asset has no corresponding @audit.
 * Risk acceptance without an audit trail is a governance concern — the acceptance
 * may be rubber-stamped (e.g., by an AI agent) rather than a deliberate human decision.
 */
export function findAcceptedWithoutAudit(model: ThreatModel): ParseDiagnostic[] {
  const diagnostics: ParseDiagnostic[] = [];

  // Build set of audited assets (normalized)
  const auditedAssets = new Set<string>();
  for (const a of model.audits) {
    auditedAssets.add(normalizeRef(a.asset));
  }

  for (const acc of model.acceptances) {
    const assetNorm = normalizeRef(acc.asset);
    if (!auditedAssets.has(assetNorm)) {
      diagnostics.push({
        level: 'warning',
        code: 'accepted-without-audit',
        message: `@accepts ${acc.threat} on ${acc.asset} without @audit — risk acceptance should be paired with @audit for traceability`,
        file: acc.location.file,
        line: acc.location.line,
      });
    }
  }

  return diagnostics;
}

/**
 * The two mechanical `@ticket` checks.
 *
 * `until 2026-02-30` is an error: the grammar accepts the shape, and an SLA date
 * that is no day can never say whether a ticket is overdue. A ticket on a pair
 * no `@exposes` or `@confirmed` declares is a warning: the ticket is real, but
 * the model does not hold the risk it tracks, which is usually a typo in the
 * threat or asset. Dangling refs are `findDanglingRefs`' job.
 */
export function findTicketDiagnostics(model: ThreatModel): ParseDiagnostic[] {
  const tickets = model.tickets || [];
  if (tickets.length === 0) return [];
  const diagnostics: ParseDiagnostic[] = [];
  const status = ticketStatusResolver(model);
  for (const t of tickets) {
    if (t.due && !parseExpiry(t.due)) {
      diagnostics.push({
        level: 'error',
        code: 'ticket-malformed-due',
        message: `@ticket ${t.ref}: until ${t.due} is not a calendar date — write a real YYYY-MM-DD so the SLA can be read`,
        file: t.location.file,
        line: t.location.line,
      });
    }
    if (status(t).state === 'unexposed') {
      diagnostics.push({
        level: 'warning',
        code: 'ticket-without-exposure',
        message: `@ticket ${t.ref} tracks ${t.threat} on ${t.asset}, but no @exposes or @confirmed declares that pair — check the threat and asset, or add the exposure`,
        file: t.location.file,
        line: t.location.line,
      });
    }
  }
  return diagnostics;
}

/**
 * Warn about `.gal` sidecars that are not where the convention says they should be.
 *
 * Enforced by warning, never by refusing to parse. An off-convention file still
 * contributes every annotation it carries — silently dropping a developer's work
 * because it sits in the wrong directory is precisely the failure GL-503 fixed,
 * and reintroducing it as "enforcement" would be worse, not better.
 */
export function findOffConventionGalFiles(model: ThreatModel): ParseDiagnostic[] {
  // Group every annotation by the sidecar it was written in.
  const byOrigin = new Map<string, Set<string>>();
  for (const location of allLocations(model)) {
    const origin = location.origin_file;
    if (!origin) continue;
    if (!byOrigin.has(origin)) byOrigin.set(origin, new Set());
    byOrigin.get(origin)!.add(location.file);
  }

  const diagnostics: ParseDiagnostic[] = [];
  for (const [origin, sources] of [...byOrigin.entries()].sort()) {
    if (isConventionalGalPath(origin)) {
      // On-convention, but does it annotate the file it claims to? A sidecar at
      // annotations/src/a.ts.gal carrying @source blocks for src/b.ts parses
      // fine and is a maintenance trap.
      const expected = sourceFileForGal(origin);
      const strays = [...sources].filter(s => s !== expected);
      if (strays.length > 0) {
        diagnostics.push({
          level: 'warning',
          code: 'stray-gal-source',
          message: `\`${origin}\` is the sidecar for \`${expected}\` but carries @source blocks for `
            + `${strays.join(', ')}. Those belong in their own sidecars: `
            + `${strays.map(s => galPathFor(s)).join(', ')}. `
            + `It is still parsed — this is a convention, not a requirement.`,
          file: origin,
          line: 1,
        });
      }
      continue;
    }
    diagnostics.push({
      level: 'warning',
      code: 'off-convention-gal',
      message: offConventionMessage(origin, [...sources].sort()),
      file: origin,
      line: 1,
    });
  }
  return diagnostics;
}

/** Every annotation location in the model, across all relation types. */
function allLocations(model: ThreatModel): SourceLocation[] {
  return [
    ...model.assets, ...model.threats, ...model.controls,
    ...model.mitigations, ...model.exposures, ...(model.confirmed || []), ...(model.verified || []),
    ...model.acceptances, ...model.transfers, ...model.flows,
    ...model.boundaries, ...model.validations, ...model.audits,
    ...model.ownership, ...model.data_handling, ...model.assumptions,
    ...(model.reaches || []), ...(model.effects || []), ...(model.gates || []), ...(model.tickets || []),
    ...model.shields, ...model.features, ...model.comments, ...(model.artifacts ?? []),
  ].map(a => a.location);
}

// ─── Agent configuration (SPEC §5.6) ────────────────────────────────

/** The coding-agent harness actors whose reach is generated, never written. */
const CODING_AGENT_ACTORS = new Set(['claude-code', 'cursor', 'copilot', 'codex', 'gemini-cli']);

/**
 * What `validate` says about the repository's agent configuration, when the
 * reader ran (`model.agent_config`):
 *
 *   - `hidden-unicode` — invisible characters in an instruction file, skill or
 *     command that a model reads and a reviewer does not see. An error when
 *     they decode to text (conformance/hidden-unicode.json), a warning otherwise.
 *   - `agent-block-unstamped` / `agent-block-stale` — a GuardLink block with no
 *     provenance stamp, or one stamped from another model. Every block `sync`
 *     writes is stamped, the empty-model block included, so an unstamped block
 *     was written by hand or by an older GuardLink, and an agent reading a stale
 *     one is told about a model that no longer exists.
 *   - `agent-config-unreadable` — a configuration file the reader could not
 *     parse. Its reach is unknown, which is not the same as none.
 *   - `hand-written-coding-agent-reach` — an `@agents`/`@reaches` annotation for
 *     Claude Code, Cursor, Copilot, Codex or Gemini. Their reach is generated
 *     from configuration with the line that grants it; a hand-written row
 *     drifts from the file it describes. To approve a capability, a human
 *     writes `@entitles` (`guardlink entitle --from-config --propose`).
 *
 * Fixture configuration is test data and is not linted.
 */
export function findAgentConfigDiagnostics(model: ThreatModel): ParseDiagnostic[] {
  const block = model.agent_config;
  if (!block) return [];
  const out: ParseDiagnostic[] = [];
  for (const f of block.instruction_files) {
    if (f.scope === 'fixture') continue;
    for (const h of f.hidden_unicode) {
      out.push({
        level: h.severity, code: 'hidden-unicode', file: f.path, line: h.line,
        message: `${describeHiddenUnicode(h as HiddenUnicodeHit)} (column ${h.column}). ${f.harnesses.join(', ')} load${f.harnesses.length === 1 ? 's' : ''} this file.`,
      });
    }
    const b = f.guardlink_block;
    if (!b || f.scope === 'packaged') continue;
    if (!b.stamp) {
      out.push({
        level: 'warning', code: 'agent-block-unstamped', file: f.path, line: b.line,
        message: 'The GuardLink block here carries no provenance stamp, so nothing can show it describes the current model. Run `guardlink sync` to rewrite it stamped.',
      });
    } else if (!b.current) {
      out.push({
        level: 'warning', code: 'agent-block-stale', file: f.path, line: b.line,
        message: `The GuardLink block here was written from annotation_hash ${b.stamp}${b.agent_config_stamp ? ` and agent_config_hash ${b.agent_config_stamp}` : ''}; `
          + `the model is now ${computeAnnotationHash(model)} and ${block.agent_config_hash}. Agents reading it are told about a model that no longer exists — run \`guardlink sync\`.`,
      });
    }
  }
  for (const u of block.unreadable) {
    out.push({
      level: 'warning', code: 'agent-config-unreadable', file: u.file, line: u.line,
      message: `Agent configuration could not be read (${u.message}); what it grants is unknown, not none.`,
    });
  }
  for (const r of model.reaches || []) {
    if (r.origin || !CODING_AGENT_ACTORS.has(normalizeRef(r.actor))) continue;
    out.push({
      level: 'error', code: 'hand-written-coding-agent-reach', file: r.location.file, line: r.location.line,
      message: `${r.agent ? '@agents' : '@reaches'} ${r.actor} is hand-written, but a coding agent's reach is generated from the repository's agent configuration with the line that grants it. `
        + 'Delete the annotation; to approve a capability, propose an @entitles (`guardlink entitle --from-config --propose`).',
    });
  }
  return out;
}

