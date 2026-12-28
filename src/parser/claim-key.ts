// src/parser/claim-key.ts
/**
 * GuardLink — one stable identity per relationship claim.
 *
 * The verification ledger needs to name a claim across every edit that is not
 * the claim: the line it sits on, the code beneath it, and the severity its
 * threat resolves to at assembly time. The key is therefore a digest of the
 * claim's own words — verb, identity arguments, external refs, description —
 * plus the logical file, and nothing else.
 *
 * One part of an exposure's description is left out: its title, the plain
 * sentence before ` Technical: ` (SPEC §2.13.1). The title is how the claim is
 * presented, and the technical text is what was tested, so titling an existing
 * exposure, or rewording its title, keeps the outcome recorded against it.
 *
 * Severity is deliberately absent: `parseProject` resolves an exposure's
 * severity from the threat definition, so keying on it would re-key every
 * exposure of a threat when that threat's severity changed in definitions.
 * That is also why this is not `annotation-hash.ts`, which does include it —
 * the two answer different questions.
 *
 * Identical claims in one file get an ordinal suffix in document order, so a
 * repeated `@comment` is two ledger entries rather than one that flaps.
 *
 * @comment -- "Pure functions over an assembled ThreatModel; no I/O"
 */
import { createHash } from 'node:crypto';
import type {
  ThreatModel, SourceLocation, AnnotationVerb,
  ThreatModelMitigation, ThreatModelExposure, ThreatModelConfirmed, ThreatModelAcceptance,
  ThreatModelTransfer, ThreatModelFlow, ThreatModelBoundary, ThreatModelValidation,
  ThreatModelAudit, ThreatModelOwnership, ThreatModelDataHandling, ThreatModelAssumption,
  ThreatModelFeature, ThreatModelComment, ThreatModelEntitlement,
  ThreatModelReach, ThreatModelEffect, ThreatModelGate, ThreatModelTicket,
} from '../types/index.js';
import { splitThreatWording } from './threat-wording.js';

export type ClaimVerb =
  | 'mitigates' | 'exposes' | 'confirmed' | 'accepts' | 'transfers' | 'flows' | 'boundary'
  | 'validates' | 'audit' | 'owns' | 'handles' | 'assumes' | 'feature' | 'comment' | 'entitles'
  | 'agents' | 'reaches' | 'effects' | 'gates' | 'ticket';

/** Verbs whose staleness can hide an exposure: the two that remove one from the export. */
export const DEMOTABLE_VERBS: ReadonlySet<AnnotationVerb> = new Set(['mitigates', 'accepts']);

/**
 * How the claim key travels on the wire, defined once so the exporter, the
 * reader and the operator-facing text cannot drift apart.
 *
 * They already have, four times, and each time the gap moved to whichever
 * dimension was still written twice: the key was emitted under two name
 * conventions and read under one, then emitted into two surfaces and read from
 * one. So both dimensions live here — the names AND the surfaces — and the
 * reader derives its container list rather than listing it. Adding a surface
 * below must widen what the reader accepts with no edit to the reader; a
 * dimension written twice is a dimension that will disagree.
 *
 * `CLAIM_KEY_FINGERPRINT` is the mechanism — the name inside SARIF's own
 * stable-identity map, which other SARIF tooling understands.
 * `CLAIM_KEY_PROPERTY` is the mirror in `properties`, for consumers without a
 * SARIF library. `CLAIM_KEY_SURFACES` pairs each emitted SARIF result member
 * with the name the key carries inside it. `CLAIM_KEY_NAMES` is every name a
 * scan report may carry the key under: those, plus the snake_case the
 * scan-report convention uses.
 *
 * Both orders are the reader's precedence for a report that contradicts itself,
 * and each keeps what was accepted earliest in front, so widening cannot change
 * what an already-accepted report resolves to. The two are therefore SEPARATE
 * orders: `partialFingerprints` was read before `properties` was, while the
 * name `claimKey` was accepted before `guardlink/claimKey` was. Deriving one
 * order from the other satisfies whichever half it happens to match and
 * silently inverts the other.
 */
export const CLAIM_KEY_FINGERPRINT = 'guardlink/claimKey';
export const CLAIM_KEY_PROPERTY = 'claimKey';

export interface ClaimKeySurface {
  /** The SARIF result member the export writes the key into. */
  container: string;
  /** The name the key carries inside that member. */
  name: string;
}

/** Surfaces, in the order each became readable. */
export const CLAIM_KEY_SURFACES: readonly ClaimKeySurface[] = [
  { container: 'partialFingerprints', name: CLAIM_KEY_FINGERPRINT },
  { container: 'properties', name: CLAIM_KEY_PROPERTY },
];

/** Names, in the order each became accepted. */
const NAME_PRECEDENCE: readonly string[] = ['claim_key', CLAIM_KEY_PROPERTY, CLAIM_KEY_FINGERPRINT];

/**
 * Every accepted name: the ones above in acceptance order, then any surface
 * name not among them — a surface added later is newest, so appending it keeps
 * the order honest while still making the set derive from the surfaces.
 */
export const CLAIM_KEY_NAMES: readonly string[] = [
  ...NAME_PRECEDENCE,
  ...CLAIM_KEY_SURFACES.map(s => s.name).filter(n => !NAME_PRECEDENCE.includes(n)),
];

export interface ClaimSource {
  verb: ClaimVerb;
  /** `<sha256 hex>:<ordinal>` — see module note. */
  key: string;
  /**
   * The key this claim had under claim-key version 1 (every external ref in
   * the digest), present only when it differs from `key`. Read by
   * `migrateClaimKeys` and by joins that may hold a stamp minted before the
   * change; never written anywhere new.
   */
  legacy_key?: string;
  /**
   * The key this claim had under claim-key version 2 (an exposure's title in
   * the digest), present only when it differs from `key`. Read the same way.
   */
  v2_key?: string;
  /** Human rendering of the arguments, for reports and the ledger. Never matched on. */
  claim: string;
  location: SourceLocation;
  demotable: boolean;
}

const FIELD_SEP = String.fromCharCode(1);
const s = (v: unknown): string => (v === undefined || v === null ? '' : String(v));
const f = (file: string): string => s(file).replaceAll('\\', '/');
const refs = (v: string[] | undefined): string => (v ? [...v].map(s).sort().join(',') : '');

/**
 * The taxonomies of SPEC §2.8. A reference under one of these prefixes says
 * what kind of weakness the claim is about, so it is part of the claim; any
 * other prefix points somewhere else and is not. Matched case-insensitively,
 * as the parser accepts the prefix in either case.
 */
export const TAXONOMY_REF_PREFIXES: ReadonlySet<string> = new Set(['cwe', 'owasp', 'attack', 'capec']);

/** Whether an external reference is a taxonomy reference (part of a claim's identity). */
export const isTaxonomyRef = (ref: string): boolean => {
  const i = ref.indexOf(':');
  return i > 0 && TAXONOMY_REF_PREFIXES.has(ref.slice(0, i).toLowerCase());
};

/**
 * The identity scheme the keys below are minted under. 1: every external ref
 * was in the digest. 2: only taxonomy refs are. 3: an exposure's title is not.
 * Ledgers record the version they were keyed under; one without the field is
 * version 1.
 */
export const CLAIM_KEY_VERSION = 3;
type Scheme = 1 | 2 | 3;

/** The refs that count toward identity under the given scheme. */
const identityRefs = (v: string[] | undefined, scheme: Scheme): string =>
  refs(scheme === 1 || !v ? v : v.filter(isTaxonomyRef));

/** The description that counts toward identity: an exposure's without its title, since version 3. */
function identityDescription([verb, r]: Rec, scheme: Scheme): string {
  if (scheme < 3 || verb !== 'exposes') return s(r.description);
  const w = splitThreatWording(r.description);
  // With no title the text is hashed exactly as written, so an untitled claim's key never moves.
  if (!w.plain || !w.technical) return s(r.description);
  return w.record ? `${w.record.opening} ${w.technical}` : w.technical;
}

type Rec =
  | ['mitigates', ThreatModelMitigation] | ['exposes', ThreatModelExposure] | ['confirmed', ThreatModelConfirmed]
  | ['accepts', ThreatModelAcceptance] | ['transfers', ThreatModelTransfer] | ['flows', ThreatModelFlow]
  | ['boundary', ThreatModelBoundary] | ['validates', ThreatModelValidation] | ['audit', ThreatModelAudit]
  | ['owns', ThreatModelOwnership] | ['handles', ThreatModelDataHandling] | ['assumes', ThreatModelAssumption]
  | ['feature', ThreatModelFeature] | ['comment', ThreatModelComment] | ['entitles', ThreatModelEntitlement]
  | ['agents', ThreatModelReach] | ['reaches', ThreatModelReach] | ['effects', ThreatModelEffect] | ['gates', ThreatModelGate]
  | ['ticket', ThreatModelTicket];

/**
 * Identity fields per verb, in a fixed order. Description last, file after that.
 * Schemes 1 and 2 are reproduced for migration only.
 */
function identity([verb, r]: Rec, scheme: Scheme): string[] {
  switch (verb) {
    case 'mitigates': return [s(r.asset), s(r.threat), s(r.control)];
    // Taxonomy refs only: a pointer such as `sast:<finding id>` may be added,
    // changed or removed without changing what the claim says, so it must not
    // re-key the claim and drop the outcome recorded against it.
    case 'exposes':   return [s(r.asset), s(r.threat), identityRefs(r.external_refs, scheme)];
    case 'confirmed': return [s(r.asset), s(r.threat), identityRefs(r.external_refs, scheme)];
    // The ref is the ticket's identity; sla, assignee and due are its mutable
    // state, so changing them keeps the claim key (diff reads it as modified).
    case 'ticket':    return [s(r.asset), s(r.threat), s(r.ref)];
    // `by` and `until` are part of the claim's identity, not decoration: a
    // renewed expiry or a different signatory is a DIFFERENT decision, and it
    // should arrive in the ledger unverified rather than inheriting the
    // verification of the acceptance it replaced.
    case 'accepts':   return [s(r.asset), s(r.threat), s(r.accepted_by), s(r.expires)];
    case 'transfers': return [s(r.threat), s(r.source), s(r.target)];
    case 'flows':     return [s(r.source), s(r.target), s(r.mechanism)];
    // A declared direction is part of the claim: rewriting `between` as `from …
    // to …` asserts something new, so it arrives in the ledger unverified. The
    // marker is appended only when directed, so undirected keys never move.
    case 'boundary':  return [s(r.asset_a), s(r.asset_b), s(r.id), ...(r.directed ? ['directed'] : [])];
    case 'validates': return [s(r.control), s(r.asset)];
    case 'audit':     return [s(r.asset)];
    case 'owns':      return [s(r.owner), s(r.asset)];
    case 'handles':   return [s(r.classification), s(r.asset)];
    case 'assumes':   return [s(r.asset)];
    case 'feature':   return [s(r.feature)];
    case 'comment':   return [];
    case 'entitles':  return [s(r.actor), s(r.capability), s(r.asset), s(r.threat)];
    case 'agents':
    case 'reaches':   return [s(r.actor), s(r.capability), s(r.asset), s(r.identity)];
    case 'effects':   return [s(r.effect), s(r.asset), s(r.identity)];
    case 'gates':     return [s(r.asset), s(r.approver), s(r.capability)];
  }
}

/** Display text for the arguments, in GAL word order. */
export function claimText(rec: Rec): string {
  const [verb, r] = rec;
  switch (verb) {
    case 'mitigates': return `${r.asset} against ${r.threat}${r.control ? ` using ${r.control}` : ''}`;
    case 'exposes':   return `${r.asset} to ${r.threat}`;
    case 'confirmed': return `${r.threat} on ${r.asset}`;
    case 'ticket':    return `${r.threat} on ${r.asset} ${r.ref}`;
    case 'accepts':   return `${r.threat} on ${r.asset}${r.accepted_by ? ` by ${r.accepted_by}` : ''}${r.expires ? ` until ${r.expires}` : ''}`;
    case 'transfers': return `${r.threat} from ${r.source} to ${r.target}`;
    case 'flows':     return `${r.source} -> ${r.target}${r.mechanism ? ` via ${r.mechanism}` : ''}`;
    case 'boundary':  return `${r.directed ? `from ${r.asset_a} to ${r.asset_b}` : `between ${r.asset_a} and ${r.asset_b}`}${r.id ? ` (#${r.id})` : ''}`;
    case 'validates': return `${r.control} for ${r.asset}`;
    case 'audit':     return r.asset;
    case 'owns':      return `${r.owner} for ${r.asset}`;
    case 'handles':   return `${r.classification} on ${r.asset}`;
    case 'assumes':   return r.asset;
    case 'feature':   return `"${r.feature}"`;
    case 'comment':   return `"${(r.description ?? '').slice(0, 60)}"`;
    case 'entitles':  return `${r.actor} to ${r.capability}${r.asset ? ` on ${r.asset}` : ''}${r.threat ? ` against ${r.threat}` : ''}`;
    case 'agents':
    case 'reaches':   return `${r.actor} to ${r.capability}${r.asset ? ` on ${r.asset}` : ''}${r.identity ? ` as ${r.identity}` : ''}`;
    case 'effects':   return `${r.effect} on ${r.asset}${r.identity ? ` as ${r.identity}` : ''}`;
    case 'gates':     return `${r.asset} by ${r.approver}${r.capability ? ` for ${r.capability}` : ''}`;
  }
}

/** How a record's file is read for its key: as written, unless a caller maps it (a renamed file, read at its new path). */
type FileOf = (file: string) => string;
const asWritten: FileOf = file => file;

function baseKey(rec: Rec, scheme: Scheme, fileOf: FileOf = asWritten): string {
  const [verb, r] = rec;
  const parts = [verb, ...identity(rec, scheme), identityDescription(rec, scheme), f(fileOf(r.location.file))];
  return createHash('sha256').update(parts.join(FIELD_SEP)).digest('hex');
}

function allRecords(model: ThreatModel): Rec[] {
  const out: Rec[] = [];
  // Every collection is read through `?? []`, for the reason
  // `canonicalAnnotationRecords` states: `ThreatModel` declares most of them
  // required and `parseProject` always populates them, but this is now reached
  // from `generateSarif`, a pure transform callers hand partial models to. An
  // absent collection contributes no claims, which is what an empty one gives.
  for (const r of model.mitigations ?? []) out.push(['mitigates', r]);
  for (const r of model.exposures ?? []) out.push(['exposes', r]);
  for (const r of model.confirmed ?? []) out.push(['confirmed', r]);
  for (const r of model.acceptances ?? []) out.push(['accepts', r]);
  for (const r of model.transfers ?? []) out.push(['transfers', r]);
  for (const r of model.flows ?? []) out.push(['flows', r]);
  for (const r of model.boundaries ?? []) out.push(['boundary', r]);
  for (const r of model.validations ?? []) out.push(['validates', r]);
  for (const r of model.audits ?? []) out.push(['audit', r]);
  for (const r of model.ownership ?? []) out.push(['owns', r]);
  for (const r of model.data_handling ?? []) out.push(['handles', r]);
  for (const r of model.assumptions ?? []) out.push(['assumes', r]);
  for (const r of model.features ?? []) out.push(['feature', r]);
  for (const r of model.comments ?? []) out.push(['comment', r]);
  for (const r of model.entitlements ?? []) out.push(['entitles', r]);
  for (const r of model.reaches ?? []) out.push([r.agent ? 'agents' : 'reaches', r]);
  for (const r of model.effects ?? []) out.push(['effects', r]);
  for (const r of model.gates ?? []) out.push(['gates', r]);
  for (const r of model.tickets ?? []) out.push(['ticket', r]);
  return out;
}

/**
 * The shape `relationRecords` mints below — a sha256 digest in lowercase hex,
 * then the ordinal. It lives here, next to the `${base}:${ordinal}` that
 * produces it, so a checker cannot drift from the thing it checks.
 *
 * A reader accepts the key under three names in six containers, several of them
 * free-form bags another tool may also write a `claim_key` into. Without this,
 * any non-empty string is taken as our stamp, and a value that was never a
 * claim key diverts a finding that would otherwise have joined.
 */
export const CLAIM_KEY_PATTERN = /^[0-9a-f]{64}:\d+$/;

/** Whether a value is shaped like a key this module mints. */
export const isClaimKey = (v: string): boolean => CLAIM_KEY_PATTERN.test(v);

/** Full keys (`<digest>:<ordinal>`) for every record under one scheme. */
function keysFor(recs: Rec[], scheme: Scheme, fileOf: FileOf = asWritten): Map<Rec, string> {
  // Ordinals in document order: group by base key, sort each group by position.
  const groups = new Map<string, Rec[]>();
  const bases = new Map<Rec, string>();
  for (const rec of recs) {
    const base = baseKey(rec, scheme, fileOf);
    bases.set(rec, base);
    const g = groups.get(base);
    if (g) g.push(rec); else groups.set(base, [rec]);
  }
  const keys = new Map<Rec, string>();
  for (const g of groups.values()) {
    g.sort((a, b) => (a[1].location.line - b[1].location.line) || ((a[1].location.origin_line ?? 0) - (b[1].location.origin_line ?? 0)));
    g.forEach((rec, i) => keys.set(rec, `${bases.get(rec)!}:${i}`));
  }
  return keys;
}

/**
 * Every relationship record with its stable key, in model order.
 *
 * `fileOf` keys each record as if its file were the path it returns, while the
 * location stays as written. `lint --since` passes the base model's renames
 * here, so a claim whose file moved keys the same as it does after the move
 * (diff/moves.ts says when the two may then be treated as one claim).
 */
export function relationRecords(model: ThreatModel, fileOf: FileOf = asWritten): ClaimSource[] {
  const recs = allRecords(model);
  const keys = keysFor(recs, 3, fileOf);
  // An earlier key is computed over the whole set, not per claim: dropping a
  // pointer ref can merge two claims into one digest group and shift the
  // ordinal of a claim that carries no pointer at all, so whether a claim
  // re-keyed is only known by comparing full keys.
  const v1 = keysFor(recs, 1, fileOf);
  const v2 = keysFor(recs, 2, fileOf);
  return recs.map(rec => {
    const key = keys.get(rec)!;
    const k1 = v1.get(rec)!;
    const k2 = v2.get(rec)!;
    return {
      verb: rec[0],
      key,
      ...(k1 !== key ? { legacy_key: k1 } : {}),
      ...(k2 !== key ? { v2_key: k2 } : {}),
      claim: claimText(rec),
      location: rec[1].location,
      demotable: DEMOTABLE_VERBS.has(rec[0]),
    };
  });
}

/** A ledger keyed by claim key: verified.json and hypotheses.json both are. */
export interface ClaimKeyedLedger<E extends { key: string }> {
  entries: E[];
  /** The scheme the keys were minted under; absent means 1. */
  claim_key_version?: number;
}

/**
 * Re-key a ledger written under an earlier claim-key scheme to the current one,
 * so a recorded verification or outcome follows its claim across the change.
 * Pure: returns a new ledger (stamped with CLAIM_KEY_VERSION) and leaves the
 * argument alone; a ledger already at the current version comes back as is.
 *
 * An entry under a claim's old key takes the claim's new key. An entry under
 * any other key is kept unchanged — it is either a claim whose key did not
 * move or an orphan, and either way it is the reader's to classify. When a
 * re-keyed entry lands on a key another entry already holds — possible only
 * after an older GuardLink wrote into a migrated ledger, or when an orphan's
 * stale key coincides — the re-keyed entry wins: it is the one the ledger's own
 * version says that key means.
 */
export function migrateClaimKeys<L extends ClaimKeyedLedger<{ key: string }>>(ledger: L, model: ThreatModel): L {
  type E = L['entries'][number];
  const from = ledger.claim_key_version ?? 1;
  if (from >= CLAIM_KEY_VERSION) return ledger;
  const renamed = new Map<string, string>();
  for (const r of relationRecords(model)) {
    const old = from >= 2 ? r.v2_key : r.legacy_key;
    if (old) renamed.set(old, r.key);
  }
  const mapped: E[] = [];
  const kept: E[] = [];
  for (const e of ledger.entries) {
    const to = renamed.get(e.key);
    if (to) mapped.push({ ...e, key: to }); else kept.push(e);
  }
  const taken = new Set(mapped.map(e => e.key));
  return { ...ledger, claim_key_version: CLAIM_KEY_VERSION, entries: [...mapped, ...kept.filter(e => !taken.has(e.key))] };
}

/** `migrateClaimKeys` over a ledger read result, keeping its status. */
export function withCurrentClaimKeys<R extends { ledger: ClaimKeyedLedger<{ key: string }> | null }>(read: R, model: ThreatModel): R {
  return read.ledger ? { ...read, ledger: migrateClaimKeys(read.ledger, model) } : read;
}

/** Every explicit #id in a relationship, excluding prose, capabilities and generated configuration. */
export function tagReferences(model: ThreatModel): Array<{ tag: string; context_verb: AnnotationVerb; location: SourceLocation }> {
  return allRecords(model).flatMap(([verb, r]) => {
    if ('origin' in r && r.origin) return [];
    let values: Array<string | undefined>;
    switch (verb) {
      case 'mitigates': values = [r.asset, r.threat, r.control]; break;
      case 'exposes': case 'confirmed': case 'accepts': case 'ticket': values = [r.asset, r.threat]; break;
      case 'transfers': values = [r.source, r.target, r.threat]; break;
      case 'flows': values = [r.source, r.target]; break;
      case 'boundary': values = [r.asset_a, r.asset_b]; break;
      case 'validates': values = [r.asset, r.control]; break;
      case 'owns': values = [r.asset, r.owner]; break;
      case 'audit': case 'handles': case 'assumes': values = [r.asset]; break;
      case 'entitles': values = [r.actor, r.asset, r.threat]; break;
      case 'agents': case 'reaches': values = [r.actor, r.asset, r.identity]; break;
      case 'effects': values = [r.asset, r.identity]; break;
      case 'gates': values = [r.asset, r.approver]; break;
      default: values = [];
    }
    return [...new Set(values.filter((v): v is string => !!v?.startsWith('#')))]
      .map(tag => ({ tag, context_verb: verb, location: r.location }));
  });
}

/** Flat definition identities, shared by member validation and workspace merge. */
export function definitionIds(model: ThreatModel): Set<string> {
  return new Set([
    ...model.assets, ...model.threats, ...model.controls, ...model.boundaries, ...(model.actors ?? []),
    ...(model.agent_config?.assets ?? []),
  ].flatMap(r => r.id ? [r.id.replace(/^#/, '')] : []));
}
