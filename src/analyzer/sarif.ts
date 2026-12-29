/**
 * GuardLink SARIF — Convert threat model findings to SARIF 2.1.0.
 *
 * SARIF (Static Analysis Results Interchange Format) is consumed by:
 *   - GitHub Advanced Security (code scanning alerts)
 *   - VS Code SARIF Viewer extension
 *   - Azure DevOps
 *   - SonarQube, Snyk, etc.
 *
 * We emit results for:
 *   1. Unmitigated exposures (the primary security findings)
 *   2. @confirmed verified exploitable annotations (always error-level)
 *   3. Parse errors (annotation syntax problems)
 *   4. Dangling references (broken #id refs)
 *
 * That list, the order, every rule id and every message are a contract:
 * consumers key on the result index and on `message.text`. Everything else the
 * model declares around a finding — its enclosing symbol, CWE/OWASP taxa, the
 * boundaries and assumptions on its asset, the `@flows` chain into it, the
 * whole flow/boundary graph — is APPENDED by `sarif-context.ts` as SARIF
 * members those consumers ignore. Stripping them gives back the earlier export
 * byte for byte (tests/sarif-enrichment.test.ts).
 *
 * That is the `github` profile, the default, and it is pinned whole
 * (tests/sarif-pentest.test.ts). `--profile pentest` appends covered exposures
 * and boundary claims after every result above and stamps the hypothesis
 * ledger's state onto each claim (`sarif-pentest.ts`, SPEC §6.8); nothing it
 * adds reaches a `github` export.
 *
 * We deliberately emit NOTHING for @entitles. @mitigates and @accepts already
 * remove an exposure from this export, and a suppression that also prevents
 * verification is how a threat model becomes confidently wrong. An entitlement
 * therefore carries no export semantics at all: the exposure is probed exactly
 * as before, and a reader of this SARIF cannot tell from the RESULTS that an
 * entitlement exists. Only the downstream *recommendation* changes. See
 * docs/prd/actor-entitlement-design.md §3.2 — and do not "complete" this
 * exporter by adding entitlements to it.
 *
 * The one place an entitlement is visible is `runs[0].properties.annotation_hash`,
 * and that is not a relaxation of §3.2. The invariant is "no result, no
 * suppression, no property on any result"; provenance is not a finding. A hash
 * that could not see an entitlement would report a model whose entitlements had
 * been rewritten as unchanged, which is the silent all-clear §2 exists to
 * prevent — the same reason the annotation hash was taught about @entitles in
 * v2. `results` and `tool` remain byte-identical, and the test asserts exactly
 * that rather than document equality.
 *
 * @exposes #sarif to #data-exposure [low] cwe:CWE-200 -- "Exposes threat model findings to SARIF consumers"
 * @audit #sarif -- "SARIF output intentionally reveals security findings for CI/CD integration"
 * @comment -- "Pure function: transforms ThreatModel to SARIF JSON; no I/O"
 * @comment -- "runs[0].properties.acceptance_register names the register whose acceptances removed results from this export — the annotations in this repo, never the server decision log. Envelope only: results and tool stay byte-identical, the same §3.2 line annotation_hash sits on"
 * @comment -- "runs[0].properties.annotation_hash stamps the export with the annotations it was cut from (R10), so a hygiene gate can tell a current SARIF from one built three commits ago — this file is the pentest surface, and a stale one decides which exposures get tested"
 * @comment -- "@entitles has no export semantics by design: SARIF for a model with entitlements is byte-identical to one without, so an entitlement can never hide an exposure from the pentest export (actor-entitlement design §3.2)"
 * @comment -- "Exposure and confirmed results carry codegraph_reachability{http_method,http_path} from the route @flows declared on the finding's own handler, else its file, else its asset (route_attribution says which), so downstream HTTP consumers can target the endpoint; emitted verbatim from the annotation, no base path assumed. When the model does not tie a finding to one route it carries route_attribution 'ambiguous' and route_candidates instead, never a guessed route"
 * @comment -- "EXPOSURE results carry the claim key as partialFingerprints['guardlink/claimKey'], mirrored to properties.claimKey — the same identity the hypothesis ledger keys an entry on (src/parser/claim-key.ts). The threat id is derived from (asset, threat, file) and so is shared by siblings in one file; the claim key digests the claim's own words, so it separates those siblings and is unchanged by any edit that is not the claim — including a line move and an edit to the code beneath it"
 * @comment -- "CONFIRMED results carry threatId and no claim key, on purpose: the verb is part of the key digest, so an @exposes and the @confirmed proving it hold different keys, and the ledger keys entries by exposure only. A key stamped from a confirmed result could join to nothing, so guardlink does not emit one rather than emitting an identifier that cannot be used"
 * @comment -- "Declared context (taxa, relatedLocations, codeFlows, run.graphs, rule help and security-severity, automationDetails, versionControlProvenance) is appended after every existing member; results, their order, rule ids and message.text do not change, and the strip test pins that against an export cut before the context existed"
 * @comment -- "Exposure and confirmed results whose pair has a @ticket carry properties.tickets [{ref, sla, assignee, due}], appended last and only when a ticket exists, so a model without @ticket exports byte-identically and a triager sees the work already filed"
 * @comment -- "--min-severity filters unmitigated exposures only: a @confirmed result is a reproduced exploit and is always exported"
 * @flows ThreatModel -> #sarif via generateSarif -- "Model input"
 * @flows #sarif -> SarifLog via return -- "SARIF output"
 */

import { createHash } from 'node:crypto';
import { linksFromRemote } from '../dashboard/links.js';

import type { ThreatModel, ThreatModelExposure, ThreatModelConfirmed, ParseDiagnostic, Severity, SourceLocation } from '../types/index.js';
import { buildCoverageIndex, ticketsForResolver } from '../parser/coverage.js';
import { canonicaliser } from '../parser/canonical-ref.js';
import { claimTitles } from '../parser/claim-title.js';
import { buildRouteIndex } from '../parser/route.js';
import { ACCEPTANCE_REGISTER_ID } from '../parser/acceptance.js';
import { computeAnnotationHash, ANNOTATION_HASH_VERSION } from '../parser/annotation-hash.js';
import { relationRecords, CLAIM_KEY_FINGERPRINT, CLAIM_KEY_PROPERTY } from '../parser/claim-key.js';
import { getPackageVersion } from '../version.js';
import {
  buildSarifContext, physicalLocation,
  type SarifLocation, type SarifTaxonReference, type SarifCodeFlow, type SarifGraph, type SarifTaxonomy,
} from './sarif-context.js';
import {
  buildPentestAppendix, applyBaseline, PENTEST_RULES, MITIGATED_RULE_ID,
  type SarifProfile, type SarifSuppression, type SarifBaselineState,
} from './sarif-pentest.js';
import type { HypothesesRead } from '../hypothesis/ledger.js';

// ─── SARIF 2.1.0 types (subset) ─────────────────────────────────────

interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: SarifRun[];
}

interface SarifRun {
  tool: {
    driver: {
      name: string;
      version: string;
      informationUri: string;
      rules: SarifRule[];
    };
  };
  results: SarifResult[];
  /**
   * Provenance, in SARIF's own property bag so no consumer has to be taught a
   * new envelope. `annotation_hash` is the point: this export is the surface a
   * pentest probes from, so "which annotations was this cut from?" has to be
   * answerable from the file alone. Without it a SARIF describing a model three
   * commits old is indistinguishable from a current one, and the difference is
   * which exposures got tested.
   */
  properties: {
    application_receipt?: import('../workspace/application-types.js').ApplicationReceipt;
    application_artifact?: string;
    annotation_hash: string;
    annotation_hash_version: number;
    generator: string;
    /**
     * Which register the acceptances that removed results from this export came
     * from. Always `code-annotations`: this exporter reads `@accepts` out of
     * source and has never read the server decision log.
     *
     * It belongs in the envelope and NOT on a result, for the same reason
     * `annotation_hash` does — §3.2's invariant is "no result, no suppression,
     * no property on any result", and provenance is not a finding. `results`
     * and `tool` are byte-identical with and without this field. A consumer
     * that reads this SARIF to decide what to probe is entitled to know that
     * the things missing from it were removed by comments in a repository
     * rather than by an authenticated decision.
     */
    acceptance_register: typeof ACCEPTANCE_REGISTER_ID;
    /**
     * The shape of this export, so a consumer can tell which members to expect
     * without sniffing for them. Absent on an export cut before the declared
     * context (`taxa`, `relatedLocations`, `codeFlows`, `graphs`, …) was added;
     * `1` is that additive shape. Bumped only when the shape changes.
     */
    sarif_profile_version: typeof SARIF_PROFILE_VERSION;
    /** `pentest` on a pentest-profile export; absent on the default `github` profile. */
    sarif_profile?: 'pentest';
    /** Pentest profile: whether the hypothesis ledger was present, absent or corrupt. */
    hypothesis_ledger?: string;
    /** Pentest profile with a baseline: results in the baseline's first run, and how many matched nothing. */
    baseline?: { compared: number; absent: number };
  };
  /** Keeps GuardLink results in their own GitHub code scanning category. */
  originalUriBaseIds?: Record<string, { uri: string }>;
  automationDetails: { id: string };
  /** Present only when the caller knows the repository's web-hosted origin. */
  versionControlProvenance?: { repositoryUri: string; revisionId?: string; branch?: string }[];
  /** CWE and OWASP, holding only the taxa the results reference. */
  taxonomies?: SarifTaxonomy[];
  /** The declared `@flows` / `@boundary` graph. Absent when the model declares nothing. */
  graphs?: SarifGraph[];
}

/** Where the export was cut from; a null or absent field is left out of the SARIF. */
export interface SarifVersionControl {
  repositoryUri: string;
  revisionId?: string | null;
  branch?: string | null;
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription?: { text: string };
  helpUri?: string;
  defaultConfiguration: {
    level: 'error' | 'warning' | 'note' | 'none';
  };
  help?: { text: string; markdown: string };
  properties?: Record<string, unknown>;
}

interface SarifResult {
  ruleId: string;
  /** Pentest profile only: `review` on a boundary claim. Absent means `fail`. */
  kind?: 'review';
  level: 'error' | 'warning' | 'note' | 'none';
  message: { text: string };
  locations: SarifLocation[];
  /**
   * SARIF-native stable-identity mechanism, understood by other SARIF tooling. We put the
   * guardlink threat id here so a result can be tracked across exports independently of its
   * line/order. Mirrored into `properties.threatId` for consumers without a SARIF library.
   *
   * `guardlink/claimKey` is the second key, on EXPOSURE results only: the claim's own
   * identity, the one the hypothesis ledger keys an entry on. The threat id is derived from
   * (asset, threat, file), so two exposures in one file naming the same pair carry ONE id; the
   * claim key digests the claim's words — verb, identity arguments, external refs, description,
   * file — so it separates them, and it is unchanged by every edit that is not the claim
   * itself. Mirrored into `properties.claimKey` the same way.
   *
   * Both surfaces and both names come from `CLAIM_KEY_SURFACES` in `../parser/claim-key.js`,
   * which is also what `guardlink hypothesis confirm --from-scan` generates the placements it
   * accepts from — so a consumer may forward either map wholesale, spread or left nested under
   * its own name, at the finding's top level or inside its `annotation`, or copy the value out
   * under any accepted name, and the reader takes it. Defined once on purpose, names and
   * surfaces together: the emitter and the reader drifting apart on either dimension is how a
   * stamped finding gets demoted to the weaker join.
   */
  partialFingerprints?: Record<string, string>;
  properties?: Record<string, unknown>;
  /** CWE / OWASP refs of the claim, pointing into `run.taxonomies`. */
  taxa?: SarifTaxonReference[];
  /** Context annotations on the claim's asset: @boundary, @assumes, @handles, @transfers, @audit. */
  relatedLocations?: SarifLocation[];
  /** Declared @flows chains into the claim, only when the last hop is the claim's own. */
  codeFlows?: SarifCodeFlow[];
  /** Pentest profile only: the @mitigates / @accepts covering a mitigated-exposure result. */
  suppressions?: SarifSuppression[];
  /** Pentest profile with a baseline only. */
  baselineState?: SarifBaselineState;
}

// ─── Rule definitions ────────────────────────────────────────────────

const RULES: SarifRule[] = [
  {
    id: 'guardlink/unmitigated-exposure',
    name: 'UnmitigatedExposure',
    shortDescription: { text: 'Asset exposed to threat with no mitigation or acceptance' },
    fullDescription: { text: 'An @exposes annotation exists but no matching @mitigates or @accepts covers this (asset, threat) pair. This represents an acknowledged but unaddressed security risk.' },
    helpUri: 'https://guardlink.bugb.io/docs/exposures',
    defaultConfiguration: { level: 'warning' },
  },
  {
    id: 'guardlink/unmitigated-critical',
    name: 'UnmitigatedCriticalExposure',
    shortDescription: { text: 'Critical/high severity exposure with no mitigation' },
    fullDescription: { text: 'A critical or high severity exposure exists without mitigation. This should be addressed before deployment.' },
    helpUri: 'https://guardlink.bugb.io/docs/exposures',
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'guardlink/confirmed-exploitable',
    name: 'ConfirmedExploitable',
    shortDescription: { text: 'Threat marked @confirmed exploitable' },
    fullDescription: { text: 'A @confirmed annotation marks this threat as exploitable, on the evidence its author wrote. Address it before anything else.' },
    helpUri: 'https://guardlink.bugb.io/docs/confirmed',
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'guardlink/parse-error',
    name: 'AnnotationParseError',
    shortDescription: { text: 'Malformed GuardLink annotation' },
    fullDescription: { text: 'A GuardLink annotation could not be parsed. Check syntax against the specification.' },
    helpUri: 'https://guardlink.bugb.io/docs/syntax',
    defaultConfiguration: { level: 'error' },
  },
  {
    id: 'guardlink/dangling-ref',
    name: 'DanglingReference',
    shortDescription: { text: 'Reference to undefined threat, control, or asset ID' },
    fullDescription: { text: 'An annotation references a #id that is not defined anywhere in the project.' },
    helpUri: 'https://guardlink.bugb.io/docs/definitions',
    defaultConfiguration: { level: 'warning' },
  },
];

/**
 * What each rule adds for GitHub code scanning, appended to the rule after its
 * existing members so `RULES` itself — ids, names, descriptions, levels — is
 * untouched.
 *
 * `security-severity` is how GitHub bands a security alert (critical ≥ 9.0,
 * high 7.0–8.9, medium 4.0–6.9, low < 4.0). Rules are per coverage state, not
 * per threat, so a band is the most a rule can say: `unmitigated-critical`
 * covers critical AND high exposures and sits in the high band, and
 * `unmitigated-exposure` covers medium, low and unset and sits in medium. The
 * result's own `properties.severity` keeps the exact value. Diagnostics carry
 * no `security-severity` and no `security` tag: an annotation typo is not a
 * security finding.
 */
const RULE_EXTRAS: Record<string, Pick<SarifRule, 'help' | 'properties'>> = {
  'guardlink/unmitigated-exposure': {
    help: {
      text: 'An @exposes annotation declares this risk and no @mitigates or @accepts covers it (GuardLink SPEC §3.6.1). Add the control and record it with @mitigates, or have the accountable person record an @accepts.',
      markdown: 'An `@exposes` annotation declares this risk and no `@mitigates` or `@accepts` covers it (GuardLink SPEC §3.6.1 says which ones do).\n\n'
        + '- Fix the weakness and record the control with `@mitigates <asset> against <threat> using <control>`.\n'
        + '- Or, if the risk is knowingly taken, have the accountable person record `@accepts`. That is a governance decision, not a code change.\n\n'
        + 'Related locations show the boundaries, assumptions, data classes, transfers and audits declared on the same asset; code flows, when present, show the declared `@flows` chain into the claim.',
    },
    properties: { tags: ['security', 'threat-model'], 'security-severity': '5.0' },
  },
  'guardlink/unmitigated-critical': {
    help: {
      text: 'A critical or high severity @exposes has no @mitigates or @accepts covering it (GuardLink SPEC §3.6.1). Address it before deployment.',
      markdown: 'A critical or high severity `@exposes` has no `@mitigates` or `@accepts` covering it (GuardLink SPEC §3.6.1). Address it before deployment.\n\n'
        + 'The result\'s `properties.severity` holds the exact severity; this rule covers both critical and high.',
    },
    properties: { tags: ['security', 'threat-model'], 'security-severity': '8.9' },
  },
  'guardlink/confirmed-exploitable': {
    help: {
      text: 'A @confirmed annotation says this threat is exploitable, on the evidence its author wrote. Where a hypothesis ledger exists, properties.guardlink/hypothesis says whether a test result is on record.',
      markdown: 'A `@confirmed` annotation says this threat is exploitable, on the evidence its author wrote. Where a hypothesis ledger exists, `properties["guardlink/hypothesis"]` says whether a test result is on record.',
    },
    properties: { tags: ['security', 'threat-model'], 'security-severity': '9.0' },
  },
  'guardlink/parse-error': {
    help: {
      text: 'A GuardLink annotation could not be parsed, so the claim it makes is missing from the threat model. Fix its syntax.',
      markdown: 'A GuardLink annotation could not be parsed, so the claim it makes is missing from the threat model. Fix its syntax; `guardlink validate .` reports the same error locally.',
    },
    properties: { tags: ['threat-model'] },
  },
  'guardlink/dangling-ref': {
    help: {
      text: 'An annotation names a #id that no @asset, @threat or @control defines. Define it, or correct the reference.',
      markdown: 'An annotation names a `#id` that no `@asset`, `@threat` or `@control` defines. Define it in the definitions file, or correct the reference.',
    },
    properties: { tags: ['threat-model'] },
  },
};

/**
 * Version of the export's shape, in `runs[0].properties.sarif_profile_version`.
 * 1 — the declared context: taxa, relatedLocations, codeFlows, graphs, rule help
 * and tags, automationDetails, versionControlProvenance. Purely additive over
 * the unversioned export before it.
 */
export const SARIF_PROFILE_VERSION = 1 as const;

/** `runs[0].automationDetails.id`: the GitHub code scanning category, trailing slash and all. */
export const SARIF_AUTOMATION_ID = 'guardlink/threat-model/';

// ─── Generator ───────────────────────────────────────────────────────

export interface SarifOptions {
  /** Include parse diagnostics as results */
  includeDiagnostics?: boolean;
  /** Include dangling reference warnings */
  includeDanglingRefs?: boolean;
  /**
   * Only include unmitigated exposures at or above this severity.
   *
   * `@confirmed` results are always included. A confirmed result is a
   * reproduced exploit, the strongest evidence this export carries, and a
   * severity filter that could drop one would turn a noise control into a way
   * of hiding verified findings.
   */
  minSeverity?: Severity;
  /**
   * Where the export was cut from, written to `runs[0].versionControlProvenance`.
   * The exporter does no I/O, so a front end that knows the repository supplies
   * it; without a `repositoryUri` (which SARIF requires) nothing is written.
   */
  versionControl?: SarifVersionControl | null;
  /**
   * `github` (the default) is the export described above, unchanged. `pentest`
   * appends covered exposures and boundary claims after every `github` result,
   * and stamps the hypothesis ledger's state onto each claim (sarif-pentest.ts).
   */
  profile?: SarifProfile;
  /** Pentest profile: the hypothesis ledger, as the front end read it. Absent means no ledger. */
  hypotheses?: HypothesesRead;
  /** Pentest profile: an earlier SARIF export to set each result's `baselineState` against. */
  baseline?: unknown;
}

export function generateSarif(
  model: ThreatModel,
  diagnostics: ParseDiagnostic[] = [],
  danglingRefs: ParseDiagnostic[] = [],
  options: SarifOptions = {},
): SarifLog {
  const { includeDiagnostics = true, includeDanglingRefs = true } = options;
  const pentest = options.profile === 'pentest';
  if (!pentest && options.profile !== undefined && options.profile !== 'github') {
    throw new Error(`Unknown SARIF profile ${JSON.stringify(options.profile)}: expected github or pentest`);
  }
  if (!pentest && options.baseline !== undefined) {
    throw new Error('A baseline applies to the pentest profile only; the github profile never carries baselineState');
  }

  const results: SarifResult[] = [];

  // ── Unmitigated exposures ──
  // D57: raw pair set. SARIF is the feed into GitHub Advanced Security, so a
  // suppressed exposure here never becomes an alert at all — measured on
  // expense-api, the critical #db → #sqli was one of two findings dropped.
  const coverage = buildCoverageIndex(model);

  // The declared context each finding result gains (sarif-context.ts). Every
  // member it adds is appended; nothing above it changes.
  const context = buildSarifContext(model);

  // Which HTTP route reaches each finding. A route `@flows` (mechanism
  // "METHOD./path") belongs to the handler it is declared on (SPEC §3.6.2); a
  // finding the model does not tie to one route is reported ambiguous, with the
  // candidates, and carries no codegraph_reachability — a wrong route sends a
  // probe to an endpoint that does not reach the weakness.
  const routes = buildRouteIndex(model.flows ?? [], canonicaliser(model));
  const reachabilityFor = (asset: string, location: SourceLocation): Record<string, unknown> => {
    const found = routes.routeFor(asset, location);
    if (!found) return {};
    if (found.status === 'ambiguous') {
      return {
        route_attribution: 'ambiguous',
        route_candidates: found.candidates.map(c => ({ http_method: c.method, http_path: c.path, file: c.file, line: c.line })),
      };
    }
    return {
      codegraph_reachability: { http_method: found.route.method, http_path: found.route.path },
      route_attribution: found.scope,
    };
  };

  // Claim keys for EXPOSURES ONLY, by the location object each record carries.
  // `relationRecords` walks the very array iterated below, so every exposure
  // reached here is in this map — the same location identity
  // `classifyHypotheses` joins the ledger on, which is what makes the stamp and
  // the ledger agree.
  //
  // A @confirmed result deliberately gets no claim key. The verb is part of the
  // digest, so an @exposes and the @confirmed that proves it hold DIFFERENT
  // keys, and the hypothesis ledger only ever keys entries by exposure — it
  // returns early for a confirmed claim before it ever reads an entry. A key
  // stamped from a confirmed result could therefore never join to anything: it
  // would be an identifier that looks usable and is not. Stamping the sibling
  // exposure's key instead would be worse, asserting a link between the two
  // claims that the model does not declare.
  const claimKeys = new Map<object, string>();
  for (const src of relationRecords(model)) {
    if (src.verb === 'exposes') claimKeys.set(src.location, src.key);
  }

  // Tracker tickets on a finding's pair, appended last and only when present.
  const ticketsFor = ticketsForResolver(model);
  const ticketProps = (site: { asset: string; threat: string }) => {
    const tickets = ticketsFor(site);
    return tickets.length > 0
      ? { tickets: tickets.map(t => ({ ref: t.ref, ...(t.sla ? { sla: t.sla } : {}), ...(t.assignee ? { assignee: t.assignee } : {}), ...(t.due ? { due: t.due } : {}) })) }
      : {};
  };

  // One builder for every exposure result, so a covered exposure in the
  // pentest profile says exactly what it would say uncovered, under its own rule.
  const titles = claimTitles(model);
  const titleOf = (c: ThreatModelExposure | ThreatModelConfirmed, verb: 'exposes' | 'confirmed'): { title?: string } => {
    const { title } = titles(c, verb);
    return title ? { title } : {};
  };
  const exposureResult = (e: ThreatModelExposure, rule?: { ruleId: string; level: SarifResult['level'] }): SarifResult | null => {
    // Severity filter
    if (options.minSeverity && !meetsMinSeverity(e.severity, options.minSeverity)) return null;

    const isCritical = e.severity === 'critical' || e.severity === 'high';
    const ruleId = rule?.ruleId ?? (isCritical ? 'guardlink/unmitigated-critical' : 'guardlink/unmitigated-exposure');
    const level = rule?.level ?? (isCritical ? 'error' as const : 'warning' as const);

    const threat = e.threat.startsWith('#') ? e.threat.slice(1) : e.threat;
    const desc = e.description ? `: ${e.description}` : '';

    const messageText = `${e.asset} is exposed to ${threat}${desc}`;
    const id = threatId(e.asset, e.threat, e.location.file);
    const claimKey = claimKeys.get(e.location);

    const result: SarifResult = {
      ruleId,
      level,
      message: { text: messageText },
      locations: [locationFrom(e.location.file, e.location.line)],
      partialFingerprints: { 'guardlink/threatId': id, ...(claimKey ? { [CLAIM_KEY_FINGERPRINT]: claimKey } : {}) },
      properties: {
        threatId: id,
        ...(claimKey ? { [CLAIM_KEY_PROPERTY]: claimKey } : {}),
        ...titleOf(e, 'exposes'),
        severity: e.severity || 'unset',
        asset: e.asset,
        threat: e.threat,
        ...(e.external_refs.length > 0 ? { externalRefs: e.external_refs } : {}),
        ...reachabilityFor(e.asset, e.location),
        ...ticketProps(e),
      },
    };
    context.enrich(result, e, 'exposes');
    return result;
  };

  // The claim each finding result came from, for the pentest profile's ledger stamp.
  const claimOf = new Map<SarifResult, SourceLocation>();

  for (const e of model.exposures) {
    if (coverage.isCovered(e)) continue;
    const result = exposureResult(e);
    if (!result) continue;
    results.push(result);
    claimOf.set(result, e.location);
  }

  // ── Confirmed exploitable ──
  for (const c of (model.confirmed || [])) {
    const threat = c.threat.startsWith('#') ? c.threat.slice(1) : c.threat;
    const desc = c.description ? `: ${c.description}` : '';

    const messageText = `CONFIRMED: ${c.asset} exploitable via ${threat}${desc}`;
    const id = threatId(c.asset, c.threat, c.location.file);

    results.push({
      ruleId: 'guardlink/confirmed-exploitable',
      level: 'error',
      message: { text: messageText },
      locations: [locationFrom(c.location.file, c.location.line)],
      partialFingerprints: { 'guardlink/threatId': id },
      properties: {
        threatId: id,
        ...titleOf(c, 'confirmed'),
        severity: c.severity || 'unset',
        asset: c.asset,
        threat: c.threat,
        ...(c.external_refs.length > 0 ? { externalRefs: c.external_refs } : {}),
        ...reachabilityFor(c.asset, c.location),
        ...ticketProps(c),
      },
    });
    context.enrich(results[results.length - 1], c, 'confirmed');
    claimOf.set(results[results.length - 1], c.location);
  }

  // ── Parse errors ──
  if (includeDiagnostics) {
    for (const d of diagnostics) {
      if (d.level !== 'error') continue;
      results.push({
        ruleId: 'guardlink/parse-error',
        level: 'error',
        message: { text: d.message },
        locations: [locationFrom(d.file, d.line)],
      });
    }
  }

  // ── Dangling refs ──
  if (includeDanglingRefs) {
    for (const d of danglingRefs) {
      results.push({
        ruleId: 'guardlink/dangling-ref',
        level: 'warning',
        message: { text: d.message },
        locations: [locationFrom(d.file, d.line)],
      });
    }
  }

  // ── Pentest profile: appended after every result above ──
  let pentestProperties: Pick<SarifRun['properties'], 'sarif_profile' | 'hypothesis_ledger' | 'baseline'> = {};
  if (pentest) {
    const appendix = buildPentestAppendix({
      model, context, coverage, hypotheses: model.application?.hypotheses ?? options.hypotheses,
      exposureResult: e => exposureResult(e, { ruleId: MITIGATED_RULE_ID, level: 'note' }),
    });
    for (const [result, location] of claimOf) appendix.stamp(result, location);
    results.push(...appendix.results);
    pentestProperties = { sarif_profile: 'pentest', hypothesis_ledger: appendix.ledger };
    if (options.baseline !== undefined) pentestProperties.baseline = applyBaseline(results, options.baseline);
  }

  const taxonomies = context.taxonomies();
  const graph = context.graph();
  const vcs = model.application ? null : options.versionControl;
  const bases: Record<string, { uri: string }> = {};
  if (model.application) {
    const members = model.application.receipt.members;
    for (const m of members) bases[`GUARDLINK_MEMBER_${Buffer.from(m.id).toString('hex')}`] = { uri: m.repositoryUri && m.revision?.commit ? (linksFromRemote(m.repositoryUri)?.file('__guardlink_member_base__').replace('/HEAD/', `/${m.revision.commit}/`).replace('__guardlink_member_base__', '') ?? `guardlink-member://${encodeURIComponent(m.id)}/`) : `guardlink-member://${encodeURIComponent(m.id)}/` };
    const rebase = (value: unknown): void => {
      if (!value || typeof value !== 'object') return;
      if (Array.isArray(value)) { value.forEach(rebase); return; }
      const obj = value as Record<string, unknown>;
      if (typeof obj.uri === 'string') {
        const matches = members.filter(m => (obj.uri as string).startsWith(m.relativePath + '/'));
        if (matches.length === 1) { const m = matches[0]; obj.uri = obj.uri.slice(m.relativePath.length + 1); obj.uriBaseId = `GUARDLINK_MEMBER_${Buffer.from(m.id).toString('hex')}`; }
      }
      Object.values(obj).forEach(rebase);
    };
    for (const result of results) {
      const location = result.locations?.[0]?.physicalLocation?.artifactLocation?.uri;
      const owner = location ? members.find(m => location.startsWith(m.relativePath + '/')) : undefined;
      if (owner) {
        const line = result.locations?.[0]?.physicalLocation?.region?.startLine;
        const native = relationRecords(model).find(r => r.location.file === location && r.location.line === line);
        result.properties = { ...result.properties, member_id: owner.id, member_revision: owner.revision, native_claim_key: native?.location.claimKey ?? null };
        if (result.partialFingerprints) for (const key of Object.keys(result.partialFingerprints)) result.partialFingerprints[key] = `${owner.id}:${result.partialFingerprints[key]}`;
      }
      rebase(result);
    }
    rebase(graph);
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'GuardLink',
          version: getPackageVersion(),
          informationUri: 'https://guardlink.bugb.io',
          rules: [
            ...RULES.map(rule => ({ ...rule, ...RULE_EXTRAS[rule.id] })),
            ...(pentest ? PENTEST_RULES : []),
          ],
        },
      },
      results,
      properties: {
        annotation_hash: computeAnnotationHash(model),
        annotation_hash_version: ANNOTATION_HASH_VERSION,
        generator: `guardlink@${getPackageVersion()}`,
        acceptance_register: ACCEPTANCE_REGISTER_ID,
        sarif_profile_version: SARIF_PROFILE_VERSION,
        ...pentestProperties,
        ...(model.application ? { application_receipt: model.application.receipt, application_artifact: 'Application snapshot; upload member-scoped exports separately to repository code scanning.' } : {}),
      },
      ...(model.application ? { originalUriBaseIds: bases } : {}),
      automationDetails: { id: SARIF_AUTOMATION_ID },
      ...(model.application ? { versionControlProvenance: model.application.receipt.members.filter(m => m.repositoryUri).map(m => ({ repositoryUri: m.repositoryUri!, ...(m.revision?.commit ? { revisionId: m.revision.commit } : {}), ...(m.revision?.branch ? { branch: m.revision.branch } : {}) })) } : {}),
      ...(vcs?.repositoryUri ? {
        versionControlProvenance: [{
          repositoryUri: vcs.repositoryUri,
          ...(vcs.revisionId ? { revisionId: vcs.revisionId } : {}),
          ...(vcs.branch ? { branch: vcs.branch } : {}),
        }],
      } : {}),
      ...(taxonomies.length ? { taxonomies } : {}),
      ...(graph ? { graphs: [graph] } : {}),
    }],
  };
}

// ─── Threat ID ───────────────────────────────────────────────────────

/** Strip a leading `#`, lowercase and trim — the same shape the SARIF results already de-`#` to. */
function normalizeThreatRef(ref: string): string {
  const value = (ref ?? '').trim();
  return (value.startsWith('#') ? value.slice(1) : value).toLowerCase();
}

/**
 * Mint the stable, opaque threat id for one exposure — `gl-` + the first 12 hex of a sha256 over
 * `normalize(asset)|normalize(threat)|file`.
 *
 * The id keys the *threat*, not a particular annotation of it: an `@exposes` (theoretical) and the
 * `@confirmed` that later proves it are the same threat at the same place, so both mint the same id.
 * That shared identity is the whole point — the write-back round-trip, `record_verification`, and
 * cross-run / Slack / Jira linkage all depend on a threat keeping one id across its lifecycle. So the
 * message text is deliberately NOT in the hash: it differs between the "exposed to" and "CONFIRMED …
 * exploitable via" wordings and would split one threat into two ids.
 *
 * Accepted limitation: two genuinely distinct weaknesses at the IDENTICAL (asset, threat, file) now
 * collapse to one id. This is intended — the threat id is the coarse, stable identity; siete keeps
 * its text-based ExposureKey as the fine-grained fallback to disambiguate when one threat_id maps to
 * more than one exposure.
 *
 * guardlink is the sole authority for this algorithm: cxg and siete carry and compare the string but
 * never recompute it. It is stable across re-runs and line drift (line is not part of the identity),
 * and changes when the asset, threat, or file changes — those are, by definition, a different threat.
 */
export function threatId(asset: string, threat: string, file: string): string {
  const basis = `${normalizeThreatRef(asset)}|${normalizeThreatRef(threat)}|${file}`;
  const hash = createHash('sha256').update(basis).digest('hex').slice(0, 12);
  return `gl-${hash}`;
}

// ─── Helpers ─────────────────────────────────────────────────────────

function locationFrom(file: string, line: number): SarifLocation {
  return { physicalLocation: physicalLocation(file, line) };
}

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function meetsMinSeverity(actual?: Severity, min?: Severity): boolean {
  if (!actual || !min) return true;
  return (SEV_ORDER[actual] ?? 4) <= (SEV_ORDER[min] ?? 4);
}
