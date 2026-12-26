/**
 * GuardLink Parser — Public API
 */

export { parseFile, parseString, annotationLineRoles } from './parse-file.js';
export type { LineRole } from './parse-file.js';
export { parseProject } from './parse-project.js';
export type { ParseProjectOptions } from './parse-project.js';
// §9.7 — the cited-and-precise test lives in one place so a consumer cannot read
// an imprecise entitlement as an effective one by omission.
export { canEntitlementDemote, entitlementDemotionBlockers } from './parse-project.js';
// MERGE: main's line dropped D19's cross-repo tag exports. Both kept — they are
// additive and `crossRepoTag` is what stops generated docs hand-writing the
// grammar (D19).
export { parseLine, crossRepoTag, CROSS_REPO_TAG_PATTERN } from './parse-line.js';
export { normalizeName, resolveSeverity, unescapeDescription } from './normalize.js';
// SPEC §2.13: the plain sentence, technical text and record opening of a @threat
// description, split in one place so no consumer re-implements it.
export { splitThreatWording, threatNameProblems, TECHNICAL_MARKER } from './threat-wording.js';
export type { ThreatWording, ThreatRecordOpening } from './threat-wording.js';
export { claimTitles, ownTitle } from './claim-title.js';
export type { ClaimTitle } from './claim-title.js';
export { stripCommentPrefix, commentStyleForExt } from './comment-strip.js';
export { findDanglingRefs, findUnmitigatedExposures, findAcceptedWithoutAudit, findPartialMitigations, findAcceptedExposures, findUndeclaredActors, findAgentReachConflicts, findAgentConfigDiagnostics, findInertEntitlements, findImpreciseEntitlements, findOffConventionGalFiles, findUnresolvedBoundarySides, findTicketDiagnostics } from './validate.js';
// What an acceptance has to be before it counts as one. One implementation,
// shared by the gate that re-checks acceptances and the writer that creates them.
export {
  readAcceptancePolicy, findAcceptanceDefects, acceptanceDefects, isQualified, isExpired,
  daysRemaining, parseExpiry, todayISO, acceptanceCovers, acceptanceBlastRadius,
  formatBlastRadius, findExpiringAcceptances, DEFAULT_ACCEPTANCE_POLICY,
  DEFAULT_ACCEPTANCE_WARN_DAYS, MAX_ACCEPTANCE_WARN_DAYS,
  ACCEPTANCE_REGISTER_ID, ACCEPTANCE_REGISTER_SHORT, ACCEPTANCE_REGISTER_NOTE,
} from './acceptance.js';
export type { AcceptancePolicy, AcceptanceDefect, AcceptanceFinding, BlastRadius, ExpiringAcceptance } from './acceptance.js';
export { buildCoverageIndex, normalizeRef, coversExposure, confirmsExposure, sameSite, ticketStatusResolver, ticketsForResolver } from './coverage.js';
export type { CoverageIndex, CoverageOptions, SitedRelation, TicketState, TicketStatus } from './coverage.js';
// SPEC §3.2 `@flows` route channels and §3.6 handler scope — the readers the
// conformance corpus (conformance/flows.json) pins.
export { parseRouteChannel, buildRouteIndex } from './route.js';
export type { HttpRoute, RouteDeclaration, RouteAttribution, RouteIndex } from './route.js';
export { handlerScope, coverageSite, scopeEncloses } from './handler-scope.js';
export type { HandlerScope } from './handler-scope.js';
export { extractCitation, citationMatchesFile } from './citation.js';
export { resolveGalPath, galPathFor, sourceFileForGal, isConventionalGalPath, ANNOTATIONS_DIR, GAL_CONVENTION } from './gal-path.js';
// Whether the model reaches anything but this CLI — the check that catches an
// externally annotated repository whose consumers are all reading zero.
export { checkHandoff, HANDOFF_PATH, HANDOFF_COMMAND } from './handoff.js';
export type { HandoffReport, HandoffVerdict } from './handoff.js';
// The annotation worklist: which files still need annotating, and why every
// other file is left out. Discovery is not narrowed by it.
export { annotationScope, compileScopePattern, readScopeConfig } from './annotation-scope.js';
export type { AnnotationScope, ScopeExclusion, ScopeExclusionReason, ScopeConfig, ScopeView } from './annotation-scope.js';
export { buildAnnotationWorklist, WORKLIST_SCHEMA } from './annotation-worklist.js';
export type { AnnotationWorklist, WorklistFile, ExcludedFile } from './annotation-worklist.js';
export { clearAnnotations } from './clear.js';
export type { ClearAnnotationsOptions, ClearAnnotationsResult } from './clear.js';
export { listFeatures, filterByFeature, getFeatureSummaries } from './feature-filter.js';
export type { FeatureSummary } from './feature-filter.js';
export { computeAnnotationHash, canonicalAnnotationRecords, ANNOTATION_HASH_VERSION } from './annotation-hash.js';
export { computeAnchorHash, canonicalAnchorRecords, countAnchors, lostAnchors, ANCHOR_HASH_VERSION } from './annotation-hash.js';
export { applyAnnotations } from './apply-annotations.js';
export type { ApplyAnnotationsOptions, ApplyAnnotationsResult } from './apply-annotations.js';
export { findAnchorDrift, applyReanchor } from './reanchor.js';
export type { AnchorDrift } from './reanchor.js';
export { migrateAnnotationMode, readGalBlocks, annotationsLeftBehind } from './migrate-mode.js';
export type { MigrateOptions, MigrateResult, TargetMode, Unmigrated } from './migrate-mode.js';
// Stale claim detection (docs/superpowers/specs/2026-09-03-stale-claim-detection-design.md).
export { relationRecords, claimText, DEMOTABLE_VERBS, migrateClaimKeys, withCurrentClaimKeys, isTaxonomyRef, TAXONOMY_REF_PREFIXES, CLAIM_KEY_VERSION } from './claim-key.js';
export {
  findUnentitledReaches, actorResolver, reachKey, type UnentitledReach, type ReachCoverBlocker,
  boundCode, MUTATING_EFFECTS, isMutatingEffect, classifyEffects, findUngatedEffects,
  type EffectGating, type GateCoverBlocker,
  REACH_ANALYSIS_VERSION, buildReachAnalysis, withReachAnalysis, hasReachClaims, type ReachAnalysis,
} from './reach.js';
export type { ClaimSource, ClaimVerb } from './claim-key.js';
export { readLedger, writeLedger, serializeLedger, emptyLedger, LEDGER_FILE, LEDGER_SCHEMA } from './ledger.js';
export type { Ledger, LedgerEntry, LedgerRead, LedgerStatus } from './ledger.js';
export { classifyClaims, demotionSet } from './verification.js';
export type { ClaimRecord, ClaimState, VerificationReport } from './verification.js';
export { planVerification, applyVerification, defaultVerifier, headCommit, nowIso } from './verify.js';
export type { VerifyMode, VerifyPlan, VerifyTarget, VerifierIdentity } from './verify.js';

export { readSecurityTestsDir, DEFAULT_SECURITY_TESTS_DIR, SecurityTestsConfigError } from './security-tests.js';
