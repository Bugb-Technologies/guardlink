/**
 * GuardLink — Reference Implementation
 *
 * Library entry point. Re-exports parser, types, init, and utilities.
 *
 * Usage:
 *   import { parseProject, parseString } from 'guardlink';
 *   import { initProject, detectProject } from 'guardlink';
 *   import type { ThreatModel, Annotation } from 'guardlink';
 */

export * from './types/index.js';
export * from './parser/index.js';
export { parseStructure, languageForExtension } from './structure/index.js';
export type { FileStructure } from './structure/index.js';
export { initProject, detectProject } from './init/index.js';
export type { InitOptions, InitResult, ProjectInfo, AgentFile } from './init/index.js';
export { generateReport, generateMermaid } from './report/index.js';
export { diffModels, formatDiff, formatDiffMarkdown, parseAtRef } from './diff/index.js';
export type { ThreatModelDiff, DiffSummary, Change, ChangeKind } from './diff/index.js';
export { generateSarif } from './analyzer/index.js';
export type { SarifOptions, SarifVersionControl } from './analyzer/index.js';
export { runCiChecks, formatCiReport, CI_SCHEMA } from './ci/index.js';
export type { CiReport, CiSummary, CiOptions } from './ci/index.js';
export { computeBlame, attachBlame, buildBlamePayload, formatBlameText, readBlameConfig, DEFAULT_TOOL_RULES, BLAME_SCHEMA } from './blame/index.js';
export type { BlamePayload, BlameEntry, BlameConfig, ToolRule, ExposureBlame, MitigationBlame, RecordBlame, CommitRef, AiAttribution, BlameSummary } from './blame/index.js';
export { populateMetadata, loadWorkspaceConfig, REPORT_SCHEMA_VERSION, mergeReports, formatMergeSummary, diffMergedReports, formatDiffSummary, estateReport, formatEstateReport, readMergedReport, ESTATE_SCHEMA } from './workspace/index.js';
export type { WorkspaceConfig, WorkspaceRepo, MergedReport, MergeTotals, MergeDiffSummary, MergeOptions, EstateReport, EstateFinding, EstateOptions, EstateSummary } from './workspace/index.js';

export { generateAiBom } from './bom/index.js';
export { buildReachAttestation, parseObservedReach, parseToolPins } from './attest/index.js';
export type * from './attest/types.js';

export { verifyArtifacts, type ArtifactVerification } from './artifacts/verify.js';

export { collectApplicationView, discoverApplicationManifest, applicationViewCapabilities } from './workspace/application.js';
export type * from './workspace/application-types.js';
