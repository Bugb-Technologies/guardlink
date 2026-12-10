import { createHash } from 'node:crypto';
import { closeSync, mkdirSync, openSync, realpathSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import type { ThreatModel } from '../types/index.js';
import type { ReleaseAttestation } from '../attest/index.js';
import { canonicalizeModelOrder } from '../parser/canonical-order.js';
import { generateReleaseBom } from './index.js';

const json = (value: unknown) => JSON.stringify(value, null, 2) + '\n';

function summarize(project: string, release: string, evidence: ReleaseAttestation): string {
  const status = (value: string) => value === 'declared-file-not-present'
    ? 'declared but file not present'
    : value;
  const declaration = (field: ReleaseAttestation['converter_repository'] | ReleaseAttestation['evaluation_runs']) =>
    field.status === 'missing' ? 'missing' : `${JSON.stringify(field.value)} (declared in ${field.source})`;
  const lines = [
    `GuardLink release evidence for ${JSON.stringify(release)}`,
    `Project: ${JSON.stringify(project)}`,
    `Evidence: ${evidence.status}`,
    `Release declarations: ${evidence.declarations ?? 'missing'}`,
    '',
    `Converter repository: ${declaration(evidence.converter_repository)}`,
    `Converter commit: ${declaration(evidence.converter_commit)}`,
    `Calibration-data SHA-256: ${declaration(evidence.calibration_sha256)}`,
    `Evaluation runs: ${declaration(evidence.evaluation_runs)}`,
    '',
    'Model files',
  ];
  if (!evidence.artifacts.length && !evidence.missing_artifacts.length) {
    lines.push('  missing (no artifact declarations)');
  }
  for (const id of evidence.missing_artifacts) lines.push(`  ${id}: missing (artifact declaration)`);
  for (const { artifact, file, parent, license } of evidence.artifacts) {
    const parentSummary = parent.status === 'declared' ? 'declared origin' : status(parent.status);
    lines.push(
      `  #${artifact.id} ${JSON.stringify(artifact.path)}: ${status(file.status)}${file.reason ? ` (${file.reason})` : ''}`,
      `    Declared SHA-256: ${artifact.sha256}`,
      `    Observed SHA-256: ${file.actual_sha256 ?? 'missing'}`,
      `    Parent: ${parent.id ? `${parent.id} — ` : ''}${parentSummary}${parent.source ? ` (${JSON.stringify(parent.source)})` : ''}`,
      `    Licence: ${declaration(license)}`,
    );
  }
  lines.push(
    '',
    'Verified links have matching local SHA-256 digests at both ends. The lineage itself is declared.',
    'ml-bom.cdx.json contains the machine-readable inventory and evidence statuses.',
    'threat-model.json contains the project annotation snapshot.',
    '',
  );
  return lines.join('\n');
}

/**
 * @exposes #cli to #arbitrary-write [medium] -- "A local operator selects the directory where writeReleasePack writes the BOM, threat-model snapshot and summary"
 * @mitigates #cli against #arbitrary-write using #path-validation -- "Only the explicit CLI output path selects a directory; mkdirSync requires it to be new and openSync exclusively creates three fixed filenames"
 * @flows #report -> FileSystem via writeReleasePack -- "Offline release evidence and project annotations, with no artifact bytes"
 */
export function writeReleasePack(output: string, release: string, model: ThreatModel, evidence: ReleaseAttestation): void {
  const ordered = canonicalizeModelOrder(model);
  const { generated_at, observed_reach, tool_pins, reach_attestation, ...snapshot } = ordered;
  const modelJson = json(snapshot);
  const modelHash = createHash('sha256').update(modelJson).digest('hex');
  const contents = {
    'threat-model.json': modelJson,
    'ml-bom.cdx.json': json(generateReleaseBom(model.project, release, evidence, modelHash)),
    'README.txt': summarize(model.project, release, evidence),
  };
  const destination = resolve(output);
  const directory = join(realpathSync(dirname(destination)), basename(destination));
  mkdirSync(directory, { mode: 0o700 });
  const created: string[] = [];
  try {
    for (const [name, content] of Object.entries(contents)) {
      const path = join(directory, name);
      const fd = openSync(path, 'wx', 0o600);
      created.push(path);
      try {
        writeFileSync(fd, content);
      } finally {
        closeSync(fd);
      }
    }
  } catch (error) {
    for (const path of created) unlinkSync(path);
    rmdirSync(directory);
    throw error;
  }
}
