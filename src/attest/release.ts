import { Ajv, type ValidateFunction } from 'ajv';
import { verifyArtifacts, type ArtifactVerification } from '../artifacts/verify.js';
import type { ThreatModelArtifact } from '../types/index.js';

export interface ReleaseDeclarations {
  schema: 'guardlink.release/v1';
  artifacts?: string[];
  roots?: string[];
  converter?: { repository?: string; commit?: string };
  calibration_sha256?: string;
  evaluation_runs?: string[];
  licenses?: Record<string, string>;
}

const text = { type: 'string', minLength: 1, maxLength: 2048, pattern: '\\S' };
const artifactId = { type: 'string', pattern: '^#[a-zA-Z0-9_-]+$', maxLength: 256 };
const list = (items: object) => ({ type: 'array', minItems: 1, maxItems: 4096, uniqueItems: true, items });
const ajv = new Ajv();
const releaseSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['schema'],
  properties: {
    schema: { const: 'guardlink.release/v1' },
    artifacts: list(artifactId),
    roots: list(artifactId),
    converter: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repository: text,
        commit: { type: 'string', pattern: '^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$' },
      },
    },
    calibration_sha256: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' },
    evaluation_runs: list(text),
    licenses: { type: 'object', propertyNames: artifactId, maxProperties: 4096, additionalProperties: text },
  },
};
let validate: ValidateFunction<ReleaseDeclarations> | undefined;

export function parseReleaseDeclarations(data: unknown, source: string): ReleaseDeclarations {
  validate ??= ajv.compile<ReleaseDeclarations>(releaseSchema);
  if (!validate(data)) throw new Error(`Invalid ${source}: ${ajv.errorsText(validate.errors)}`);
  return data;
}

type Declaration<T> =
  | { status: 'declared'; source: string; value: T }
  | { status: 'missing'; source: null; value: null };

type FileStatus = 'verified' | 'declared-file-not-present' | 'mismatch' | 'not-checked';
type ParentStatus = FileStatus | 'declared' | 'missing';

export interface ReleaseArtifactEvidence {
  artifact: ThreatModelArtifact;
  file: { status: FileStatus; actual_sha256: string | null; reason?: string };
  parent: { status: ParentStatus; id: string | null; source: string | null };
  license: Declaration<string>;
}

export interface ReleaseAttestation {
  status: 'complete' | 'incomplete';
  declarations: string | null;
  artifacts: ReleaseArtifactEvidence[];
  missing_artifacts: string[];
  converter_repository: Declaration<string>;
  converter_commit: Declaration<string>;
  calibration_sha256: Declaration<string>;
  evaluation_runs: Declaration<string[]>;
}

function fileEvidence(check: ArtifactVerification): ReleaseArtifactEvidence['file'] {
  if ('actual_sha256' in check) {
    return { status: check.status === 'matched' ? 'verified' : 'mismatch', actual_sha256: check.actual_sha256 };
  }
  return {
    status: check.status === 'missing' ? 'declared-file-not-present' : 'not-checked',
    actual_sha256: null,
    reason: check.reason,
  };
}

function linkStatus(child: FileStatus, parent: FileStatus): FileStatus {
  const order: FileStatus[] = ['mismatch', 'not-checked', 'declared-file-not-present', 'verified'];
  return order[Math.min(order.indexOf(child), order.indexOf(parent))];
}

function artifactLabel(artifact: ThreatModelArtifact): string {
  const { location } = artifact;
  return `${location.origin_file ?? location.file}:${location.origin_line ?? location.line}`;
}

/**
 * @flows ModelArtifact -> #cli via buildReleaseAttestation -- "Reuse local SHA-256 checks and keep declared provenance separate from observed results"
 * @mitigates #cli against #vacuous-pass using #fail-closed -- "Missing declarations, incomplete file checks and incomplete parent links keep the release attestation incomplete"
 */
export async function buildReleaseAttestation(
  root: string,
  artifacts: readonly ThreatModelArtifact[],
  input?: { source: string; data: ReleaseDeclarations },
): Promise<ReleaseAttestation> {
  const source = input?.source ?? null;
  const data = input?.data;
  const byId = new Map(artifacts.map(artifact => [`#${artifact.id}`, artifact]));
  const selected = new Map<string, ThreatModelArtifact>();
  const missing = new Set<string>();
  for (const target of data?.artifacts ?? byId.keys()) {
    let id: string | undefined = target;
    while (id && !selected.has(id)) {
      const artifact = byId.get(id);
      if (!artifact) {
        // Missing parent refs are carried on the child. Missing release targets have their own rows.
        if (id === target) missing.add(id);
        break;
      }
      selected.set(id, artifact);
      id = artifact.parent;
    }
  }
  const roots = new Set(data?.roots);
  for (const id of roots) {
    const artifact = selected.get(id);
    if (!artifact || artifact.parent) throw new Error(`Release origin ${id} must name a selected artifact without a parent.`);
  }
  for (const id of Object.keys(data?.licenses ?? {})) {
    if (!selected.has(id)) throw new Error(`Release licence ${id} must name a selected artifact.`);
  }

  const checks = await verifyArtifacts(root, [...selected.keys()].sort().map(id => selected.get(id)!));
  const files = new Map(checks.map(check => [`#${check.id}`, fileEvidence(check)]));
  const declared = <T>(value: T | undefined): Declaration<T> => source && value !== undefined
    ? { status: 'declared', source, value }
    : { status: 'missing', source: null, value: null };
  const rows = checks.map((check): ReleaseArtifactEvidence => {
    const artifact = selected.get(`#${check.id}`)!;
    const file = files.get(`#${check.id}`)!;
    const id = artifact.parent ?? null;
    const parentFile = id ? files.get(id) : undefined;
    const parent: ReleaseArtifactEvidence['parent'] = id
      ? { status: parentFile ? linkStatus(file.status, parentFile.status) : 'missing', id, source: artifactLabel(artifact) }
      : roots.has(`#${artifact.id}`)
        ? { status: 'declared', id, source }
        : { status: 'missing', id, source: null };
    return { artifact, file, parent, license: declared(data?.licenses?.[`#${artifact.id}`]) };
  });
  const metadata = {
    converter_repository: declared(data?.converter?.repository),
    converter_commit: declared(data?.converter?.commit?.toLowerCase()),
    calibration_sha256: declared(data?.calibration_sha256?.toLowerCase()),
    evaluation_runs: declared(data?.evaluation_runs?.slice().sort()),
  };
  const complete = rows.length > 0 && missing.size === 0
    && rows.every(row => row.file.status === 'verified' && row.license.status === 'declared'
      && (row.parent.status === 'verified' || row.parent.status === 'declared'))
    && Object.values(metadata).every(field => field.status === 'declared');
  return {
    status: complete ? 'complete' : 'incomplete',
    declarations: source,
    artifacts: rows,
    missing_artifacts: [...missing].sort(),
    ...metadata,
  };
}
