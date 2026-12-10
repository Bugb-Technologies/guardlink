/**
 * CycloneDX inventory of agents, MCP servers and instruction bundles.
 * @mitigates #report against #api-key-exposure using #key-redaction -- "Exports only selected inventory and reach slots; command arguments, endpoints, raw rules and credential values are omitted"
 * @flows ThreatModel -> #report via generateAiBom -- "Deterministic format conversion; no analysis or execution"
 */
import { createHash } from 'node:crypto';
import type { ThreatModel } from '../types/index.js';
import type { ReleaseAttestation } from '../attest/index.js';
import { actorResolver } from '../parser/reach.js';
import { relationRecords } from '../parser/claim-key.js';
interface Property { name: string; value: string }
interface Component {
  type: 'application' | 'file' | 'machine-learning-model';
  'bom-ref': string;
  name: string;
  properties: Property[];
  hashes?: { alg: 'SHA-256'; content: string }[];
  licenses?: { license: { name: string } }[];
}
const cyclonedx = { $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX', specVersion: '1.6', version: 1 };
const ref = (kind: string, id: string) => `guardlink:${kind}:${createHash('sha256').update(id).digest('hex')}`;
const props = (v: Record<string, unknown>): Property[] => Object.entries(v).filter(([, value]) => value !== undefined).map(([name, value]) => ({ name: `guardlink:${name}`, value: typeof value === 'string' ? value : JSON.stringify(value) }));
export function generateAiBom(model: ThreatModel) {
  const components: Component[] = [];
  const dependencies: { ref: string; dependsOn: string[] }[] = [];
  const actorKey = actorResolver(model);
  const claims = new Map(relationRecords(model).map(r => [r.location, r.key]));
  for (const a of model.actors ?? []) {
    const id = a.id ?? a.canonical_name;
    const reaches = (model.reaches ?? []).filter(r => actorKey(r.actor) === actorKey(id));
    components.push({ type: 'application', 'bom-ref': ref('actor', id), name: a.name, properties: props({ kind: reaches.some(r => r.agent) ? 'agent' : 'principal', origin: a.origin ?? 'annotation', reaches: reaches.map(r => ({ capability: r.capability, asset: r.asset, identity: r.identity, file: r.location.file, line: r.location.line, claim_key: claims.get(r.location), harness: r.source?.harness, scope: r.source?.scope, gated: r.source?.gated })) }) });
  }
  for (const s of model.agent_config?.mcp_servers ?? []) components.push({ type: 'application', 'bom-ref': ref('mcp', JSON.stringify([s.harness,s.file,s.name])), name: s.name, properties: props({ kind: 'mcp-server', harness: s.harness, file: s.file, line: s.line, scope: s.scope, transport: s.transport, disabled: s.disabled, credential_names: s.credential_env, package: s.package?.spec, resolves_to: s.resolves_to?.file }) });
  const files = new Map<string, Component>();
  const addFile = (path: string, properties: Record<string, unknown>, sha?: string) => {
    if (!files.has(path)) files.set(path, { type: 'file', 'bom-ref': ref('file', path), name: path, properties: props(properties), ...(sha && /^sha256-v1:[a-f0-9]{64}$/.test(sha) ? { hashes: [{ alg: 'SHA-256', content: sha.slice('sha256-v1:'.length) }] } : {}) });
  };
  for (const f of model.agent_config?.instruction_files ?? []) {
    addFile(f.path, { kind: f.kind, scope: f.scope, harnesses: f.harnesses, bytes: f.bytes, model_invocable: f.skill?.model_invocable });
    for (const b of f.bundled ?? []) addFile(b.path, { kind: b.kind, bundled_from: f.path, bytes: b.bytes }, b.sha256);
    dependencies.push({ ref: ref('file', f.path), dependsOn: (f.bundled ?? []).map(b => ref('file', b.path)) });
  }
  components.push(...files.values());
  components.sort((a,b) => a['bom-ref'].localeCompare(b['bom-ref'], 'en'));
  dependencies.sort((a,b) => a.ref.localeCompare(b.ref, 'en'));
  return { ...cyclonedx, metadata: { component: { type: 'application', 'bom-ref': ref('project', model.project), name: model.project }, properties: props({ inventory: 'agent-configuration-and-declared-reach', agent_config_hash: model.agent_config?.agent_config_hash }) }, components, dependencies };
}

/**
 * @flows ReleaseAttestation -> #report via generateReleaseBom -- "Exports declared evidence and locally observed hashes as distinct CycloneDX fields"
 */
export function generateReleaseBom(
  project: string,
  release: string,
  evidence: ReleaseAttestation,
  threatModelSha256: string,
) {
  const releaseRef = ref('release', JSON.stringify([project, release]));
  const fileRef = (id: string) => ref('model-file', id);
  const included = new Set(evidence.artifacts.map(row => `#${row.artifact.id}`));
  const components: Component[] = evidence.artifacts.map(({ artifact, file, parent, license }) => ({
    type: 'file',
    'bom-ref': fileRef(`#${artifact.id}`),
    name: artifact.name,
    ...(file.actual_sha256 ? { hashes: [{ alg: 'SHA-256' as const, content: file.actual_sha256 }] } : {}),
    ...(license.value !== null ? { licenses: [{ license: { name: license.value } }] } : {}),
    properties: props({
      artifact_id: `#${artifact.id}`,
      path: artifact.path,
      format: artifact.format,
      declaration: artifact.location,
      declared_sha256: artifact.sha256,
      file_status: file.status,
      file_reason: file.reason,
      parent,
      license,
    }),
  }));
  const dependencies = evidence.artifacts.map(({ artifact, parent }) => ({
    ref: fileRef(`#${artifact.id}`),
    dependsOn: parent.id && included.has(parent.id) ? [fileRef(parent.id)] : [],
  }));
  dependencies.push({ ref: releaseRef, dependsOn: components.map(component => component['bom-ref']).sort() });
  components.sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref'], 'en'));
  dependencies.sort((a, b) => a.ref.localeCompare(b.ref, 'en'));
  return {
    ...cyclonedx,
    metadata: {
      component: { type: 'machine-learning-model', 'bom-ref': releaseRef, name: project, version: release },
      properties: props({
        inventory: 'model-release',
        release_evidence_version: '1',
        evidence_status: evidence.status,
        declarations: evidence.declarations,
        artifact_declarations_status: evidence.artifacts.length ? 'declared' : 'missing',
        missing_artifacts: evidence.missing_artifacts,
        converter_repository: evidence.converter_repository,
        converter_commit: evidence.converter_commit,
        calibration_sha256: evidence.calibration_sha256,
        evaluation_runs: evidence.evaluation_runs,
        threat_model_sha256: threatModelSha256,
      }),
    },
    components,
    dependencies,
  };
}
