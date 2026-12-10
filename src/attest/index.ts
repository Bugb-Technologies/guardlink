/**
 * Offline observations and the single observed-minus-declared join.
 * @exposes #parser to #insecure-deser [medium] -- "readObservedState passes repository observed-reach.json and tool-pins.json to JSON.parse"
 * @mitigates #parser against #insecure-deser using #config-validation -- "readObservedState uses a closed schema and bounded input; buildReachAttestation checks identity and supplied claim keys against model rows and reports unmatched identity qualifiers"
 * @exposes #parser to #path-traversal [medium] -- "storeObservedReach writes .guardlink/observed-reach.json through writeFileSync and renameSync under the caller-selected root"
 * @mitigates #parser against #path-traversal using #path-validation -- "Local metadata realpaths must remain under the selected repository; writes reject symlink destinations and atomically replace the metadata file"
 * @flows ProjectFiles -> #parser via readObservedState -- "Local names, hashes and observation coverage, never server execution"
 */
import { readFileSync, existsSync, realpathSync, lstatSync, mkdirSync, writeFileSync, statSync, mkdtempSync, renameSync, rmSync, constants, openSync, fstatSync, readSync, closeSync } from 'node:fs';
import { resolve, relative, isAbsolute, sep, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv } from 'ajv';
import addFormats from 'ajv-formats';
import type { ThreatModel, ThreatModelReach } from '../types/index.js';
import { actorResolver } from '../parser/reach.js';
import { normalizeName } from '../parser/normalize.js';
import { relationRecords } from '../parser/claim-key.js';
import type { ObservedReach, Observation, ObservedIdentity, ToolPins } from './types.js';
import { parseReleaseDeclarations, type ReleaseDeclarations } from './release.js';
export { buildReleaseAttestation } from './release.js';
export type { ReleaseAttestation, ReleaseArtifactEvidence } from './release.js';
export type * from './types.js';
const ajv = new Ajv({ strict: true });
(addFormats as unknown as (a: Ajv) => void)(ajv);
const schema = JSON.parse(readFileSync(fileURLToPath(new URL('../../conformance/observed-reach/schema.json', import.meta.url)), 'utf8'));
const validate = ajv.compile(schema);
const HASH = /^sha256:[a-f0-9]{64}$/;
const MAX_BYTES = 8 * 1024 * 1024;
export const identityKey = (i: ObservedIdentity): string => JSON.stringify([i.actor, i.server ?? null, i.harness ?? null, i.file ?? null, i.scope ?? null]);

export function parseObservedReach(value: unknown): ObservedReach {
  if (!validate(value)) throw new Error(`Invalid observed reach: ${ajv.errorsText(validate.errors)}`);
  const doc = value as ObservedReach;
  for (const o of doc.observations) {
    if (['otel', 'probe'].includes(o.source) && !o.window) throw new Error('Call observations require a window');
    if (o.window && Date.parse(o.window.from) > Date.parse(o.window.to)) throw new Error('Reversed observation window');
    if (o.identity.file && (o.identity.file.startsWith('/') || o.identity.file.includes('\\') || o.identity.file.split('/').includes('..'))) throw new Error('Identity file must be repository relative');
    for (const t of o.tools_available) if (t.description_sha256 === null && !t.description_unknown) throw new Error('Unknown description requires a reason');
    for (const list of [o.tools_available, o.tools_called]) if (new Set(list.map(t => t.name)).size !== list.length) throw new Error('Duplicate tool name within observation');
    if (o.coverage.available === 'not_collected' && o.tools_available.length || o.coverage.called === 'not_collected' && o.tools_called.length) throw new Error('Not-collected coverage contains tools');
  }
  return doc;
}
export function parseToolPins(value: unknown): ToolPins {
  if (!value || typeof value !== 'object') throw new Error('Invalid tool pins');
  const p = value as ToolPins;
  if (p.schema !== 'guardlink.tool-pins/v1' || !Array.isArray(p.pins) || p.pins.length > 20000 || Object.keys(p).some(k => !['schema','pins'].includes(k))) throw new Error('Invalid tool pins');
  const seen = new Set<string>();
  for (const pin of p.pins) {
    if (!pin || typeof pin.name !== 'string' || !pin.name || pin.name.length > 4096 || !HASH.test(pin.description_sha256) || Object.keys(pin).some(k => !['identity','name','description_sha256'].includes(k))) throw new Error('Invalid description pin');
    parseObservedReach({ schema: 'guardlink.observed-reach/v1', observations: [{ identity: pin.identity, source: 'static', coverage: { available: 'complete', called: 'not_collected', truncated: false }, tools_available: [], tools_called: [] }] });
    const key = identityKey(pin.identity) + pin.name;
    if (seen.has(key)) throw new Error('Duplicate description pin');
    seen.add(key);
  }
  return p;
}
function readJson(file: string): unknown {
  if (statSync(file).size > MAX_BYTES) throw new Error('Observation input exceeds size limit');
  return JSON.parse(readFileSync(file, 'utf8'));
}
/** Only fixed metadata paths use this containment rule; explicit CLI input may be anywhere. */
function localPath(root: string, name: string): string {
  const base = realpathSync(root);
  const file = resolve(base, '.guardlink', name);
  const parent = dirname(file);
  if (existsSync(parent)) {
    const real = realpathSync(parent);
    const rel = relative(base, real);
    if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
      throw new Error('Attestation directory leaves repository');
    }
  }
  try {
    if (lstatSync(file).isSymbolicLink()) throw new Error('Attestation metadata must not be a symlink');
  } catch (err) { if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err; }
  return file;
}
export function readObservedState(root: string): { observed?: ObservedReach; pins?: ToolPins } {
  const doc = localPath(root, 'observed-reach.json');
  const pins = localPath(root, 'tool-pins.json');
  return { ...(existsSync(doc) ? { observed: parseObservedReach(readJson(doc)) } : {}), ...(existsSync(pins) ? { pins: parseToolPins(readJson(pins)) } : {}) };
}

const MAX_RELEASE_BYTES = 256 * 1024;

/**
 * @exposes #parser to #path-traversal [medium] -- "A local release-pack invocation selects a path under .guardlink/releases for readReleaseDeclarations to open"
 * @mitigates #parser against #path-traversal using #path-validation -- "The release name is one validated segment, localPath checks real parent containment, and openSync refuses a symlink leaf"
 * @exposes #parser to #insecure-deser [medium] -- "readReleaseDeclarations passes the bytes of a local declaration to JSON.parse"
 * @mitigates #parser against #insecure-deser using #config-validation -- "parseReleaseDeclarations rejects inputs outside the closed release schema"
 * @exposes #parser to #dos [medium] -- "readReleaseDeclarations opens a repository-supplied input file"
 * @mitigates #parser against #dos using #resource-limits -- "Nonblocking open, regular-file check and a 256 KiB read limit"
 * @flows ProjectFiles -> #parser via readReleaseDeclarations -- "Reads only typed release identifiers, digests and licences"
 */
export function readReleaseDeclarations(root: string, release: string): { source: string; data: ReleaseDeclarations } | undefined {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}$/.test(release)) {
    throw new Error('Invalid release name. Use a single name with letters, digits, dots, underscores, hyphens or @.');
  }
  const source = `.guardlink/releases/${release}.json`;
  const file = localPath(root, `releases/${release}.json`);
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw error;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_RELEASE_BYTES) {
      throw new Error(`${source} must be a regular file of at most 256 KiB.`);
    }
    const bytes = Buffer.alloc(MAX_RELEASE_BYTES + 1);
    let size = 0;
    while (size < bytes.length) {
      const count = readSync(fd, bytes, size, bytes.length - size, null);
      if (!count) break;
      size += count;
    }
    if (size > MAX_RELEASE_BYTES) throw new Error(`${source} exceeds 256 KiB.`);
    let data: unknown;
    try {
      data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size)));
    } catch {
      throw new Error(`Invalid JSON in ${source}.`);
    }
    return { source, data: parseReleaseDeclarations(data, source) };
  } finally {
    closeSync(fd);
  }
}

export function storeObservedReach(root: string, input: string): ObservedReach {
  const doc = parseObservedReach(readJson(resolve(input)));
  readObservedState(root);
  const file = localPath(root, 'observed-reach.json');
  mkdirSync(dirname(file), { recursive: true });
  const staging = mkdtempSync(join(dirname(file), '.observed-'));
  try {
    const staged = join(staging, 'document.json');
    writeFileSync(staged, JSON.stringify(doc, null, 2) + '\n', { flag: 'wx' });
    renameSync(staged, file);
  } finally { rmSync(staging, { recursive: true, force: true }); }
  return doc;
}
export interface AttestationRow {
  observation: number;
  identity: ObservedIdentity;
  source: Observation['source'];
  coverage: Observation['coverage'];
  window: Observation['window'] | null;
  name: string;
  claim_keys: string[];
  basis?: 'available' | 'called';
  before?: string;
  after?: string;
  reason?: string;
}
export interface ReachAttestation {
  version: 1;
  observed_not_declared: AttestationRow[];
  declared_not_observed: AttestationRow[];
  pin_changed: AttestationRow[];
  unknown: AttestationRow[];
  summary: { observations: number; matched_tools: number; unpinned_tools: number };
}

function serverDeclarationName(reach: ThreatModelReach): string | undefined {
  const source = reach.source;
  if (!source || !/^mcp\.[^.]+$/.test(reach.canonical_capability)) return;
  const rule = source.semantics.rule;
  // The auto-approval rule also generates individual tool rows.
  if (rule === 'mcp-server' || rule === 'mcp-server-trusted' || rule === 'mcp-tool-auto') {
    return source.raw;
  }
}

export function buildReachAttestation(model: ThreatModel, doc: ObservedReach, pins?: ToolPins): ReachAttestation {
  const out: ReachAttestation = { version: 1, observed_not_declared: [], declared_not_observed: [], pin_changed: [], unknown: [], summary: { observations: doc.observations.length, matched_tools: 0, unpinned_tools: 0 } };
  const actor = actorResolver(model);
  const keys = new Map(relationRecords(model).map(r => [r.location, r.key]));
  const knownActors = new Set((model.actors ?? []).map(a => actor(a.id ?? a.name)));
  const matchedTools = new Set<string>();
  for (const [index, o] of doc.observations.entries()) {
    const row = (name: string, rs: ThreatModelReach[] = []): AttestationRow => ({ observation: index, identity: o.identity, source: o.source, coverage: o.coverage, window: o.window ?? null, name, claim_keys: rs.map(r => keys.get(r.location)).filter((k): k is string => !!k) });
    const actorId = actor(o.identity.actor);
    if (!knownActors.has(actorId)) { out.unknown.push({ ...row(''), reason: 'unresolved_actor' }); continue; }
    const candidates = (model.reaches ?? []).filter(r => actor(r.actor) === actorId
      && (!o.identity.harness || r.source?.harness === o.identity.harness)
      && (!o.identity.file || r.location.file === o.identity.file)
      && (!o.identity.scope || r.source?.scope === o.identity.scope));
    if (!candidates.length && (o.identity.harness || o.identity.file || o.identity.scope)) {
      out.unknown.push({ ...row(''), reason: 'identity_mismatch' });
    }
    const server = o.identity.server;
    const prefix = server ? normalizeName(`mcp.${server}.`) : '';
    const cap = (name: string) => normalizeName(server ? `mcp.${server}.${name}` : name);
    const matches = (name: string) => candidates.filter(r => {
      const declaredServer = serverDeclarationName(r);
      if (declaredServer !== undefined) return declaredServer === server;
      return r.canonical_capability === cap(name) || (server && r.canonical_capability === cap('all-tools'));
    });
    for (const name of new Set([...o.tools_available.map(t => t.name), ...o.tools_called.map(t => t.name)])) {
      const rs = matches(name);
      const rr = row(name, rs);
      const hints = [...(o.tools_available.find(t => t.name === name)?.claim_keys ?? []), ...(o.tools_called.find(t => t.name === name)?.claim_keys ?? [])];
      if (hints.some(k => !rr.claim_keys.includes(k))) out.unknown.push({ ...rr, reason: 'claim_key_mismatch' });
      if (rs.length) matchedTools.add(JSON.stringify([actorId, cap(name)]));
      else out.observed_not_declared.push(rr);
    }
    const basis = o.window && o.coverage.available === 'complete' && !o.coverage.truncated ? 'available'
      : o.window && o.coverage.called === 'complete' && !o.coverage.truncated ? 'called' : null;
    if (basis) {
      const names = new Set((basis === 'available' ? o.tools_available : o.tools_called).map(t => cap(t.name)));
      for (const r of candidates) {
        if (prefix && !r.canonical_capability.startsWith(prefix)) continue;
        if (serverDeclarationName(r) !== undefined || r.canonical_capability.endsWith(normalizeName('all-tools'))) continue;
        if (!names.has(r.canonical_capability)) out.declared_not_observed.push({ ...row(r.capability, [r]), basis });
      }
    }
    for (const t of o.tools_available) {
      const pin = pins?.pins.find(p => identityKey(p.identity) === identityKey(o.identity) && p.name === t.name);
      const rr = row(t.name, matches(t.name));
      if (!pin) out.summary.unpinned_tools++;
      if (!t.description_sha256) out.unknown.push({ ...rr, reason: `description:${t.description_unknown}` });
      else if (pin && pin.description_sha256 !== t.description_sha256) out.pin_changed.push({ ...rr, before: pin.description_sha256, after: t.description_sha256 });
    }
    if (o.coverage.truncated || [o.coverage.available, o.coverage.called].some(c => c === 'partial' || c === 'unknown')) {
      out.unknown.push({ ...row(''), reason: o.coverage.reason ?? 'incomplete_coverage' });
    }
  }
  out.summary.matched_tools = matchedTools.size;
  return out;
}
