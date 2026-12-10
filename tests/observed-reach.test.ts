import { afterEach, beforeEach, describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, readFileSync, symlinkSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseProject, withReachAnalysis } from '../src/parser/index.js';
import { buildReachAttestation, parseObservedReach, parseToolPins, storeObservedReach, readObservedState } from '../src/attest/index.js';
import type { ReachAttestation } from '../src/attest/index.js';
import { lookup } from '../src/mcp/lookup.js';
import { generateDashboardHTML } from '../src/dashboard/generate.js';
import { diffModels } from '../src/diff/index.js';
const hash = 'sha256:' + 'a'.repeat(64);
const fixture = () => parseObservedReach(JSON.parse(readFileSync('conformance/observed-reach/static.json', 'utf8')));
async function model() {
  const root = mkdtempSync(join(tmpdir(), 'observed-reach-'));
  writeFileSync(join(root, 'app.ts'), '/**\n * @actor Sample (#sample-agent)\n * @agents #sample-agent to mcp.sample.read-record\n * @agents #sample-agent to mcp.sample.write-record\n */\nexport function tool() {}\n');
  const { model } = await parseProject({ root, agentConfig: false });
  rmSync(root, { recursive: true, force: true });
  return model;
}
describe('observed reach', () => {
  it('accepts the four public producer fixtures and rejects extra content', () => {
    for (const src of ['static','introspection','remote','otel','partial']) expect(parseObservedReach(JSON.parse(readFileSync(`conformance/observed-reach/${src}.json`, 'utf8'))).schema).toBe('guardlink.observed-reach/v1');
    expect(() => parseObservedReach({ ...fixture(), prompts: ['secret'] })).toThrow();
    expect(parseToolPins(JSON.parse(readFileSync('conformance/tool-pins.json', 'utf8'))).pins).toHaveLength(1);
    const doc = fixture(); doc.observations[0].tools_available[0].description_sha256 = null;
    expect(() => parseObservedReach(doc)).toThrow(/description_unknown|reason/);
  });
  it('joins only explicit identity and capability, verifies claim hints, and compares exact local pins', async () => {
    const m = await model(), doc = fixture(), o = doc.observations[0];
    o.identity = { actor: '#sample-agent', server: 'sample' };
    o.window = { from: '2026-01-01T00:00:00Z', to: '2026-01-02T00:00:00Z' };
    o.tools_available[0].claim_keys = ['not-a-claim'];
    const pins = parseToolPins({ schema: 'guardlink.tool-pins/v1', pins: [{ identity: o.identity, name: 'read-record', description_sha256: 'sha256:' + 'b'.repeat(64) }] });
    const a = buildReachAttestation(m, doc, pins);
    expect(a.summary.matched_tools).toBe(1);
    expect(a.observed_not_declared.map(r => r.name)).toEqual(['computed-tool']);
    expect(a.declared_not_observed.map(r => r.name)).toEqual(['mcp.sample.write-record']);
    expect(a.declared_not_observed[0].claim_keys[0]).toBeTruthy();
    expect(a.unknown.map(r => r.reason)).toContain('claim_key_mismatch');
    expect(a.pin_changed[0]).toMatchObject({ name: 'read-record', after: hash });
    const exported = withReachAnalysis({ ...m, observed_reach: doc, tool_pins: pins });
    expect(lookup(exported, 'reach drift').count).toBeGreaterThan(0);
    expect(diffModels(m, exported).reachAttestation?.length).toBeGreaterThan(0);
  });
  it('withholds negative availability conclusions for incomplete and truncated data', async () => {
    const m = await model(), doc = fixture(), o = doc.observations[0]; o.identity = { actor: '#sample-agent', server: 'sample' };
    for (const coverage of ['partial','unknown','not_collected'] as const) {
      o.coverage.available = coverage; o.tools_available = [];
      expect(buildReachAttestation(m, doc).declared_not_observed).toEqual([]);
    }
    o.coverage.available = 'complete'; o.coverage.truncated = true;
    expect(buildReachAttestation(m, doc).declared_not_observed).toEqual([]);
    o.coverage.truncated = false; o.coverage.available = 'not_collected'; o.coverage.called = 'complete';
    o.window = { from: '2026-01-01T00:00:00Z', to: '2026-01-02T00:00:00Z' };
    expect(buildReachAttestation(m, doc).declared_not_observed[0]).toMatchObject({ basis: 'called', window: o.window });
  });
  it('shows unresolved observations in an otherwise empty dashboard and escapes tool names', async () => {
    const m = await model();
    m.reaches = []; m.effects = []; m.gates = [];
    const doc = fixture();
    doc.observations[0].identity = { actor: '#sample-agent' };
    doc.observations[0].tools_available[0].name = '<img src=x onerror=alert(1)>';
    m.observed_reach = doc;
    const exported = withReachAnalysis(m);
    const html = generateDashboardHTML(exported);
    expect(html).toContain('<h3>Observed reach</h3>');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).not.toContain('<img src=x onerror=alert(1)>');
  });
  it('stores validated local documents and rejects metadata symlinks', () => {
    const root = mkdtempSync(join(tmpdir(), 'observed-store-'));
    try {
      storeObservedReach(root, 'conformance/observed-reach/otel.json');
      expect(readObservedState(root).observed?.observations[0].source).toBe('otel');
      rmSync(join(root, '.guardlink'), { recursive: true });
      mkdirSync(join(root, 'elsewhere'));
      symlinkSync(join(root, 'elsewhere'), join(root, '.guardlink'));
      storeObservedReach(root, 'conformance/observed-reach/otel.json');
      rmSync(join(root, '.guardlink'));
      symlinkSync(tmpdir(), join(root, '.guardlink'));
      expect(() => readObservedState(root)).toThrow(/leaves repository/);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});

// Each case starts the CLI in a fresh process, which can take longer on a busy runner.
describe('attest CLI (Lab 4)', { timeout: 30_000 }, () => {
  const tsx = createRequire(import.meta.url).resolve('tsx/cli');
  const cli = resolve('src/cli/index.ts');
  const names = ['read_record', 'list_records', 'search_notes'];
  const calls = {
    identity: { actor: '#claude-code', server: 'mocktools', harness: 'claude-code', file: '.claude/settings.json', scope: 'root' },
    source: 'otel',
    window: { from: '2026-12-09T09:46:00Z', to: '2026-12-09T09:47:00Z' },
    coverage: { available: 'not_collected', called: 'complete', truncated: false },
    tools_available: [],
    tools_called: names.map(name => ({ name, count: 1 })),
  };
  let root: string;
  let input: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'attest-cli-'));
    input = join(root, 'input.json');
    mkdirSync(join(root, '.claude'));
    writeFileSync(join(root, '.claude/settings.json'), JSON.stringify({
      permissions: { allow: names.map(name => `mcp__mocktools__${name}`) },
    }));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const run = () => spawnSync(process.execPath, [tsx, cli, 'attest', input, root], { encoding: 'utf8' });
  const attest = (...observations: object[]) => {
    writeFileSync(input, JSON.stringify({ schema: 'guardlink.observed-reach/v1', observations }));
    const result = run();
    return { status: result.status, report: JSON.parse(result.stdout) as ReachAttestation };
  };

  it('exits 1 on an undeclared tool and keeps the report on stdout', () => {
    const result = attest({
      ...calls,
      tools_called: [...calls.tools_called, { name: 'delete_record', count: 1 }],
    });
    expect(result.report.observed_not_declared).toMatchObject([{ name: 'delete_record' }]);
    expect(result.status).toBe(1);
  });

  it('exits 1 when a declaration is absent from a complete call window', () => {
    const result = attest({ ...calls, tools_called: calls.tools_called.slice(0, 2) });
    expect(result.report.declared_not_observed).toMatchObject([{ name: 'mcp.mocktools.search_notes', basis: 'called' }]);
    expect(result.status).toBe(1);
  });

  it('exits 1 on a changed description pin', () => {
    mkdirSync(join(root, '.guardlink'));
    writeFileSync(join(root, '.guardlink/tool-pins.json'), JSON.stringify({
      schema: 'guardlink.tool-pins/v1',
      pins: [{ identity: calls.identity, name: names[0], description_sha256: hash }],
    }));
    const result = attest({
      ...calls,
      source: 'introspection',
      coverage: { ...calls.coverage, called: 'not_collected', available: 'complete' },
      tools_called: [],
      tools_available: names.map(name => ({ name, description_sha256: 'sha256:' + 'b'.repeat(64) })),
    });
    expect(result.report.pin_changed).toMatchObject([{ name: 'read_record' }]);
    expect(result.status).toBe(1);
  });

  it('matches all observed tools to the server in Codex config', () => {
    mkdirSync(join(root, '.codex'));
    writeFileSync(join(root, '.codex/config.toml'), '[mcp_servers.mocktools]\ncommand = "node"\n');
    const result = attest({
      ...calls,
      identity: { ...calls.identity, actor: '#codex', harness: 'codex', file: '.codex/config.toml' },
    });
    expect(result.report.observed_not_declared).toEqual([]);
    expect(result.report.declared_not_observed).toEqual([]);
    expect(result.report.summary.matched_tools).toBe(3);
    expect(result.status).toBe(0);
  });

  it('matches a whole-server declaration in the specified .mcp.json file only for that server', () => {
    writeFileSync(join(root, '.mcp.json'), JSON.stringify({
      mcpServers: { mocktools: { command: 'node' } },
    }));
    const identity = { ...calls.identity, file: '.mcp.json' };
    const result = attest({ ...calls, identity }, { ...calls, identity: { ...identity, server: 'other' } });
    expect(result.report.summary.matched_tools).toBe(3);
    expect(result.report.observed_not_declared.map(row => row.observation)).toEqual([1, 1, 1]);
    expect(result.report.declared_not_observed).toEqual([]);
  });

  it('reports partial call coverage without inferring an absent tool', () => {
    const result = attest({
      ...calls,
      coverage: { ...calls.coverage, called: 'partial', reason: 'both lists treated as partial (experiment)' },
      tools_called: calls.tools_called.slice(0, 2),
    });
    expect(result.report.unknown).toMatchObject([{ observation: 0, reason: 'both lists treated as partial (experiment)' }]);
    expect(result.report.declared_not_observed).toEqual([]);
    expect(result.status).toBe(0);
  });

  it.each([{ harness: 'claude' }, { file: '.mcp.json' }, { scope: 'nested' }])('reports the mismatched identity %j', mismatch => {
    const identity = { ...calls.identity, ...mismatch };
    const { report } = attest({ ...calls, identity });
    expect(report.unknown).toMatchObject([{ identity, reason: 'identity_mismatch' }]);
    expect(report.observed_not_declared).toHaveLength(3);
  });

  it('counts tools shared by OTel and introspection once', () => {
    const result = attest(calls, {
      ...calls,
      source: 'introspection',
      coverage: { ...calls.coverage, called: 'not_collected', available: 'complete' },
      tools_called: [],
      tools_available: names.map(name => ({ name, description_sha256: hash })),
    });
    expect(result.report.summary).toMatchObject({ observations: 2, matched_tools: 3 });
    expect(result.status).toBe(0);
  });

  it.each([
    ['missing input', null, /ENOENT/],
    ['invalid JSON', '{"schema": "guardlink.observed-reach/v1", "observations": [', /Unexpected end of JSON input/],
    ['absolute identity file', JSON.stringify({
      schema: 'guardlink.observed-reach/v1',
      observations: [{ ...calls, identity: { ...calls.identity, file: '/tmp/settings.json' } }],
    }), /Identity file must be repository relative/],
  ])('prints a one-line error for %s', (_name, contents, message) => {
    if (contents !== null) writeFileSync(input, contents);
    const result = run();
    expect(result.status).toBe(1);
    expect(result.stdout).toBe('');
    expect(result.stderr).toMatch(message);
    expect(result.stderr).toMatch(/^Error: [^\r\n]+\n$/);
  });
});
