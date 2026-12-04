// tests/coverage-statement-site.test.ts
/**
 * SPEC §3.6.1 — a sidecar claim is sited at the statement its `@source line:`
 * names inside its `symbol:`, the way an inline comment above that statement is.
 *
 * Reported from Bravos's SDR flow on VAmPI: `get_by_title` has a vulnerable
 * branch (title-only lookup) annotated `@exposes` and a safe branch
 * (owner-scoped lookup) annotated `@mitigates` for the same pair. Both sidecar
 * blocks named `symbol:get_by_title`, both anchored to the whole function, so
 * the safe branch covered the vulnerable one and every surface — validate,
 * diff's new-unmitigated list, ci, SARIF, MCP and the dashboard — called the
 * break mitigated.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseProject } from '../src/parser/parse-project.js';
import { findUnmitigatedExposures, buildCoverageIndex, coversExposure } from '../src/parser/coverage.js';
import { coverageSite, handlerScope } from '../src/parser/handler-scope.js';
import { parseStructure } from '../src/structure/index.js';
import { lookup } from '../src/mcp/lookup.js';
import { fileContext } from '../src/mcp/context.js';
import { diffModels } from '../src/diff/engine.js';
import { generateSarif } from '../src/analyzer/sarif.js';
import { computeExposures } from '../src/dashboard/data.js';
import type { ThreatModel } from '../src/types/index.js';

const FIXTURE = join(process.cwd(), 'tests', 'fixtures', 'vampi-branches');
const GAL = join('.guardlink', 'annotations', 'api_views', 'books.py.gal');
const EXPOSES = `@exposes #books to #bola [high] cwe:CWE-639 -- "Vulnerable branch: Book looked up by title alone"
@audit #books -- "Scope the vulnerable-mode lookup to the token subject"`;
const MITIGATES = '@mitigates #books against #bola using #owner-check -- "Safe branch: Book looked up by owner and title"';

const roots: string[] = [];
afterAll(() => { for (const r of roots) rmSync(r, { recursive: true, force: true }); });

/** The fixture, with its sidecar replaced by `gal` when given. */
async function load(gal?: string, extra: Record<string, string> = {}): Promise<ThreatModel> {
  const root = mkdtempSync(join(tmpdir(), 'gl-site-'));
  roots.push(root);
  cpSync(FIXTURE, root, { recursive: true });
  if (gal !== undefined) writeFileSync(join(root, GAL), gal);
  for (const [path, body] of Object.entries(extra)) writeFileSync(join(root, path), body);
  return (await parseProject({ root, project: 'vampi' })).model;
}

describe('the VAmPI shape: vulnerable and safe branch of one handler', () => {
  let model: ThreatModel;
  beforeAll(async () => { model = await load(); }, 60_000);

  it('sites each sidecar claim at its statement, and leaves the anchor on the symbol', () => {
    const [e] = model.exposures;
    const [m] = model.mitigations;
    expect(e.location.statement).toEqual({ start_line: 17, end_line: 17 });
    expect(m.location.statement).toEqual({ start_line: 23, end_line: 23 });
    // The anchor (and so its hash and verification) is unchanged: still the whole handler.
    for (const r of [e, m]) expect(r.location.anchor).toMatchObject({ scope: 'symbol', symbol: 'get_by_title', start_line: 11, end_line: 26 });
    // Route attribution keeps reading the handler.
    expect(handlerScope(e.location)).toMatchObject({ start_line: 11, end_line: 26 });
    expect(coverageSite(e.location)).toMatchObject({ start_line: 17, end_line: 17 });
  });

  it('validate: the vulnerable branch is unmitigated', () => {
    const open = findUnmitigatedExposures(model);
    expect(open).toHaveLength(1);
    expect(open[0].location.line).toBe(17);
    expect(coversExposure(model.mitigations[0], model.exposures[0])).toBe(false);
  });

  it('diff: adding the vulnerable branch is a new unmitigated exposure', async () => {
    const before = await load(`@source file:api_views/books.py line:23 symbol:get_by_title\n${MITIGATES}\n`);
    const d = diffModels(before, model);
    expect(d.newUnmitigatedExposures.map(e => e.location.line)).toEqual([17]);
    expect(d.summary.riskDelta).toBe('increased');
  });

  it('SARIF: the exposure is exported as a finding', () => {
    const sarif = generateSarif(model, [], [], { includeDiagnostics: false, includeDanglingRefs: false });
    const hits = sarif.runs[0].results.filter(r => r.locations?.[0]?.physicalLocation?.region?.startLine === 17);
    expect(hits).toHaveLength(1);
  });

  it('MCP: lookup, the CWE bridge and guardlink_context all call it open', () => {
    expect((lookup(model, 'unmitigated') as { count: number }).count).toBe(1);
    const cwe = lookup(model, 'cwe:CWE-639') as { results: Array<{ status: string; mitigated: boolean; controls: string[] }> };
    expect(cwe.results.map(r => [r.status, r.mitigated, r.controls])).toEqual([['open', false, []]]);
    expect(fileContext(model, { file: 'api_views/books.py', exists: true }).open_exposures).toHaveLength(1);
  });

  it('dashboard: the exposure row is not mitigated', () => {
    expect(computeExposures(model).map(r => [r.mitigated, r.accepted])).toEqual([[false, false]]);
  });

  it('the index and the predicate agree', () => {
    const index = buildCoverageIndex(model);
    for (const e of model.exposures) expect(index.isMitigated(e)).toBe(model.mitigations.some(m => coversExposure(m, e)));
  });
});

describe('coverage that must survive: no crying wolf', () => {
  it('a mitigation on the handler itself (line: on the def) still covers an in-body exposure', async () => {
    const model = await load(`@source file:api_views/books.py line:17 symbol:get_by_title\n${EXPOSES}\n@source file:api_views/books.py line:11 symbol:get_by_title\n${MITIGATES}\n`);
    expect(model.mitigations[0].location.statement).toBeUndefined();
    expect(findUnmitigatedExposures(model)).toHaveLength(0);
  });

  it('a mitigation at a statement that encloses the exposure (the if/else) covers it', async () => {
    const model = await load(`@source file:api_views/books.py line:17 symbol:get_by_title\n${EXPOSES}\n@source file:api_views/books.py line:16 symbol:get_by_title\n${MITIGATES}\n`);
    expect(model.mitigations[0].location.statement).toEqual({ start_line: 16, end_line: 26 });
    expect(findUnmitigatedExposures(model)).toHaveLength(0);
  });

  it('a mitigation in another file still covers', async () => {
    const model = await load(`@source file:api_views/books.py line:17 symbol:get_by_title\n${EXPOSES}\n`, {
      'api_views/guard.py': 'def owner_scope(query, user):\n    return query.filter_by(user=user)\n',
      [join('.guardlink', 'annotations', 'api_views', 'guard.py.gal')]: `@source file:api_views/guard.py line:2 symbol:owner_scope\n${MITIGATES}\n`,
    });
    expect(findUnmitigatedExposures(model)).toHaveLength(0);
  });

  it('a sidecar with no symbol: stays file-level and covers', async () => {
    const model = await load(`@source file:api_views/books.py line:17 symbol:get_by_title\n${EXPOSES}\n@source file:api_views/books.py line:23\n${MITIGATES}\n`);
    expect(model.mitigations[0].location.statement).toBeUndefined();
    expect(findUnmitigatedExposures(model)).toHaveLength(0);
  });

  it('two claims on the same statement cover', async () => {
    const model = await load(`@source file:api_views/books.py line:17 symbol:get_by_title\n${EXPOSES}\n${MITIGATES}\n`);
    expect(findUnmitigatedExposures(model)).toHaveLength(0);
  });

  it('the same shape written inline was already open, so the two modes now agree', async () => {
    const src = `def get_by_title(user, title, vuln):
    if vuln:
        # @exposes #books to #bola [high] cwe:CWE-639 -- "Vulnerable branch: title alone"
        # @audit #books -- "Scope the lookup to the token subject"
        book = Book.query.filter_by(book_title=title).first()
    else:
        # @mitigates #books against #bola using #owner-check -- "Safe branch: owner and title"
        book = Book.query.filter_by(user=user, book_title=title).first()
    return book
`;
    const root = mkdtempSync(join(tmpdir(), 'gl-site-inline-'));
    roots.push(root);
    cpSync(join(FIXTURE, '.guardlink', 'definitions.py'), join(root, '.guardlink', 'definitions.py'), { recursive: true });
    writeFileSync(join(root, 'books.py'), src);
    const { model } = await parseProject({ root, project: 'inline' });
    expect(findUnmitigatedExposures(model).map(e => e.location.line)).toEqual([3]);
  });
});

describe('statementAt (structure layer)', () => {
  const site = async (file: string, content: string, symbol: string, line: number) => {
    const s = await parseStructure(file, content);
    try { return s.statementAt(line, s.symbolNamed(symbol)!); } finally { s.dispose(); }
  };

  it('does not widen the first statement of a Python block to the whole block', async () => {
    const py = 'def f(x):\n    a = 1\n    b = 2\n    return a + b\n';
    expect(await site('f.py', py, 'f', 2)).toEqual({ start_line: 2, end_line: 2 });
    expect(await site('f.py', py, 'f', 1)).toBeNull();
    expect(await site('f.py', py, 'f', 9)).toBeNull();
  });

  it('reads `} catch (e) {` as the catch clause, not the brace before it', async () => {
    const ts = 'export async function GET() {\n  try {\n    return load();\n  } catch (e) {\n    return fail(e);\n  }\n}\n';
    expect(await site('r.ts', ts, 'GET', 4)).toEqual({ start_line: 4, end_line: 6 });
    expect(await site('r.ts', ts, 'GET', 2)).toEqual({ start_line: 2, end_line: 6 });
  });

  it('is null for a blank or comment-only line, which leaves the claim on the symbol', async () => {
    const py = 'def f(x):\n\n    # note\n    return x\n';
    expect(await site('f.py', py, 'f', 2)).toBeNull();
    expect(await site('f.py', py, 'f', 3)).toBeNull();
  });
});
