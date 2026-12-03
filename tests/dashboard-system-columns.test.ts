/**
 * Diagrams › System model on a large repository: past 25 assets the groups are
 * packed into columns that fill the panel, the asset box widens to its longest
 * name (to a cap), and arc bands and gutters widen with the lines they carry.
 *
 * Reported on a 121-asset repository: drawn 354 px wide, one column of 188 px
 * boxes with every asset ↔ asset flow in a 92 px band, names cut from the left
 * ("…k-queue-store"), the rest of a 1360 px panel empty.
 *
 * A model at or under 25 assets must draw exactly as it did: the pinned SVGs in
 * tests/fixtures/system-layout were rendered before the change, and the only
 * difference allowed is the `<title>` each node now carries.
 *
 * @comment -- "Pinned against pre-change output, so a small-model regression shows as a byte diff"
 */
import { describe, it, expect, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import { join } from 'node:path';
import { parseProject } from '../src/parser/parse-project.js';
import { canonicalizeModelOrder } from '../src/parser/canonical-order.js';
import { buildClaims } from '../src/dashboard/pages/context.js';
import { buildDiagramModel } from '../src/dashboard/layout/graph.js';
import { renderSystemModel } from '../src/dashboard/layout/system.js';
import { launchCell } from '../src/dashboard/pages/agents.js';
import { writeSyntheticSystem, type SyntheticOptions } from './synthetic-system.js';

const FIXTURES = join(process.cwd(), 'tests', 'fixtures');
const roots: string[] = [];
afterAll(async () => { for (const r of roots) await rm(r, { recursive: true, force: true }); });

async function svgOf(root: string): Promise<string> {
  let { model } = await parseProject({ root, project: 'p' });
  model = canonicalizeModelOrder(model);
  return renderSystemModel(buildDiagramModel(model, buildClaims(model, null, null)))!.svg;
}
async function synthetic(opts: SyntheticOptions): Promise<string> {
  const root = await writeSyntheticSystem(opts);
  roots.push(root);
  return svgOf(root);
}
const size = (svg: string): { w: number; h: number } => {
  const m = /data-plot="system" width="(\d+)" height="(\d+)"/.exec(svg)!;
  return { w: Number(m[1]), h: Number(m[2]) };
};
/** Distinct x of the asset boxes: one per column. */
const columns = (svg: string): number => new Set([...svg.matchAll(/<g class="el nd k-(?:process|store)"[^>]*>(?:<title>[^<]*<\/title>)?(?:<rect class="hit" x="([\d.]+)"|<rect class="shape" x="([\d.]+)")/g)].map(m => m[1] ?? m[2])).size;
/** Every asset name as drawn. */
const names = (svg: string): string[] => [...svg.matchAll(/<text class="nm hot strong"[^>]*>([^<]*)<\/text>/g)].map(m => m[1]);
const stripTitles = (svg: string): string => svg.replace(/<title>[^<]*<\/title>/g, '');
/** Every x a path's absolute commands visit: pairs for M, L, C, Q; all of H; none of V. */
function pathXs(d: string): number[] {
  const out: number[] = [];
  for (const [, cmd, args] of d.matchAll(/([MLHVCQ])([^MLHVCQ]*)/g)) {
    const n = args.trim().split(/[\s,]+/).filter(Boolean).map(Number);
    if (cmd === 'H') out.push(...n);
    else if (cmd !== 'V') out.push(...n.filter((_, i) => i % 2 === 0));
  }
  return out;
}

describe('a large model fills the panel', () => {
  it('draws 121 grouped assets in 3 or more columns, wider than 1000 px, with no name cut below 30 characters', async () => {
    const svg = await synthetic({ assets: 121, groups: 8, client: false });
    expect(columns(svg)).toBeGreaterThanOrEqual(3);
    const { w, h } = size(svg);
    expect(w).toBeGreaterThan(1000);
    expect(w).toBeLessThanOrEqual(1150);
    // Every line stays inside the system frame: the last column's arc band is reserved within it.
    const frame = /class="sys-frame" x="([\d.]+)" y="[\d.]+" width="([\d.]+)"/.exec(svg)!;
    const right = Number(frame[1]) + Number(frame[2]);
    const xs = [...svg.matchAll(/ d="([^"]+)"/g)].flatMap(m => pathXs(m[1]));
    expect(Math.max(...xs)).toBeLessThan(right);
    expect(h).toBeLessThan(2600);
    const drawn = names(svg);
    expect(drawn).toHaveLength(121);
    for (const n of drawn) if (n.startsWith('…')) expect([...n].length).toBeGreaterThanOrEqual(30);
    expect(svg).not.toMatch(/NaN|Infinity|undefined/);
  }, 60_000);

  it('keeps every group whole in one column', async () => {
    const svg = await synthetic({ assets: 121, groups: 8, client: false });
    // Each group heading sits at its column's x; every asset of the group shares that x.
    const xs = new Map<string, Set<string>>();
    for (const m of svg.matchAll(/<g class="el nd k-(?:process|store)"[^>]*data-name="#([a-z]+)-[^"]*"[^>]*>(?:<title>[^<]*<\/title>)?(?:<rect class="hit" x="([\d.]+)"|<rect class="shape" x="([\d.]+)")/g)) {
      if (!xs.has(m[1])) xs.set(m[1], new Set());
      xs.get(m[1])!.add(m[2] ?? m[3]);
    }
    expect(xs.size).toBe(8);
    for (const set of xs.values()) expect(set.size).toBe(1);
  }, 60_000);

  it('still fits the target width when a trust-zone column takes the left of the panel', async () => {
    const svg = await synthetic({ assets: 121, groups: 8, boundary: true });
    expect(columns(svg)).toBeGreaterThanOrEqual(2);
    expect(size(svg).w).toBeLessThanOrEqual(1150);
  }, 60_000);

  it('gives every node a <title> with its full name, beside the existing tooltip data', async () => {
    const svg = await synthetic({ assets: 121, groups: 8, client: false });
    const nodes = [...svg.matchAll(/<g class="el nd[^"]*"[^>]*data-name="([^"]+)"[^>]*aria-label="([^"]+)"[^>]*data-tip="[^"]*"[^>]*><title>([^<]*)<\/title>/g)];
    expect(nodes).toHaveLength(121);
    for (const [, name, label, title] of nodes) { expect(title).toBe(name); expect(label.startsWith(name)).toBe(true); }
  }, 60_000);
});

describe('small models draw as they did', () => {
  for (const name of ['boundary-direction', 'expense-api', 'sarif-shop']) {
    it(`${name}: unchanged but for node titles`, async () => {
      const svg = await svgOf(join(FIXTURES, name));
      expect(stripTitles(svg)).toBe(readFileSync(join(FIXTURES, 'system-layout', `${name}.svg`), 'utf-8'));
    }, 60_000);
  }

  it('a 10-asset model: unchanged but for node titles', async () => {
    const svg = await synthetic({ assets: 10, groups: 3, shortNames: true, boundary: true });
    expect(stripTitles(svg)).toBe(readFileSync(join(FIXTURES, 'system-layout', 'synthetic-10-short.svg'), 'utf-8'));
    expect(svg.match(/<title>/g)).toHaveLength(11);
  }, 60_000);

  it('a small model with long names widens the box instead of cutting them', async () => {
    const svg = await synthetic({ assets: 10, groups: 3 });
    expect(columns(svg)).toBe(1);
    for (const n of names(svg)) if (n.startsWith('…')) expect([...n].length).toBeGreaterThanOrEqual(30);
    expect(names(svg).filter(n => n.startsWith('…')).length).toBeLessThanOrEqual(1);
  }, 60_000);
});

describe('agents page: MCP launch command', () => {
  it('shows a short command whole', () => {
    expect(launchCell('npx -y guardlink mcp')).toBe('<code>npx -y guardlink mcp</code>');
  });

  it('cuts a long command at 80 characters with an ellipsis and keeps the whole command in a title', () => {
    const full = `node ${'/very/long/path'.repeat(8)}/server.js --flag "a<b"`;
    const cell = launchCell(full);
    const shown = /<code title="([^"]*)">([^<]*)<\/code>/.exec(cell)!;
    expect(shown[1]).toBe(full.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'));
    expect(shown[2].endsWith('…')).toBe(true);
    expect([...shown[2]].length).toBe(80);
  });
});
