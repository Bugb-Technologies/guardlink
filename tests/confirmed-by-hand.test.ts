/**
 * An `@confirmed` line beside an `@exposes` is one exposure, and a claim.
 *
 * Two defects met here. The dashboard counted both lines, so one exposure with
 * its confirmation read "2 of 2 exposures are open" where `guardlink ci` counts
 * one. And every surface called the line "proven exploitable" or "reproduced",
 * though anybody can type it: only a result in the hypothesis ledger is a test.
 */
import { describe, it, expect } from 'vitest';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseProject } from '../src/parser/parse-project.js';
import { recordOutcome, readHypotheses, classifyHypotheses, attachHypotheses } from '../src/hypothesis/index.js';
import { generateDashboardHTML } from '../src/dashboard/index.js';
import { computeActions, computeConfirmed, computeExposures } from '../src/dashboard/data.js';
import { buildClaims } from '../src/dashboard/pages/context.js';
import { computeAssetThreatMatrix, exposureClaims } from '../src/dashboard/analytics.js';

const DEFINITIONS = `/**
 * @asset App.Web (#web) -- "Web tier"
 * @threat XSS (#xss) [high] cwe:CWE-79 -- "Script injection"
 * @threat SQLi (#sqli) [critical] cwe:CWE-89 -- "Query injection"
 * @control Encoding (#enc) -- "Output encoding"
 */
export {};
`;
const EXPOSES = ' * @exposes #web to #xss [medium] cwe:CWE-79 -- "profile.bio rendered via innerHTML in render()"\n';
const CONFIRMED = ' * @confirmed #xss on #web [high] cwe:CWE-79 -- "GET /profile with bio=<script> rendered it unescaped"\n';
const block = (...lines: string[]) => `/**\n${lines.join('')} */\nexport function render(bio: string) { return bio; }\n`;

async function load(source: string, tested = false) {
  const root = await mkdtemp(join(tmpdir(), 'guardlink-by-hand-'));
  await mkdir(join(root, '.guardlink'), { recursive: true });
  await mkdir(join(root, 'src'), { recursive: true });
  await writeFile(join(root, '.guardlink', 'definitions.ts'), DEFINITIONS);
  await writeFile(join(root, 'src', 'a.ts'), source);
  const parse = async () => (await parseProject({ root, project: 'p' })).model;
  if (tested) recordOutcome(root, await parse(), 'src/a.ts:2', 'confirmed', { evidence: 'GET /profile with bio=<script> rendered the tag; reproduced twice', by: 'human:test', at: '2026-11-17T03:09:25.000Z' });
  const model = await parse();
  attachHypotheses(model, classifyHypotheses(model, readHypotheses(root)));
  return { root, model, claims: buildClaims(model, null, null), html: generateDashboardHTML(await parse(), root) };
}
const headline = (html: string): string => (html.match(/data-stat="headline">([\s\S]*?)<\/h2>/)?.[1] ?? '').replace(/<[^>]+>/g, '');
const action = (model: Awaited<ReturnType<typeof load>>['model']) =>
  computeActions({ model, exposures: computeExposures(model), confirmed: computeConfirmed(model), verification: null, attribution: null, scope: null }).find(a => a.id === 'confirmed')!;

describe('one exposure and its @confirmed are counted once', () => {
  it('the headline agrees with guardlink ci', async () => {
    const { html, model } = await load(block(EXPOSES, CONFIRMED));
    expect(headline(html)).toMatch(/^1 of 1 exposure is open/);
    expect(model.exposures).toHaveLength(1);
    expect(model.confirmed).toHaveLength(1);
  });

  it('the folded row is confirmed, at the worse of the two severities, in every count', async () => {
    const { claims } = await load(block(EXPOSES, CONFIRMED));
    expect(exposureClaims(claims)).toMatchObject([{ verb: 'exposes', status: 'confirmed', severity: 'high' }]);
    expect(computeAssetThreatMatrix(claims).cells).toMatchObject([{ total: 1, confirmed: 1, open: 0, maxSev: 'high' }]);
    // The table still lists both lines, each with its own text.
    expect(claims.map(c => c.verb)).toEqual(['exposes', 'confirmed']);
    expect(claims[1].restates).toEqual([claims[0].idx]);
  });

  it('a control declared beside it does not close it: ci counts the @confirmed either way', async () => {
    const { html } = await load(block(EXPOSES, ' * @mitigates #web against #xss using #enc -- "escaped"\n', CONFIRMED));
    expect(headline(html)).toMatch(/^1 of 1 exposure is open/);
  });

  it('a @confirmed with no @exposes beside it still counts on its own', async () => {
    const { html } = await load(block(EXPOSES, ' * @confirmed #sqli on #web [critical] -- "id=1 OR 1=1 returned every row"\n'));
    expect(headline(html)).toMatch(/^2 of 2 exposures are open/);
  });
});

describe('only a test result is called proven', () => {
  it('a hand-written @confirmed reads as marked in the code, everywhere the dashboard names it', async () => {
    const { claims, html, model } = await load(block(EXPOSES, CONFIRMED));
    expect(claims.map(c => c.confirmedBy)).toEqual(['annotation', 'annotation']);
    expect(claims[1].statusLabel).toBe('Marked @confirmed in the code; no test result on record');
    expect(computeConfirmed(model)[0].tested).toBe(false);
    expect(action(model).detail).toContain('no test result on record');
    expect(html).toContain('marked confirmed, no test on record');
    expect(html).not.toMatch(/proven exploitable|proven by a test<|not false positives|not theoretical/);
  });

  it('a recorded test result does read as proven', async () => {
    const { claims, html, model } = await load(block(EXPOSES, CONFIRMED), true);
    expect(claims.map(c => c.confirmedBy)).toEqual(['ledger', 'ledger']);
    expect(computeConfirmed(model)[0].tested).toBe(true);
    expect(action(model).detail).toMatch(/^A test result on record confirms it\./);
    expect(html).toContain('proven by a test');
    expect(headline(html)).toMatch(/^1 of 1 exposure is open/);
  });
});
