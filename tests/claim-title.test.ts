/**
 * Exposure titles (SPEC §2.13.1): one title per place, shown beside the class,
 * and outside the claim key so a recorded test result survives writing one.
 */
import { describe, it, expect } from 'vitest';
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as library from '../src/index.js';
import { parseProject, ownTitle, claimTitles, splitThreatWording, computeAnnotationHash } from '../src/parser/index.js';
import { relationRecords, CLAIM_KEY_VERSION } from '../src/parser/claim-key.js';
import { readHypotheses, recordOutcome, classifyHypotheses, rekeyLedgers, HYPOTHESES_FILE } from '../src/hypothesis/index.js';
import { lintAnnotations, RULE_FIX } from '../src/gate/index.js';
import { generateReport } from '../src/report/index.js';
import { generateSarif } from '../src/analyzer/index.js';
import { generateDashboardHTML } from '../src/dashboard/index.js';
import { THREAT_WORDING } from '../src/playbooks/index.js';
import type { ThreatModel } from '../src/types/index.js';

const TECH = 'GET /invoices/:id reaches loadInvoice() in invoices.ts:22 with no session check';
const TITLE = 'Opening the invoice page without signing in could expose every customer invoice';
const DEFINITIONS = `/**
 * @asset App.Billing (#billing) -- "Billing pages"
 * @asset App.Admin (#admin) -- "Admin pages"
 * @threat Missing_Auth (#missing-auth) [critical] cwe:CWE-306 -- "No session check on a route"
 * @threat A visitor could run code in the page of another user (#xss) [high] -- "Someone could act as the person viewing a page. Technical: unescaped output"
 */
export {};
`;
const src = (...lines: string[]) => `/**\n${lines.map(l => ` * ${l}`).join('\n')}\n */\nexport function invoice(id: string) { return id; }\n`;
const exposes = (d: string, asset = '#billing', threat = '#missing-auth') => `@exposes ${asset} to ${threat} [high] cwe:CWE-306 -- "${d}"`;

async function project(source: string): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'guardlink-title-'));
  await mkdir(join(root, '.guardlink'), { recursive: true });
  await mkdir(join(root, 'src'), { recursive: true });
  await writeFile(join(root, '.guardlink', 'definitions.ts'), DEFINITIONS);
  await writeFile(join(root, 'src', 'invoices.ts'), source);
  return root;
}
const parse = async (root: string): Promise<ThreatModel> => (await parseProject({ root, project: 't' })).model;
const keyOf = (m: ThreatModel) => relationRecords(m).filter(r => r.verb === 'exposes');

describe('reading a title', () => {
  it('takes the plain part as the title, keeps the technical text, and needs both', () => {
    expect(ownTitle(`${TITLE}. Technical: ${TECH}`)).toEqual({ title: TITLE, text: TECH });
    expect(ownTitle(TECH)).toEqual({ title: null, text: TECH });
    expect(ownTitle('Only a title. Technical: ')).toEqual({ title: null, text: 'Only a title. Technical: ' });
    expect(ownTitle('SDR-3 R1: A stranger could sign in. Technical: words')).toEqual({ title: 'A stranger could sign in', text: 'SDR-3 R1: words' });
    expect(ownTitle(undefined)).toEqual({ title: null, text: '' });
    expect(library.claimTitles).toBe(claimTitles);
  });

  it('falls back to a plainly named threat, never to an identifier', async () => {
    const m = await parse(await project(src(exposes(`${TITLE}. Technical: ${TECH}`), exposes('bio reaches innerHTML in render()', '#billing', '#xss'), exposes(TECH, '#admin'))));
    const titles = claimTitles(m);
    expect(m.exposures.map(e => titles(e)).map(t => [t.title, t.from])).toEqual([
      [TITLE, 'claim'],
      ['A visitor could run code in the page of another user', 'threat'],
      [null, null],
    ]);
  });

  it('a confirmed finding borrows the title of the exposure it proves, only when there is one to borrow', async () => {
    const confirmed = '@confirmed #missing-auth on App.Billing [high] -- "GET /invoices/7 returned HTTP 200 with no cookie"';
    const one = await parse(await project(src(exposes(`${TITLE}. Technical: ${TECH}`), confirmed)));
    expect(claimTitles(one)(one.confirmed[0], 'confirmed')).toMatchObject({ title: TITLE, from: 'exposure' });
    const two = await parse(await project(src(exposes(`${TITLE}. Technical: ${TECH}`), exposes(`Another page could leak too. Technical: exportAll() has no check`), confirmed)));
    expect(claimTitles(two)(two.confirmed[0], 'confirmed').title).toBeNull();
  });
});

describe('a title is outside the claim key', () => {
  it('adding or rewording one keeps the key; changing the technical text does not', async () => {
    const plain = await parse(await project(src(exposes(TECH))));
    const titled = await parse(await project(src(exposes(`${TITLE}. Technical: ${TECH}`))));
    const reworded = await parse(await project(src(exposes(`Any visitor could read an invoice. Technical: ${TECH}`))));
    const changed = await parse(await project(src(exposes(`${TITLE}. Technical: ${TECH} or rate limit`))));
    const [k] = keyOf(plain);
    expect(k.v2_key).toBeUndefined();
    expect(keyOf(titled)[0].key).toBe(k.key);
    expect(keyOf(reworded)[0].key).toBe(k.key);
    expect(keyOf(changed)[0].key).not.toBe(k.key);
    expect(computeAnnotationHash(titled)).not.toBe(computeAnnotationHash(plain));
  });

  it('only an exposure is read this way: another verb is hashed as written', async () => {
    const m = async (d: string) => relationRecords(await parse(await project(src(`@audit #billing -- "${d}"`)))).find(r => r.verb === 'audit')!.key;
    expect(await m(`One. Technical: ${TECH}`)).not.toBe(await m(TECH));
  });

  it('a test outcome recorded before the title still answers for the claim after it', async () => {
    const root = await project(src(exposes(TECH)));
    recordOutcome(root, await parse(root), 'src/invoices.ts:2', 'confirmed', { evidence: 'GET /invoices/7 returned HTTP 200 with no cookie; reproduced twice', by: 't', at: '2026-12-23T10:00:00.000Z' });
    await writeFile(join(root, 'src', 'invoices.ts'), src(exposes(`${TITLE}. Technical: ${TECH}`)));
    const m = await parse(root);
    const c = classifyHypotheses(m, readHypotheses(root));
    expect(c.records.map(r => r.state)).toEqual(['confirmed']);
    expect(readHypotheses(root).ledger!.entries.map(e => e.key)).toEqual(keyOf(m).map(r => r.key));
  });

  it('a version-2 ledger, whose key hashed the title, follows the claim and is rewritten by rekey', async () => {
    const root = await project(src(exposes(`${TITLE}. Technical: ${TECH}`)));
    const m = await parse(root);
    recordOutcome(root, m, 'src/invoices.ts:2', 'confirmed', { evidence: 'GET /invoices/7 returned HTTP 200 with no cookie; reproduced twice', by: 't', at: '2026-12-23T10:00:00.000Z' });
    const [rec] = keyOf(m);
    const path = join(root, HYPOTHESES_FILE);
    const ledger = JSON.parse(await readFile(path, 'utf-8'));
    ledger.claim_key_version = 2;
    ledger.entries[0].key = rec.v2_key;
    expect(rec.v2_key).toMatch(/^[0-9a-f]{64}:0$/);
    await writeFile(path, JSON.stringify(ledger, null, 2) + '\n');
    expect(classifyHypotheses(m, readHypotheses(root)).records.map(r => r.state)).toEqual(['confirmed']);
    rekeyLedgers(root, m);
    const after = JSON.parse(await readFile(path, 'utf-8'));
    expect([after.claim_key_version, after.entries.map((e: { key: string }) => e.key)]).toEqual([CLAIM_KEY_VERSION, [rec.key]]);
  });
});

describe('exposes-no-title', () => {
  it('warns on an untitled exposure, and never lets a title stand in for the evidence', async () => {
    const m = await parse(await project(src(exposes(TECH), exposes(`${TITLE}. Technical: ${TECH}`, '#admin'), '@audit #billing -- "loadInvoice() needs a session check"', '@audit #admin -- "loadInvoice() needs a session check"')));
    const v = lintAnnotations(m).filter(x => x.verb === 'exposes');
    expect(v.map(x => [x.rule, x.level, x.line])).toEqual([['exposes-no-title', 'warn', 2]]);
    expect(RULE_FIX['exposes-no-title']).toMatch(/ Technical: /);

    const coded = await parse(await project(src(exposes('Calling loadInvoice() could leak invoices. Technical: input not validated'), '@audit #billing -- "loadInvoice() needs a session check"')));
    expect(lintAnnotations(coded).map(x => x.rule)).toContain('exposes-no-code-reference');
  });
});

describe('where titles are shown and taught', () => {
  it('the dashboard, report and SARIF show the title and keep the class', async () => {
    const evil = 'A <script>alert(1)</script> page could leak';
    const root = await project(src(exposes(`${TITLE}. Technical: ${TECH}`), exposes(`${evil}. Technical: exportAll() has no check`, '#admin')));
    const m = await parse(root);
    const html = generateDashboardHTML(m, root);
    expect(html).toContain(`<div class="claim-title">${TITLE}</div><div class="desc desc-clamp"`);
    expect(html).toContain('<code class="cc-threat">#missing-auth</code>');
    expect(html).not.toContain('<script>alert(1)');
    expect(html).toContain('A &lt;script&gt;alert(1)&lt;/script&gt; page could leak');

    const row = generateReport(m).split('\n').find(l => l.includes(TITLE))!;
    expect(row).toContain('| #missing-auth |');
    expect(row).toContain(`**${TITLE}**<br>GET /invoices/:id`);

    const result = generateSarif(m, []).runs[0].results.find(r => r.properties?.asset === '#billing')!;
    expect(result.properties).toMatchObject({ title: TITLE, threat: '#missing-auth' });
  });

  it('an untitled exposure under a coded threat is shown as before', async () => {
    const root = await project(src(exposes(TECH)));
    const m = await parse(root);
    // The client script holds the template itself, so read only the rendered pages.
    expect(generateDashboardHTML(m, root).replace(/<script[\s\S]*?<\/script>/g, '').includes('class="claim-title"')).toBe(false);
    expect(generateReport(m)).toContain('| #billing | #missing-auth | GET /invoices/:id');
    expect(generateSarif(m, []).runs[0].results[0].properties).not.toHaveProperty('title');
  });

  it('the wording guide models the title it teaches', () => {
    const good = /Good: `@exposes [^"]*-- "([^"]+)"`/.exec(THREAT_WORDING);
    const { plain, technical } = splitThreatWording(good![1]);
    expect(plain!.split(/\s+/).length).toBeLessThanOrEqual(18);
    expect(plain).toMatch(/\bcould\b/);
    expect(technical).toBeTruthy();
  });

  it('the claim drawer names the pair beside a title, for tools that read the heading', async () => {
    const src = await readFile(new URL('../src/dashboard/client.ts', import.meta.url), 'utf8');
    expect(src).toContain("setHeading(title, c.title || (c.threat + ' · ' + c.asset), c.threat + ' · ' + c.asset);");
    // Every other drawer clears it, so a stale pair is never read as the one on show.
    expect(src).not.toMatch(/\btitle\.textContent = /);
  });
});
