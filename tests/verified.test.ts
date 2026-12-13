/**
 * `@verified`: a refuted test written back beside its claim. Only
 * `hypothesis refute --write` writes one; it must parse back, stay true to the
 * ledger, never sit beside an `@confirmed`, and be reported once the ledger no
 * longer stands behind it.
 */
// @comment -- "Pins the @verified contract: refute --write inserts a line that parses as @verified and leaves the refutation current; it refuses beside an @confirmed; a confirmation replaces it in place; validate's stale check fires once the code under the claim changes."
import { describe, it, expect } from 'vitest';
import { mkdtemp, mkdir, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseProject } from '../src/parser/parse-project.js';
import { parseLine } from '../src/parser/parse-line.js';
import {
  readHypotheses, classifyHypotheses, recordOutcome, confirmedLine, writeConfirmedLine,
  verifiedLine, writeVerifiedLine, findStaleVerified,
} from '../src/hypothesis/index.js';

const DEFINITIONS = `/**
 * @asset App.API (#api) -- "API surface"
 * @threat SQL_Injection (#sqli) [critical] cwe:CWE-89 -- "Untrusted input into SQL"
 * @threat DoS (#dos) [medium] -- "Resource exhaustion"
 */
export {};
`;
const SOURCE = `import x from 'x';

/**
 * @exposes #api to #sqli [critical] cwe:CWE-89 -- "req.body.email concatenated into findUser() query"
 * @exposes #api to #dos [medium] -- "parseBody() has no size cap"
 * @audit #api -- "review the query builder"
 */
export function login(email: string) { return email; }
`;
const SQLI = 'src/a.ts:4';
const NOW = '2026-12-12T10:00:00.000Z';
const REFUTE = 'clean email served 200 as alice; quote-laden email refused 400 as alice; engine-observed';

async function project(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'guardlink-verified-'));
  await mkdir(join(root, '.guardlink'), { recursive: true });
  await mkdir(join(root, 'src'), { recursive: true });
  await writeFile(join(root, '.guardlink', 'definitions.ts'), DEFINITIONS);
  await writeFile(join(root, 'src', 'a.ts'), SOURCE);
  return root;
}
const parse = async (root: string) => (await parseProject({ root, project: 'v' })).model;

describe('@verified', () => {
  it('parses as its own verb and is collected into the model', () => {
    const r = parseLine('@verified #sqli on #api cwe:CWE-89 -- "held"', { file: 'x.ts', line: 1 });
    expect(r.annotation?.verb).toBe('verified');
    expect(parseLine('@verified #sqli on #api [high] -- "held"', { file: 'x.ts', line: 1 }).annotation?.verb).not.toBe('verified');
  });

  it('refute --write inserts it under the @exposes and the refutation stays current', async () => {
    const root = await project();
    const { record, entry } = recordOutcome(root, await parse(root), SQLI, 'refuted', { evidence: REFUTE, by: 'cxg', at: NOW });
    const line = verifiedLine(record, entry);
    expect(line).toBe(`@verified #sqli on #api cwe:CWE-89 -- "${REFUTE}"`);
    expect(writeVerifiedLine(root, record, line)).toEqual({ file: 'src/a.ts', line: 5, outcome: 'inserted' });
    const model = await parse(root);
    expect(model.verified).toHaveLength(1);
    const c = classifyHypotheses(model, readHypotheses(root));
    expect(c.records.find(r => r.threat === '#sqli' && r.verb === 'exposes')!.state).toBe('refuted');
    expect(findStaleVerified(model, c)).toEqual([]);
    expect(writeVerifiedLine(root, record, line).outcome).toBe('already-present');
  });

  it('is refused beside an @confirmed, and a confirmation replaces it in place', async () => {
    const root = await project();
    const refuted = recordOutcome(root, await parse(root), SQLI, 'refuted', { evidence: REFUTE, by: 'cxg', at: NOW });
    writeVerifiedLine(root, refuted.record, verifiedLine(refuted.record, refuted.entry));
    const before = (await readFile(join(root, 'src', 'a.ts'), 'utf8')).split('\n').length;
    const confirmed = recordOutcome(root, await parse(root), SQLI, 'confirmed', { evidence: 'payload got through', by: 'cxg', at: NOW });
    const w = writeConfirmedLine(root, confirmed.record, confirmedLine(confirmed.record, confirmed.entry));
    expect(w.outcome).toBe('replaced');
    const text = await readFile(join(root, 'src', 'a.ts'), 'utf8');
    expect(text.split('\n')).toHaveLength(before);
    expect(text).not.toContain('@verified');
    const again = recordOutcome(root, await parse(root), SQLI, 'refuted', { evidence: REFUTE, by: 'cxg', at: NOW });
    expect(() => writeVerifiedLine(root, again.record, verifiedLine(again.record, again.entry))).toThrow(/still carries an @confirmed/);
  });

  it('is reported stale when no current refutation stands behind it', async () => {
    const root = await project();
    const lines = SOURCE.split('\n');
    lines.splice(4, 0, ' * @verified #sqli on #api -- "written by hand, never tested"');
    await writeFile(join(root, 'src', 'a.ts'), lines.join('\n'));
    const model = await parse(root);
    const stale = findStaleVerified(model, classifyHypotheses(model, readHypotheses(root)));
    expect(stale).toHaveLength(1);
    expect(stale[0].code).toBe('verified-stale');
  });
});
