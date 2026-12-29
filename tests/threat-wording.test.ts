/**
 * Threat wording (SPEC §2.13): the split of a @threat description into its
 * plain sentence, technical text and record opening; the title check; and the
 * `threat-not-plain` lint warning, which never fails lint, the gate or ci.
 */
import { describe, it, expect } from 'vitest';
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { parseLine } from '../src/parser/parse-line.js';
import { splitThreatWording, threatNameProblems, TECHNICAL_MARKER, parseProject, computeAnnotationHash } from '../src/parser/index.js';
import * as library from '../src/index.js';
import { relationRecords } from '../src/parser/claim-key.js';
import { lintAnnotations, runGate, threatSignature, RULE_FIX } from '../src/gate/index.js';
import { generateReport } from '../src/report/index.js';
import { THREAT_WORDING } from '../src/playbooks/index.js';
import { buildClaims } from '../src/dashboard/pages/context.js';
import { buildDiagramModel } from '../src/dashboard/layout/graph.js';
import { renderThreatGraph } from '../src/dashboard/layout/threat-graph.js';

const PLAIN = 'A visitor could read any customer record';
const PLAIN_DESC = 'Someone who has not signed in could read or change every customer record. Technical: req.query.id reaches db.query() in users.ts:40';

describe('splitThreatWording', () => {
  it('splits the plain sentence from the technical text at the first marker', () => {
    expect(splitThreatWording(PLAIN_DESC)).toEqual({
      plain: 'Someone who has not signed in could read or change every customer record.',
      technical: 'req.query.id reaches db.query() in users.ts:40',
      record: null,
    });
    expect(splitThreatWording('One. Technical: two Technical: three')).toEqual({ plain: 'One.', technical: 'two Technical: three', record: null });
    expect(TECHNICAL_MARKER).toBe(' Technical: ');
  });

  it('reads a description without the marker as all technical text, and none as nothing', () => {
    expect(splitThreatWording('Unsanitized input reaches query builder')).toEqual({ plain: null, technical: 'Unsanitized input reaches query builder', record: null });
    expect(splitThreatWording('Technical: only code')).toEqual({ plain: null, technical: 'only code', record: null });
    expect(splitThreatWording('Technical:no space after')).toEqual({ plain: null, technical: 'Technical:no space after', record: null });
    for (const none of [undefined, null, '', '   ']) expect(splitThreatWording(none)).toEqual({ plain: null, technical: null, record: null });
  });

  it('takes the security decision record opening off first, in the forms record tooling joins on', () => {
    expect(splitThreatWording('SDR-3 R1: Anyone could edit the activity history. Technical: The audit log is never edited or deleted')).toEqual({
      plain: 'Anyone could edit the activity history.',
      technical: 'The audit log is never edited or deleted',
      record: { opening: 'SDR-3 R1:', record: 'SDR-3', rules: 'R1' },
    });
    expect(splitThreatWording('sdr-0 R1-R3: x. Technical: y').record).toEqual({ opening: 'sdr-0 R1-R3:', record: 'SDR-0', rules: 'R1-R3' });
    expect(splitThreatWording('SDR-0 R4, R5, R16: x. Technical: y').record?.rules).toBe('R4, R5, R16');
    expect(splitThreatWording('SDR-2 R7 rule words only')).toEqual({ plain: null, technical: 'rule words only', record: { opening: 'SDR-2 R7', record: 'SDR-2', rules: 'R7' } });
    expect(splitThreatWording('SDR-1 R1: Technical: rule words').plain).toBeNull();
    // Not an opening: SDR-30 R1 is not SDR-3, and R10x is not a rule.
    expect(splitThreatWording('SDR-3 R10x: words').record).toBeNull();
    expect(splitThreatWording('See SDR-3 R1: words').record).toBeNull();
  });

  it('is exported from the library entry point', () => {
    expect(library.splitThreatWording).toBe(splitThreatWording);
    expect(library.threatNameProblems).toBe(threatNameProblems);
  });
});

describe('threatNameProblems', () => {
  it('accepts a plain title and names what makes an identifier or an attack name', () => {
    expect(threatNameProblems(PLAIN)).toEqual([]);
    expect(threatNameProblems('The activity history could be edited or deleted')).toEqual([]);
    expect(threatNameProblems('SQL_Injection')).toEqual(['has underscores', 'does not say what could go wrong']);
    expect(threatNameProblems('SqlInjection')).toEqual(['is written in CamelCase', 'does not say what could go wrong']);
    expect(threatNameProblems('Path traversal')).toEqual(['does not say what could go wrong']);
    expect(threatNameProblems('SSRF')).toEqual(['uses an acronym (SSRF)', 'does not say what could go wrong']);
    expect(threatNameProblems('Someone could read our APIs')).toEqual(['uses an acronym (APIs)']);
  });
});

const DEFS = (threats: string) => `/**
 * @asset App.API (#api) -- "API surface"
${threats}
 * @control Params (#params) -- "Bound parameters"
 */
export {};
`;
const OLD_THREATS = ` * @threat SQL_Injection (#sqli) [high] cwe:CWE-89 -- "Untrusted input into SQL"
 * @threat Path traversal (#path) [medium] -- "req.params.file joined into fs.readFile()"`;
const SRC = `/**
 * @exposes #api to #sqli [high] cwe:CWE-89 -- "req.body.email concatenated into findUser() at db.ts:40"
 * @mitigates #api against #sqli using #params -- "findUser() binds every value with pg placeholders"
 * @exposes #api to #path [medium] -- "req.params.file joined into fs.readFile() in files.ts:12"
 * @audit #api -- "files.ts:12 needs a path allowlist"
 */
export function api() {}
`;

async function project(threats: string): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'guardlink-wording-'));
  await mkdir(join(root, '.guardlink'), { recursive: true });
  await mkdir(join(root, 'src'), { recursive: true });
  await writeFile(join(root, '.guardlink', 'definitions.ts'), DEFS(threats));
  await writeFile(join(root, 'src', 'api.ts'), SRC);
  return root;
}

describe('threat-not-plain', () => {
  it('warns, never errors, for each threat with an identifier name or no plain sentence', async () => {
    const root = await project(OLD_THREATS);
    const { model } = await parseProject({ root, project: 'w' });
    const v = lintAnnotations(model).filter(x => x.rule === 'threat-not-plain');
    expect(v.map(x => [x.level, x.verb, x.file, x.line, x.key])).toEqual([
      ['warn', 'threat', '.guardlink/definitions.ts', 3, null],
      ['warn', 'threat', '.guardlink/definitions.ts', 4, null],
    ]);
    expect(v[0].message).toBe('#sqli: the name has underscores; the name does not say what could go wrong; the description has no plain sentence before " Technical: "');
    expect(v[1].message).toBe('#path: the name does not say what could go wrong; the description has no plain sentence before " Technical: "');
    expect(RULE_FIX['threat-not-plain']).toMatch(/Technical: /);
    expect(lintAnnotations(model).some(x => x.level === 'error')).toBe(false);
  });

  it('is quiet for a threat worded for people, including a record threat', async () => {
    const root = await project(` * @threat ${PLAIN} (#sqli) [high] cwe:CWE-89 -- "${PLAIN_DESC}"
 * @threat The activity history could be edited (#path) [medium] record:SDR-1 -- "SDR-1 R2: Someone could hide what they did. Technical: The audit log is append-only"`);
    const { model } = await parseProject({ root, project: 'w' });
    expect(lintAnnotations(model).filter(x => x.rule === 'threat-not-plain')).toEqual([]);
  });

  it('under --since checks only threats added or reworded since the ref', async () => {
    const before = (await parseProject({ root: await project(OLD_THREATS), project: 'w' })).model;
    const after = (await parseProject({ root: await project(`${OLD_THREATS}
 * @threat Token_Theft (#tok) [high] -- "session.token logged by logRequest()"`), project: 'w' })).model;
    const threatsBefore = new Set(before.threats.map(threatSignature));
    const only = new Set<string>();
    expect(lintAnnotations(after, { only }).filter(x => x.rule === 'threat-not-plain')).toEqual([]);
    const v = lintAnnotations(after, { only, threatsBefore }).filter(x => x.rule === 'threat-not-plain');
    expect(v.map(x => x.claim)).toEqual(['#tok']);
    // A reworded threat is checked again.
    const reworded = (await parseProject({ root: await project(OLD_THREATS.replace('Untrusted input into SQL', 'Untrusted input into query()')), project: 'w' })).model;
    expect(lintAnnotations(reworded, { only, threatsBefore }).map(x => x.claim)).toEqual(['#sqli']);
  });

  it('the gate reports a threat the run added as a warning and still passes', async () => {
    const before = (await parseProject({ root: await project(OLD_THREATS), project: 'w' })).model;
    const after = (await parseProject({ root: await project(`${OLD_THREATS}
 * @threat Token_Theft (#tok) [high] -- "session.token logged by logRequest()"`), project: 'w' })).model;
    const report = runGate(before, after);
    expect(report.ok).toBe(true);
    expect(report.errors).toBe(0);
    expect(report.violations.map(v => [v.rule, v.claim])).toEqual([['threat-not-plain', '#tok']]);
  });

  it('changes no stored text, claim key or annotation hash', async () => {
    const root = await project(` * @threat ${PLAIN} (#sqli) [high] cwe:CWE-89 -- "${PLAIN_DESC}"`);
    const { model } = await parseProject({ root, project: 'w' });
    const hash = computeAnnotationHash(model);
    const keys = relationRecords(model).map(r => r.key);
    lintAnnotations(model);
    splitThreatWording(model.threats[0].description);
    expect(model.threats[0].description).toBe(PLAIN_DESC);
    expect(model.threats[0].name).toBe(PLAIN);
    expect(computeAnnotationHash(model)).toBe(hash);
    expect(relationRecords(model).map(r => r.key)).toEqual(keys);
  });
});

describe('guardlink lint and threat wording', () => {
  const tsx = createRequire(import.meta.url).resolve('tsx/cli');
  const cli = join(process.cwd(), 'src', 'cli', 'index.ts');
  const run = (cwd: string, ...args: string[]) => new Promise<{ code: number; stdout: string }>((res) =>
    execFile(process.execPath, [tsx, cli, ...args], { cwd, maxBuffer: 64 * 1024 * 1024 }, (err, stdout) => res({ code: (err as { code?: number } | null)?.code ?? 0, stdout })));

  it('a whole tree gets one summary line and exit 0; --json and --since list each threat', async () => {
    const root = await project(OLD_THREATS);
    const all = await run(root, 'lint', '.');
    expect(all.code).toBe(0);
    const lines = all.stdout.split('\n').filter(l => l.includes('threat-not-plain'));
    expect(lines).toEqual(['.guardlink/definitions.ts  warn   threat-not-plain  2 of 2 threats have no plain title or sentence (SPEC §2.13); --json lists them, --since <ref> checks only new ones']);
    const json = JSON.parse((await run(root, 'lint', '.', '--json')).stdout);
    expect(json.violations.filter((v: { rule: string }) => v.rule === 'threat-not-plain')).toHaveLength(2);
    // The other warnings are the untitled exposures (exposes-no-title, tests/claim-title.test.ts).
    expect(json.violations.filter((v: { rule: string }) => v.rule !== 'threat-not-plain').map((v: { rule: string }) => v.rule)).toEqual(['exposes-no-title', 'exposes-no-title']);
    expect(json.summary).toMatchObject({ errors: 0, warnings: 4 });

    const git = (...a: string[]) => execFileSync('git', a, { cwd: root, encoding: 'utf8', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' } });
    git('init', '-q'); git('add', '-A'); git('commit', '-q', '-m', 'old model');
    expect((await run(root, 'lint', '.', '--since', 'HEAD')).stdout).not.toContain('threat-not-plain');
    await writeFile(join(root, '.guardlink', 'definitions.ts'), DEFS(`${OLD_THREATS}\n * @threat Token_Theft (#tok) [high] -- "session.token logged by logRequest()"`));
    const since = await run(root, 'lint', '.', '--since', 'HEAD');
    expect(since.code).toBe(0);
    expect(since.stdout).toContain('.guardlink/definitions.ts:5  warn   threat-not-plain  #tok: the name has underscores');
  }, 90_000);
});

describe('where threats are shown and taught', () => {
  it('the report lists a threat worded for people by its title and plain sentence, and others as before', async () => {
    const root = await project(` * @threat ${PLAIN} (#sqli) [high] cwe:CWE-89 -- "${PLAIN_DESC}"
 * @threat Path traversal (#path) [medium] -- "req.params.file joined into fs.readFile()"`);
    const { model } = await parseProject({ root, project: 'w' });
    const md = generateReport(model);
    expect(md).toContain(`- **${PLAIN}** (high): Someone who has not signed in could read or change every customer record.`);
    expect(md).toContain('- **path_traversal** (medium)\n');
  });

  it('the dashboard threat graph adds the plain sentence to the threat tooltip, only when there is one', async () => {
    const root = await project(` * @threat ${PLAIN} (#sqli) [high] cwe:CWE-89 -- "${PLAIN_DESC}"
 * @threat Path traversal (#path) [medium] -- "req.params.file joined into fs.readFile()"`);
    const { model } = await parseProject({ root, project: 'w' });
    const g = buildDiagramModel(model, buildClaims(model, null, null));
    expect(g.threats.get('sqli')?.plain).toBe('Someone who has not signed in could read or change every customer record.');
    expect(g.threats.get('path')).not.toHaveProperty('plain');
    const svg = renderThreatGraph(g).svg;
    expect(svg).toContain('what could happen\tSomeone who has not signed in could read or change every customer record.');
    expect(svg.match(/what could happen/g)).toHaveLength(1);
  });

  it('the wording guide models the convention it teaches', () => {
    const good = /Good: `@threat ([^(]+) \(#sqli\)[^"]*-- "([^"]+)"`/.exec(THREAT_WORDING);
    expect(good).not.toBeNull();
    expect(threatNameProblems(good![1].trim())).toEqual([]);
    expect(splitThreatWording(good![2]).plain?.split(/\s+/).length).toBeLessThanOrEqual(25);
  });
});

describe('a name the grammar refuses says what to change', () => {
  const message = (line: string) => parseLine(line, { file: 'definitions.ts', line: 3 }).diagnostic?.message ?? '';

  it('an apostrophe in a threat name is named, straight or curly, with the rewording to use', () => {
    for (const q of ["'", '\u2019']) {
      const m = message(`@threat Someone else${q}s invoice opens (#idor) [high] -- "One customer can read an invoice of another."`);
      expect(m).toContain('A name cannot hold an apostrophe');
      expect(m).toContain(`Someone else${q}s invoice opens`);
    }
  });

  it('any other refused character gets the general rule, and a good name gets no hint', () => {
    expect(message('@control Rate limit, per user (#rl) -- "x"')).toContain('is not one the grammar reads');
    expect(message('@threat A visitor opens an invoice (#idor) [hgih] -- "x"')).not.toMatch(/apostrophe|not one the grammar reads/);
  });

  it('every place that teaches the wording says so', () => {
    expect(THREAT_WORDING).toContain('no apostrophe');
    expect(RULE_FIX['threat-not-plain']).toContain('no apostrophe');
  });
});
