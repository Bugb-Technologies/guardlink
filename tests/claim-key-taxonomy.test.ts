// tests/claim-key-taxonomy.test.ts
/**
 * Claim-key version 2: only taxonomy references (cwe, owasp, attack, capec)
 * are part of an @exposes / @confirmed claim's identity. A pointer reference —
 * a scanner's finding id, a design doc, a record — can be added, changed or
 * removed without re-keying the claim, so the outcome recorded against it holds.
 *
 * Ledgers written under version 1 (every reference in the digest, no
 * `claim_key_version` field) are re-keyed on read and rewritten on the next
 * write, so no recorded verification or outcome is orphaned by the change.
 */
import { describe, it, expect } from 'vitest';
import { mkdtemp, mkdir, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseProject } from '../src/parser/parse-project.js';
import { relationRecords, migrateClaimKeys, isTaxonomyRef, CLAIM_KEY_VERSION } from '../src/parser/claim-key.js';
import { readLedger, writeLedger, emptyLedger } from '../src/parser/ledger.js';
import { classifyClaims } from '../src/parser/verification.js';
import { planVerification, applyVerification } from '../src/parser/verify.js';
import { readHypotheses, recordOutcome, classifyHypotheses, importScan, rekeyLedgers, HYPOTHESES_FILE } from '../src/hypothesis/index.js';
import { diffModels } from '../src/diff/engine.js';
import { runGate } from '../src/gate/index.js';
import type { ThreatModel } from '../src/types/index.js';

const DEFINITIONS = `/**
 * @asset App.API (#api) -- "API surface"
 * @threat SQL_Injection (#sqli) [critical] cwe:CWE-89 -- "Untrusted input into SQL"
 */
export {};
`;
const exposure = (refs: string) => `/**
 * @exposes #api to #sqli [critical]${refs ? ' ' + refs : ''} -- "req.body.email concatenated into findUser() query"
 */
export function findUser(email: string) { return email; }
`;
const REFUTE = 'POST /login with email=\' OR 1=1-- was rejected by the Zod schema with HTTP 400; no query ran';
const CONFIRM = 'POST /login with email=\' OR 1=1-- returned HTTP 200 and three rows; reproduced twice';
const NOW = '2026-11-29T10:00:00.000Z';

async function project(source: string): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'guardlink-keyv2-'));
  await mkdir(join(root, '.guardlink'), { recursive: true });
  await mkdir(join(root, 'src'), { recursive: true });
  await writeFile(join(root, '.guardlink', 'definitions.ts'), DEFINITIONS);
  await writeFile(join(root, 'src', 'a.ts'), source);
  return root;
}
const parse = async (root: string): Promise<ThreatModel> => (await parseProject({ root, project: 'k' })).model;
const exposureKeys = (m: ThreatModel) => relationRecords(m).filter(r => r.verb === 'exposes');

/** Rewrite a ledger file as GuardLink 2.7.1 would have written it: version-1 keys, no claim_key_version. */
async function downgradeToV1(root: string, file: string, model: ThreatModel): Promise<void> {
  const path = join(root, file);
  const data = JSON.parse(await readFile(path, 'utf-8'));
  const legacy = new Map(relationRecords(model).map(r => [r.key, r.legacy_key ?? r.key]));
  delete data.claim_key_version;
  for (const e of data.entries) e.key = legacy.get(e.key) ?? e.key;
  await writeFile(path, JSON.stringify(data, null, 2) + '\n');
}

describe('taxonomy refs', () => {
  it('recognises the four SPEC §2.8 taxonomies, in either case, and nothing else', () => {
    for (const r of ['cwe:CWE-89', 'owasp:A03:2021', 'attack:T1190', 'capec:CAPEC-66', 'CWE:CWE-89']) expect(isTaxonomyRef(r)).toBe(true);
    for (const r of ['sast:bfid1:code:abc', 'record:R-1', 'intent:login', 'design:auth', 'principle:P3', 'jira:SEC-12', 'cwe']) expect(isTaxonomyRef(r)).toBe(false);
  });
});

describe('claim identity under version 2', () => {
  it('keeps the key when a pointer ref is added, changed or removed', async () => {
    const base = exposureKeys(await parse(await project(exposure('cwe:CWE-89'))))[0].key;
    for (const refs of ['cwe:CWE-89 sast:bfid1:code:aaa', 'cwe:CWE-89 sast:bfid1:code:bbb', 'sast:bfid1:code:aaa cwe:CWE-89 record:R-7']) {
      expect(exposureKeys(await parse(await project(exposure(refs))))[0].key).toBe(base);
    }
  });

  it('changes the key when a taxonomy ref changes', async () => {
    const a = exposureKeys(await parse(await project(exposure('cwe:CWE-89'))))[0].key;
    const b = exposureKeys(await parse(await project(exposure('cwe:CWE-564'))))[0].key;
    const c = exposureKeys(await parse(await project(exposure('cwe:CWE-89 owasp:A03:2021'))))[0].key;
    expect(new Set([a, b, c]).size).toBe(3);
  });

  it('carries the version-1 key only where it differs', async () => {
    expect(exposureKeys(await parse(await project(exposure('cwe:CWE-89'))))[0].legacy_key).toBeUndefined();
    const [r] = exposureKeys(await parse(await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'))));
    expect(r.legacy_key).toMatch(/^[0-9a-f]{64}:0$/);
    expect(r.legacy_key).not.toBe(r.key);
  });

  it('marks a claim with no pointer ref as re-keyed when its ordinal shifted', async () => {
    // Two claims that differ only by a pointer ref share one digest under v2, so the
    // pointer-free one can move from ordinal 0 to 1. Only a full-key comparison sees it.
    const src = `/**
 * @exposes #api to #sqli sast:bfid1:code:aaa -- "same"
 * @exposes #api to #sqli -- "same"
 */
export function f() {}
`;
    const recs = exposureKeys(await parse(await project(src)));
    expect(recs.map(r => r.key.endsWith(':0') || r.key.endsWith(':1'))).toEqual([true, true]);
    expect(recs[0].key.split(':')[0]).toBe(recs[1].key.split(':')[0]);
    expect(recs.every(r => r.legacy_key && r.legacy_key !== r.key)).toBe(true);
  });
});

describe('migrating a version-1 hypothesis ledger', () => {
  it('keeps a recorded outcome, then rewrites the ledger under the new key with its history', async () => {
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    let model = await parse(root);
    recordOutcome(root, model, 'src/a.ts:2', 'refuted', { evidence: REFUTE, by: 'human:test', at: NOW });
    await downgradeToV1(root, HYPOTHESES_FILE, model);
    const [rec] = exposureKeys(model);
    const v1 = readHypotheses(root).ledger!;
    expect(v1.claim_key_version).toBeUndefined();
    expect(v1.entries.map(e => e.key)).toEqual([rec.legacy_key]);

    // Read: the outcome holds, under the new key.
    let c = classifyHypotheses(model, readHypotheses(root));
    expect(c.records[0]).toMatchObject({ key: rec.key, state: 'refuted' });

    // Write: the next outcome lands on the same entry and the file is version 2.
    recordOutcome(root, model, 'src/a.ts:2', 'confirmed', { evidence: CONFIRM, by: 'human:test', at: '2026-11-30T00:00:00.000Z' });
    const v2 = readHypotheses(root).ledger!;
    expect(v2.claim_key_version).toBe(CLAIM_KEY_VERSION);
    expect(v2.entries).toHaveLength(1);
    expect(v2.entries[0].key).toBe(rec.key);
    expect(v2.entries[0].outcome).toBe('confirmed');
    expect(v2.entries[0].history.map(h => h.outcome)).toEqual(['refuted']);

    // The scanner's finding id changes: the claim keeps its key and its outcome.
    await writeFile(join(root, 'src', 'a.ts'), exposure('cwe:CWE-89 sast:bfid1:code:bbb'));
    model = await parse(root);
    c = classifyHypotheses(model, readHypotheses(root));
    expect(c.records[0]).toMatchObject({ key: rec.key, state: 'confirmed' });
  });

  it('rekey moves a version-1 ledger first, so a later pointer edit keeps the outcome', async () => {
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    let model = await parse(root);
    recordOutcome(root, model, 'src/a.ts:2', 'refuted', { evidence: REFUTE, by: 'human:test', at: NOW });
    await downgradeToV1(root, HYPOTHESES_FILE, model);
    const before = await readFile(join(root, HYPOTHESES_FILE), 'utf-8');

    expect(rekeyLedgers(root, model, true).find(r => r.file === HYPOTHESES_FILE)).toMatchObject({ status: 'rekeyed', from: 1, changed: 1, entries: 1 });
    expect(await readFile(join(root, HYPOTHESES_FILE), 'utf-8')).toBe(before);
    const results = rekeyLedgers(root, model);
    expect(results.map(r => [r.file, r.status])).toEqual([['.guardlink/verified.json', 'absent'], [HYPOTHESES_FILE, 'rekeyed']]);
    const after = readHypotheses(root).ledger!;
    expect(after.claim_key_version).toBe(CLAIM_KEY_VERSION);
    // Keys and the version stamp only: the outcome, evidence and dates are untouched.
    const { key: _a, ...was } = JSON.parse(before).entries[0];
    const { key: _b, ...now } = after.entries[0];
    expect(now).toEqual(was);
    expect(rekeyLedgers(root, model).find(r => r.file === HYPOTHESES_FILE)!.status).toBe('current');

    await writeFile(join(root, 'src', 'a.ts'), exposure('cwe:CWE-89 sast:bfid1:code:bbb'));
    model = await parse(root);
    expect(classifyHypotheses(model, readHypotheses(root)).records[0].state).toBe('refuted');
  });

  it('cannot recover a version-1 entry once its pointer ref changed before any rewrite (the case rekey exists for)', async () => {
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    let model = await parse(root);
    recordOutcome(root, model, 'src/a.ts:2', 'refuted', { evidence: REFUTE, by: 'human:test', at: NOW });
    await downgradeToV1(root, HYPOTHESES_FILE, model);
    await writeFile(join(root, 'src', 'a.ts'), exposure('cwe:CWE-89 sast:bfid1:code:bbb'));
    model = await parse(root);
    expect(classifyHypotheses(model, readHypotheses(root)).records[0].state).toBe('untested');
  });

  it('gives each of two ordinal-shifted siblings its own outcome', async () => {
    const src = `/**
 * @exposes #api to #sqli sast:bfid1:code:aaa -- "same"
 * @exposes #api to #sqli -- "same"
 */
export function f() {}
`;
    const root = await project(src);
    const model = await parse(root);
    recordOutcome(root, model, 'src/a.ts:2', 'confirmed', { evidence: CONFIRM, by: 'human:test', at: NOW });
    recordOutcome(root, model, 'src/a.ts:3', 'refuted', { evidence: REFUTE, by: 'human:test', at: NOW });
    await downgradeToV1(root, HYPOTHESES_FILE, model);
    const byLine = new Map(classifyHypotheses(model, readHypotheses(root)).records.map(r => [r.line, r.state]));
    expect(byLine.get(2)).toBe('confirmed');
    expect(byLine.get(3)).toBe('refuted');
  });

  it('leaves a ledger already at version 2 untouched', async () => {
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    const model = await parse(root);
    recordOutcome(root, model, 'src/a.ts:2', 'refuted', { evidence: REFUTE, by: 'human:test', at: NOW });
    const ledger = readHypotheses(root).ledger!;
    expect(migrateClaimKeys(ledger, model)).toBe(ledger);
  });

  it('joins a scan finding stamped with the version-1 key', async () => {
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    const model = await parse(root);
    const [rec] = exposureKeys(model);
    const scan = { scan_id: 'cxg-old', findings: [{ id: 'f1', template_id: 'login-sqli', severity: 'critical', confidence: 0.9, title: 'SQLi', cwe_ids: ['CWE-89'], claim_key: rec.legacy_key,
      evidence: { request: "POST /login email=' OR 1=1--", response: 'HTTP 200 3 rows', matched_patterns: ['rows'], data: {} } }] };
    await writeFile(join(root, 'scan.json'), JSON.stringify(scan));
    const r = importScan(root, model, join(root, 'scan.json'), { by: 'cxg', at: NOW });
    expect(r.stale).toEqual([]);
    expect(r.confirmed.map(x => [x.record.key, x.joinedBy])).toEqual([[rec.key, 'claim-key']]);
  });
});

describe('migrating a version-1 verification ledger', () => {
  it('keeps a verification and rewrites the entry rather than adding a second one', async () => {
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    const model = await parse(root);
    let read = readLedger(root);
    let report = classifyClaims(model, read);
    writeLedger(root, applyVerification(read.ledger, planVerification(report, { kind: 'all' }), { verified_by: 'human:test', verified_at: NOW }));
    await downgradeToV1(root, '.guardlink/verified.json', model);

    read = readLedger(root);
    expect(read.ledger!.claim_key_version).toBeUndefined();
    report = classifyClaims(model, read);
    expect(report.summary).toMatchObject({ verified: report.claims.length, unverified: 0, orphans: 0 });

    // A run over the migrated ledger (as the CLI does it) writes version 2 with one entry per claim.
    const next = applyVerification(migrateClaimKeys(read.ledger!, model), planVerification(report, { kind: 'all' }), { verified_by: 'human:test', verified_at: NOW });
    expect(next.claim_key_version).toBe(CLAIM_KEY_VERSION);
    expect(next.entries.map(e => e.key).sort()).toEqual(relationRecords(model).map(r => r.key).sort());
    writeLedger(root, next);
    expect(readLedger(root).ledger!.claim_key_version).toBe(CLAIM_KEY_VERSION);
  });

  it('round-trips the version field and refuses a non-number', async () => {
    const root = await project(exposure('cwe:CWE-89'));
    writeLedger(root, emptyLedger());
    expect(await readFile(join(root, '.guardlink/verified.json'), 'utf-8')).toContain(`"claim_key_version": ${CLAIM_KEY_VERSION},`);
    expect(readLedger(root).ledger!.claim_key_version).toBe(CLAIM_KEY_VERSION);
    await writeFile(join(root, '.guardlink/verified.json'), JSON.stringify({ schema: 'guardlink.verified/v1', anchor_hash_version: 1, claim_key_version: 'two', entries: [] }));
    expect(readLedger(root).status).toBe('corrupt');
  });
});

describe('diff and the gate', () => {
  it('reads a changed pointer ref as a modified exposure, and the gate adds no claim', async () => {
    const before = await parse(await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa')));
    const after = await parse(await project(exposure('cwe:CWE-89 sast:bfid1:code:bbb')));
    const d = diffModels(before, after);
    expect(d.exposures.map(c => [c.kind, c.kind === 'modified' ? c.details : null])).toEqual([['modified', 'external refs changed']]);
    const g = runGate(before, after);
    expect(g.added).toHaveLength(0);
    expect(g.removed).toBe(0);
  });
});

describe('hypothesis list --json', () => {
  it('carries every external ref as written, pointer refs included', async () => {
    const { execFile } = await import('node:child_process');
    const { createRequire } = await import('node:module');
    const tsx = createRequire(import.meta.url).resolve('tsx/cli');
    const root = await project(exposure('cwe:CWE-89 sast:bfid1:code:aaa'));
    const out = await new Promise<string>((res, rej) => execFile(process.execPath, [tsx, join(process.cwd(), 'src', 'cli', 'index.ts'), 'hypothesis', 'list', root, '--json'],
      { cwd: root, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => (err ? rej(err) : res(stdout))));
    const doc = JSON.parse(out) as { schema: string; records: { external_refs: string[] }[] };
    expect(doc.schema).toBe('guardlink.hypotheses-list/v1');
    expect(doc.records[0].external_refs).toEqual(['cwe:CWE-89', 'sast:bfid1:code:aaa']);
  }, 60_000);
});
