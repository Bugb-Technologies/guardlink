// tests/coverage-hidden-exposures.test.ts
/**
 * Three ways a same-(asset, threat) claim answered for a place it does not
 * describe, on a made-up class-studio API (tests/fixtures/studio-handlers).
 *
 *  (a) A control applied per handler in one file, plus the same control's own
 *      `@mitigates` in another file: the cross-file claim covered the one
 *      handler in the first file that does not use it (SPEC §3.6.1).
 *  (b) An `@exposes` and a `@mitigates` for the same pair at one site, where
 *      the mitigation's own text says it covers only part of it: covered, as
 *      the documented idiom must be, but no longer silently (validate warns).
 *  (c) A `@confirmed` beside one exposure marked every exposure of its pair
 *      confirmed, in another handler or another file.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { join } from 'node:path';
import { parseProject } from '../src/parser/parse-project.js';
import { buildCoverageIndex, findUnmitigatedExposures } from '../src/parser/coverage.js';
import { findPartialMitigations } from '../src/parser/validate.js';
import { classifyHypotheses } from '../src/hypothesis/classify.js';
import { lookup } from '../src/mcp/lookup.js';
import { computeExposures } from '../src/dashboard/data.js';
import { generateSarif } from '../src/analyzer/sarif.js';
import type { ThreatModel, ThreatModelExposure } from '../src/types/index.js';

const FIXTURE = join(process.cwd(), 'tests', 'fixtures', 'studio-handlers');

let model: ThreatModel;
beforeAll(async () => { model = (await parseProject({ root: FIXTURE, project: 'studio-handlers' })).model; }, 60_000);

const exposure = (file: string, line: number): ThreatModelExposure => {
  const e = model.exposures.find(x => x.location.file === file && x.location.line === line);
  if (!e) throw new Error(`no exposure at ${file}:${line}`);
  return e;
};
const DELETE_ROOM = ['app/routers/rooms.py', 22] as const;
const ROOM_REPORT = ['app/routers/reports.py', 9] as const;
const REMOVE_HOST = ['app/routers/hosts.py', 10] as const;
const PUBLISH_SCHEDULE = ['app/routers/schedule.py', 10] as const;
const SHARE_ROOM = ['app/routers/share.py', 11] as const;
const GET_BOOKING = ['app/routers/bookings.py', 10] as const;
const CREATE_BOOKING = ['app/routers/bookings.py', 15] as const;
const UPDATE_NOTE = ['app/routers/notes.py', 10] as const;

describe('(a) a control applied per handler does not reach the handler that skips it', () => {
  it('the cross-file @mitigates on require_staff no longer covers delete_room', () => {
    const open = findUnmitigatedExposures(model).map(e => `${e.location.file}:${e.location.line}`);
    expect(open).toContain(DELETE_ROOM.join(':'));
    expect(buildCoverageIndex(model).mitigationsFor(exposure(...DELETE_ROOM))).toEqual([]);
  });

  it('a cross-file control still covers an exposure whose file claims the pair nowhere else', () => {
    const index = buildCoverageIndex(model);
    const e = exposure(...ROOM_REPORT);
    expect(index.isMitigated(e)).toBe(true);
    expect(index.mitigationsFor(e).map(m => m.location.file)).toContain('app/auth.py');
  });

  it('a sibling mitigated with another control is evidence too: the author placed the pair handler by handler', () => {
    expect(buildCoverageIndex(model).isMitigated(exposure(...PUBLISH_SCHEDULE))).toBe(false);
  });

  it('a same-control mitigation inside the exposure\'s own handler is no evidence against the cross-file one', () => {
    const e = exposure(...REMOVE_HOST);
    expect(buildCoverageIndex(model).mitigationsFor(e).map(m => m.location.file)).toContain('app/auth.py');
  });

  it('every surface agrees: MCP lookup, the dashboard table and SARIF', () => {
    const cwe = lookup(model, 'cwe:CWE-862') as any;
    const site = cwe.results.find((r: any) => r.file === DELETE_ROOM[0] && r.line === DELETE_ROOM[1]);
    expect(site.status).toBe('open');
    const row = computeExposures(model).find(r => r.file === DELETE_ROOM[0] && r.line === DELETE_ROOM[1]);
    expect(row?.mitigated).toBe(false);
    const sarif = generateSarif(model, [], [], { includeDiagnostics: false, includeDanglingRefs: false });
    const result = sarif.runs[0].results.find(r =>
      r.locations?.[0]?.physicalLocation?.artifactLocation?.uri === DELETE_ROOM[0]
      && r.locations?.[0]?.physicalLocation?.region?.startLine === DELETE_ROOM[1]);
    expect(result?.ruleId).toBe('guardlink/unmitigated-critical');
  });
});

describe('(b) exposed and mitigated at one site, by a mitigation that says it is partial', () => {
  it('stays covered: the same-site pair is the documented idiom and coverage never reads prose', () => {
    expect(buildCoverageIndex(model).isMitigated(exposure(...SHARE_ROOM))).toBe(true);
  });

  it('validate says so, once, at the mitigation', () => {
    const d = findPartialMitigations(model);
    expect(d).toHaveLength(1);
    expect(d[0]).toMatchObject({ level: 'warning', code: 'partial-mitigation', file: 'app/routers/share.py', line: 11 });
    expect(d[0].message).toContain('#share');
    expect(d[0].message).toContain('#xss');
  });
});

describe('(c) a confirmation follows its place', () => {
  it('confirms only the exposure the @confirmed sits beside', () => {
    const { records } = classifyHypotheses(model, { status: 'absent', ledger: null } as any);
    const state = (file: string, line: number) =>
      records.find(r => r.verb === 'exposes' && r.location.file === file && r.location.line === line)?.state;
    expect(state(...GET_BOOKING)).toBe('confirmed');
    expect(state(...CREATE_BOOKING)).toBe('untested');
    expect(state(...UPDATE_NOTE)).toBe('untested');
  });

  it('the coverage index answers it, and MCP lookup agrees', () => {
    const index = buildCoverageIndex(model);
    expect(index.isConfirmed(exposure(...GET_BOOKING))).toBe(true);
    expect(index.isConfirmed(exposure(...CREATE_BOOKING))).toBe(false);
    expect(index.isConfirmed(exposure(...UPDATE_NOTE))).toBe(false);
    const cwe = lookup(model, 'cwe:CWE-639') as any;
    const status = (file: string, line: number) => cwe.results.find((r: any) => r.file === file && r.line === line)?.status;
    expect(status(...GET_BOOKING)).toBe('confirmed');
    expect(status(...CREATE_BOOKING)).toBe('open');
    expect(status(...UPDATE_NOTE)).toBe('open');
  });
});
