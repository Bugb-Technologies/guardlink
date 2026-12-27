/**
 * A pull request that only moves a file adds no exposure.
 *
 * Every case is a real temporary git repository driven through the CLI, as a
 * CI gate drives it: `guardlink diff <base> --json` (the gate reads
 * newUnmitigatedExposures), `--fail-on-new`, `lint --since`, the
 * guardlink_diff MCP tool, and a clone of depth 1 with the base fetched.
 *
 * Quiet: a file moved with `git mv`, its relative imports rewritten, for an
 * inline claim on a declaration, an inline claim on the whole file, and a
 * sidecar (`.gal`) claim with the sidecar moved, the source moved, or both;
 * a plain `mv` nothing was staged for; a lowered severity.
 *
 * Still reported: a copy, a second exposure of the same pair in the moved
 * file (or at a handler that already had one, nothing moved), a handler rewritten during the move, file code changed beside the
 * move, an import swapped for another module, two files that swapped
 * places, a control removed or changed, and a severity raised.
 *
 * @validates #param-commands for #diff -- "getRenamedFiles runs git with the resolved sha and argument arrays; the cases here reach it through diff, lint --since and the MCP tool"
 */
import { describe, it, expect, afterAll } from 'vitest';
import { execFile, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync, renameSync, copyFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/mcp/server.js';

const tsx = createRequire(import.meta.url).resolve('tsx/cli');
const cli = join(dirname(fileURLToPath(import.meta.url)), '../src/cli/index.ts');

/** Git with no inherited configuration or hooks, so the host's settings cannot change what a case sees. */
const gitEnv = (() => {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v;
  return {
    ...env,
    GIT_AUTHOR_NAME: 'GuardLink Tests', GIT_AUTHOR_EMAIL: 'guardlink-tests@example.com',
    GIT_COMMITTER_NAME: 'GuardLink Tests', GIT_COMMITTER_EMAIL: 'guardlink-tests@example.com',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
  };
})();

const roots: string[] = [];
afterAll(() => { for (const r of roots) rmSync(r, { recursive: true, force: true }); });

const git = (root: string, ...args: string[]) =>
  execFileSync('git', args, { cwd: root, env: gitEnv, encoding: 'utf-8', stdio: 'pipe' }).trim();

function write(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true });
  writeFileSync(join(root, rel), content);
}

/** git mv, creating the destination directory. */
function gitMv(root: string, from: string, to: string): void {
  mkdirSync(dirname(join(root, to)), { recursive: true });
  git(root, 'mv', from, to);
}

function edit(root: string, rel: string, from: string | RegExp, to: string): void {
  const text = readFileSync(join(root, rel), 'utf-8');
  const next = text.replace(from, to);
  if (next === text) throw new Error(`edit: ${String(from)} not found in ${rel}`);
  writeFileSync(join(root, rel), next);
}

function run(cwd: string, ...args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise(resolve => {
    execFile(process.execPath, [tsx, cli, ...args], { cwd, env: gitEnv, encoding: 'utf-8', maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr });
    });
  });
}

interface DiffJson {
  newUnmitigatedExposures: { asset: string; threat: string; location: { file: string } }[];
  resolvedExposures: { location: { file: string } }[];
  movedExposures?: { from: { location: { file: string } }; to: { location: { file: string } } }[];
}

async function diff(root: string, ref = 'HEAD~1'): Promise<DiffJson> {
  const r = await run(root, 'diff', ref, '--json');
  expect(r.code, r.stderr).toBe(0);
  return JSON.parse(r.stdout) as DiffJson;
}

const files = (xs: { location: { file: string } }[]) => xs.map(x => x.location.file);

const DEFINITIONS = [
  '// @asset Internal (#internal) -- "The internal network"',
  '// @threat Server_Side_Request_Forgery (#ssrf) [high] cwe:CWE-918 -- "A caller-chosen URL is fetched"',
  '// @control Host_Allowlist (#allowlist) -- "Only listed hosts are fetched"',
  '',
].join('\n');

const HTTP = 'export function get(url: string) { return fetch(url); }\nexport function head(url: string) { return fetch(url, { method: "HEAD" }); }\n';

/** An inline exposure on one declaration, the file importing a sibling module by a relative path. */
const HANDLER = (severity = 'medium') => [
  "import { get } from '../lib/http';",
  '',
  'export function status() {',
  "  return 'ok';",
  '}',
  '',
  // Enough ordinary code that an edit to the annotation line leaves git calling the file renamed.
  'export function parseHook(body: { url?: unknown; secret?: unknown }) {',
  "  if (typeof body.url !== 'string') throw new Error('url must be a string');",
  "  if (body.secret !== undefined && typeof body.secret !== 'string') throw new Error('secret must be a string');",
  '  return { url: body.url, secret: body.secret ?? null };',
  '}',
  '',
  '/**',
  ` * @exposes #internal to #ssrf [${severity}] cwe:CWE-918 -- "The webhook test fetches any URL. Technical: url reaches get()"`,
  ' */',
  'export function testHook(url: string) {',
  '  return get(url);',
  '}',
  '',
].join('\n');

/** An inline exposure on the whole file: the module header, as most claims in practice are written. */
const MODULE = [
  '/**',
  ' * Webhook routes.',
  ' *',
  ' * @exposes #internal to #ssrf [medium] cwe:CWE-918 -- "The webhook test fetches any URL. Technical: url reaches get()"',
  ' */',
  "import { get } from '../lib/http';",
  '',
  'export function testHook(url: string) {',
  '  return get(url);',
  '}',
  '',
].join('\n');

/** A repository with one commit holding `files`, inline mode unless the config says otherwise. */
function repo(extra: Record<string, string>, config: Record<string, unknown> = { project: 'moves', annotation_mode: 'inline' }): string {
  const root = mkdtempSync(join(tmpdir(), 'guardlink-move-'));
  roots.push(root);
  git(root, 'init', '-q', '-b', 'main');
  write(root, '.guardlink/definitions.ts', DEFINITIONS);
  write(root, '.guardlink/config.json', JSON.stringify(config));
  write(root, 'src/lib/http.ts', HTTP);
  for (const [rel, content] of Object.entries(extra)) write(root, rel, content);
  git(root, 'add', '-A');
  git(root, 'commit', '-q', '-m', 'base');
  return root;
}

const commit = (root: string, message = 'change') => { git(root, 'add', '-A'); git(root, 'commit', '-q', '-m', message); };

/** Move the handler one directory down, rewriting its import as an editor would. */
function moveHandler(root: string, from = 'src/routes/webhooks.ts', to = 'src/routes/integrations/webhooks.ts'): void {
  gitMv(root, from, to);
  edit(root, to, "'../lib/http'", "'../../lib/http'");
}

// ─── Sidecar fixture: the route registered as a call, the claim in a .gal ──

const ROUTES = [
  "import { Router } from 'express';",
  "import { get } from '../lib/http';",
  '',
  'export const webhooksRouter = Router();',
  '',
  "webhooksRouter.post('/test', async (req, res) => {",
  '  const url = req.body?.url;',
  '  res.json(await get(url));',
  '});',
  '',
].join('\n');

const SIDECAR = (file: string) => [
  `@source file:${file} line:7 symbol:webhooksRouter.post/test`,
  '@exposes #internal to #ssrf [high] cwe:CWE-918 -- "The webhook test could fetch internal pages. Technical: url reaches get()"',
  '',
].join('\n');

const EXTERNAL = { project: 'moves', annotation_mode: 'external', definitions: 'definitions.ts' };
const GAL_OLD = '.guardlink/annotations/src/routes/webhooks.ts.gal';
const GAL_NEW = '.guardlink/annotations/src/routes/integrations/webhooks.ts.gal';

function sidecarRepo(): string {
  return repo({ 'src/routes/webhooks.ts': ROUTES, [GAL_OLD]: SIDECAR('src/routes/webhooks.ts') }, EXTERNAL);
}

// ─── Quiet ────────────────────────────────────────────────────────────

describe('a file that only moved adds no exposure', { timeout: 60_000 }, () => {
  it('inline claim on a declaration: git mv with its import rewritten', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    moveHandler(root);
    commit(root, 'move');
    const d = await diff(root);
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.resolvedExposures).toEqual([]);
    expect(d.movedExposures?.map(m => [m.from.location.file, m.to.location.file])).toEqual([['src/routes/webhooks.ts', 'src/routes/integrations/webhooks.ts']]);
    const gate = await run(root, 'diff', 'HEAD~1', '--fail-on-new');
    expect(gate.code, gate.stdout).toBe(0);
    expect(gate.stdout).toContain('moved with their file');
  });

  it('inline claim on the whole file: the module header moves with its file', async () => {
    const root = repo({ 'src/routes/webhooks.ts': MODULE });
    moveHandler(root);
    commit(root, 'move');
    const d = await diff(root);
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.movedExposures).toHaveLength(1);
  });

  it('sidecar and source both moved, the @source line updated', async () => {
    const root = sidecarRepo();
    moveHandler(root);
    gitMv(root, GAL_OLD, GAL_NEW);
    edit(root, GAL_NEW, 'file:src/routes/webhooks.ts', 'file:src/routes/integrations/webhooks.ts');
    commit(root, 'move');
    const d = await diff(root);
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.resolvedExposures).toEqual([]);
    expect(d.movedExposures).toHaveLength(1);
  });

  it('source moved, the sidecar left where it was with its @source updated', async () => {
    const root = sidecarRepo();
    moveHandler(root);
    edit(root, GAL_OLD, 'file:src/routes/webhooks.ts', 'file:src/routes/integrations/webhooks.ts');
    commit(root, 'move');
    const d = await diff(root);
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.movedExposures).toHaveLength(1);
  });

  it('sidecar moved alone, the source where it was', async () => {
    const root = sidecarRepo();
    gitMv(root, GAL_OLD, '.guardlink/annotations/routes.gal');
    commit(root, 'move');
    const d = await diff(root);
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.resolvedExposures).toEqual([]);
  });

  it('a plain mv with nothing staged: the bytes prove the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    renameSync(join(root, 'src/routes/webhooks.ts'), join(root, 'src/routes/hooks.ts'));
    const d = await diff(root, 'HEAD');
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.movedExposures).toHaveLength(1);
  });

  it('a severity lowered during the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER('high') });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', '[high]', '[low]');
    commit(root, 'move');
    expect((await diff(root)).newUnmitigatedExposures).toEqual([]);
  });

  it('lint --since: a moved @accepts is not one this change wrote', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER().replace(' */', ' * @accepts #ssrf on #internal by security-lead until 2099-01-01 -- "Reviewed: internal tool only"\n */') });
    moveHandler(root);
    commit(root, 'move');
    const r = await run(root, 'lint', '.', '--since', 'HEAD~1', '--json');
    const lint = JSON.parse(r.stdout);
    expect(lint.summary.errors, JSON.stringify(lint.violations)).toBe(0);
    expect(lint.scope.claims).toBe(0);
  });

  it('the guardlink_diff MCP tool agrees with the CLI', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    moveHandler(root);
    commit(root, 'move');
    const server = createServer();
    const [a, b] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test', version: '1' });
    await Promise.all([server.connect(a), client.connect(b)]);
    try {
      const res = await client.callTool({ name: 'guardlink_diff', arguments: { root, ref: 'HEAD~1' } }) as { content: { text: string }[] };
      const d = JSON.parse(res.content[0].text) as DiffJson;
      expect(d.newUnmitigatedExposures).toEqual([]);
      expect(d.movedExposures).toHaveLength(1);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('a clone of depth 1 with the base fetched, as CI checks out a pull request', async () => {
    const origin = sidecarRepo();
    const base = git(origin, 'rev-parse', 'HEAD');
    git(origin, 'checkout', '-q', '-b', 'move');
    moveHandler(origin);
    gitMv(origin, GAL_OLD, GAL_NEW);
    edit(origin, GAL_NEW, 'file:src/routes/webhooks.ts', 'file:src/routes/integrations/webhooks.ts');
    commit(origin, 'move');
    const clone = mkdtempSync(join(tmpdir(), 'guardlink-move-clone-'));
    roots.push(clone);
    git(clone, 'clone', '-q', '--depth', '1', '--branch', 'move', `file://${origin}`, '.');
    git(clone, 'fetch', '-q', '--depth', '1', 'origin', base);
    expect(git(clone, 'rev-parse', '--is-shallow-repository')).toBe('true');
    const d = await diff(clone, base);
    expect(d.newUnmitigatedExposures).toEqual([]);
    expect(d.movedExposures).toHaveLength(1);
    const lint = await run(clone, 'lint', '.', '--since', base, '--json');
    expect(JSON.parse(lint.stdout).summary.errors).toBe(0);
  });
});

// ─── Still reported ───────────────────────────────────────────────────

describe('a move cannot hide a new exposure', { timeout: 60_000 }, () => {
  const newIn = async (root: string) => files((await diff(root)).newUnmitigatedExposures);

  it('a copy: the old file stays, the new one is new', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    copyFileSync(join(root, 'src/routes/webhooks.ts'), join(root, 'src/routes/hooks.ts'));
    commit(root, 'copy');
    expect(await newIn(root)).toEqual(['src/routes/hooks.ts']);
  });

  it('a second exposure of the same pair at the same handler of the moved file', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', ' */\nexport function testHook',
      ' * @exposes #internal to #ssrf [medium] cwe:CWE-918 -- "Redirects are followed too. Technical: get() follows 3xx to any host"\n */\nexport function testHook');
    commit(root, 'move');
    const d = await diff(root);
    expect(files(d.newUnmitigatedExposures)).toEqual(['src/routes/integrations/webhooks.ts']);
    expect(d.movedExposures).toHaveLength(1);
  });

  it('a second exposure of the same pair at a handler that already has one, nothing moved', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    edit(root, 'src/routes/webhooks.ts', ' */\nexport function testHook',
      ' * @exposes #internal to #ssrf [medium] cwe:CWE-918 -- "Redirects are followed too. Technical: get() follows 3xx to any host"\n */\nexport function testHook');
    commit(root, 'second');
    expect(await newIn(root)).toEqual(['src/routes/webhooks.ts']);
  });

  it('a second exposure of the same pair in another function of the moved file', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', 'export function status() {',
      '/**\n * @exposes #internal to #ssrf [medium] cwe:CWE-918 -- "Status probes any URL. Technical: url reaches get()"\n */\nexport function status() {');
    commit(root, 'move');
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('the handler under the claim rewritten during the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER() });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', '  return get(url);', '  return get(url + "?debug=1");');
    commit(root, 'move');
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('a claim on the whole file, the file code changed beside the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': MODULE });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', '  return get(url);', '  return get(url, { redirect: "follow" } as never);');
    commit(root, 'move');
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('a claim on the whole file, its import swapped for another module during the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': MODULE, 'src/lib/raw.ts': HTTP });
    gitMv(root, 'src/routes/webhooks.ts', 'src/routes/integrations/webhooks.ts');
    edit(root, 'src/routes/integrations/webhooks.ts', "'../lib/http'", "'../../lib/raw'");
    commit(root, 'move');
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('two files that swapped places', async () => {
    const helper = "import { head } from '../lib/http';\n\nexport function testHook(url: string) {\n  return head(url);\n}\n";
    const root = repo({ 'src/routes/webhooks.ts': HANDLER(), 'src/routes/hooks.ts': helper });
    const a = readFileSync(join(root, 'src/routes/webhooks.ts'), 'utf-8');
    writeFileSync(join(root, 'src/routes/webhooks.ts'), helper);
    writeFileSync(join(root, 'src/routes/hooks.ts'), a);
    commit(root, 'swap');
    expect(await newIn(root)).toEqual(['src/routes/hooks.ts']);
  });

  it('a control removed during the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER().replace(' */\nexport function testHook', ' * @mitigates #internal against #ssrf using #allowlist -- "Hosts are checked"\n */\nexport function testHook') });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', / \* @mitigates[^\n]*\n/, '');
    commit(root, 'move');
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('a control at a sibling handler changed during the move', async () => {
    const sibling = '/**\n * @mitigates #internal against #ssrf using #allowlist -- "status checks its host"\n */\nexport function status() {';
    const root = repo({ 'src/routes/webhooks.ts': HANDLER().replace('export function status() {', sibling) });
    // The control sits at a sibling handler only, so testHook's exposure is open on both sides.
    expect(files((await diff(root, 'HEAD')).newUnmitigatedExposures)).toEqual([]);
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', 'using #allowlist', 'using #input-validation');
    commit(root, 'move');
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('a severity raised during the move', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER('medium') });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', '[medium]', '[critical]');
    commit(root, 'move');
    const gate = await run(root, 'diff', 'HEAD~1', '--fail-on-new');
    expect(gate.code).toBe(1);
    expect(await newIn(root)).toEqual(['src/routes/integrations/webhooks.ts']);
  });

  it('lint --since: a moved @accepts whose handler was rewritten is checked again', async () => {
    const root = repo({ 'src/routes/webhooks.ts': HANDLER().replace(' */', ' * @accepts #ssrf on #internal by security-lead until 2099-01-01 -- "Reviewed: internal tool only"\n */') });
    moveHandler(root);
    edit(root, 'src/routes/integrations/webhooks.ts', '  return get(url);', '  return get(url + "?debug=1");');
    commit(root, 'move');
    const lint = JSON.parse((await run(root, 'lint', '.', '--since', 'HEAD~1', '--json')).stdout);
    expect(lint.violations.map((v: { rule: string }) => v.rule)).toContain('accepts-written');
  });
});
