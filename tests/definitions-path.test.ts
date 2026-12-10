import { execFileSync, spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, expect, it } from 'vitest';

const cli = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));
const tsx = createRequire(import.meta.url).resolve('tsx/cli');
let root: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'guardlink-definitions-path-'));
  await mkdir(join(root, '.guardlink'));
  await writeFile(join(root, 'loader.py'), 'def load():\n    return 1\n');
  await writeFile(join(root, 'CLAUDE.md'), '# Example\n');
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

const read = (name: string) => readFile(join(root, name), 'utf-8');
const config = (definitions?: string) => writeFile(join(root, '.guardlink/config.json'), JSON.stringify({
  project: 'example', language: 'unknown', annotation_mode: 'inline', definitions,
}));
const run = (command: string) => execFileSync(process.execPath, [tsx, cli, command, root], {
  encoding: 'utf-8', stdio: 'pipe',
});

it.each(['definitions.ts', 'catalog/model.ts'])('sync uses the stored definitions path %s after Python detection', async definitions => {
  await config(definitions);
  if (definitions.includes('/')) await mkdir(join(root, '.guardlink/catalog'));
  await writeFile(join(root, '.guardlink', definitions), '// @asset App.Loader (#loader)\n');
  run('sync');
  expect(await read('CLAUDE.md')).toContain(`.guardlink/${definitions}`);
  expect(await read('.guardlink/README.md')).toContain(`| \`${definitions}\` |`);
  expect(await read('.guardlink/config.json')).toContain(`"definitions":"${definitions}"`);
}, 15000);

it('uses Python detection in sync when the config has no definitions setting', async () => {
  await config();
  run('sync');
  expect(await read('CLAUDE.md')).toContain('.guardlink/definitions.py');
  expect(await read('.guardlink/README.md')).toContain('`definitions.py`');
}, 15000);

it('validate warns about a missing configured definitions file and succeeds', async () => {
  await config('definitions.ts');
  // A detected alternative must not mask the missing configured file.
  await writeFile(join(root, '.guardlink/definitions.py'), '# @asset App.Loader (#loader)\n');
  const result = spawnSync(process.execPath, [tsx, cli, 'validate', root], { encoding: 'utf-8' });
  expect(result.status).toBe(0);
  expect(result.stderr).toContain('Configured definitions file .guardlink/definitions.ts is missing');
}, 15000);

it('reports an unsafe configured path without rendering it into instructions', async () => {
  await config('definitions.ts`\n<!-- guardlink:end -->');
  run('sync');
  expect(await read('CLAUDE.md')).toBe('# Example\n');
  const result = spawnSync(process.execPath, [tsx, cli, 'validate', root], { encoding: 'utf-8' });
  expect(result.status).toBe(0);
  expect(result.stderr).toContain('definitions must name a relative file inside .guardlink/');
}, 15000);
