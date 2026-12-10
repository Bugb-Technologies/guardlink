import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, expect, it } from 'vitest';

const cli = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));
const tsx = createRequire(import.meta.url).resolve('tsx/cli');
const digest = 'a'.repeat(64);
// The digests share a prefix, so abbreviations still have to show what changed.
const repin = 'a'.repeat(63) + 'b';
const filename = 'models/evaluation weights.gguf';
const declaration = `// @artifact Evaluation Weights (#weights) sha256:${digest} file:"${filename}" format:gguf`;
let root: string;

const git = (...args: string[]) => execFileSync('git', ['-C', root, ...args], { stdio: 'pipe' });
const run = (...args: string[]) => execFileSync(process.execPath, [tsx, cli, ...args], { encoding: 'utf-8', stdio: 'pipe' });
const writeClaim = (claim: string) => writeFile(join(root, 'loader.ts'), `${claim}\nexport function load() {}\n`);
const commit = (message: string) => {
  git('add', 'loader.ts');
  git('commit', '-m', message);
};

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'guardlink-artifact-review-'));
  git('init', '-q');
  git('config', 'user.name', 'GuardLink Tests');
  git('config', 'user.email', 'guardlink-tests@example.com');
  await writeClaim('');
  commit('Add loader');
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

it('reports additions and removals in diff and lint since the base', async () => {
  await writeClaim(declaration);
  const diffArgs = ['diff', 'HEAD', '--dir', root];
  const lintArgs = ['lint', root, '--since', 'HEAD'];
  const label = `Evaluation Weights (#weights) at "${filename}"`;
  expect(run(...diffArgs)).toContain(`Artifact added ${label}`);
  expect(run(...lintArgs)).toContain(`Artifact added ${label}`);
  const lint = JSON.parse(run(...lintArgs, '--json'));
  expect(lint.scope.claims).toBe(1);
  expect(lint.artifact_changes).toMatchObject([{ kind: 'added', item: { id: 'weights', sha256: digest } }]);

  commit('Declare artifact');
  await writeClaim('');
  expect(run(...diffArgs)).toContain(`Artifact removed ${label}`);
  expect(run(...lintArgs)).toContain(`Artifact removed ${label}`);
  expect(JSON.parse(run(...diffArgs, '--json'))).toMatchObject({
    summary: { added: 0, removed: 1, modified: 0 },
    artifacts: [{ kind: 'removed', item: { id: 'weights', sha256: digest } }],
  });
}, 20000);

it('calls out a digest re-pin separately in text and Markdown, and preserves full digests in JSON', async () => {
  await writeClaim(declaration);
  commit('Declare artifact');
  await writeClaim(declaration.replace(digest, repin));
  const diffArgs = ['diff', 'HEAD', '--dir', root];
  const lintArgs = ['lint', root, '--since', 'HEAD'];
  for (const args of [diffArgs, [...diffArgs, '--markdown'], lintArgs]) {
    const line = run(...args).split('\n').find(entry => entry.includes('SHA-256 digest changed for')) ?? '';
    expect(line).toContain(`Evaluation Weights (#weights) at "${filename}"`);
    const values = line.match(/sha256:[0-9a-f…]+/g) ?? [];
    expect(values).toHaveLength(2);
    expect(values[0]).not.toBe(values[1]);
    expect(line).not.toContain(digest);
    expect(line).not.toContain(repin);
  }
  const delta = [{ kind: 'modified', previous: { sha256: digest }, item: { id: 'weights', sha256: repin } }];
  expect(JSON.parse(run(...diffArgs, '--json'))).toMatchObject({ summary: { modified: 1 }, artifacts: delta });
  expect(JSON.parse(run(...lintArgs, '--json'))).toMatchObject({ scope: { claims: 1 }, artifact_changes: delta });
}, 20000);

it('reports edits to a claim without calling them digest changes', async () => {
  await writeClaim(declaration);
  commit('Declare artifact');
  await writeClaim(declaration.replace(filename, 'models/<draft>[weights].bin').replace('format:gguf', 'format:openvino'));
  const diff = run('diff', 'HEAD', '--dir', root);
  expect(diff).toContain('format changed');
  expect(diff).not.toContain('SHA-256 digest changed for');
  const lint = run('lint', root, '--since', 'HEAD');
  expect(lint).toContain('format changed');
  expect(lint).not.toContain('SHA-256 digest changed for');
  expect(run('diff', 'HEAD', '--dir', root, '--markdown')).toContain('models/&#60;draft&#62;&#91;weights&#93;.bin');
}, 15000);
