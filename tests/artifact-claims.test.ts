import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { verifyArtifacts } from '../src/artifacts/verify.js';
import { computeAnnotationHash, parseProject, parseString } from '../src/parser/index.js';
import { generateReport } from '../src/report/report.js';

const cli = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));
const tsx = createRequire(import.meta.url).resolve('tsx/cli');
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');
const base = `@artifact Base Weights (#base-weights) sha256:${sha256('base')} file:models/base.safetensors format:safetensors`;
const child = `@artifact Evaluation Weights (#evaluation-weights) sha256:${sha256('abcd').toUpperCase()} file:"models/evaluation weights.gguf" format:gguf from:#base-weights -- "Evaluation input"`;

describe('artifact declarations', () => {
  let root: string;
  let scratch: string;
  const parse = () => parseProject({ root, anchors: false, agentConfig: false });
  const declare = (...claims: string[]) => writeFile(join(root, 'convert.ts'),
    `/**\n${claims.map(claim => ` * ${claim}`).join('\n')}\n */\nexport function convert() {}\n`);

  function checkCli(...args: string[]) {
    try {
      const stdout = execFileSync(process.execPath, [tsx, cli, 'verify-artifacts', root, '--json', ...args], { encoding: 'utf-8', stdio: 'pipe' });
      return { exit: 0, output: JSON.parse(stdout), stderr: '' };
    } catch (error) {
      const failure = error as { status: number; stdout: string; stderr: string };
      return { exit: failure.status, output: JSON.parse(failure.stdout), stderr: failure.stderr };
    }
  }

  beforeEach(async () => {
    scratch = await mkdtemp(join(tmpdir(), 'guardlink-artifact-'));
    root = join(scratch, 'project');
    await mkdir(join(root, 'models'), { recursive: true });
  });
  afterEach(async () => {
    await rm(scratch, { recursive: true, force: true });
  });

  it('assembles forward parent references, records source locations, and exports declaration details', async () => {
    await declare(child, base);
    const { model, diagnostics } = await parse();
    expect(diagnostics).toEqual([]);
    expect(model.artifacts).toHaveLength(2);
    expect(model.artifacts?.find(row => row.id === 'evaluation-weights')).toMatchObject({
      name: 'Evaluation Weights',
      path: 'models/evaluation weights.gguf',
      sha256: sha256('abcd'),
      format: 'gguf',
      parent: '#base-weights',
      description: 'Evaluation input',
      location: { file: 'convert.ts', line: 2 },
    });
    const markdown = generateReport(model);
    expect(markdown).toContain('## Declared Artifacts');
    expect(markdown).toContain(`models/evaluation weights.gguf | ${sha256('abcd')} | gguf | #base-weights | convert.ts:2`);

    await declare(child.replace('models/evaluation weights.gguf', 'models/other.gguf'), base);
    expect(computeAnnotationHash((await parse()).model)).not.toBe(computeAnnotationHash(model));
  });

  it.each([
    child.replace(sha256('abcd').toUpperCase(), 'a'.repeat(63)),
    child.replace('format:gguf', 'format:zip'),
    child.replace('file:"models/evaluation weights.gguf" ', ''),
    child.replace('"models/evaluation weights.gguf"', 'models/../weights.gguf'),
    child.replace('"models/evaluation weights.gguf"', '/models/weights.gguf'),
    child.replace('"models/evaluation weights.gguf"', 'C:/models/weights.gguf'),
    child.replace('from:#base-weights', 'from:#another.base-weights'),
  ])('rejects a malformed declaration (%s)', claim => {
    const parsed = parseString(`// ${claim}`, 'convert.ts');
    expect(parsed.annotations).toEqual([]);
    expect(parsed.diagnostics).toMatchObject([{ code: 'malformed-annotation', level: 'error' }]);
  });

  it('rejects artifact ID collisions and non-artifact parents', async () => {
    await declare(child, '@asset BaseWeights (#base-weights)', '@asset OtherWeights (#evaluation-weights)');
    const { diagnostics } = await parse();
    expect(diagnostics).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: 'duplicate-id', level: 'error' }),
      expect.objectContaining({ code: 'dangling-ref', level: 'error', message: expect.stringContaining('#base-weights is not a declared artifact') }),
    ]));
  });

  it('rejects cyclic parent references', async () => {
    await declare(child, `${base} from:#evaluation-weights`);
    expect((await parse()).diagnostics).toMatchObject([{ code: 'artifact-parent-cycle', level: 'error' }]);
  });

  it('passes for matching files and fails for an equal-length change and a missing file', async () => {
    await declare(child, base);
    await writeFile(join(root, 'models/base.safetensors'), 'base');
    const weights = join(root, 'models/evaluation weights.gguf');
    await writeFile(weights, 'abcd');
    const matching = checkCli();
    expect(matching.exit).toBe(0);
    expect(matching.output.results).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'evaluation-weights', status: 'matched', actual_sha256: sha256('abcd') }),
      expect.objectContaining({ id: 'base-weights', status: 'matched' }),
    ]));

    await writeFile(weights, 'zbcd');
    await rm(join(root, 'models/base.safetensors'));
    const failed = checkCli();
    expect(failed.exit).toBe(1);
    expect(failed.output.results).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'evaluation-weights', status: 'mismatch', sha256: sha256('abcd'), actual_sha256: sha256('zbcd') }),
      expect.objectContaining({ id: 'base-weights', status: 'missing' }),
    ]));
  }, 15000);

  it('fails closed when a parent is missing or no declarations exist', async () => {
    await declare(child);
    const invalid = checkCli();
    expect(invalid.exit).toBe(1);
    expect(invalid.stderr).toContain('parent #base-weights is not a declared artifact');
    expect(invalid.output.results).toMatchObject([{ id: 'evaluation-weights', status: 'not-checked' }]);

    await declare();
    const empty = checkCli();
    expect(empty).toMatchObject({ exit: 1, output: { results: [], status: 'not-checked', reason: 'No artifact declarations found.' } });
  }, 15000);

  it.skipIf(process.platform === 'win32')('checks in-project symlinks and rejects escaped targets and directories', async () => {
    await declare(child, base);
    const { model } = await parse();
    const weights = join(root, 'models/evaluation weights.gguf');
    await writeFile(join(root, 'models/source.gguf'), 'abcd');
    await symlink('source.gguf', weights);
    await mkdir(join(root, 'models/base.safetensors'));
    expect(await verifyArtifacts(root, model.artifacts ?? [])).toMatchObject([
      { id: 'evaluation-weights', status: 'matched' },
      { id: 'base-weights', status: 'not-checked', reason: 'Path is not a regular file.' },
    ]);

    await rm(weights);
    await writeFile(join(scratch, 'outside.gguf'), 'abcd');
    await symlink(join(scratch, 'outside.gguf'), weights);
    expect(await verifyArtifacts(root, model.artifacts ?? [])).toMatchObject([
      { status: 'not-checked', reason: 'Path resolves outside the project or to its root.' },
      { status: 'not-checked' },
    ]);
  });
});
