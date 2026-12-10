import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const cli = fileURLToPath(new URL('../src/cli/index.ts', import.meta.url));
const tsx = createRequire(import.meta.url).resolve('tsx/cli');
const digest = (value: string) => createHash('sha256').update(value).digest('hex');
const release = 'model@v1';
const source = `.guardlink/releases/${release}.json`;
const schema = 'guardlink.release/v1';
const artifact = (id: string, format: string, parent?: string) =>
  `// @artifact ${id} (#${id}) sha256:${digest(id)} file:models/${id}.${format} format:${format}${parent ? ` from:#${parent}` : ''}`;

describe('release-pack', () => {
  let scratch: string;
  let project: string;

  beforeEach(async () => {
    scratch = await mkdtemp(join(tmpdir(), 'guardlink-release-'));
    project = join(scratch, 'project');
    await mkdir(join(project, '.guardlink', 'releases'), { recursive: true });
    await mkdir(join(project, 'models'));
    await writeFile(join(project, '.guardlink', 'config.json'), '{"project":"Model project"}');
  });

  afterEach(async () => {
    await rm(scratch, { recursive: true, force: true });
  });

  const declare = (...lines: string[]) => writeFile(join(project, 'convert.ts'), lines.join('\n') + '\n');
  const metadata = (doc: object) => writeFile(join(project, source), JSON.stringify({ schema, ...doc }));
  const pack = (output: string, name = release) => spawnSync(
    process.execPath, [tsx, cli, 'release-pack', name, project, '-o', output],
    { encoding: 'utf8', timeout: 15000 },
  );
  const read = (output: string, name: string) => readFile(join(output, name), 'utf8');
  const properties = (object: { properties: { name: string; value: string }[] }) =>
    Object.fromEntries(object.properties.map(({ name, value }) => [name.replace('guardlink:', ''), value]));

  it('exports a complete deterministic pack with transitive lineage and declared provenance', async () => {
    await declare(
      artifact('quantized', 'gguf', 'converted'),
      artifact('converted', 'openvino', 'base'),
      artifact('unrelated', 'gguf'),
      '// @asset Converter (#converter)',
      artifact('base', 'safetensors'),
    );
    await writeFile(join(project, 'models', 'base.safetensors'), 'base');
    await writeFile(join(project, 'models', 'converted.openvino'), 'converted');
    await writeFile(join(project, 'models', 'quantized.gguf'), 'quantized');
    const doc = {
      artifacts: ['#quantized'],
      roots: ['#base'],
      converter: { repository: 'https://example.org/model-converter', commit: 'B'.repeat(40) },
      calibration_sha256: digest('calibration').toUpperCase(),
      evaluation_runs: ['eval-2', 'eval-1'],
      licenses: { '#base': 'MIT', '#converted': 'Apache-2.0', '#quantized': 'Apache-2.0' },
    };
    await metadata(doc);
    const first = join(project, 'pack-a');
    const second = join(project, 'pack-b');
    expect(pack(first)).toMatchObject({ status: 0, stderr: '' });
    await metadata({ ...doc, evaluation_runs: ['eval-1', 'eval-2'] });
    expect(pack(second)).toMatchObject({ status: 0, stderr: '' });
    const files = ['README.txt', 'ml-bom.cdx.json', 'threat-model.json'];
    expect((await readdir(first)).sort()).toEqual(files);
    for (const file of files) expect(await read(first, file)).toBe(await read(second, file));

    const modelText = await read(first, 'threat-model.json');
    expect(JSON.parse(modelText)).toMatchObject({ assets: [{ id: 'converter' }], project: 'Model project' });
    expect(JSON.parse(modelText)).not.toHaveProperty('generated_at');
    const bom = JSON.parse(await read(first, 'ml-bom.cdx.json'));
    expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', metadata: {
      component: { type: 'machine-learning-model', version: release },
    } });
    const releaseProps = properties(bom.metadata);
    const declared = (value: unknown) => ({ status: 'declared', source, value });
    expect(releaseProps).toMatchObject({ evidence_status: 'complete', threat_model_sha256: digest(modelText) });
    expect(JSON.parse(releaseProps.converter_repository)).toEqual(declared(doc.converter.repository));
    expect(JSON.parse(releaseProps.converter_commit)).toEqual(declared('b'.repeat(40)));
    expect(JSON.parse(releaseProps.calibration_sha256)).toEqual(declared(digest('calibration')));
    expect(JSON.parse(releaseProps.evaluation_runs)).toEqual(declared(['eval-1', 'eval-2']));

    expect(bom.components).toHaveLength(3);
    const [base, converted, quantized] = ['#base', '#converted', '#quantized']
      .map(id => bom.components.find((c: Parameters<typeof properties>[0]) => properties(c).artifact_id === id));
    expect(quantized).toMatchObject({
      hashes: [{ alg: 'SHA-256', content: digest('quantized') }],
      licenses: [{ license: { name: 'Apache-2.0' } }],
    });
    expect(JSON.parse(properties(quantized).license)).toEqual(declared('Apache-2.0'));
    expect(JSON.parse(properties(quantized).parent)).toMatchObject({ id: '#converted', status: 'verified' });
    expect(JSON.parse(properties(base).parent)).toEqual({ id: null, status: 'declared', source });
    for (const [child, parent] of [[quantized, converted], [converted, base]]) {
      expect(bom.dependencies.find((entry: { ref: string }) => entry.ref === child['bom-ref']))
        .toEqual({ ref: child['bom-ref'], dependsOn: [parent['bom-ref']] });
    }
    const summary = await read(first, 'README.txt');
    expect(summary).toContain('Parent: #converted — verified');
    expect(summary).toContain('Parent: declared origin');
  }, 20000);

  it('keeps absent files, mismatches, and missing declarations visible in an incomplete pack', async () => {
    await declare(
      artifact('base', 'safetensors'),
      artifact('converted', 'gguf', 'base'),
      artifact('orphan', 'openvino', 'undeclared-parent'),
      artifact('drifted', 'gguf', 'converted'),
    );
    await metadata({ artifacts: ['#orphan', '#drifted', '#undeclared-target'] });
    await writeFile(join(project, 'models', 'converted.gguf'), 'converted');
    await writeFile(join(project, 'models', 'orphan.openvino'), 'orphan');
    await writeFile(join(project, 'models', 'drifted.gguf'), 'changed');
    const output = join(scratch, 'incomplete');
    expect(pack(output)).toMatchObject({ status: 1, stdout: expect.stringContaining('Release evidence incomplete') });

    const bom = JSON.parse(await read(output, 'ml-bom.cdx.json'));
    const [base, converted, drifted, orphan] = ['#base', '#converted', '#drifted', '#orphan']
      .map(id => bom.components.find((c: Parameters<typeof properties>[0]) => properties(c).artifact_id === id));
    expect(properties(base)).toMatchObject({ file_status: 'declared-file-not-present', declared_sha256: digest('base') });
    expect(base).not.toHaveProperty('hashes');
    expect(JSON.parse(properties(base).parent)).toEqual({ id: null, source: null, status: 'missing' });
    expect(properties(converted).file_status).toBe('verified');
    expect(JSON.parse(properties(converted).parent)).toMatchObject({ id: '#base', status: 'declared-file-not-present' });
    expect(properties(drifted)).toMatchObject({ file_status: 'mismatch', declared_sha256: digest('drifted') });
    expect(drifted.hashes).toEqual([{ alg: 'SHA-256', content: digest('changed') }]);
    expect(JSON.parse(properties(drifted).parent)).toMatchObject({ id: '#converted', status: 'mismatch' });
    expect(JSON.parse(properties(orphan).parent)).toMatchObject({ id: '#undeclared-parent', status: 'missing' });
    expect(bom.dependencies.find((entry: { ref: string }) => entry.ref === orphan['bom-ref']).dependsOn).toEqual([]);
    expect(JSON.parse(properties(bom.metadata).missing_artifacts)).toEqual(['#undeclared-target']);
    const missing = { status: 'missing', source: null, value: null };
    for (const field of ['converter_repository', 'converter_commit', 'calibration_sha256', 'evaluation_runs']) {
      expect(JSON.parse(properties(bom.metadata)[field])).toEqual(missing);
    }
    expect(JSON.parse(properties(base).license)).toEqual(missing);
    const summary = await read(output, 'README.txt');
    expect(summary).toContain('Parent: #base — declared but file not present');
    expect(summary).toContain('Parent: #undeclared-parent — missing');
    expect(summary).toContain('Calibration-data SHA-256: missing');
  }, 15000);

  it('exports missing evidence without a manifest and refuses to overwrite a pack', async () => {
    const output = join(scratch, 'pack');
    expect(pack(output)).toMatchObject({ status: 1, stdout: expect.stringContaining('Release evidence incomplete') });
    const summary = await read(output, 'README.txt');
    expect(summary).toContain('Release declarations: missing');
    expect(summary).toContain('missing (no artifact declarations)');
    const bom = JSON.parse(await read(output, 'ml-bom.cdx.json'));
    expect(properties(bom.metadata).artifact_declarations_status).toBe('missing');
    await declare(artifact('new', 'gguf'));
    expect(pack(output)).toMatchObject({ status: 1, stderr: expect.stringContaining('EEXIST') });
    expect(await read(output, 'README.txt')).toBe(summary);
  }, 20000);

  it('rejects malformed metadata and cyclic artifact claims before creating output', async () => {
    const output = join(scratch, 'pack');
    await metadata({ calibration_sha256: 'unverified' });
    expect(pack(output)).toMatchObject({ status: 1, stderr: expect.stringContaining('Invalid .guardlink/releases/') });
    await metadata({});
    await declare(artifact('base', 'safetensors', 'converted'), artifact('converted', 'gguf', 'base'));
    expect(pack(output)).toMatchObject({ status: 1, stderr: expect.stringContaining('creates a lineage cycle') });
    await expect(readdir(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }, 20000);

  it.skipIf(process.platform === 'win32')('refuses a symlink as the project release declaration', async () => {
    const outside = join(scratch, 'outside.json');
    const output = join(scratch, 'pack');
    await writeFile(outside, JSON.stringify({ schema }));
    await symlink(outside, join(project, source));
    expect(pack(output)).toMatchObject({ status: 1, stderr: expect.stringContaining('must not be a symlink') });
    await expect(readdir(output)).rejects.toMatchObject({ code: 'ENOENT' });
  }, 15000);
});
