import { describe, expect, it } from 'vitest';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { cxgBinary } from '../src/agents/cxg-binary.js';

function dirWith(...names: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'gl-cxg-bin-'));
  for (const name of names) {
    const file = join(dir, process.platform === 'win32' ? `${name}.EXE` : name);
    writeFileSync(file, '#!/bin/sh\n');
    chmodSync(file, 0o755);
  }
  return dir;
}

describe('cxgBinary', () => {
  it('prefers bravos-cxg when it is on PATH', () => {
    const env = { PATH: [dirWith('cxg'), dirWith('bravos-cxg')].join(delimiter), PATHEXT: '.EXE' };
    expect(cxgBinary(env)).toBe('bravos-cxg');
  });
  it('falls back to the public cxg', () => {
    expect(cxgBinary({ PATH: dirWith('cxg'), PATHEXT: '.EXE' })).toBe('cxg');
    expect(cxgBinary({ PATH: '' })).toBe('cxg');
  });
  it.skipIf(process.platform === 'win32')('ignores a bravos-cxg that is not executable', () => {
    const dir = dirWith();
    writeFileSync(join(dir, 'bravos-cxg'), 'x');
    chmodSync(join(dir, 'bravos-cxg'), 0o644);
    expect(cxgBinary({ PATH: dir })).toBe('cxg');
  });
});
