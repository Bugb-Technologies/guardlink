import { posix, win32 } from 'node:path';
import { describe, expect, it } from 'vitest';
import { rootRelative } from '../src/parser/parse-project.js';

// @comment -- "A model location is root-relative with forward slashes on every platform: consumers join it with git's paths and ledger records, which never use a backslash."
describe('root-relative locations', () => {
  it('are written with forward slashes when the platform separator is a backslash', () => {
    expect(rootRelative('C:\\repo', 'C:\\repo\\service\\frontend\\handler.go', win32)).toBe('service/frontend/handler.go');
  });
  it('are unchanged on POSIX', () => {
    expect(rootRelative('/repo', '/repo/service/frontend/handler.go', posix)).toBe('service/frontend/handler.go');
  });
});
