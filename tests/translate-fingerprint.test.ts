import { describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildTranslatePrompt, SCANNER_SAFETY_REQUIREMENTS } from '../src/agents/prompts.js';

const fingerprint = (text: string) => createHash('sha256').update(text).digest('hex');

describe('reviewed scanner workflow fingerprint', () => {
  it('pins the compatibility boundary and the complete prompt without weakening the default contract', () => {
    const references = mkdtempSync(join(tmpdir(), 'guardlink-fingerprint-'));
    vi.stubEnv('GUARDLINK_CXG_ROOT', references);
    vi.stubEnv('GUARDLINK_CXG_SKELETON_DIR', references);
    try {
      // Offline prompt construction is supported; no project directory is created.
      const prompt = buildTranslatePrompt('Generate templates', '/project', null);
      expect(prompt).toContain(SCANNER_SAFETY_REQUIREMENTS);
      // Change these reviewed baselines only with intentional prompt changes.
      expect(fingerprint(prompt.replace(SCANNER_SAFETY_REQUIREMENTS, '')))
        .toBe('0d86750160c61c8e396f3afa4dd3ea791169f775e1ecd16448cd0affd8c809d2');
      expect(fingerprint(prompt)).toBe('a538082297f4ebe62b0936ba51731aea68462906ae51aa0b8a6030e57125c19f');
      expect(buildTranslatePrompt('Generate templates', '/project', null, { contract: 'scanner' })).toBe(prompt);
    } finally {
      vi.unstubAllEnvs();
      rmSync(references, { recursive: true, force: true });
    }
  });
});
