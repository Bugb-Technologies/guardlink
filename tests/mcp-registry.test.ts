/**
 * The MCP Registry entry matches the npm package it points at.
 *
 * The registry refuses an entry whose name differs from the `mcpName` in the
 * published package, and it finds that out only after npm has the release.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (file: string) => JSON.parse(readFileSync(join(repoRoot, file), 'utf-8'));

describe('MCP Registry entry', () => {
  const server = read('server.json');
  const pkg = read('package.json');

  it('carries the name the npm package claims', () => {
    expect(server.name).toBe(pkg.mcpName);
  });

  it('starts the MCP server of this package', () => {
    expect(server.packages).toHaveLength(1);
    expect(server.packages[0].identifier).toBe(pkg.name);
    expect(server.packages[0].packageArguments).toEqual([{ type: 'positional', value: 'mcp' }]);
  });

  it('keeps the description within the registry limit of 100 characters', () => {
    expect(server.description.length).toBeLessThanOrEqual(100);
  });
});
