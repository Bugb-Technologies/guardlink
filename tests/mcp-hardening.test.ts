import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';

vi.mock('../src/analyze/index.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('../src/analyze/index.js')>(),
  buildConfig: vi.fn(),
  generateThreatReport: vi.fn(),
}));
import { buildConfig, generateThreatReport } from '../src/analyze/index.js';
import { createServer } from '../src/mcp/server.js';

const WRITERS = [
  'guardlink_annotate_apply', 'guardlink_reanchor', 'guardlink_threat_report',
  'guardlink_report', 'guardlink_dashboard', 'guardlink_sarif', 'guardlink_sync',
  'guardlink_clear', 'guardlink_review_accept', 'guardlink_entitlement_propose',
];

describe('MCP protocol annotations and model consent', () => {
  let root: string;
  let client: Client;
  beforeEach(async () => {
    vi.stubEnv('GUARDLINK_MCP_ALLOW_MODEL_API', '');
    vi.mocked(buildConfig).mockReset();
    vi.mocked(generateThreatReport).mockReset();
    root = await mkdtemp(join(tmpdir(), 'guardlink-mcp-hardening-'));
    await mkdir(join(root, '.guardlink'));
    await writeFile(join(root, '.guardlink/definitions.ts'), '/** @asset App (#app) */\nexport {};');
    const server = createServer();
    client = new Client({ name: 'hardening-test', version: '1' });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([client.connect(a), server.connect(b)]);
  });
  afterEach(async () => {
    await client.close();
    await rm(root, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  it('advertises a title and accurate effects for every tool', async () => {
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(30);
    for (const tool of tools) {
      expect(tool.annotations?.title, tool.name).toMatch(/\S+ /);
      expect(tool.annotations?.readOnlyHint, tool.name).toBe(!WRITERS.includes(tool.name));
      expect(tool.annotations?.destructiveHint, tool.name).toBe(WRITERS.includes(tool.name));
    }
  });

  it.each([undefined, '', '0', 'false', 'true'])('blocks provider configuration without exact opt-in (%s)', async (flag) => {
    vi.stubEnv('GUARDLINK_MCP_ALLOW_MODEL_API', flag);
    const result = await client.callTool({ name: 'guardlink_threat_report', arguments: { root, provider: 'openai' } });
    const body = JSON.parse((result.content as any)[0].text);
    expect(body.error).toContain('GUARDLINK_MCP_ALLOW_MODEL_API=1');
    expect(body.error).toMatch(/credentials/);
    expect(body.error).toMatch(/send/);
    expect(result.isError).toBe(true);
    expect(buildConfig).not.toHaveBeenCalled();
    expect(generateThreatReport).not.toHaveBeenCalled();
  });

  it('keeps returning a usable agent prompt with model access disabled', async () => {
    const result = await client.callTool({ name: 'guardlink_threat_report', arguments: { root } });
    const body = JSON.parse((result.content as any)[0].text);
    expect(body.mode).toBe('agent');
    expect(body.system_prompt).toBeTruthy();
    expect(body.user_prompt).toContain('app');
    expect(body.message).toContain('GUARDLINK_MCP_ALLOW_MODEL_API=1');
    expect(buildConfig).not.toHaveBeenCalled();
  });

  it('allows opted-in generation through the provider seam without reading or sending keys', async () => {
    vi.stubEnv('GUARDLINK_MCP_ALLOW_MODEL_API', '1');
    const config = { provider: 'openai' as const, model: 'test', apiKey: 'fake-test-only' };
    vi.mocked(buildConfig).mockReturnValue(config);
    vi.mocked(generateThreatReport).mockResolvedValue({ framework: 'general', content: 'mock report' } as any);
    const result = await client.callTool({ name: 'guardlink_threat_report', arguments: { root, provider: 'openai' } });
    expect(JSON.parse((result.content as any)[0].text).mode).toBe('api');
    expect(buildConfig).toHaveBeenCalledWith({ provider: 'openai', model: undefined });
    expect(generateThreatReport).toHaveBeenCalledWith(expect.objectContaining({ llmConfig: config }));
  });

  it('keeps the no-provider prompt fallback after opt-in', async () => {
    vi.stubEnv('GUARDLINK_MCP_ALLOW_MODEL_API', '1');
    vi.mocked(buildConfig).mockReturnValue(null);
    const result = await client.callTool({ name: 'guardlink_threat_report', arguments: { root } });
    expect(JSON.parse((result.content as any)[0].text).mode).toBe('agent');
    expect(generateThreatReport).not.toHaveBeenCalled();
  });
});
