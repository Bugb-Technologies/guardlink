// tests/synthetic-system.ts
/**
 * A synthetic threat model of any size, for System model layout tests and
 * screenshots: N declared assets in named groups (`Matching.*`, `Visibility.*`
 * …), a chain of flows inside each group, a cross-group flow every few
 * assets, and a fenced Client endpoint behind a boundary. Deterministic, and
 * built from no real repository.
 *
 * @comment -- "Test support only: writes a temporary project the caller removes"
 */
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const GROUPS = ['Matching', 'Visibility', 'Persistence', 'Ingest', 'Billing', 'Search', 'Notify', 'Identity', 'Reporting', 'Scheduling'];
const WORDS = ['queue-store', 'order-router', 'persistence-queue-store', 'snapshot-writer', 'audit-ledger', 'event-dispatcher', 'retry-worker', 'session-cache', 'policy-engine', 'export-bucket', 'webhook-relay', 'index-builder', 'rate-limiter'];

export interface SyntheticOptions {
  assets: number;
  groups: number;
  /** Every `crossEvery`-th asset also flows to an asset in the next group. */
  crossEvery?: number;
  /** Short ids (`matching-a3`) that fit the default box, instead of long service names. */
  shortNames?: boolean;
  /** Add a Client endpoint flowing into the first asset (default true). */
  client?: boolean;
  /** Fence the Client endpoint off with a `@boundary`, which adds the trust-zone column. */
  boundary?: boolean;
}

/** Write the project and return its root. */
export async function writeSyntheticSystem(opts: SyntheticOptions): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'gl-synth-'));
  await mkdir(join(root, '.guardlink'), { recursive: true });
  await mkdir(join(root, 'src'), { recursive: true });
  const groups = GROUPS.slice(0, opts.groups);
  const ids: string[][] = groups.map(() => []);
  const defs: string[] = [];
  for (let i = 0; i < opts.assets; i++) {
    const g = i % groups.length;
    const id = opts.shortNames
      ? `${groups[g].toLowerCase()}-a${i}`
      : `${groups[g].toLowerCase()}-${WORDS[i % WORDS.length]}${i >= WORDS.length ? `-${i}` : ''}`;
    ids[g].push(id);
    defs.push(` * @asset ${groups[g]}.${id.replace(/-/g, '_')} (#${id}) -- "Synthetic asset ${i}"`);
  }
  defs.push(' * @threat Tampering (#tamper) [high] -- "Synthetic threat"');
  const lines: string[] = [];
  const every = opts.crossEvery ?? 5;
  ids.forEach((list, g) => {
    for (let i = 0; i + 1 < list.length; i++) lines.push(` * @flows #${list[i]} -> #${list[i + 1]} via call${i} -- "chain"`);
    for (let i = 0; i < list.length; i += every) {
      const next = ids[(g + 1) % ids.length];
      if (next.length && next !== list) lines.push(` * @flows #${list[i]} -> #${next[(i + 2) % next.length]} via cross${g}_${i} -- "across groups"`);
    }
  });
  const entry = ids[0][0];
  if (opts.client !== false) lines.push(` * @flows Client -> #${entry} via POST./api -- "Untrusted request"`);
  if (opts.client !== false && opts.boundary) lines.push(` * @boundary between Client and #${entry} (#edge) -- "Internet edge"`);
  lines.push(` * @exposes #${entry} to #tamper [high] -- "Synthetic exposure"`);
  lines.push(` * @audit #${entry} -- "review"`);
  await writeFile(join(root, '.guardlink', 'definitions.ts'), `/**\n${defs.join('\n')}\n */\nexport {};\n`);
  await writeFile(join(root, 'src', 'model.ts'), `/**\n${lines.join('\n')}\n */\nexport function system() { return 1; }\n`);
  return root;
}
