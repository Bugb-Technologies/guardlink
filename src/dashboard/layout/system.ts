/**
 * GuardLink Dashboard — Diagrams › System model: the classic threat-model
 * data-flow diagram, with the model's trust boundaries drawn as zones.
 *
 * Left to right:
 *   trust zones   every endpoint a `@boundary` fences off, in a dashed zone
 *                 labelled with its boundaries and their tested state
 *   the system    one row per declared asset (a process). An endpoint only that
 *                 asset touches sits on its row; asset ↔ asset flows are arcs
 *   shared        endpoints several assets touch, with no boundary declared
 *
 * A `@boundary` is a pair, not a region, so the zones are derived:
 *   - An undeclared endpoint a boundary names gets an outer zone; fenced
 *     endpoints joined by an undeclared flow share one.
 *   - Declared assets are one zone until a boundary between two assets splits
 *     them. An undeclared asset ↔ asset flow holds a zone together, so a
 *     boundary with a way around it cannot enclose a region: it stays a gate
 *     on the flows it names, and the result says which boundaries those are.
 *   - Split zones are ordered outer → inner: a directed boundary is a strong
 *     edge, a flow a weak one, and a zone fed from across an outer boundary
 *     comes first.
 *   - An endpoint no boundary names is drawn where the model puts it — beside
 *     what it touches, never inside a zone the model did not declare.
 *
 * Every flow is drawn. Repeat flows between one pair share a line and are
 * listed in its tooltip. A flow that leaves a fenced endpoint for an asset the
 * boundary does not name is drawn bold and dashed: the picture shows it
 * crossing the zone's edge, and no boundary says so.
 *
 * Element kinds (process, data store, external entity) are not declared in the
 * model. They are inferred here, in one place, and every tooltip says so.
 *
 * Laid out from data and estimated glyph widths; nothing is measured. The
 * asset box widens to its longest name (to a cap), each arc band and gutter
 * widens with the lines it carries, and past 25 assets the groups are packed
 * whole into columns so a large model fills the panel instead of one strip.
 *
 * @mitigates #dashboard against #xss using #output-encoding -- "Node labels, mechanisms, descriptions and boundary text reach the SVG only through xml() and attrs()"
 * @comment -- "Past 25 assets the groups pack whole into columns sized to a 1150 px target (the diagram panel at a 1440 px window); at or under 25 the geometry is the single-column layout byte for byte (pinned in tests/fixtures/system-layout)"
 * @comment -- "Each node carries an SVG <title> with its full name, escaped through xml(), beside the data-tip, data-name and aria-label it already had"
 */
import type { DiagramModel, GBoundary, GFlow, GNode } from './graph.js';
import { attrs, cutLeft, dotPattern, plural, r1, textWidth, tip, xml } from './text.js';

export type ElementKind = 'process' | 'store' | 'entity';
export type BoundaryState = 'unverified' | 'supported' | 'contradicted' | 'retest';

const KIND_WORD: Record<ElementKind, string> = { process: 'process', store: 'data store', entity: 'external entity' };
const STATE_GLYPH: Record<BoundaryState, string> = { unverified: '○', supported: '✓', contradicted: '✕', retest: '◐' };

const ASSET_STORE = /(^|[-_.])(db|database|store|table|bucket|queue|cache|ledger|registry)([-_.]|$)/i;
const STORE_NAME = /(file|store|db|database|ledger|log|report|config|json|sarif|html|markdown|cache|dir\b|repo|registry|state|source|trailer|annotation|suggestion|proposal|diagnostic|model|list|root|backup|disk|filesystem|table|bucket|queue|ref\b)/i;
const STORE_VIA = /(readFile|writeFile|readdir|existsSync|mkdtemp|fs\.|sqlite|pg_dump|\bquery\b|\bopen\b)/i;

/**
 * The DFD kind of a node, inferred: the model declares none. A declared asset
 * is a process unless its name says it holds data (`#orders-db`, `#outbox-queue`).
 * An undeclared endpoint is an external entity when it is an `@actor` or an
 * `External.*` name, a data store when its name or a flow's mechanism says
 * file, config, ledger, repo or database, and otherwise an external entity.
 */
export function inferKind(n: GNode): ElementKind {
  const name = n.label.replace(/^#/, '');
  if (!n.external) return ASSET_STORE.test(name) ? 'store' : 'process';
  if (n.actor || /^External\./.test(n.label)) return 'entity';
  if (STORE_NAME.test(name)) return 'store';
  if ([...n.flowsIn, ...n.flowsOut].some(f => STORE_VIA.test(f.via))) return 'store';
  return 'entity';
}

/** How a flow is drawn. */
export type FlowClass = 'cross' | 'implied' | 'arc' | 'local';

export interface SystemOptions {
  /** Tested state per boundary, keyed `file:line` (the hypothesis ledger's boundary claims). */
  states?: Map<string, BoundaryState>;
  /** Prefix for element ids, so two plots on one page never share one. */
  id?: string;
}

export interface SystemResult {
  svg: string;
  elements: number;
  processes: number;
  stores: number;
  entities: number;
  flows: number;
  lines: number;
  /** Flows a boundary names, asset ↔ endpoint or asset ↔ asset. */
  crossing: number;
  /** Flows that leave a fenced endpoint for an asset its boundary does not name. */
  implied: number;
  boundaries: number;
  outerZones: number;
  innerZones: number;
  /** Boundaries no flow crosses as declared. */
  silent: string[];
  /** Asset ↔ asset boundaries with an undeclared route around them: drawn as gates, not zones. */
  unsplit: string[];
}

interface Box { x: number; y: number; w: number; h: number }
interface Placed<T> { item: T; h: number; want: number; top: number }

/** Place boxes centred on what they want, then push apart top-down so none overlap. */
function spread<T>(items: Placed<T>[], minTop: number, gap: number): void {
  let y = minTop;
  for (const it of items) { it.top = Math.max(y, it.want - it.h / 2); y = it.top + it.h + gap; }
}

const PAIR = (a: string, b: string): string => (a < b ? `${a}\u0000${b}` : `${b}\u0000${a}`);

export function renderSystemModel(m: DiagramModel, opts: SystemOptions = {}): SystemResult | null {
  if (m.flows.length === 0) return null;
  const pid = opts.id ?? 'sys';
  const states = opts.states ?? new Map<string, BoundaryState>();
  const nodes = [...m.assets, ...m.externals];
  const kind = new Map(nodes.map(n => [n.key, inferKind(n)] as const));
  const isAsset = (k: string): boolean => !m.nodes.get(k)!.external;
  const byPair = new Map<string, GBoundary[]>();
  for (const b of m.boundaryList) {
    const k = PAIR(b.a, b.z);
    if (!byPair.has(k)) byPair.set(k, []);
    byPair.get(k)!.push(b);
  }
  const named = (s: string, t: string): GBoundary[] => byPair.get(PAIR(s, t)) ?? [];

  // ── Zones ────────────────────────────────────────────────────────────────
  const fenced = new Set<string>();
  for (const b of m.boundaryList) for (const k of [b.a, b.z]) if (!isAsset(k)) fenced.add(k);
  const parent = new Map(nodes.map(n => [n.key, n.key] as const));
  const find = (k: string): string => { while (parent.get(k) !== k) { parent.set(k, parent.get(parent.get(k)!)!); k = parent.get(k)!; } return k; };
  const union = (a: string, b: string): void => { const x = find(a), y = find(b); if (x !== y) parent.set(x, y); };
  for (const f of m.flows) if (f.source !== f.target && !named(f.source, f.target).length && fenced.has(f.source) && fenced.has(f.target)) union(f.source, f.target);

  const assetLines = m.boundaryList.filter(b => isAsset(b.a) && isAsset(b.z) && b.a !== b.z);
  let inner: string[][];
  if (!assetLines.length) inner = [m.assets.map(a => a.key)];
  else {
    for (const f of m.flows) if (isAsset(f.source) && isAsset(f.target) && f.source !== f.target && !named(f.source, f.target).length) union(f.source, f.target);
    const comp = new Map<string, string[]>();
    for (const a of m.assets) { const r = find(a.key); if (!comp.has(r)) comp.set(r, []); comp.get(r)!.push(a.key); }
    const onLine = new Set(assetLines.flatMap(b => [b.a, b.z]));
    let zones = [...comp.values()];
    const loose = zones.filter(z => z.length === 1 && !onLine.has(z[0]));
    zones = zones.filter(z => !loose.includes(z)).sort((a, b) => b.length - a.length);
    if (!zones.length) zones = [[]];
    for (const z of loose) zones[0].push(...z);
    const zoneOf = new Map<string, number>();
    zones.forEach((z, i) => z.forEach(k => zoneOf.set(k, i)));
    const w = zones.map(() => zones.map(() => 0));
    for (const b of assetLines) { const za = zoneOf.get(b.a)!, zb = zoneOf.get(b.z)!; if (za !== zb && b.directed) w[za][zb] += 3; }
    for (const f of m.flows) {
      if (!isAsset(f.source) || !isAsset(f.target)) continue;
      const za = zoneOf.get(f.source)!, zb = zoneOf.get(f.target)!;
      if (za !== zb) w[za][zb] += 1;
    }
    const fed = zones.map(() => 0);
    for (const f of m.flows) if (fenced.has(f.source) && isAsset(f.target)) fed[zoneOf.get(f.target)!]++;
    const first = (i: number): number => Math.min(...zones[i].map(k => m.nodes.get(k)!.order));
    const left = new Set(zones.map((_, i) => i));
    const order: number[] = [];
    while (left.size) {
      const inW = (i: number): number => [...left].reduce((s, j) => s + Math.max(0, w[j][i] - w[i][j]), 0);
      const next = [...left].sort((a, b) => inW(a) - inW(b) || fed[b] - fed[a] || first(a) - first(b))[0];
      order.push(next); left.delete(next);
    }
    inner = order.map(i => zones[i]);
  }
  const innerOf = new Map<string, number>();
  inner.forEach((z, i) => z.forEach(k => innerOf.set(k, i)));
  const split = inner.length > 1;

  const outerGroups = new Map<string, string[]>();
  for (const k of fenced) { const r = find(k); if (!outerGroups.has(r)) outerGroups.set(r, []); outerGroups.get(r)!.push(k); }
  const outer = [...outerGroups.values()].map(members => ({
    members: members.sort((a, b) => m.nodes.get(a)!.order - m.nodes.get(b)!.order),
    lines: m.boundaryList.filter(b => members.includes(b.a) || members.includes(b.z)),
  }));
  const outerOf = new Map<string, number>();
  outer.forEach((o, i) => o.members.forEach(k => outerOf.set(k, i)));

  // ── Flow classes ─────────────────────────────────────────────────────────
  const cls = (f: GFlow): FlowClass => {
    const sa = isAsset(f.source), ta = isAsset(f.target);
    if (sa && ta) return 'arc';
    if (f.boundaries.length) return 'cross';
    if ((fenced.has(f.source) && ta) || (fenced.has(f.target) && sa)) return 'implied';
    return 'local';
  };

  // Endpoints no boundary names: on the row of the one asset they touch, or shared.
  const partners = new Map<string, Set<string>>();
  for (const f of m.flows) for (const [a, b] of [[f.source, f.target], [f.target, f.source]]) {
    if (!partners.has(a)) partners.set(a, new Set());
    if (a !== b) partners.get(a)!.add(b);
  }
  const onRow = new Map<string, string[]>();
  const shared: string[] = [];
  const loose: string[] = [];
  for (const n of m.externals) {
    if (fenced.has(n.key)) continue;
    const ps = [...(partners.get(n.key) ?? [])].filter(isAsset);
    if (ps.length === 1) { if (!onRow.has(ps[0])) onRow.set(ps[0], []); onRow.get(ps[0])!.push(n.key); }
    else if (ps.length > 1) shared.push(n.key);
    else loose.push(n.key);
  }

  // ── Geometry ─────────────────────────────────────────────────────────────
  const hasOuter = outer.length > 0;
  const ZX = 16, ZW = hasOuter ? 212 : 0, GUT = hasOuter ? 88 : 0;
  const FX = ZX + ZW + GUT;
  const CAPX = FX + (split ? 30 : 22), CAPH = 30;
  const PER_LINE = 2, CHIPW = 132, CHIPH = 24, CHIPGAP = 8;
  const TOP = 54;

  // The asset box grows to its longest label, up to CAPW_MAX, so a name is cut
  // only past that. The arithmetic is element()'s own: label offset, glyph
  // estimate, and the room the right-hand counts take. In columns it may give
  // back width, down to CAPW_COLUMNS, so one more column fits the panel.
  const NAME_PX = 10.5 * 0.62, CAPW_MIN = 188, CAPW_MAX = 260, CAPW_COLUMNS = 220;
  const rightOf = (n: GNode): string => [n.external || !n.open ? '' : `${n.open} open`, n.external || !n.boundaries.length ? '' : `⊢${n.boundaries.length}`].filter(Boolean).join(' ');
  const fitW = (n: GNode): number => {
    const r = rightOf(n);
    return (kind.get(n.key) === 'store' ? 28 : 22) + Math.ceil([...n.label].length * NAME_PX) + (r ? textWidth(r, 10, false) + 14 : 8);
  };
  const CAPW_FIT = Math.max(CAPW_MIN, Math.min(CAPW_MAX, Math.max(0, ...m.assets.map(fitW))));
  let CAPW = CAPW_FIT;

  // Rows: by inner zone, then by group; within a group by barycentre, six sweeps.
  const groups = inner.map(z => {
    const g = new Map<string, string[]>();
    for (const k of z.slice().sort((a, b) => m.nodes.get(a)!.order - m.nodes.get(b)!.order)) {
      const gn = m.nodes.get(k)!.group || 'Model';
      if (!g.has(gn)) g.set(gn, []);
      g.get(gn)!.push(k);
    }
    return g;
  });
  const showGroups = new Set(m.assets.map(a => a.group || 'Model')).size > 1;
  const sideOf = (k: string): string | null => (outerOf.has(k) ? `o${outerOf.get(k)}` : shared.includes(k) ? `s${k}` : null);
  let rowPos = new Map<string, number>();
  let p = 0;
  for (const g of groups) for (const list of g.values()) for (const k of list) rowPos.set(k, p++);
  for (let sweep = 0; sweep < 6; sweep++) {
    const acc = new Map<string, [number, number]>();
    for (const f of m.flows) for (const [a, b] of [[f.source, f.target], [f.target, f.source]]) {
      const s = sideOf(a);
      if (s && isAsset(b)) { const v = acc.get(s) ?? [0, 0]; v[0] += rowPos.get(b)!; v[1]++; acc.set(s, v); }
    }
    const sidePos = new Map([...acc].map(([k, [s, c]]) => [k, s / c] as const));
    const bary = new Map<string, number>();
    for (const a of m.assets) {
      let s = 0, c = 0;
      for (const f of [...a.flowsIn, ...a.flowsOut]) {
        const o = f.source === a.key ? f.target : f.source;
        const sp = sidePos.get(sideOf(o) ?? '');
        if (sp !== undefined) { s += sp; c++; } else if (isAsset(o) && o !== a.key) { s += rowPos.get(o)!; c++; }
      }
      bary.set(a.key, c ? s / c : rowPos.get(a.key)!);
    }
    p = 0;
    const next = new Map<string, number>();
    for (const g of groups) for (const [gn, list] of g) {
      list.sort((a, b) => bary.get(a)! - bary.get(b)! || rowPos.get(a)! - rowPos.get(b)!);
      g.set(gn, list);
      for (const k of list) next.set(k, p++);
    }
    rowPos = next;
  }

  // Columns. Past COLUMN_FROM assets, one column of rows leaves the panel
  // empty to its right and runs thousands of pixels down, so each zone's
  // groups are packed whole into K columns: the most that fit TARGET_W, never
  // fewer than 2, and none shorter than ROWS_MIN rows. A model at or under
  // COLUMN_FROM is one column, laid out exactly as it was before columns existed.
  // TARGET_W is the whole drawing — trust column, every column's arc band, the
  // gutters and the frame's padding — sized to the diagram panel beside the
  // sidebar in a 1440 px window (about 1190 px of content), so it opens with no
  // horizontal scroll and the frame closed on all four sides.
  const COLUMN_FROM = 25, TARGET_W = 1150, ROWS_MIN = 12, COLS_MAX = 6;
  const assetPairs = new Set<string>();
  for (const f of m.flows) if (isAsset(f.source) && isAsset(f.target) && f.source !== f.target) assetPairs.add(`${f.source}\u0000${f.target}`);
  const arcWidth = (n: number, cols: number): number => (cols === 1 ? Math.max(92, Math.min(200, 14 + 6 * n)) : Math.max(48, Math.min(80, 14 + 3 * n)));
  const gutterWidth = (n: number): number => Math.max(28, Math.min(140, 16 + 6 * n));
  const satWidth = (keys: string[]): number => {
    const most = Math.max(0, ...keys.map(k => onRow.get(k)?.length ?? 0));
    return most ? Math.min(PER_LINE, most) * (CHIPW + CHIPGAP) : 0;
  };
  let K = 1;
  if (m.assets.length > COLUMN_FROM) {
    // An estimate before packing. Groups stay whole, so only a flow between two
    // groups can cross a gutter: of those, (k-1)/k do, spread over k-1 gutters.
    const right = (shared.length + loose.length ? 104 + 150 : 0) + 22;
    const sat = satWidth(m.assets.map(a => a.key));
    const groupOf = (key: string): string => m.nodes.get(key)!.group || 'Model';
    const between = [...assetPairs].filter(pr => { const [a, b] = pr.split('\u0000'); return groupOf(a) !== groupOf(b); }).length;
    // The box width k columns leave room for, inside TARGET_W.
    const room = (k: number): number => {
      const crossing = between * (k - 1) / k;
      // Satellites widen only the columns whose rows carry them: counted once, not per column.
      const fixed = CAPX + right + sat + k * (arcWidth((assetPairs.size - crossing) / k, k) + 6) + (k - 1) * gutterWidth(crossing / (k - 1));
      return Math.floor((TARGET_W - fixed) / k);
    };
    K = 2;
    for (let k = Math.min(COLS_MAX, Math.floor(m.assets.length / ROWS_MIN)); k > 2; k--) if (room(k) >= Math.min(CAPW_FIT, CAPW_COLUMNS)) { K = k; break; }
    CAPW = Math.max(CAPW_MIN, Math.min(CAPW_FIT, room(K)));
  }
  type Entry = { label: string | null; keys: string[] };
  /** One zone's groups, packed whole into at most K columns of balanced height. */
  const pack = (g: Map<string, string[]>): Entry[][] => {
    let entries: Entry[] = [...g].map(([gn, keys]) => ({ label: showGroups ? gn : null, keys }));
    // With no headings there is no group to keep whole: the one list is cut into K runs.
    if (!showGroups && K > 1 && entries.length === 1) {
      const all = entries[0].keys, per = Math.ceil(all.length / K);
      entries = Array.from({ length: Math.ceil(all.length / per) }, (_, i) => ({ label: null, keys: all.slice(i * per, (i + 1) * per) }));
    }
    const cols: Entry[][] = [[]];
    if (K === 1) { cols[0] = entries; return cols; }
    const h = (e: Entry): number => e.keys.length + (e.label ? 0.6 : 0);
    const target = entries.reduce((s, e) => s + h(e), 0) / K;
    let filled = 0;
    entries.forEach((e, i) => {
      const left = entries.length - i;
      const col = cols[cols.length - 1];
      if (col.length && cols.length < K && (filled + h(e) / 2 > target || left < K - cols.length + 1)) { cols.push([]); filled = 0; }
      cols[cols.length - 1].push(e);
      filled += h(e);
    });
    return cols;
  };
  const packed = groups.map(pack);
  const NCOL = Math.max(...packed.map(c => c.length));
  const colOf = new Map<string, number>();
  packed.forEach(cols => cols.forEach((col, c) => col.forEach(e => e.keys.forEach(k => colOf.set(k, c)))));

  // Arc bands and gutters widen with the lines they carry, a few px a line.
  const sameArcs = Array.from({ length: NCOL }, () => 0), gutterArcs = Array.from({ length: NCOL }, () => 0);
  for (const pair of assetPairs) {
    const [a, b] = pair.split('\u0000');
    const ca = colOf.get(a)!, cb = colOf.get(b)!;
    if (ca === cb) sameArcs[ca]++; else gutterArcs[Math.min(ca, cb)]++;
  }
  const colX: number[] = [], ARCW: number[] = [], SATX: number[] = [], PORT: number[] = [], GW: number[] = [];
  for (let c = 0, x = CAPX; c < NCOL; c++) {
    colX.push(x);
    ARCW.push(arcWidth(sameArcs[c], NCOL));
    SATX.push(x + CAPW + ARCW[c]);
    PORT.push(SATX[c] + satWidth(m.assets.map(a => a.key).filter(k => colOf.get(k) === c)) + 6);
    GW.push(c < NCOL - 1 ? gutterWidth(gutterArcs[c]) : 0);
    x = PORT[c] + GW[c];
  }
  const PORTX = PORT[NCOL - 1];
  const hasShared = shared.length + loose.length > 0;
  const SHX = PORTX + (hasShared ? 104 : 0), SHW = hasShared ? 150 : 0;
  const FR = (hasShared ? SHX + SHW : PORTX) + 18;
  const W = FR + 4;

  const rows = new Map<string, { y: number; h: number; on: string[]; col: number }>();
  const bands: { top: number; bottom: number }[] = [];
  const heads: { y: number; label: string; col: number }[] = [];
  let y = TOP + 28;
  for (const cols of packed) {
    const top = y - (split ? 6 : 0);
    if (split) y += 22;
    let bottom = y;
    cols.forEach((col, c) => {
      let yc = y;
      for (const e of col) {
        if (e.label !== null) { heads.push({ y: yc + 4, label: e.label, col: c }); yc += 22; }
        for (const k of e.keys) {
          const on = onRow.get(k) ?? [];
          const h = Math.max(CAPH + 10, Math.ceil(Math.max(1, on.length) / PER_LINE) * (CHIPH + 6) + 4);
          rows.set(k, { y: yc, h, on, col: c });
          yc += h;
        }
        yc += 6;
      }
      bottom = Math.max(bottom, yc);
    });
    y = bottom;
    bands.push({ top, bottom: y + (split ? 2 : 0) });
    if (split) y += 18;
  }
  const frameBottom = y + 10;
  const rowMid = (k: string): number => rows.get(k)!.y + CAPH / 2;
  const capX = (k: string): number => colX[rows.get(k)!.col];

  const zoneH = (o: typeof outer[number]): number => 30 + o.lines.length * 15 + o.members.length * 34 + 8;
  const ozs: Placed<number>[] = outer.map((o, i) => {
    const ys: number[] = [];
    for (const k of o.members) for (const q of partners.get(k) ?? []) if (isAsset(q)) ys.push(rowMid(q));
    return { item: i, h: zoneH(o), want: ys.length ? ys.reduce((s, v) => s + v, 0) / ys.length : TOP + 60, top: 0 };
  }).sort((a, b) => a.want - b.want || a.item - b.item);
  spread(ozs, TOP + 28, 14);

  const sideNodes = [...shared, ...loose];
  const shs: Placed<string>[] = sideNodes.map(k => {
    const ys = [...(partners.get(k) ?? [])].filter(isAsset).map(rowMid);
    return { item: k, h: CHIPH + 6, want: ys.length ? ys.reduce((s, v) => s + v, 0) / ys.length : frameBottom, top: 0 };
  }).sort((a, b) => a.want - b.want || m.nodes.get(a.item)!.order - m.nodes.get(b.item)!.order);
  spread(shs, TOP + 34, 4);

  const H = Math.ceil(Math.max(frameBottom, ...ozs.map(z => z.top + z.h), ...shs.map(s => s.top + s.h)) + 20);

  // ── Ids, lines and what each mark lights ─────────────────────────────────
  const nid = new Map(nodes.map((n, i) => [n.key, `${pid}y${i}`] as const));
  interface Line { s: string; t: string; flows: GFlow[]; cls: FlowClass; id: string }
  const lines = new Map<string, Line>();
  const rank: Record<FlowClass, number> = { cross: 0, implied: 1, arc: 2, local: 3 };
  for (const f of m.flows) {
    const k = `${f.source}\u0000${f.target}`;
    const c = cls(f);
    const l = lines.get(k);
    if (!l) lines.set(k, { s: f.source, t: f.target, flows: [f], cls: c, id: `${pid}e${lines.size}` });
    else { l.flows.push(f); if (rank[c] < rank[l.cls]) l.cls = c; }
  }
  const lights = new Map<string, Set<string>>();
  const light = (k: string, v: string): void => { if (!lights.has(k)) lights.set(k, new Set([nid.get(k)!])); lights.get(k)!.add(v); };
  for (const n of nodes) light(n.key, nid.get(n.key)!);
  for (const l of lines.values()) for (const [a, b] of [[l.s, l.t], [l.t, l.s]]) { light(a, l.id); light(a, nid.get(b)!); }

  // ── Emit ─────────────────────────────────────────────────────────────────
  const out: string[] = [];
  const crossing = m.flows.filter(f => f.boundaries.length).length;
  const implied = m.flows.filter(f => cls(f) === 'implied').length;
  out.push(`<svg${attrs({ class: 'dg sysm', 'data-plot': 'system', width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': `System model: ${plural(nodes.length, 'element')}, ${plural(m.flows.length, 'flow')}, ${plural(m.boundaryList.length, 'trust boundary', 'trust boundaries')}; ${crossing} flows cross one as declared` })}>`);
  out.push(`<defs>${dotPattern(`${pid}-dots`)}<marker id="${pid}-ah" viewBox="0 0 8 6" refX="7.5" refY="3" markerWidth="7" markerHeight="5.5" orient="auto"><path d="M0 0L8 3L0 6z" class="arrowhead"/></marker><marker id="${pid}-ahx" viewBox="0 0 8 6" refX="7.5" refY="3" markerWidth="7" markerHeight="5.5" orient="auto"><path d="M0 0L8 3L0 6z" class="arrowhead strong"/></marker></defs>`);
  out.push(`<rect class="ground" width="${W}" height="${H}" fill="url(#${pid}-dots)"/>`);
  if (hasOuter) out.push(`<text class="hd" x="${ZX}" y="${TOP - 18}">ACROSS A TRUST BOUNDARY</text><text class="sub" x="${ZX}" y="${TOP - 5}">what a @boundary fences off</text>`);
  out.push(`<text class="hd" x="${FX}" y="${TOP - 18}">THE SYSTEM</text><text class="sub" x="${FX}" y="${TOP - 5}">${split ? `${inner.length} trust zones, split by a @boundary between two assets` : 'one trust zone — no @boundary separates two of its assets'}</text>`);
  out.push(`<rect class="sys-frame" x="${FX}" y="${TOP}" width="${FR - FX}" height="${r1(frameBottom - TOP)}" rx="10"/>`);
  if (hasShared) out.push(`<text class="hd" x="${SHX}" y="${TOP + 22}">SHARED · NO BOUNDARY</text>`);
  if (split) {
    bands.forEach((b, i) => {
      const edges = new Set<string>();
      for (const l of assetLines) { const za = innerOf.get(l.a), zb = innerOf.get(l.z); if (za !== zb && (za === i || zb === i)) edges.add(l.label); }
      out.push(`<rect class="tzone inner" x="${FX + 10}" y="${r1(b.top)}" width="${r1(PORTX - FX - 4)}" height="${r1(b.bottom - b.top)}" rx="8"/>`);
      out.push(`<text class="zl" x="${FX + 20}" y="${r1(b.top + 15)}">ZONE ${i + 1}</text><text class="sub" x="${FX + 66}" y="${r1(b.top + 15)}">${xml(cutLeft([...edges].join(' · '), Math.floor((PORTX - FX - 80) / (10 * 0.56))))}</text>`);
    });
  }
  for (const h of heads) out.push(`<text class="gh" x="${colX[h.col]}" y="${r1(h.y + 6)}">${xml(h.label)}</text><line class="gh-rule" x1="${r1(colX[h.col] + textWidth(h.label, 11.5, false) + 12)}" x2="${PORT[h.col] - 6}" y1="${r1(h.y + 2)}" y2="${r1(h.y + 2)}"/>`);
  const sharedOf = (k: string): boolean => sideNodes.some(s => partners.get(s)?.has(k));
  for (const [k, r] of rows) {
    const end = sharedOf(k) ? PORT[r.col] : r.on.length ? SATX[r.col] + Math.min(PER_LINE, r.on.length) * (CHIPW + CHIPGAP) - CHIPGAP - CHIPW / 2 : 0;
    if (end) out.push(`<line class="bus" x1="${colX[r.col] + CAPW}" x2="${r1(end)}" y1="${r1(rowMid(k))}" y2="${r1(rowMid(k))}"/>`);
  }

  // Outer zones and the endpoints in them.
  const boxes = new Map<string, Box>();
  const zoneMarks: string[] = [];
  for (const z of ozs) {
    const o = outer[z.item];
    const lit = [...new Set(o.members.flatMap(k => [...lights.get(k)!]))];
    zoneMarks.push(`<g${attrs({ class: 'tz nd', 'data-lights': lit.join(' ') })}>`);
    zoneMarks.push(`<rect class="tzone" x="${ZX}" y="${r1(z.top)}" width="${ZW}" height="${z.h}" rx="8"/><text class="zl" x="${ZX + 10}" y="${r1(z.top + 16)}">TRUST ZONE</text>`);
    o.lines.forEach((b, i) => {
      const st = states.get(`${b.file}:${b.line}`) ?? 'unverified';
      const n = m.flows.filter(f => f.boundaries.includes(b.label)).length;
      zoneMarks.push(`<text${attrs({ class: `bl st-${st}`, x: ZX + 10, y: z.top + 31 + i * 15, ...tip(b.label, [['between', `${m.nodes.get(b.a)!.label} | ${m.nodes.get(b.z)!.label}`], ['says', b.description || '—'], ['tested', st], ['flows crossing it', n], ['where', `${b.file}:${b.line}`]]) })}><tspan class="g">${STATE_GLYPH[st]}</tspan> ${xml(cutLeft(b.label, 21))}<tspan class="sub" dx="4">⊢${n}</tspan></text>`);
    });
    o.members.forEach((k, i) => boxes.set(k, { x: ZX + 12, y: z.top + 34 + o.lines.length * 15 + i * 34, w: ZW - 40, h: 26 }));
    zoneMarks.push('</g>');
  }
  for (const s of shs) boxes.set(s.item, { x: SHX, y: s.top, w: SHW, h: CHIPH });
  for (const [k, r] of rows) {
    boxes.set(k, { x: colX[r.col], y: r.y, w: CAPW, h: CAPH });
    r.on.forEach((e, i) => {
      const li = Math.floor(i / PER_LINE), ci = i % PER_LINE;
      boxes.set(e, { x: SATX[r.col] + ci * (CHIPW + CHIPGAP), y: r.y + CAPH / 2 - CHIPH / 2 + li * (CHIPH + 6), w: CHIPW, h: CHIPH });
    });
  }

  // Lines. Crossings run in the gutter from the zone's edge to the capsule; ports spread so lines never stack.
  const extOf = (l: Line): string => (isAsset(l.s) ? l.t : l.s);
  const assetOf = (l: Line): string => (isAsset(l.s) ? l.s : l.t);
  const gutter = [...lines.values()].filter(l => l.cls === 'cross' || l.cls === 'implied');
  const exits = new Map<string, Line[]>(), entries = new Map<string, Line[]>();
  for (const l of gutter) {
    for (const [map, k] of [[exits, extOf(l)], [entries, assetOf(l)]] as const) { if (!map.has(k)) map.set(k, []); map.get(k)!.push(l); }
  }
  for (const list of exits.values()) list.sort((a, b) => rowMid(assetOf(a)) - rowMid(assetOf(b)) || a.id.localeCompare(b.id));
  for (const list of entries.values()) list.sort((a, b) => boxes.get(extOf(a))!.y - boxes.get(extOf(b))!.y || a.id.localeCompare(b.id));
  const arcs = [...lines.values()].filter(l => l.cls === 'arc' && l.s !== l.t);
  const span = (l: Line): number => Math.abs(rowMid(l.s) - rowMid(l.t));
  // Within one column an arc bulges right into that column's band, nested by
  // span; between columns it runs in a lane of the gutter right of the left
  // column, the lanes spread across a gutter that widened for them.
  const sameCol = (l: Line): boolean => rows.get(l.s)!.col === rows.get(l.t)!.col;
  const depth = new Map<Line, number>();
  for (let c = 0; c < NCOL; c++) {
    arcs.filter(l => sameCol(l) && rows.get(l.s)!.col === c).sort((a, b) => span(a) - span(b) || a.id.localeCompare(b.id))
      .forEach((l, i, all) => depth.set(l, 14 + (ARCW[c] - 22) * ((i + 1) / (all.length + 1))));
  }
  const lane = new Map<Line, number>();
  for (let g = 0; g < NCOL - 1; g++) {
    arcs.filter(l => !sameCol(l) && Math.min(rows.get(l.s)!.col, rows.get(l.t)!.col) === g).sort((a, b) => span(a) - span(b) || a.id.localeCompare(b.id))
      .forEach((l, i, all) => lane.set(l, PORT[g] + 8 + (GW[g] - 16) * ((i + 1) / (all.length + 1))));
  }

  const under: string[] = [], over: string[] = [], gates: string[] = [];
  for (const l of lines.values()) {
    const S = m.nodes.get(l.s)!, T = m.nodes.get(l.t)!;
    const crosses = [...new Set(l.flows.flatMap(f => f.boundaries))];
    const rowsT: [string, string | number][] = [['flows', l.flows.length]];
    if (crosses.length) rowsT.push(['crosses', crosses.join(', ')]);
    if (l.cls === 'implied') rowsT.push(['crosses', 'no @boundary names this pair; the endpoint is fenced off elsewhere']);
    for (const f of l.flows) rowsT.push([f.via || '—', `${f.description ? `${f.description} · ` : ''}${f.file}:${f.line}`]);
    const base = { 'data-k': `${l.id}`, ...tip(`${S.label} → ${T.label}`, rowsT) };
    if (l.cls === 'cross' || l.cls === 'implied') {
      const eb = boxes.get(extOf(l))!, cb = boxes.get(assetOf(l))!;
      const ex = exits.get(extOf(l))!, en = entries.get(assetOf(l))!;
      const ey = eb.y + 4 + (ex.indexOf(l) + 1) * (eb.h - 8) / (ex.length + 1);
      const cy = cb.y + 4 + (en.indexOf(l) + 1) * (cb.h - 8) / (en.length + 1);
      const xa = ZX + ZW, xb = FX, mid = (xa + xb) / 2;
      const inbound = `M${r1(eb.x + eb.w)} ${r1(ey)}H${r1(xa + 6)}C${r1(mid)} ${r1(ey)} ${r1(mid)} ${r1(cy)} ${r1(xb - 6)} ${r1(cy)}H${r1(cb.x)}`;
      const outbound = `M${r1(cb.x)} ${r1(cy)}H${r1(xb - 6)}C${r1(mid)} ${r1(cy)} ${r1(mid)} ${r1(ey)} ${r1(xa + 6)} ${r1(ey)}H${r1(eb.x + eb.w + 1)}`;
      over.push(`<path${attrs({ class: `thr ${l.cls === 'cross' ? 'x-cross' : 'x-implied'}`, d: isAsset(l.s) ? outbound : inbound, 'marker-end': `url(#${pid}-ahx)`, ...base })}/>`);
      if (l.cls === 'cross') gates.push(`<line${attrs({ class: 'gate', 'data-k': l.id, x1: xa, x2: xa, y1: ey - 5, y2: ey + 5 })}/>`);
    } else if (l.cls === 'arc') {
      if (l.s === l.t) { under.push(`<g${attrs({ class: 'thr', ...base })}></g>`); continue; }
      const a = rowMid(l.s), b = rowMid(l.t), down = a < b;
      if (!sameCol(l)) {
        // Out of the source's near side, along its row to the lane, down or up
        // the lane, and in to the target's near side: right edge to left edge
        // when the target is to the right, left edge to right edge when not.
        const cs = rows.get(l.s)!.col, ct = rows.get(l.t)!.col, x = lane.get(l)!, rightward = cs < ct;
        const xs = rightward ? capX(l.s) + CAPW : capX(l.s), xt = rightward ? capX(l.t) : capX(l.t) + CAPW;
        const ya = a - 4, yb = b + 4, r = Math.min(6, Math.abs(yb - ya) / 2), sg = yb > ya ? 1 : -1, dx = rightward ? r : -r;
        const d = r ? `M${r1(xs)} ${r1(ya)}H${r1(x - dx)}Q${r1(x)} ${r1(ya)} ${r1(x)} ${r1(ya + sg * r)}V${r1(yb - sg * r)}Q${r1(x)} ${r1(yb)} ${r1(x + dx)} ${r1(yb)}H${r1(xt + (rightward ? -2 : 2))}`
          : `M${r1(xs)} ${r1(ya)}H${r1(xt + (rightward ? -2 : 2))}`;
        (crosses.length ? over : under).push(`<path${attrs({ class: `thr ${crosses.length ? 'x-cross' : 'x-flow'}`, d, 'marker-end': `url(#${pid}-${crosses.length ? 'ahx' : 'ah'})`, ...base })}/>`);
        if (crosses.length) gates.push(`<line${attrs({ class: 'gate', 'data-k': l.id, x1: x - 6, x2: x + 6, y1: (ya + yb) / 2, y2: (ya + yb) / 2 })}/>`);
        continue;
      }
      const x0 = capX(l.s) + CAPW, d = depth.get(l)!;
      const ya = a + (down ? 5 : -5), yb = b + (down ? -5 : 5);
      (crosses.length ? over : under).push(`<path${attrs({ class: `thr ${crosses.length ? 'x-cross' : 'x-flow'}`, d: `M${r1(x0)} ${r1(ya)}C${r1(x0 + d * 1.3)} ${r1(ya)} ${r1(x0 + d * 1.3)} ${r1(yb)} ${r1(x0 + 2)} ${r1(yb)}`, 'marker-end': `url(#${pid}-${crosses.length ? 'ahx' : 'ah'})`, ...base })}/>`);
      if (crosses.length) gates.push(`<line${attrs({ class: 'gate', 'data-k': l.id, x1: x0 + d - 6, x2: x0 + d + 6, y1: (ya + yb) / 2, y2: (ya + yb) / 2 })}/>`);
    } else {
      const e = extOf(l), side = shs.find(s => s.item === e);
      // An endpoint ↔ endpoint flow has no asset row to anchor to: nothing to draw.
      if (!side || !isAsset(assetOf(l))) { under.push(`<g${attrs({ class: 'thr', ...base })}></g>`); continue; }
      const px = PORT[rows.get(assetOf(l))!.col];
      const y1 = rowMid(assetOf(l)), y2 = side.top + CHIPH / 2, mx = (px + SHX) / 2;
      const fwd = `M${px} ${r1(y1)}C${r1(mx)} ${r1(y1)} ${r1(mx)} ${r1(y2)} ${SHX} ${r1(y2)}`;
      const back = `M${SHX} ${r1(y2)}C${r1(mx)} ${r1(y2)} ${r1(mx)} ${r1(y1)} ${px} ${r1(y1)}`;
      under.push(`<path${attrs({ class: 'thr x-flow', d: isAsset(l.s) ? fwd : back, 'marker-end': `url(#${pid}-ah)`, ...base })}/>`);
    }
  }
  out.push(...zoneMarks, `<g class="edges">${under.join('')}${over.join('')}</g><g class="gates">${gates.join('')}</g><g class="nodes">`);

  const element = (n: GNode, b: Box, dir = ''): string => {
    const k = kind.get(n.key)!;
    const mit = n.exposures.filter(e => e.state === 'mitigated' || e.state === 'refuted').length;
    const acc = n.exposures.filter(e => e.state === 'accepted').length;
    const where = n.external ? (fenced.has(n.key) ? 'outside the model · across a trust boundary' : 'outside the model · no boundary declared') : 'declared asset';
    const rowsT: [string, string | number][] = [['kind', `${KIND_WORD[k]} (inferred) · ${where}`], ['flows', `${n.flowsIn.length} in · ${n.flowsOut.length} out`]];
    if (!n.external) rowsT.push(['exposures', n.exposures.length ? `${n.open} open · ${mit} mitigated${acc ? ` · ${acc} accepted` : ''}` : 'none declared']);
    if (n.boundaries.length) rowsT.push(['trust boundaries', n.boundaries.join(', ')]);
    if (n.handles.length) rowsT.push(['handles', n.handles.join(', ')]);
    const id = nid.get(n.key)!;
    const s: string[] = [`<g${attrs({
      class: `el nd k-${k}${n.external ? ' ext' : ''}`, 'data-node': id, 'data-k': id, 'data-lights': [...lights.get(n.key)!].join(' '),
      'data-key': n.key, 'data-name': n.label, 'data-asset': n.external ? undefined : n.label, 'data-claims': n.exposures.map(e => e.claim).join(' '),
      role: 'button', 'aria-label': `${n.label}: ${KIND_WORD[k]}`, ...tip(n.label, rowsT),
    })}><title>${xml(n.label)}</title>`];
    if (k === 'process') s.push(`<rect class="shape" x="${r1(b.x)}" y="${r1(b.y)}" width="${b.w}" height="${b.h}" rx="${b.h / 2}"/>`);
    else if (k === 'store') s.push(`<rect class="hit" x="${r1(b.x)}" y="${r1(b.y)}" width="${b.w}" height="${b.h}"/><path class="shape" d="M${r1(b.x + b.w)} ${r1(b.y + 0.5)}H${r1(b.x)}V${r1(b.y + b.h - 0.5)}H${r1(b.x + b.w)}"/><line class="shape" x1="${r1(b.x + 7)}" x2="${r1(b.x + 7)}" y1="${r1(b.y)}" y2="${r1(b.y + b.h)}"/>`);
    else s.push(`<rect class="shape" x="${r1(b.x)}" y="${r1(b.y)}" width="${b.w}" height="${b.h}" rx="1.5"/>`);
    const tx = b.x + (k === 'process' ? 22 : k === 'store' ? (n.external ? 13 : 28) : 8) + (dir ? 12 : 0);
    if (!n.external) {
      const mx = b.x + (k === 'store' ? 14 : 10), my = b.y + b.h / 2 - 4;
      if (n.open) s.push(`<rect class="sw s-${n.worst ?? 'unset'}" x="${r1(mx)}" y="${r1(my)}" width="8" height="8" rx="1.5"/>`);
      else if (n.exposures.length) s.push(`<text class="ok" x="${r1(mx - 1)}" y="${r1(my + 8)}">✓</text>`);
      else s.push(`<rect class="sw-empty" x="${r1(mx + 0.5)}" y="${r1(my + 0.5)}" width="7" height="7" rx="1.5"/>`);
    }
    const right = rightOf(n);
    const room = b.x + b.w - tx - (right ? textWidth(right, 10, false) + 14 : 8);
    if (dir) s.push(`<text class="dir" x="${r1(tx - 12)}" y="${r1(b.y + b.h / 2 + 3.5)}">${dir}</text>`);
    s.push(`<text class="nm${n.external ? '' : ' hot strong'}" x="${r1(tx)}" y="${r1(b.y + b.h / 2 + 3.5)}">${xml(cutLeft(n.label, Math.max(4, Math.floor(room / (10.5 * 0.62)))))}</text>`);
    if (right) s.push(`<text class="sub" x="${r1(b.x + b.w - 14)}" y="${r1(b.y + b.h / 2 + 3.5)}" text-anchor="end">${xml(right)}</text>`);
    s.push('</g>');
    return s.join('');
  };
  for (const [k, r] of rows) {
    out.push(element(m.nodes.get(k)!, boxes.get(k)!));
    r.on.forEach((e, i) => {
      const b = boxes.get(e)!;
      if (i >= PER_LINE && i % PER_LINE === 0) out.push(`<path class="bus" d="M${r1(SATX[r.col] - 10)} ${r1(rowMid(k))}V${r1(b.y + CHIPH / 2)}H${r1(b.x)}"/>`);
      const n = m.nodes.get(e)!;
      const out_ = n.flowsIn.some(f => f.source === k), in_ = n.flowsOut.some(f => f.target === k);
      out.push(element(n, b, out_ && in_ ? '⇄' : out_ ? '→' : '←'));
    });
  }
  for (const z of ozs) for (const k of outer[z.item].members) out.push(element(m.nodes.get(k)!, boxes.get(k)!));
  for (const s of shs) out.push(element(m.nodes.get(s.item)!, boxes.get(s.item)!));
  out.push('</g></svg>');

  const counts = { process: 0, store: 0, entity: 0 };
  for (const k of kind.values()) counts[k]++;
  return {
    svg: out.join(''),
    elements: nodes.length, processes: counts.process, stores: counts.store, entities: counts.entity,
    flows: m.flows.length, lines: lines.size, crossing, implied,
    boundaries: m.boundaryList.length, outerZones: outer.length, innerZones: inner.length,
    silent: m.boundaryList.filter(b => !m.flows.some(f => f.boundaries.includes(b.label))).map(b => b.label),
    unsplit: assetLines.filter(b => innerOf.get(b.a) === innerOf.get(b.z)).map(b => b.label),
  };
}

