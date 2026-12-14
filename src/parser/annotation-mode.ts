/**
 * GuardLink — Which annotation storage mode a model was authored in.
 *
 * Observed from the parsed model rather than configured: `.guardlink/config.json`
 * records include/exclude globs but not the mode, so the annotations themselves
 * are the only authority. An annotation carries `location.origin_file` when it
 * was read from a standalone `.gal` sidecar and resolved back to its logical
 * source through `@source`; inline annotations have no origin.
 *
 * @flows ThreatModel -> #parser via detectAnnotationMode -- "Annotation locations read to infer storage mode"
 * @comment -- "Pure function; mixed is a real answer, not an error — a repo mid-migration is genuinely both"
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ThreatModel, SourceLocation } from '../types/index.js';

export type AnnotationMode = 'inline' | 'external' | 'mixed';

export interface AnnotationModeReport {
  mode: AnnotationMode;
  /** Annotations written in source comments. */
  inline: number;
  /** Annotations written in `.gal` sidecars. */
  external: number;
}

/**
 * Every location that is EVIDENCE about storage mode — which excludes the
 * declarations (D37).
 *
 * `@asset`, `@threat` and `@control` are structurally inline-only. They live in
 * `.guardlink/definitions.*`, which is a source file, and there is no `@source`
 * block for "this asset exists" — a declaration has no code location to anchor
 * to, so it can never acquire an `origin_file`. Counting them as inline evidence
 * meant every correctly-configured pure-external repo reported `mixed`:
 *
 *     /tmp/expense-api   inline 21   external 84   → mixed
 *     …all 21 inline annotations being the definitions file, and nothing else.
 *
 * `mixed` is the alarm state — it means mid-migration, needs attention — and it
 * was firing on the correct configuration. Under the external default that is
 * every new project, which is precisely how an alarm gets trained out of people.
 *
 * The relationship verbs are the only ones that have a genuine choice of home,
 * so they are the only ones asked. Nothing else in the model is structurally
 * inline-only: every remaining verb — including `@feature`, `@comment` and
 * `@shield`, which carry no ref — round-trips through a `.gal` sidecar, verified
 * against the expense-api corpus where all three were written externally.
 */
function evidenceLocations(model: ThreatModel): SourceLocation[] {
  return [
    ...model.mitigations, ...model.exposures, ...(model.confirmed || []), ...(model.verified || []),
    ...model.acceptances, ...model.transfers, ...model.flows,
    ...model.boundaries, ...model.validations, ...model.audits,
    ...model.ownership, ...model.data_handling, ...model.assumptions,
    ...(model.actors || []), ...(model.entitlements || []),
    ...(model.reaches || []), ...(model.effects || []), ...(model.gates || []), ...(model.tickets || []),
    ...model.shields, ...model.features, ...model.comments, ...(model.artifacts ?? []),
  ].map(a => a.location);
}

/**
 * Classify how the model's annotations are stored.
 *
 * An empty model reports `inline` with both counts at zero — there is nothing to
 * observe, and inline is the product default. The counts are returned alongside
 * so a consumer can tell "inferred from nothing" from "inline, measured". A repo
 * holding only definitions now lands in that case rather than reading as inline
 * with 21 measured annotations, which is the honest answer: it has declared a
 * vocabulary and stored no annotations anywhere yet.
 *
 * `mixed` stays reachable, and stays meaningful: a repo with one relationship
 * annotation in a source comment and another in a sidecar is genuinely both, and
 * still reports so.
 */
export function detectAnnotationMode(model: ThreatModel): AnnotationModeReport {
  let inline = 0;
  let external = 0;
  for (const loc of evidenceLocations(model)) {
    if (loc.origin_file) external++;
    else inline++;
  }
  const mode: AnnotationMode =
    external > 0 && inline > 0 ? 'mixed'
      : external > 0 ? 'external'
        : 'inline';
  return { mode, inline, external };
}

/**
 * The mode a project *declared* at init, as opposed to the one observed from its
 * annotations.
 *
 * Returns null when the field is absent rather than defaulting to inline: a repo
 * initialised before the field existed has genuinely not declared one, and
 * answering on its behalf would be a guess presented as configuration. A project
 * with no annotations yet has nothing to observe either, which is exactly when
 * the declared value is the only thing worth reporting.
 */
export function readConfiguredMode(root: string): AnnotationMode | null {
  try {
    const config = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf-8'));
    const mode = config.annotation_mode;
    return mode === 'inline' || mode === 'external' ? mode : null;
  } catch {
    return null;
  }
}

/**
 * The project name a repo declared at init, from `.guardlink/config.json`.
 *
 * D43: `parseProject` defaults `project` to `'unknown'` and the CLI passed that
 * default through, so `guardlink status .` printed "GuardLink Status: unknown"
 * in every repo including this one — while `config.json` held the name three
 * lines away. Nothing read it. The first command anyone runs after `init`
 * reported the project as unknown.
 *
 * Returns null when absent or unreadable, so callers keep their own default and
 * an explicit `--project` still wins. Same shape as `readConfiguredMode` above,
 * deliberately — one way to ask config.json a question.
 */
/**
 * Diagnostic codes a project has switched off, from `.guardlink/config.json`:
 *
 * ```json
 * { "diagnostics": { "unknown-verb": false } }
 * ```
 *
 * **Only warnings can be switched off.** A code listed here suppresses
 * `level: 'warning'` diagnostics and nothing else — an error still fails
 * `validate` and still reaches SARIF. Silencing a warning is a taste decision
 * about noise; silencing an error is a decision to ship a broken annotation,
 * and configuration should not be able to make the second one look like the
 * first. The filter enforces this at the point of use, not here.
 *
 * The generic shape is deliberate: `unknown-verb` is the code that needed a
 * switch first, but "this diagnostic is not useful in my codebase" is not
 * unique to it, and a second single-purpose boolean would be worse than one
 * map. Anyone the tier bites can turn it off without downgrading.
 *
 * Returns an empty set when absent or unreadable — the tier is on by default,
 * and an unparseable config must not silently disable diagnostics.
 */
export function readDisabledDiagnostics(root: string): ReadonlySet<string> {
  try {
    const config = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf-8'));
    const map = config.diagnostics;
    if (!map || typeof map !== 'object') return new Set();
    return new Set(Object.entries(map)
      .filter(([, enabled]) => enabled === false)
      .map(([code]) => code));
  } catch {
    return new Set();
  }
}

/**
 * Whether the coding-agent configuration reader runs for this project:
 * `.guardlink/config.json` → `"agent_config": { "enabled": false }` turns it
 * off. On by default, and on when the file is absent or unreadable — the off
 * switch has to be written down to take effect.
 */
export function readAgentConfigEnabled(root: string): boolean {
  try {
    const config = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf-8'));
    return config?.agent_config?.enabled !== false;
  } catch {
    return true;
  }
}

export function readConfiguredProject(root: string): string | null {
  try {
    const config = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf-8'));
    const name = config.project;
    return typeof name === 'string' && name.trim() !== '' ? name : null;
  } catch {
    return null;
  }
}
