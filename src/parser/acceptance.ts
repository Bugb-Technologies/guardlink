/**
 * GuardLink — what an acceptance has to be before it counts as one.
 *
 * `@accepts` is the only verb a human writes to make a finding go away without
 * changing any code. Measured on OWASP NodeGoat before this module existed: one
 * generated file of 67 blanket `@accepts` lines plus `guardlink reanchor
 * --apply` took `guardlink ci --strict` from exit 1 to exit 0 — "✓ No
 * unmitigated exposures, no anchor drift" — while eight `@confirmed` reproduced
 * exploits sat untouched in the same model. `guardlink validate` passed at the
 * same moment, merely *advising* that 111 exposures were accepted without
 * mitigation. A gate a team passes by typing is not a gate.
 *
 * So an acceptance now has to be four things, and this file is the one place
 * that says what each of them means:
 *
 *   attributed   `by <who>` — a name a reviewer can go and ask
 *   justified    a real sentence, not a keystroke ("x" accepted a critical
 *                plaintext-password exposure in the measured run)
 *   scoped       it covers the file it was written in, and no other
 *   expiring     `until <date>` — after which it stops covering anything
 *
 * ── Two tiers, and why the line is where it is ──────────────────────
 *
 * SCOPE and EXPIRY are facts about the annotation, so they live in coverage
 * (`coverage.ts`) and are true everywhere: `ci`, `validate`, `sarif`, the
 * dashboard, MCP. They are what closes the measured blast radius, and they have
 * to close it in the SARIF too — that export is the surface cxg probes from, and
 * an acceptance that silences an exposure there stops it from ever being tested.
 *
 * QUALITY — attribution, justification, the presence of an expiry at all — is
 * POLICY, and policy is enforced by the gate (`ci/index.ts`), not by the parser.
 * The thresholds below are numbers someone will argue about and eventually
 * change; if they drove the export, raising `min_justification` by ten
 * characters would silently re-open findings in a pentest queue and lower it
 * would silently close them. A fact can decide what is in the model. A number in
 * a config file should only ever decide whether the build goes red.
 *
 * ── Why an unqualified acceptance is not a parse error ──────────────
 *
 * Because the parser dropping it is exactly the outcome an attacker wants: an
 * annotation the parser cannot see is not a finding, it is nothing at all, and
 * every count above it looks healthier for its absence (the argument
 * `ci/index.ts` already makes about parse diagnostics). An unattributed
 * acceptance parses, lands in the model, and is then NAMED — by the gate, by
 * `validate`, and in the review UI. Loud beats absent.
 *
 * @exposes #parser to #config-tamper [medium] cwe:CWE-15 -- "readAcceptancePolicy reads .guardlink/config.json to decide how strict this project's acceptance rule is, so anyone who can edit that file can lower the bar their own acceptances have to clear"
 * @mitigates #parser against #config-tamper using #config-validation -- "Every field is type- and range-checked and falls back to the built-in default; an absent, unreadable or malformed config yields DEFAULT_ACCEPTANCE_POLICY rather than an off switch, so a broken config cannot disable the policy by being broken"
 * @comment -- "What config CANNOT reach is the point: scope and expiry semantics are not settings. A project can move a threshold; it cannot declare that an acceptance covers a file it was not written in, because that is what the word means rather than a preference"
 * @audit #parser -- "The thresholds here are the price of an acceptance. Lowering min_justification or raising max_horizon_days in a PR is a governance change wearing a config diff, and deserves the same review as the acceptances it will admit"
 * @exposes #parser to #insecure-deser [low] cwe:CWE-502 -- "JSON.parse of a repository file"
 * @mitigates #parser against #insecure-deser using #config-validation -- "Parsed inside try/catch; only four scalar fields are read, each through a type guard, and nothing from the file is executed or used as a path"
 * @flows ThreatModel -> #parser via findAcceptanceDefects -- "Acceptances read and checked against policy"
 * @flows ThreatModel -> #parser via findExpiringAcceptances -- "Qualifying acceptances read for how much of their horizon is left"
 * @comment -- "acceptance.warn_days is the one policy field that cannot re-open or silence a finding: it decides only how early a reader hears that a QUALIFYING acceptance is running out. Coverage never consults it, so a project lowering it to 0 loses a warning and gains no suppression"
 * @flows ConfigFile -> #parser via readAcceptancePolicy -- "Per-project policy thresholds, read only"
 * @handles internal on #parser -- "Reads the reviewer name and justification text an acceptance carries"
 * @comment -- "Pure functions apart from readAcceptancePolicy; `now` is a parameter so a test can pin the clock rather than skew it"
 * @comment -- "Scope and expiry are enforced in coverage.ts, not here — this module defines them and answers questions about them, coverage applies them"
 * @comment -- "acceptanceBlastRadius is read by guardlink review BEFORE the justification prompt: a reviewer typing one line sees how many exposures it removes from the gate and from the SARIF a pentest reads"
 * @comment -- "ACCEPTANCE_REGISTER_* name the ONE register this codebase reads — @accepts in the repository's own source. The server decision log (POST /v1/decisions), whose author is an authenticated principal and which the acceptance-deadline scan reads, is a different register with opposite guarantees and is not read here. Every surface that shows an acceptance says which one it is showing, from these constants, so there is one sentence to change when that answer changes"
 * @comment -- "Neither the signer nor the horizon is defaulted on an unattended path: --by used to fall back to git user.name (a fabricated attribution that renders identically to a real signature) and --until used to default to max_horizon_days, the ceiling. default_horizon_days is a SUGGESTION offered at a TTY, never applied silently"
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ThreatModel, ThreatModelAcceptance, ThreatModelExposure, SourceLocation } from '../types/index.js';
import { normalizeRef } from './coverage.js';
import { canonicaliser } from './canonical-ref.js';

// ─── Policy ─────────────────────────────────────────────────────────

export interface AcceptancePolicy {
  /**
   * Shortest justification that counts as one.
   *
   * 24, and the number is an argument rather than a preference. A justification
   * is read by someone who was not in the room, so it has to survive being the
   * only thing they get. Below roughly twenty characters nothing survives:
   * "wontfix", "known issue", "by design", "legacy" and "x" all fit under 12 and
   * all of them are a category, not a reason. 24 is the shortest bar that
   * refuses every one of those and still admits a real one — "Internal-only
   * admin tool, no PII" is 32. It is not a quality test and does not pretend to
   * be; it is a floor that costs a sentence, which is precisely the cost this
   * whole change exists to introduce.
   */
  min_justification: number;
  /** An acceptance must name the human who made it (`by <who>`). */
  require_author: boolean;
  /** An acceptance must carry `until <YYYY-MM-DD>`. */
  require_expiry: boolean;
  /**
   * Longest lifetime a NEW acceptance may be written with, in days.
   *
   * 365. An acceptance is a decision about a risk as it stands today, and a
   * codebase does not stand still for a year; anything longer is a permanent
   * deletion wearing a date. Only checked when an acceptance is WRITTEN
   * (`guardlink review`) — an existing annotation with a longer horizon is
   * reported by the gate, never rewritten underneath its author.
   */
  max_horizon_days: number;
  /**
   * The horizon an interactive prompt SUGGESTS when the reviewer gives none, in
   * days. Never applied silently — see `guardlink review`, where a scripted
   * acceptance with no `--until` is refused outright.
   *
   * 90, and the gap between this and `max_horizon_days` is the whole point. The
   * two used to be the same number: `--until` defaulted to 365 days out and 365
   * was also the ceiling, so the path of least effort took the longest lease the
   * policy allowed — the exact inversion of what a default is for. A default
   * should be the cheap, conservative answer that a deliberate reviewer
   * overrides upward, not the maximum handed out to whoever did not think about
   * it. A quarter is short enough that a risk which is still there gets looked
   * at again while the code it was signed against is still recognisable.
   *
   * Clamped to `max_horizon_days`: a project that lowers the ceiling below the
   * suggestion gets the ceiling, never a suggestion its own rule would refuse.
   */
  default_horizon_days: number;
  /**
   * How many days before `until` the gate starts saying an acceptance is about
   * to lapse. `0` is a project asking for no warning at all.
   *
   * The one number in this interface that does NOT decide whether an acceptance
   * counts. Everything above it is a bar an acceptance has to clear; this is
   * only how early a reader hears that a qualifying acceptance is running out.
   * It lives here because it is read from the same config block, by the same
   * function, and a project that tunes its acceptance policy tunes this beside
   * it — but moving it can never re-open or silence a finding.
   *
   * See {@link DEFAULT_ACCEPTANCE_WARN_DAYS} for where 14 comes from.
   */
  warn_days: number;
}

/**
 * Days of notice before an acceptance lapses, when nobody has said otherwise.
 *
 * **14, and it is the server's number rather than one picked here.**
 * `bugb_server/notify/config.py` defines `DEFAULT_ACCEPTANCE_WARN_DAYS = 14`
 * and the deadline scan warns at `expires_at − acceptance_warn_days`. That
 * register and this one describe the same event — a signed risk acceptance
 * running out of time — for the same team, and two components disagreeing
 * about whether a waiver is in trouble is a worse defect than either of them
 * being silent. So the boundary, the default and the ceiling are matched
 * deliberately, and this comment is the reason not to drift them apart.
 *
 * The server's argument for 14 applies unchanged: acting on the warning means
 * finding the person who signed, re-assessing a risk they accepted months ago,
 * and either fixing it or signing again. That is scheduling work, and a
 * fortnight is a sprint boundary plus slack — about 15% of the 90-day horizon
 * `default_horizon_days` suggests.
 *
 * What is NOT matched is the trigger. The server is edge-triggered, because it
 * sends messages and a level-triggered notifier would send 20,160 of them over
 * a fortnight. A gate is level-triggered by construction: it describes the
 * state of a repository at the moment it runs, holds no `last` and delivers
 * nothing, so every run inside the window says the same true thing.
 */
export const DEFAULT_ACCEPTANCE_WARN_DAYS = 14;

/**
 * The longest lead time that can mean anything: a year, which is
 * `max_horizon_days`, which is also the server's `MAX_ACCEPTANCE_WARN_DAYS`.
 *
 * No acceptance may be granted for longer than a year, so a window wider than
 * a year would put every acceptance permanently inside it — the setting would
 * read as "warn as early as possible" and mean "warn about everything, always".
 * Clamping gives the operator the widest window that still distinguishes
 * anything, which is the honest answer to a number typed with an extra zero.
 */
export const MAX_ACCEPTANCE_WARN_DAYS = 365;

export const DEFAULT_ACCEPTANCE_POLICY: AcceptancePolicy = {
  min_justification: 24,
  require_author: true,
  require_expiry: true,
  max_horizon_days: 365,
  default_horizon_days: 90,
  warn_days: DEFAULT_ACCEPTANCE_WARN_DAYS,
};

// ─── Which register a number came from ──────────────────────────────

/**
 * Every acceptance this tool can see comes from ONE register: `@accepts`
 * annotations in this repository's source. There is a second register — the
 * server's decision log, `POST /v1/decisions {action:accept}`, whose author is
 * the authenticated principal and which is the only thing the acceptance
 * deadline scan reads — and nothing in this codebase reads it.
 *
 * The two guarantee opposite things, so a count from one is not interchangeable
 * with a count from the other, and today a reader of `guardlink ci` or the
 * dashboard cannot tell which they are looking at. These constants exist so that
 * every surface says the same sentence rather than each inventing its own, and
 * so that when the server register becomes authoritative there is one place to
 * change rather than nine.
 *
 * Machine-readable field (`acceptance_register` in the CI JSON, in the SARIF run
 * properties) is `REGISTER_ID`; the human strings are the other two.
 */
export const ACCEPTANCE_REGISTER_ID = 'code-annotations' as const;

/** Parenthetical for a count line. Short enough to append anywhere. */
export const ACCEPTANCE_REGISTER_SHORT = 'source: @accepts annotations in this repository';

/** The full sentence, for a surface with room for one. */
export const ACCEPTANCE_REGISTER_NOTE =
  'Acceptances shown here are read from @accepts annotations in this repository, '
  + 'not from the server decision log. An annotation is a proposal signed in a commit; '
  + 'the signer is free text and is not verified.';

/**
 * Per-project overrides from `.guardlink/config.json`:
 *
 * ```json
 * { "acceptance": { "min_justification": 40, "max_horizon_days": 90, "default_horizon_days": 30, "warn_days": 30 } }
 * ```
 *
 * Same shape as `readConfiguredMode` and `readDisabledDiagnostics` — one way to
 * ask config.json a question. A missing or unreadable config yields the
 * defaults: a config a team cannot parse must not be able to switch the policy
 * off by being broken.
 *
 * Note what is NOT configurable: scope and expiry semantics. A project can move
 * a threshold; it cannot decide that an acceptance covers a file it was not
 * written in, because that is not a setting, it is what the word means.
 */
export function readAcceptancePolicy(root: string): AcceptancePolicy {
  try {
    const config = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf-8'));
    const raw = config.acceptance;
    if (!raw || typeof raw !== 'object') return DEFAULT_ACCEPTANCE_POLICY;
    const num = (v: unknown, fallback: number): number =>
      typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : fallback;
    const bool = (v: unknown, fallback: boolean): boolean => (typeof v === 'boolean' ? v : fallback);
    const max_horizon_days = num(raw.max_horizon_days, DEFAULT_ACCEPTANCE_POLICY.max_horizon_days);
    return {
      min_justification: num(raw.min_justification, DEFAULT_ACCEPTANCE_POLICY.min_justification),
      require_author: bool(raw.require_author, DEFAULT_ACCEPTANCE_POLICY.require_author),
      require_expiry: bool(raw.require_expiry, DEFAULT_ACCEPTANCE_POLICY.require_expiry),
      max_horizon_days,
      // Never suggest a horizon this project's own ceiling would refuse.
      default_horizon_days: Math.min(
        num(raw.default_horizon_days, DEFAULT_ACCEPTANCE_POLICY.default_horizon_days),
        max_horizon_days,
      ),
      // Clamped, not refused — the same fail-soft rule the server's
      // `acceptance_warn_days()` follows, and for the same reason: a
      // notification boundary that will not load has inverted its own purpose.
      // A route where a person is at a keyboard should refuse out-of-range
      // input with a sentence; `guardlink ci --expiring-within` does.
      warn_days: Math.min(
        num(raw.warn_days, DEFAULT_ACCEPTANCE_WARN_DAYS),
        MAX_ACCEPTANCE_WARN_DAYS,
      ),
    };
  } catch {
    return DEFAULT_ACCEPTANCE_POLICY;
  }
}

// ─── Expiry ─────────────────────────────────────────────────────────

/** `2027-03-01` → a Date at UTC midnight, or null if it is not a real calendar day. */
export function parseExpiry(value: string | undefined): Date | null {
  if (!value) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const date = new Date(Date.UTC(y, mo - 1, d));
  // Round-trip check: Date.UTC rolls 2026-02-30 forward into March rather than
  // rejecting it, so a typo would otherwise parse into a real but wrong day.
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d) return null;
  return date;
}

/** Today at UTC midnight — the granularity an `until <date>` clause is written at. */
export function utcDay(now: Date = new Date()): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
}

export function todayISO(now: Date = new Date()): string {
  return utcDay(now).toISOString().slice(0, 10);
}

/** `until` is inclusive: an acceptance dated today still covers today. */
export function isExpired(acceptance: Pick<ThreatModelAcceptance, 'expires'>, now: Date = new Date()): boolean {
  const until = parseExpiry(acceptance.expires);
  if (!until) return false; // no expiry, or an unreadable one — see `malformed-expiry`
  return until.getTime() < utcDay(now).getTime();
}

/** Whole days from today to `expires`. Negative once it has lapsed. */
export function daysRemaining(acceptance: Pick<ThreatModelAcceptance, 'expires'>, now: Date = new Date()): number | null {
  const until = parseExpiry(acceptance.expires);
  if (!until) return null;
  return Math.round((until.getTime() - utcDay(now).getTime()) / 86_400_000);
}

// ─── Quality ────────────────────────────────────────────────────────

/**
 * What is wrong with an acceptance. One code per defect so the gate can name it
 * and a consumer can count them without matching on prose.
 */
export type AcceptanceDefect =
  /** No `by <who>` — nobody's name is on the decision. */
  | 'unattributed'
  /** The justification is shorter than the policy floor, or absent. */
  | 'unjustified'
  /** No `until <date>` — a permanent deletion rather than a decision. */
  | 'undated'
  /** An `until` clause that is not a real calendar day. */
  | 'malformed-expiry'
  /** `until` is in the past. Reported separately: this one is not a mistake, it is time passing. */
  | 'expired';

export interface AcceptanceFinding {
  acceptance: ThreatModelAcceptance;
  defects: AcceptanceDefect[];
  /** One line naming every defect, in the register `validate` uses. */
  message: string;
  file: string;
  line: number;
  /** Whole days left, or null when there is no readable expiry. */
  days_remaining: number | null;
}

const DEFECT_TEXT: Record<AcceptanceDefect, (p: AcceptancePolicy) => string> = {
  unattributed: () => 'no `by <who>` — an acceptance with nobody\'s name on it cannot be asked about',
  unjustified: p => `justification is under ${p.min_justification} characters — say what makes this risk acceptable, not that it is`,
  undated: () => 'no `until <YYYY-MM-DD>` — an acceptance without a horizon is a deletion, not a decision',
  'malformed-expiry': () => '`until` is not a real calendar date (YYYY-MM-DD)',
  expired: () => 'expired — the horizon its author set has passed; re-decide it or fix the risk',
};

/**
 * Every way this one acceptance falls short, in the order a reader should hear
 * them. Empty means it counts.
 */
export function acceptanceDefects(
  acceptance: ThreatModelAcceptance,
  policy: AcceptancePolicy = DEFAULT_ACCEPTANCE_POLICY,
  now: Date = new Date(),
): AcceptanceDefect[] {
  const defects: AcceptanceDefect[] = [];
  if (policy.require_author && !(acceptance.accepted_by || '').trim()) defects.push('unattributed');
  if ((acceptance.description || '').trim().length < policy.min_justification) defects.push('unjustified');
  if (!acceptance.expires) {
    if (policy.require_expiry) defects.push('undated');
  } else if (!parseExpiry(acceptance.expires)) {
    defects.push('malformed-expiry');
  } else if (isExpired(acceptance, now)) {
    defects.push('expired');
  }
  return defects;
}

/** True when this acceptance meets the policy in full. */
export function isQualified(
  acceptance: ThreatModelAcceptance,
  policy: AcceptancePolicy = DEFAULT_ACCEPTANCE_POLICY,
  now: Date = new Date(),
): boolean {
  return acceptanceDefects(acceptance, policy, now).length === 0;
}

/**
 * Every acceptance in the model that does not meet the policy, with what is
 * wrong with each.
 *
 * This is what `guardlink ci` gates on and what `guardlink validate` warns
 * about — one list, two registers, so the two cannot disagree about which
 * acceptances are real.
 */
export function findAcceptanceDefects(
  model: ThreatModel,
  policy: AcceptancePolicy = DEFAULT_ACCEPTANCE_POLICY,
  now: Date = new Date(),
): AcceptanceFinding[] {
  const findings: AcceptanceFinding[] = [];
  for (const acceptance of model.acceptances) {
    const defects = acceptanceDefects(acceptance, policy, now);
    if (defects.length === 0) continue;
    findings.push({
      acceptance,
      defects,
      message: `@accepts ${acceptance.threat} on ${acceptance.asset}: `
        + defects.map(d => DEFECT_TEXT[d](policy)).join('; '),
      file: acceptance.location.file,
      line: acceptance.location.line,
      days_remaining: daysRemaining(acceptance, now),
    });
  }
  return findings;
}

// ─── Running out of time ────────────────────────────────────────────

/**
 * An acceptance that still counts today and will stop counting soon.
 *
 * Deliberately not an {@link AcceptanceFinding}: nothing is wrong with it. The
 * author attributed it, justified it and put a horizon on it, and the horizon
 * is doing exactly what a horizon is for. This is a clock reading, which is why
 * it carries `days_remaining` as the fact and no `defects` list at all.
 */
export interface ExpiringAcceptance {
  acceptance: ThreatModelAcceptance;
  file: string;
  line: number;
  /** Whole days until `until`, inclusive. `0` means today is the last covered day. */
  days_remaining: number;
  /** The `until` clause as written, so a reader gets the date and not only a countdown. */
  expires: string;
}

/**
 * Every acceptance currently inside its warning window, soonest first.
 *
 * Three exclusions, each of which is the whole point of a separate function
 * rather than a filter on `findAcceptanceDefects`:
 *
 *   **Already lapsed** is not warned about. It is EXPIRED — a different state,
 *   reported by `findAcceptanceDefects`, and one the gate already fails on
 *   because the exposures it covered have come back. Saying "expiring" about it
 *   too would be two lines for one fact, in opposite tenses.
 *
 *   **Does not qualify** is not warned about either. An acceptance with nobody's
 *   name on it is already reported as not counting and its exposures are already
 *   back in `exposures`; telling a reader that a record which covers nothing
 *   will shortly stop covering nothing is noise in front of the finding that
 *   matters.
 *
 *   **`warnDays === 0`** returns nothing. That is a team asking for no warning,
 *   and it is the same reading the server's `expiry_edges` gives a zero window.
 *
 * `warnDays` is required and has no default here, deliberately — the same
 * keyword-with-no-default the server's `expiry_edges` uses. There is exactly one
 * place that decides what this project's lead time is (`readAcceptancePolicy`,
 * then `--expiring-within`), and a caller that forgot to consult it should not
 * silently warn at a number nobody chose.
 */
export function findExpiringAcceptances(
  model: ThreatModel,
  policy: AcceptancePolicy = DEFAULT_ACCEPTANCE_POLICY,
  warnDays: number = DEFAULT_ACCEPTANCE_WARN_DAYS,
  now: Date = new Date(),
): ExpiringAcceptance[] {
  if (!Number.isFinite(warnDays) || warnDays <= 0) return [];
  const window = Math.min(Math.floor(warnDays), MAX_ACCEPTANCE_WARN_DAYS);
  const expiring: ExpiringAcceptance[] = [];
  for (const acceptance of model.acceptances) {
    // Qualification first: an acceptance that does not count is not covering
    // anything for its expiry to take away.
    if (!isQualified(acceptance, policy, now)) continue;
    const remaining = daysRemaining(acceptance, now);
    // `null` is an acceptance with no readable horizon. A project that has
    // switched `require_expiry` off has said it does not want dates; there is
    // no clock to read, so there is nothing to say.
    if (remaining === null || remaining < 0 || remaining > window) continue;
    expiring.push({
      acceptance,
      file: acceptance.location.file,
      line: acceptance.location.line,
      days_remaining: remaining,
      expires: acceptance.expires!,
    });
  }
  return expiring.sort((a, b) =>
    a.days_remaining - b.days_remaining
    || a.file.localeCompare(b.file)
    || a.line - b.line);
}

// ─── Scope, and how far one line reaches ────────────────────────────

/**
 * An acceptance covers the file it was written in.
 *
 * The whole of the scope rule, stated once. `coverage.ts` applies it; every
 * other surface asks here rather than re-deriving it.
 *
 * ── Why the file, and not the pair ──────────────────────────────────
 *
 * Before this, an acceptance was keyed on `(asset, threat)` alone, exactly like
 * a mitigation. Measured on NodeGoat: one `@accepts` at `app/data/user-dao.js:17`
 * also silenced the identical pair at `artifacts/db-reset.js:12` — a site its
 * author never opened — in the gate AND in the SARIF that cxg probes from. One
 * line, an unbounded blast radius, and nothing at the point of writing said so.
 *
 * A mitigation may legitimately reach across files: a control is code, it runs,
 * and the filter at the trust boundary really does defend the handler downstream
 * of it. That is the argument `coverage.ts` makes, with a measured 6-of-6
 * false-positive rate against tightening it, and it is untouched here.
 *
 * An acceptance is not code and does not run. It is a human saying "I read this
 * risk, at this site, and I sign for it". That claim does not travel: whoever
 * signed at `user-dao.js` did not read `db-reset.js`, and the model holds no
 * evidence that they did. So the acceptance covers where its author was looking,
 * and a second site needs a second signature — which is the cost, and the point.
 *
 * ── Why the file and not the line ───────────────────────────────────
 *
 * The file is the finest granularity the model supports in BOTH authoring modes.
 * `guardlink review` writes the `@accepts` a few lines below the `@exposes` it
 * answers, so line equality never holds; symbol anchors exist only in external
 * mode, so a symbol rule would be inert in every inline repo and would silently
 * mean nothing where most annotations live. Same-file is the rule that is true
 * in both, and the same-file-different-symbol narrowing already in `coverage.ts`
 * still applies on top of it wherever anchors do exist — so external repos get
 * the finer answer for free without inline repos getting a fake one.
 */
export function acceptanceCovers(
  acceptance: Pick<ThreatModelAcceptance, 'location' | 'expires'>,
  exposureLocation: SourceLocation,
  now: Date = new Date(),
): boolean {
  if (isExpired(acceptance, now)) return false;
  return sameFile(acceptance.location, exposureLocation);
}

/**
 * The file rule an acceptance answers to, for the other statement that is a
 * record of one place rather than code that runs: a `@confirmed` (coverage.ts
 * `confirmationsFor`). A reproduction was run against the code it sits beside.
 */
export function sameFile(a: Pick<SourceLocation, 'file'>, b: Pick<SourceLocation, 'file'>): boolean {
  return normalizeFile(a.file) === normalizeFile(b.file);
}

function normalizeFile(file: string): string {
  return (file ?? '').replaceAll('\\', '/');
}

export interface BlastRadius {
  /** Exposures this acceptance would stop reporting, at this site. */
  silenced: ThreatModelExposure[];
  /**
   * Exposures on the same `(asset, threat)` that it does NOT reach, because they
   * are in other files. Shown so a reviewer can see the risk is wider than their
   * signature — and that silencing those needs their signature too.
   */
  elsewhere: ThreatModelExposure[];
}

/**
 * What one `@accepts` line, written into `file`, would actually silence.
 *
 * Answers the question a reviewer could not previously ask: how many findings
 * does this keystroke remove, from the gate and from the SARIF cxg probes? The
 * two surfaces share `coverage.ts`, so this one number is true of both, and
 * `guardlink review` prints it BEFORE the justification prompt rather than after
 * the write.
 */
export function acceptanceBlastRadius(
  model: ThreatModel,
  asset: string,
  threat: string,
  file: string,
): BlastRadius {
  const silenced: ThreatModelExposure[] = [];
  const elsewhere: ThreatModelExposure[] = [];
  const here = normalizeFile(file);
  // D47's asset resolver, so `#api` and `App.API` are one asset here exactly as
  // they are in `coverage.ts`. Without it this count would under-report against
  // the predicate it is supposed to describe — a blast radius smaller than the
  // real one is the worst possible direction for this number to be wrong in.
  const assetKey = canonicaliser(model);
  for (const e of model.exposures) {
    if (assetKey(e.asset) !== assetKey(asset) || normalizeRef(e.threat) !== normalizeRef(threat)) continue;
    (normalizeFile(e.location.file) === here ? silenced : elsewhere).push(e);
  }
  return { silenced, elsewhere };
}

/** `2 here, 5 in other files` — the one-line rendering both surfaces print. */
export function formatBlastRadius(radius: BlastRadius): string {
  const here = `${radius.silenced.length} exposure(s) in this file`;
  return radius.elsewhere.length === 0
    ? here
    : `${here}; ${radius.elsewhere.length} more on the same asset+threat elsewhere, which this does NOT cover`;
}
