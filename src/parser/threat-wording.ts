/**
 * Threat wording: the recommended way to write a `@threat` so that a reader
 * with no security background understands it (SPEC §2.13). It is a
 * convention, not grammar: a threat written any other way parses, validates
 * and hashes exactly as before.
 *
 *   name         what could go wrong, in plain words: the title a reader sees
 *   description  <one plain sentence> Technical: <the technical text>
 *
 * A threat that stands for a rule in a security decision record opens its
 * description with that rule, `SDR-3 R1: <plain sentence> Technical: <the
 * rule's own words>`; the opening is how tools join the threat to its rule.
 *
 * An `@exposes` may open its description the same way, with a title for that
 * one place (claim-title.ts, SPEC §2.13.1).
 *
 * One reader of that split, so that the report, the lint and every consumer
 * of the library cut a description in the same place. Pure: it reads a
 * string and changes nothing.
 *
 * @comment -- "Only @threat and @exposes follow this convention; every other verb's description describes the code"
 */

/** What separates the plain sentence from the technical text: a space each side. */
export const TECHNICAL_MARKER = ' Technical: ';

/** The opening that joins a threat to a rule of a security decision record. */
export interface ThreatRecordOpening {
  /** The opening as written, e.g. `SDR-3 R1:` or `SDR-0 R1-R3:`. */
  opening: string;
  /** The record, upper-cased: `SDR-3`. */
  record: string;
  /** The rules as written, e.g. `R1`, `R1-R3` or `R4, R5`. */
  rules: string;
}

export interface ThreatWording {
  /** The plain sentence a reader sees; null when the description has none. */
  plain: string | null;
  /**
   * The technical text: what follows the marker, or the whole description
   * (less any record opening) when it has no marker. Null with no description.
   */
  technical: string | null;
  /** The record opening, when the description starts with one. */
  record: ThreatRecordOpening | null;
}

/**
 * `SDR-n` and the rules it names, as security decision record tooling reads
 * them: one rule (`R1`), a range (`R1-R3`, `R1 to R3`) or a list (`R4, R5`,
 * `R4 and R5`). The colon after it is the written form and is optional here so
 * that a threat joins its rule here exactly when it joins it there.
 */
const RECORD_OPENING = /^\s*(SDR-(?:0|[1-9]\d{0,3}))\s+(R[1-9]\d{0,2}(?:\s*(?:[-\u2013\u2014]|\bto\b|,|\band\b|&)\s*R?[1-9]\d{0,2})*)(?![0-9A-Za-z])\s*:?\s*/i;

const orNull = (s: string): string | null => (s.trim() ? s.trim() : null);

/** Split a threat's or an exposure's description into its plain sentence, technical text and record opening. */
export function splitThreatWording(description: string | null | undefined): ThreatWording {
  if (description == null || !description.trim()) return { plain: null, technical: null, record: null };
  let rest = description;
  let record: ThreatRecordOpening | null = null;
  const m = RECORD_OPENING.exec(rest);
  if (m) {
    record = { opening: m[0].trim(), record: m[1].toUpperCase(), rules: m[2].trim() };
    rest = rest.slice(m[0].length);
  }
  // Searching ' ' + rest lets a description that opens with "Technical: " read as one with no
  // plain part; `at` is then the marker's index in rest, -1 for that opening.
  const at = (' ' + rest).indexOf(TECHNICAL_MARKER) - 1;
  if (at < -1) return { plain: null, technical: orNull(rest), record };
  return {
    plain: at < 0 ? null : orNull(rest.slice(0, at)),
    technical: orNull(rest.slice(at + TECHNICAL_MARKER.length)),
    record,
  };
}

/**
 * Why a threat's name reads as an identifier or an attack name rather than as
 * a plain title, each phrased to follow "the name", or an empty list when it
 * reads as one. A plain title says what
 * could go wrong, in everyday words: `A visitor could read any customer record`,
 * not `SQL_Injection`, `SqlInjection` or `Path traversal`.
 */
export function threatNameProblems(name: string): string[] {
  const out: string[] = [];
  if (name.includes('_')) out.push('has underscores');
  if (/[a-z][A-Z]/.test(name)) out.push('is written in CamelCase');
  const acronym = /\b[A-Z]{2,}[a-z]?\b/.exec(name);
  if (acronym) out.push(`uses an acronym (${acronym[0]})`);
  if (!/\bcould\b/i.test(name)) out.push('does not say what could go wrong');
  return out;
}
