/**
 * Claim titles: what a reader sees first for one exposure (SPEC §2.13.1).
 *
 * A threat is a class (`#sqli`), and one class occurs in many places. The
 * title says what goes wrong in this one, the way a vulnerability report
 * titles a finding: `Opening the invoice page without signing in could expose
 * every customer invoice`. It is the plain sentence before ` Technical: ` in the
 * `@exposes` description, the split a threat's description already uses, so
 * there is no new syntax and an older reader sees an ordinary description.
 *
 * The class stays where it was, in the threat reference, the severity and the
 * external references. A title is shown beside them and replaces none of them.
 *
 * @comment -- "Pure; it reads the model and changes nothing. An exposure's title is outside its claim key (claim-key.ts), so writing one never detaches a recorded test result"
 */
import type { ThreatModel, ThreatModelConfirmed, ThreatModelExposure, ThreatModelThreat } from '../types/index.js';
import { canonicaliser } from './canonical-ref.js';
import { splitThreatWording, threatNameProblems } from './threat-wording.js';

export interface ClaimTitle {
  /** The title to show, without a closing full stop; null when neither the claim nor its threat has one. */
  title: string | null;
  /** Whose words it is: this claim's own, a matching exposure's (for `@confirmed`), or the threat's name. */
  from: 'claim' | 'exposure' | 'threat' | null;
  /** The description without the claim's own title: the technical text, or the whole description when it has none. */
  text: string;
}

type Titled = Pick<ThreatModelExposure | ThreatModelConfirmed, 'asset' | 'threat' | 'description'> & { location: { file: string } };

const bare = (ref: string): string => ref.trim().replace(/^#/, '').toLowerCase();
const asTitle = (plain: string): string => plain.replace(/(?<!\.)\.$/, '');

/** The title an `@exposes` (or `@confirmed`) carries in its own description, and the text after it. */
export function ownTitle(description: string | null | undefined): { title: string | null; text: string } {
  const w = splitThreatWording(description);
  if (!w.plain || !w.technical) return { title: null, text: description ?? '' };
  return { title: asTitle(w.plain), text: w.record ? `${w.record.opening} ${w.technical}` : w.technical };
}

/** A resolver for the title of any exposure or confirmed finding of this model. */
export function claimTitles(model: ThreatModel): (claim: Titled, verb?: 'exposes' | 'confirmed') => ClaimTitle {
  const asset = canonicaliser(model);
  const threats = new Map<string, ThreatModelThreat>();
  for (const t of model.threats ?? []) for (const name of [t.name, t.canonical_name, t.id]) if (name) threats.set(bare(name), t);
  const threatKey = (ref: string): string => { const t = threats.get(bare(ref)); return t ? bare(t.id ?? t.canonical_name) : bare(ref); };

  // A proof names the pair it proves, not the exposure: it borrows a title only where one file's exposures agree on it.
  const byPair = new Map<string, Set<string>>();
  const pair = (c: Titled): string => [asset(c.asset), threatKey(c.threat), c.location.file].join('\u0000');
  for (const e of model.exposures ?? []) {
    const { title } = ownTitle(e.description);
    if (title) byPair.set(pair(e), (byPair.get(pair(e)) ?? new Set()).add(title));
  }

  return (claim, verb = 'exposes') => {
    const own = ownTitle(claim.description);
    if (own.title) return { title: own.title, from: 'claim', text: own.text };
    if (verb === 'confirmed') {
      const borrowed = byPair.get(pair(claim));
      if (borrowed?.size === 1) return { title: [...borrowed][0], from: 'exposure', text: own.text };
    }
    const t = threats.get(bare(claim.threat));
    // A threat named as an identifier (`SQL_Injection`) is a class, not a title: the reference already shows it.
    if (t && threatNameProblems(t.name).length === 0) return { title: t.name, from: 'threat', text: own.text };
    return { title: null, from: null, text: own.text };
  };
}
