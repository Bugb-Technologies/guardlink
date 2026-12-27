/**
 * GuardLink Diff — Human-readable output formatter.
 *
 * @comment -- "Agent-configuration changes (new reach, bypass modes, hooks, same-name MCP launch changes) print even when no annotation changed; command and host text lands in markdown code spans with pipes escaped"
 * @comment -- "Pure string formatting; no I/O. Stale entitlements print even when the delta is otherwise empty — a claim whose cited authz code moved is exactly the thing that must not disappear quietly (actor-entitlement design §3.3)"
 */

import type { ThreatModelDiff, Change } from './engine.js';
import type { ThreatModelArtifact } from '../types/index.js';

export function formatDiff(diff: ThreatModelDiff): string {
  const lines: string[] = [];
  const s = diff.summary;

  // ── Header ──
  // A stale entitlement is not a model change, so report it even when the delta
  // is otherwise empty — the code its claim rests on moved without it.
  if (s.totalChanges === 0 && diff.staleEntitlements.length === 0 && s.agentConfigChanges === 0 && !diff.reachAttestation?.length) {
    lines.push('No threat model changes detected.');
    // A file that only moved is no change, but the reader should see where its exposures went.
    const moved = diff.movedExposures?.length ?? 0;
    if (moved > 0) lines.push(`${moved} open exposure(s) moved with their file: ${diff.movedExposures.map(m => `${m.to.threat} on ${m.to.asset} (${m.from.location.file} → ${m.to.location.file})`).join(', ')}.`);
    return lines.join('\n');
  }
  if (s.totalChanges === 0) {
    // Nothing changed in the annotations, but the reaches a configuration grants
    // and the claims that went stale are changes a reviewer must still see counted.
    const others = [
      s.agentConfigChanges > 0 && `${s.agentConfigChanges} coding-agent configuration change(s)`,
      s.newUnentitledReaches > 0 && `${s.newUnentitledReaches} new unentitled reach(es)`,
      s.staleEntitlements > 0 && `${s.staleEntitlements} stale entitlement(s)`,
      diff.reachAttestation?.length && `${diff.reachAttestation.length} observed reach change(s)`,
    ].filter(Boolean);
    lines.push(`No annotation changes, but ${others.join(', ')}.`);
    lines.push('');
  } else {
    lines.push(`Threat Model Diff: ${s.totalChanges} change(s)`);
    lines.push(`  +${s.added} added  -${s.removed} removed  ~${s.modified} modified`);
    lines.push('');

    // ── Risk assessment ──
    if (s.newUnmitigated > 0) {
      lines.push(`⚠  ${s.newUnmitigated} NEW unmitigated exposure(s) — risk ${s.riskDelta}`);
    } else if (s.resolvedUnmitigated > 0) {
      lines.push(`✓  ${s.resolvedUnmitigated} exposure(s) resolved — risk ${s.riskDelta}`);
    } else {
      lines.push(`•  Risk ${s.riskDelta}`);
    }
    lines.push('');
  }

  // ── New unmitigated exposures (most important) ──
  if (diff.newUnmitigatedExposures.length > 0) {
    lines.push('── New Unmitigated Exposures ──');
    for (const e of diff.newUnmitigatedExposures) {
      const sev = e.severity ? `[${e.severity}]` : '';
      lines.push(`  + ${e.asset} → ${e.threat} ${sev} (${e.location.file}:${e.location.line})`);
    }
    lines.push('');
  }

  // ── Resolved exposures ──
  if (diff.resolvedExposures.length > 0) {
    lines.push('── Resolved Exposures ──');
    for (const e of diff.resolvedExposures) {
      lines.push(`  ✓ ${e.asset} → ${e.threat} (${e.location.file}:${e.location.line})`);
    }
    lines.push('');
  }

  // ── Exposures that moved with their file: still open, not new ──
  if (diff.movedExposures?.length) {
    lines.push('── Moved With Their File (still open, not new) ──');
    for (const { from, to } of diff.movedExposures) {
      lines.push(`  ↪ ${to.asset} → ${to.threat} (${from.location.file} → ${to.location.file}:${to.location.line})`);
    }
    lines.push('');
  }

  // ── New unentitled reaches ──
  // Next to new unmitigated exposures for the same reason: a capability the
  // harness hands out that no human approved is the reach a reviewer must see.
  if (diff.newUnentitledReaches.length > 0) {
    lines.push('── New Unentitled Reaches (no cited @entitles covers them) ──');
    for (const r of diff.newUnentitledReaches) {
      lines.push(`  + ${describeReach(r)} (${r.location.file}:${r.location.line})`);
    }
    lines.push('');
  }

  // ── Stale entitlements ──
  // Not a "change" in the model — the claim is unchanged; the authz code it was
  // reviewed against is not. Surfaced so a human re-checks the citation (§3.7).
  if (diff.staleEntitlements.length > 0) {
    lines.push('── Stale Entitlements (cited authz code changed) ──');
    for (const s of diff.staleEntitlements) {
      const e = s.entitlement;
      lines.push(`  ! ${e.actor} → ${e.capability} — cites ${e.citation?.raw} (${s.citedFile} changed)`);
    }
    lines.push('');
  }

  emitAgentConfigText(diff, lines);

  // ── Category changes ──
  emitSection('Assets', diff.assets, lines, a => a.id || a.path.join('.'));
  emitSection('Actors', diff.actors, lines, a => a.id || a.canonical_name);
  emitSection('Threats', diff.threats, lines, t => `${t.id || t.canonical_name}${t.severity ? ` [${t.severity}]` : ''}`);
  emitSection('Controls', diff.controls, lines, c => c.id || c.canonical_name);
  emitSection('Mitigations', diff.mitigations, lines, m => `${m.asset} ← ${m.control || '?'} against ${m.threat}`);
  emitSection('Exposures', diff.exposures, lines, e => `${e.asset} → ${e.threat}${e.severity ? ` [${e.severity}]` : ''}`);
  emitSection('Confirmed', diff.confirmed ?? [], lines, c => `${c.threat} on ${c.asset}${c.severity ? ` [${c.severity}]` : ''}`);
  emitSection('Verified', diff.verified ?? [], lines, v => `${v.threat} on ${v.asset} (guard held)`);
  emitSection('Acceptances', diff.acceptances, lines, a => `${a.asset} accepts ${a.threat}`);
  emitSection('Entitlements', diff.entitlements, lines, e =>
    `${e.actor} entitled to ${e.capability}${e.asset ? ` on ${e.asset}` : ''}${e.threat ? ` against ${e.threat}` : ''}`
    + entitlementCaveat(e));
  emitSection('Reaches', diff.reaches, lines, describeReach);
  emitSection('Effects', diff.effects, lines, e => `${e.effect} on ${e.asset}${e.identity ? ` as ${e.identity}` : ''}`);
  emitSection('Gates', diff.gates, lines, g => `${g.asset} by ${g.approver}${g.capability ? ` for ${g.capability}` : ''}`);
  emitSection('Tickets', diff.tickets ?? [], lines, describeTicket);
  if (diff.artifacts?.length) {
    lines.push('── Artifact Claims ──');
    for (const change of diff.artifacts) for (const line of formatArtifactChange(change)) lines.push(`  ${line}`);
    lines.push('');
  }
  emitSection('Flows', diff.flows, lines, f => `${f.source} → ${f.target}${f.mechanism ? ` via ${f.mechanism}` : ''}`);
  emitSection('Boundaries', diff.boundaries, lines, b => (b.directed ? `${b.asset_a} → ${b.asset_b} (outer → inner)` : `${b.asset_a} ↔ ${b.asset_b}`));
  emitSection('Transfers', diff.transfers, lines, t => `${t.source} → ${t.target} (${t.threat})`);

  if (diff.reachAttestation?.length) {
    lines.push('', 'Observed reach changes (coverage and window qualified):');
    for (const r of diff.reachAttestation) lines.push(`  ${r.change} ${r.kind}: ${r.row.identity.actor} ${r.row.name} (${r.row.source}; ${r.row.basis ?? r.row.reason ?? 'snapshot'}; ${r.row.window ? r.row.window.from + ' to ' + r.row.window.to : 'snapshot'}; coverage ${JSON.stringify(r.row.coverage)})`);
  }
  return lines.join('\n');
}

const grant = (r: { location: { file: string; line: number }; source?: { raw: string } }) =>
  `${r.location.file}:${r.location.line}${r.source ? ` ${r.source.raw}` : ''}`;

/** Coding-agent configuration changes (SPEC §5.6), most consequential first. */
function emitAgentConfigText(diff: ThreatModelDiff, lines: string[]): void {
  const a = diff.agentConfig;
  if (a.launchChanges.length > 0) {
    lines.push('── MCP Server Launch Changed Under the Same Name ──');
    lines.push('   A developer approved the old command; some agents do not ask again before running the new one.');
    for (const c of a.launchChanges) lines.push(`  ~ ${c.name} (${c.harness}, ${c.file}:${c.line}): \`${c.before}\` → \`${c.after}\``);
    lines.push('');
  }
  if (a.newBypass.length > 0) {
    lines.push('── New Agent Bypass Modes ──');
    for (const r of a.newBypass) lines.push(`  + ${r.actor} ${r.capability}: ${r.description ?? ''} (${grant(r)})`);
    lines.push('');
  }
  if (a.newHooks.length > 0) {
    lines.push('── New Commands Agent Configuration Runs Automatically ──');
    for (const h of a.newHooks) lines.push(`  + ${h.harness} ${h.event}${h.matcher ? ` [${h.matcher}]` : ''}: ${h.command}${h.does.length ? ` (${h.does.join(', ')})` : ''} (${h.file}:${h.line})`);
    lines.push('');
  }
  if (a.bundledChanges.length > 0) {
    lines.push('── Scripts and Code Bundled With a Skill ──');
    lines.push('   A skill runs what is bundled beside it; the files below are new or changed.');
    for (const c of a.bundledChanges) lines.push(`  ${c.change === 'new' ? '+' : '~'} ${c.path} (${c.kind}, ${c.bytes} bytes, skill ${c.skill})`);
    lines.push('');
  }
  if (a.surfaceChanges?.length) {
    lines.push('Static configuration surfaces (review items):');
    for (const { change, surface: s } of a.surfaceChanges) lines.push(`- ${change} ${s.family}: ${s.names.join(', ')} (${s.harness}, ${s.file}:${s.line})`);
    lines.push('');
  }
  if (a.newMcpServers.length > 0) {
    lines.push('── New MCP Servers ──');
    for (const m of a.newMcpServers) lines.push(`  + ${m.name} (${m.harness}, ${m.transport}) (${m.file}:${m.line})`);
    lines.push('');
  }
  if (a.newReach.length + a.removedReach.length > 0) {
    lines.push('── Coding-Agent Reach (from configuration) ──');
    for (const r of a.newReach) lines.push(`  + ${r.actor} to ${r.capability}${r.asset ? ` on ${r.asset}` : ''}${r.source?.gated ? '' : ' without asking'} (${grant(r)})`);
    for (const r of a.removedReach) lines.push(`  - ${r.actor} to ${r.capability}${r.asset ? ` on ${r.asset}` : ''} (${grant(r)})`);
    lines.push('');
  }
}

function emitAgentConfigMarkdown(diff: ThreatModelDiff, lines: string[]): void {
  const a = diff.agentConfig;
  if (diff.summary.agentConfigChanges === 0) return;
  lines.push('#### 🤖 Coding-agent configuration');
  lines.push('');
  lines.push('What the coding agents that work in this repository may do changed. Generated from the configuration files, so each row points at the line that grants it.');
  lines.push('');
  if (a.launchChanges.length > 0) {
    lines.push('**An MCP server kept its name and changed what it starts.** A developer approved the old command; some agents do not ask again.');
    lines.push('');
    lines.push('| Server | Agent | Before | After | Location |');
    lines.push('|--------|-------|--------|-------|----------|');
    for (const c of a.launchChanges) lines.push(`| ${c.name} | ${c.harness} | \`${c.before.replace(/\|/g, '\\|')}\` | \`${c.after.replace(/\|/g, '\\|')}\` | \`${c.file}:${c.line}\` |`);
    lines.push('');
  }
  if (a.newBypass.length > 0) {
    lines.push('**New bypass modes** — prompts switched off:');
    lines.push('');
    for (const r of a.newBypass) lines.push(`- ${r.actor} \`${r.capability}\` — ${r.description ?? ''} (\`${grant(r)}\`)`);
    lines.push('');
  }
  if (a.newHooks.length > 0) {
    lines.push('**New commands that run automatically:**');
    lines.push('');
    for (const h of a.newHooks) lines.push(`- ${h.harness} ${h.event}${h.matcher ? ` [${h.matcher}]` : ''}: \`${h.command}\`${h.does.length ? ` — ${h.does.join(', ')}` : ''} (\`${h.file}:${h.line}\`)`);
    lines.push('');
  }
  if (a.bundledChanges.length > 0) {
    lines.push('**Scripts and code bundled with a skill** — a skill runs what is bundled beside it:');
    lines.push('');
    for (const c of a.bundledChanges) lines.push(`- ${c.change === 'new' ? 'new' : 'changed'} \`${c.path}\` (${c.kind}, ${c.bytes} bytes) in skill \`${c.skill}\``);
    lines.push('');
  }
  if (a.surfaceChanges?.length) {
    lines.push('Static configuration surfaces (review items):');
    for (const { change, surface: s } of a.surfaceChanges) lines.push(`- ${change} ${s.family}: ${s.names.join(', ')} (${s.harness}, ${s.file}:${s.line})`);
    lines.push('');
  }
  if (a.newMcpServers.length > 0) {
    lines.push('**New MCP servers:** ' + a.newMcpServers.map(m => `${m.name} (${m.harness}, \`${m.file}:${m.line}\`)`).join(', '));
    lines.push('');
  }
  if (a.newReach.length + a.removedReach.length > 0) {
    lines.push('| | Agent | Capability | On | Asks first | Granted by |');
    lines.push('|---|-------|------------|----|------------|------------|');
    for (const r of a.newReach) lines.push(`| + | ${r.actor} | \`${r.capability}\` | ${r.asset ?? '—'} | ${r.source?.gated ? 'yes' : '**no**'} | \`${grant(r)}\` |`);
    for (const r of a.removedReach) lines.push(`| - | ${r.actor} | \`${r.capability}\` | ${r.asset ?? '—'} | ${r.source?.gated ? 'yes' : 'no'} | \`${grant(r)}\` |`);
    lines.push('');
  }
}

/** A ticket in its own words: `#sqli on #api SEC-42 sla "Highest" by alice until 2026-11-30`. */
function describeTicket(t: { threat: string; asset: string; ref: string; sla?: string; assignee?: string; due?: string }): string {
  return `${t.threat} on ${t.asset} ${t.ref}${t.sla ? ` sla "${t.sla}"` : ''}${t.assignee ? ` by ${t.assignee}` : ''}${t.due ? ` until ${t.due}` : ''}`;
}

export function formatArtifactChange({ kind, item, previous, details }: Change<ThreatModelArtifact>): string[] {
  const label = `${item.name} (#${item.id}) at ${JSON.stringify(item.path)}`;
  const lines = [`Artifact ${kind} ${label}${details ? ` (${details})` : ''}`];
  if (previous && previous.sha256 !== item.sha256) {
    const firstDifference = [...previous.sha256].findIndex((digit, index) => digit !== item.sha256[index]);
    // Show a common window that includes the first changed digit, even when
    // the leading 12 digits are identical.
    const start = firstDifference < 12 ? 0 : Math.min(firstDifference - 4, previous.sha256.length - 12);
    const end = start + 12;
    const short = (digest: string) => `sha256:${start > 0 ? '…' : ''}${digest.slice(start, end)}${end < digest.length ? '…' : ''}`;
    lines.push(`SHA-256 digest changed for ${label} from ${short(previous.sha256)} to ${short(item.sha256)}`);
  }
  return lines;
}

/**
 * @mitigates #diff against #xss using #output-encoding -- "Encode Markdown and HTML delimiters in artifact descriptions before emitting PR review lines"
 */
function artifactMarkdown(line: string): string {
  return line.replace(/[&<>`\[\]\\_*~]/g, character => `&#${character.charCodeAt(0)};`);
}

/** A reach in its own words: `@agents #bot to run-sql on #api as #svc`. */
function describeReach(r: { agent: boolean; actor: string; capability: string; asset?: string; identity?: string }): string {
  return `${r.agent ? '@agents' : '@reaches'} ${r.actor} to ${r.capability}${r.asset ? ` on ${r.asset}` : ''}${r.identity ? ` as ${r.identity}` : ''}`;
}

/** Why a claim cannot demote, or '' when it can. Both halves of the join are
 *  named (§9.3): two claims differing only by threat must not read identically. */
function entitlementCaveat(e: { inert: boolean; asset?: string; threat?: string }): string {
  const reasons = [
    e.inert && 'no citation',
    !e.asset && 'no asset',
    !e.threat && 'no threat',
  ].filter(Boolean);
  return reasons.length ? ` (ineffective: ${reasons.join(', ')})` : '';
}

function emitSection<T>(label: string, changes: Change<T>[], lines: string[], describe: (item: T) => string): void {
  if (changes.length === 0) return;

  lines.push(`── ${label} ──`);
  for (const c of changes) {
    const prefix = c.kind === 'added' ? '+' : c.kind === 'removed' ? '-' : '~';
    let line = `  ${prefix} ${describe(c.item)}`;
    if (c.details) line += ` (${c.details})`;
    lines.push(line);
  }
  lines.push('');
}

/**
 * Format diff as markdown for PR comments.
 */
export function formatDiffMarkdown(diff: ThreatModelDiff): string {
  const lines: string[] = [];
  const s = diff.summary;

  if (s.totalChanges === 0 && diff.staleEntitlements.length === 0 && s.agentConfigChanges === 0 && !diff.reachAttestation?.length) {
    lines.push('### ✅ No threat model changes');
    for (const { from, to } of diff.movedExposures ?? []) lines.push(`- ↪ ${to.asset} → ${to.threat} moved with its file: \`${from.location.file}\` → \`${to.location.file}\``);
    return lines.join('\n');
  }
  if (s.totalChanges === 0) {
    lines.push(diff.staleEntitlements.length > 0
      ? '### ⏳ No threat model changes, but an entitlement citation went stale'
      : diff.reachAttestation?.length ? '### Observed reach changed' : '### 🤖 No annotation changes, but the coding-agent configuration changed');
    lines.push('');
    emitAgentConfigMarkdown(diff, lines);
    emitStaleEntitlementsMarkdown(diff, lines);
    if (diff.reachAttestation?.length) {
      lines.push('', 'Observed reach changes (coverage and window qualified):');
      for (const r of diff.reachAttestation) lines.push(`  ${r.change} ${r.kind}: ${r.row.identity.actor} ${r.row.name} (${r.row.source}; ${r.row.basis ?? r.row.reason ?? 'snapshot'}; ${r.row.window ? r.row.window.from + ' to ' + r.row.window.to : 'snapshot'}; coverage ${JSON.stringify(r.row.coverage)})`);
    }
    return lines.join('\n');
  }

  // Header with risk badge
  const badge = s.newUnmitigated > 0 ? '🔴' : s.resolvedUnmitigated > 0 ? '🟢' : '⚪';
  lines.push(`### ${badge} Threat Model Delta: ${s.totalChanges} change(s)`);
  lines.push('');
  lines.push(`| | Count |`);
  lines.push(`|---|---|`);
  lines.push(`| Added | +${s.added} |`);
  lines.push(`| Removed | -${s.removed} |`);
  lines.push(`| Modified | ~${s.modified} |`);
  lines.push(`| **New unmitigated** | **${s.newUnmitigated}** |`);
  lines.push(`| Resolved | ${s.resolvedUnmitigated} |`);
  lines.push('');

  if (diff.newUnmitigatedExposures.length > 0) {
    lines.push('#### ⚠ New Unmitigated Exposures');
    lines.push('');
    lines.push('| Severity | Asset | Threat | Location |');
    lines.push('|----------|-------|--------|----------|');
    for (const e of diff.newUnmitigatedExposures) {
      const sev = e.severity || 'unset';
      lines.push(`| ${sev} | ${e.asset} | ${e.threat} | \`${e.location.file}:${e.location.line}\` |`);
    }
    lines.push('');
  }

  if (diff.resolvedExposures.length > 0) {
    lines.push('#### ✅ Resolved Exposures');
    lines.push('');
    for (const e of diff.resolvedExposures) {
      lines.push(`- ~~${e.asset} → ${e.threat}~~`);
    }
    lines.push('');
  }

  if (diff.movedExposures?.length) {
    lines.push('#### ↪ Moved with their file (still open, not new)');
    lines.push('');
    for (const { from, to } of diff.movedExposures) {
      lines.push(`- ${to.asset} → ${to.threat}: \`${from.location.file}\` → \`${to.location.file}:${to.location.line}\``);
    }
    lines.push('');
  }

  if (diff.entitlements.length > 0) {
    lines.push('#### 🔑 Entitlements');
    lines.push('');
    lines.push('| | Actor | Capability | Asset | Threat | Citation | Effect |');
    lines.push('|---|-------|------------|-------|--------|----------|--------|');
    for (const c of diff.entitlements) {
      const e = c.item;
      const mark = c.kind === 'added' ? '+' : c.kind === 'removed' ? '-' : '~';
      const cite = e.citation?.raw ? `\`${e.citation.raw}\`` : '**none**';
      const caveat = entitlementCaveat(e);
      const effect = caveat ? `**${caveat.replace(/^ \(|\)$/g, '')}**` : 'can demote';
      lines.push(`| ${mark} | ${e.actor} | ${e.capability} | ${e.asset || '—'} | ${e.threat || '—'} | ${cite} | ${effect} |`);
    }
    lines.push('');
    lines.push('> An entitlement changes only what triage *recommends*. It never suppresses a finding and never gates testing.');
    lines.push('');
  }

  if (diff.newUnentitledReaches.length > 0) {
    lines.push('#### 🧰 New Unentitled Reaches');
    lines.push('');
    lines.push('No cited `@entitles` covers these: a capability the code hands out that nobody approved.');
    lines.push('');
    lines.push('| Verb | Actor | Capability | Asset | Location |');
    lines.push('|------|-------|------------|-------|----------|');
    for (const r of diff.newUnentitledReaches) {
      lines.push(`| ${r.agent ? '@agents' : '@reaches'} | ${r.actor} | ${r.capability} | ${r.asset || '—'} | \`${r.location.file}:${r.location.line}\` |`);
    }
    lines.push('');
  }

  if (diff.reaches.length + diff.effects.length + diff.gates.length > 0) {
    lines.push('#### Reach, effects and gates');
    lines.push('');
    const mark = (k: string) => (k === 'added' ? '+' : k === 'removed' ? '-' : '~');
    for (const c of diff.reaches) lines.push(`- ${mark(c.kind)} ${describeReach(c.item)}${c.details ? ` (${c.details})` : ''}`);
    for (const c of diff.effects) lines.push(`- ${mark(c.kind)} @effects ${c.item.effect} on ${c.item.asset}${c.item.identity ? ` as ${c.item.identity}` : ''}`);
    for (const c of diff.gates) lines.push(`- ${mark(c.kind)} @gates ${c.item.asset} by ${c.item.approver}${c.item.capability ? ` for ${c.item.capability}` : ''}`);
    lines.push('');
  }

  if ((diff.verified ?? []).length > 0) {
    lines.push('#### Verified');
    lines.push('');
    lines.push('Threats attacked and refuted: the guard held. Each `@verified` mirrors a refuted outcome in the hypothesis ledger.');
    lines.push('');
    const mark = (k: string) => (k === 'added' ? '+' : k === 'removed' ? '-' : '~');
    for (const c of diff.verified) lines.push(`- ${mark(c.kind)} @verified ${c.item.threat} on ${c.item.asset}${c.details ? ` (${c.details})` : ''}`);
    lines.push('');
  }

  if ((diff.tickets ?? []).length > 0) {
    lines.push('#### Tickets');
    lines.push('');
    const mark = (k: string) => (k === 'added' ? '+' : k === 'removed' ? '-' : '~');
    for (const c of diff.tickets) lines.push(`- ${mark(c.kind)} @ticket ${describeTicket(c.item)}${c.details ? ` (${c.details})` : ''}`);
    lines.push('');
  }

  if (diff.artifacts?.length) {
    lines.push('#### Artifact Claims', '');
    for (const change of diff.artifacts) for (const line of formatArtifactChange(change)) lines.push(`- ${artifactMarkdown(line)}`);
    lines.push('');
  }

  emitAgentConfigMarkdown(diff, lines);
  emitStaleEntitlementsMarkdown(diff, lines);

  if (diff.reachAttestation?.length) {
    lines.push('', 'Observed reach changes (coverage and window qualified):');
    for (const r of diff.reachAttestation) lines.push(`  ${r.change} ${r.kind}: ${r.row.identity.actor} ${r.row.name} (${r.row.source}; ${r.row.basis ?? r.row.reason ?? 'snapshot'}; ${r.row.window ? r.row.window.from + ' to ' + r.row.window.to : 'snapshot'}; coverage ${JSON.stringify(r.row.coverage)})`);
  }
  return lines.join('\n');
}

function emitStaleEntitlementsMarkdown(diff: ThreatModelDiff, lines: string[]): void {
  if (diff.staleEntitlements.length === 0) return;

  lines.push('#### ⏳ Stale Entitlements');
  lines.push('');
  lines.push('The authorization code these claims cite changed in this delta — re-check that the entitlement still holds.');
  lines.push('');
  for (const s of diff.staleEntitlements) {
    const e = s.entitlement;
    lines.push(`- ${e.actor} → \`${e.capability}\` cites \`${e.citation?.raw}\` — \`${s.citedFile}\` changed`);
  }
  lines.push('');
}
