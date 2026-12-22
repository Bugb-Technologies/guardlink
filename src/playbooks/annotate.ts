/**
 * The seven annotate playbooks. Each body is a complete method: purpose, phases,
 * what to write, what not to, and when to stop. They share the evidence bar.
 *
 * @comment -- "Bodies are markdown that lands verbatim in the agent prompt and in the SKILL.md; keep each one readable on its own"
 */
import type { Playbook } from './types.js';
import { EVIDENCE_BAR, LOGIC_EVIDENCE, WRITE_LAST, STOP_CONDITIONS } from './evidence.js';

const NEVER = `Never write \`@accepts\` or \`@entitles\`; preserve human-owned decisions and reproduction evidence. During an annotation-only review, flag unsupported claims with \`@audit\` for their owner; when maintaining code in the same change, correct or remove code-backed claims that the changed implementation invalidates. Preserve unchanged claims and unrelated tests. This annotation method writes no executable code.`;

export const ANNOTATE_PLAYBOOKS: readonly Playbook[] = [
  {
    id: 'map',
    kind: 'annotate',
    title: 'Map',
    summary: 'Architecture first: assets, flows, boundaries and data classes. Writes no exposures.',
    triggers: [/\bmap\b/, /\barchitecture\b/, /\bflows? only\b/, /\bdata flows?\b/, /\btrust boundar/],
    body: `## Method — Map
**Purpose.** Build the skeleton every other playbook reads: what the components are, how data moves between them, where trust changes hands, and what sensitive data each part touches. This pass writes **no \`@exposes\`** — tracing the relevant path comes before claiming a threat; persisting the graph first makes that trace reusable.

### Phase 1 — Inventory the components
Read the entry points (HTTP handlers, CLI commands, consumers, cron, listeners), the storage and the outbound calls. For each component that is not yet an asset, add one to the definitions file with a stable \`#id\` and a one-line description of what it is for. Reuse every existing id; never redefine one.

### Phase 2 — Trace the flows
For every entry point, follow the request to its sinks and write the path as \`@flows\` edges, one per hop, naming the mechanism (\`via POST./login\`, \`via pg.query\`, \`via redis.set\`). Extend the flows the model already has; do not restate them. A hop you cannot see in the code is not a hop.

### Phase 3 — Mark the trust changes
Where the caller's trust level changes — internet to app, app to database, service to service, app to vendor, code to spawned process — write a \`@boundary\` with what enforces the line (TLS termination, auth middleware, connection pooling, tokenisation). When you can see which side is less trusted, write it directed, \`@boundary from <outer> to <inner>\` — \`from Client to #api\`, \`from #api to #db\` — so a tester knows which side to probe from; write \`@boundary between A and B\` only when the direction is not visible in the code.

### Phase 4 — Classify the data
Where an asset stores, logs or forwards personal, financial, health or secret data, write \`@handles <class> on Asset\` with the fields by name. Where the code trusts something it never checks, write \`@assumes\`. Where you know the accountable team, write \`@owns\`.

### What not to write
No @exposes in this pass, and no \`@confirmed\` or \`@mitigates\` either: run the \`exploitable\` playbook next for exposures and mitigations. Only reproduction evidence can support \`@confirmed\`. ${NEVER}

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
  {
    id: 'exploitable',
    kind: 'annotate',
    title: 'Exploitable',
    summary: 'The default: trace every path, then claim only what an attacker can reach with input they control.',
    triggers: [/\bexploit/, /\breal threats?\b/, /\breachab/, /\bactually\b/, /\battacker\b/],
    body: `## Method — Exploitable
**Purpose.** Annotate code-supported hypotheses about threats an attacker can reach, with enough evidence in each description that a reader can check it without re-deriving it.

### Phase 1 — Map what you are about to claim
If the model has no flows for the code in scope, trace them first (entry point → middleware → handler → service → sink) and write the \`@flows\` and \`@boundary\` edges. You cannot claim a path you have not drawn.

### Phase 2 — Hypothesise
At every place attacker-controlled input meets a sink — a query, a shell, a template, a file path, a deserialiser, a redirect, an authorisation decision — write down a candidate: asset, threat, entry point, input, sink, and the control you expect to find.

### Phase 3 — Verify each candidate by reading the path
For every candidate, read the code from entry point to sink. Establish: does the input really reach the sink unchanged? Is there validation, encoding, parameterisation, an authorisation check, a size cap? Is it applied on this path, or only on another? Drop a candidate only when a control completely covers the attempted path; record the \`@mitigates\` naming it. For partial coverage, retain the exposure with the remaining bypass and scope the mitigation to what it covers.

### Phase 4 — Write
For each survivor, write the coupled block: the \`@exposes\` with all four evidence fields, the \`@mitigates\` where a control covers part of it, an \`@audit\` where you could not establish the path, the \`@flows\` that carry the input, and a \`@comment\` for anything a reader would need to know.

${EVIDENCE_BAR}

### What not to write
${NEVER} Do not annotate code that never touches a security boundary: formatters, pure helpers, UI layout.

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
  {
    id: 'chains',
    kind: 'annotate',
    title: 'Chains',
    summary: 'Start from the open exposures and follow the flows: what does each one let an attacker do next?',
    triggers: [/\bchain/, /\bpivot/, /\blateral\b/, /\bas deep as\b/, /\bmulti-?hop\b/, /\bescalat/],
    body: `## Method — Chains
**Purpose.** Find the threats that are not visible from any one place: an exposure that only matters because of what it reaches, and a path an attacker can walk from a small foothold to a large impact.

### Phase 1 — Start from what is already open
Take the open exposures the model lists (and any you find with the \`exploitable\` method on the way). For each one, name what the attacker holds after exploiting it: a token, a file path, a redirect, a row they should not see, a process, a queue message.

### Phase 2 — Follow the flows
From that foothold, follow the \`@flows\` out of the asset. At each next asset ask: does what the attacker now holds reach this component as trusted input? Can it read, write, execute or impersonate here? A trust boundary that the first exposure already crossed is not a defence for the second hop.

### Phase 3 — Verify the hop
Read the receiving code. Confirm the second asset treats the value as trusted (no re-validation, no re-authorisation, no origin check). Drop the hop only when the re-check covers the attempted transition; write a \`@mitigates\` naming that coverage.

### Phase 4 — Write the chain
GuardLink has no verb for "A enables B" yet, so write a chain as its parts: the \`@exposes\` at each hop with the four evidence fields, the \`@flows\` edges the foothold travels along, and a \`@comment\` at the first hop that names the whole chain in order (\`"Chain: #upload path traversal → #worker reads attacker file → #config parsed with secrets"\`). The severity of the first hop estimates the potential impact where the chain ends, within the threat's declared band. The chain and its flow edges are source-backed claims; only an exercised chain is a test result.

${EVIDENCE_BAR}

### What not to write
${NEVER} Do not invent a hop: every edge in a chain is a flow you read in the code.

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
  {
    id: 'diff',
    kind: 'annotate',
    title: 'Diff',
    summary: 'Only the files this branch changed; everything else is context.',
    triggers: [/\bchanged\b/, /\bdiff\b/, /\bpull request\b/, /\bpr\b/, /\bthis branch\b/, /\bcommit\b/],
    body: `## Method — Diff
**Purpose.** Annotate a change, not a codebase. The files listed in scope are the ones this branch touched; the rest of the model is context you read and extend but do not re-annotate.

### Phase 1 — Read the change
For each file in scope, read the diff and the surrounding function, then the callers and callees it touches. Decide whether the change adds an entry point, a sink, a flow, a trust crossing, or a control — or removes one.

### Phase 2 — Trace only what changed
Follow the new or altered path from entry point to sink with the \`exploitable\` method's evidence bar. Preserve unchanged claims. Correct or remove code-backed flow, boundary, exposure and control claims that the changed implementation invalidates, in the same change. An audit alone does not retire a stale mitigation. Preserve human-owned \`@accepts\`/\`@entitles\` and historical reproduction evidence; flag decisions that need their owner to review them. If the request also asks about chains, follow them only from the changed paths.

### Phase 3 — Write
Add the coupled block for what the change introduced: \`@exposes\` with the four evidence fields, \`@mitigates\` for a control the change added, \`@flows\` for a new hop, \`@boundary\` for a new crossing, \`@handles\` for new sensitive data. A change that touches nothing security-relevant gets nothing.

${EVIDENCE_BAR}

### What not to write
${NEVER} Do not annotate files outside the scope list. Do not re-describe an unchanged path.

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
  {
    id: 'coverage',
    kind: 'annotate',
    title: 'Coverage',
    summary: 'The files with no annotations yet, entry points first.',
    triggers: [/\bunannotated\b/, /\bcoverage\b/, /\bmissing files\b/, /\bno annotations\b/, /\bevery file\b/],
    worklistUse: `**Coverage, Phase 1, with this worklist:** it is the "entry points first" order, derived from the code rather than guessed from file names. Take the \`[none]\` and \`[file]\` handlers in the order listed — each is an entry point the model does not cover yet, and the sink classes beside it say what to trace it to. Then continue with the remaining unannotated files the way Phase 1 ranks them.`,
    body: `## Method — Coverage
**Purpose.** Review files with no recorded annotations, in the order that matters: entry points and sinks before helpers, and structure before claims.

### Phase 1 — Rank the unannotated files
The unannotated list is the annotation worklist (the prompt carries it; \`guardlink unannotated\` and \`guardlink_unannotated\` print it). Files left out of it — gitignored, generated or vendored per \`.gitattributes\`, excluded by \`.guardlink/config.json\`, minified bundles, build output, asset images — are outside this annotation worklist: do not annotate them. That exclusion says nothing about whether they were parsed or are secure. From the list, put first the files that receive input from outside (handlers, commands, consumers), then the ones that reach storage, the network or the shell, then everything else. A pure helper or a formatter may need nothing; record that decision in a \`@comment\` only when a reader would otherwise wonder.

### Phase 2 — Structure first
For each file, write the \`@flows\`, \`@boundary\` and \`@handles\` that place it in the model. Reuse existing asset ids; add a definition only for a component the model genuinely lacks.

### Phase 3 — Then claims, with the bar
Only after the file's flows are drawn, apply the \`exploitable\` method's evidence bar to its sinks. Write \`@exposes\` where all four fields hold, \`@mitigates\` where a control holds, \`@audit\` where you could not tell.

${EVIDENCE_BAR}

### What not to write
${NEVER} Do not annotate for the sake of coverage: a file with no security-relevant behaviour stays unannotated; that is not a security verdict. For routine changes use the diff method instead of repeating whole-tree coverage.

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
  {
    id: 'verify',
    kind: 'annotate',
    title: 'Verify',
    summary: 'Re-read every existing claim against the code; flag what the code no longer supports.',
    triggers: [/\bverify\b/, /\bcheck (the )?existing\b/, /\bstill (accurate|true|valid)\b/, /\bstale\b/, /\baccurate\b/, /\bre-?check\b/],
    body: `## Method — Verify
**Purpose.** The model is a set of claims about code, and code moves. Read each claim in scope against what the code does today, and record where they disagree. This pass adds no new exposures unless the verification itself reveals one.

### Phase 1 — Read each claim with its code
For every \`@mitigates\`: does the named control still exist on this path, and does it still cover the asset against that threat? For every \`@exposes\`: is the path still reachable, is the sink still there, is the severity still right? For every \`@flows\` and \`@boundary\`: does the code still move data that way?

### Phase 2 — Record the disagreements
During an annotation-only review, flag another owner's unsupported claim with an \`@audit\` on the asset beside it that says what the claim asserts, what the code now does, and what should change (\`"@mitigates names #input-validation but validateEmail() was removed in the refactor; the exposure is open again"\`). When maintaining the implementation in this same change, correct or remove its invalidated code-backed claims instead; leaving an audit beside a stale mitigation is insufficient. Preserve human-owned decisions and historical reproduction evidence, and flag those for their owner when review is needed.

### Phase 3 — Close the loop
Where the verification shows a path that is now defended, write the \`@mitigates\` that names the control. Where it shows a new sink on a known path, apply the evidence bar and write the \`@exposes\` with its pair. Then run \`guardlink verify --dry-run\` and report what it says. This checks claims, not runtime behavior.

${EVIDENCE_BAR}

### What not to write
${NEVER} Explain substantive claim corrections in the change; retain evidence provenance and unrelated history.

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
  {
    id: 'logic',
    kind: 'annotate',
    title: 'Logic',
    summary: 'Business logic: the invariants the product must keep, checked along each user journey, not only dangerous calls.',
    triggers: [/\bbusiness logic\b/, /\binvariants?\b/, /\bjourneys?\b/, /\bworkflows?\b/, /\btenan(t|cy)\b/, /\bownership\b/, /\brefunds?\b/, /\bapprovals?\b/, /\bintended\b/],
    body: `## Method — Logic
**Purpose.** Pattern methods find dangerous calls; this one finds broken rules. Read what the product promises its users, then check that the code keeps each promise on every path that could break it. A cross-tenant read, a self-approved refund, a skipped checkout step or a role granted above the granter's own are all ordinary calls made by the wrong caller, in the wrong state or in the wrong order.

### Phase 1 — Learn the intent
Read the product's intent before the code: an intent file if the repository has one (\`.guardlink/intent.md\`, or what the owners wrote in the README and docs), the roles and permission code, the data models and anything that moves money or other users' data. Write down: the actors (\`@actor\`), the assets that matter most and their data class (\`@handles\`), the rules that must never break, and what the product does on purpose that only looks dangerous. Add each rule as a threat in the definitions file with a stable id, named for what breaking it could do (\`@threat A customer could see data of another customer (#inv-tenant-isolation) [high]\`), reusing ids that exist. If nothing says what is intended, ask the owners before rating anything as critical.

### Phase 2 — Walk the journeys
For each rule, list the journeys that could break it — signup, invite, role change, checkout, refund, export, delete, admin action — and walk each one step by step from its entry point. At every step that changes state, ask what it assumes about the caller and the step before: that the caller owns the record, belongs to the tenant, holds the role, that the record is in the right state, that the amount or count is within limits, that the step is not repeated or raced.

### Phase 3 — Check each assumption in the code
For each assumption, find the check that enforces it on this path: an ownership or tenant filter in the query, a role check before the grant, a state guard before the transition, a limit before the write, an idempotency key or lock around it. A check on another path does not protect this one. A check that holds → \`@mitigates <Asset> against #inv-… using #<control>\`. A check that is missing or bypassable and meets the bar → \`@exposes <Asset> to #inv-…\`. A check you could not establish → \`@audit\`.

### Phase 4 — Write
Write the coupled block beside the code that makes the state change: the claim, its pair, the \`@flows\` of the journey, the \`@boundary\` the caller crossed, and a \`@comment\` naming the rule the code keeps. Where the code does something dangerous on purpose and the intent says so, write no exposure: write an \`@audit\` citing the intent and annotate the guard that should hold around it. Where it looks intended and nothing says so, write an \`@audit\` that asks "intended?" with your reason, for the owners to answer.

${LOGIC_EVIDENCE}

${EVIDENCE_BAR}

### What not to write
${NEVER} Do not turn a by-design feature into an exposure, or an exposure into "by design" on your own judgment: the owners decide what is intended.

${WRITE_LAST}

${STOP_CONDITIONS}`,
  },
];
