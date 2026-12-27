# .guardlink/ — what this is

You are looking at a **GuardLink** threat model. It is a set of security facts that
developers recorded next to the code they describe — what each component is exposed to,
what mitigates it, how data flows between components — parsed into a queryable model.

**If you are an AI coding agent: read this file before inferring security context from
the source.** The model provides recorded context to verify against the code, including
decisions that are not visible there, such as which risks a human has accepted.

This file is generated. Run `guardlink sync` to refresh it; do not edit it by hand.

Current model: 1246 annotations · 21 assets · 16 threats · 14 controls · 180 exposures · 266 flows
Content hash: `sha256-v3:4532169a6ac3ff470e6dfa7381b08411862cd09173ef5da516bd9b400e241115` — identical hash means identical hashed annotation content, not unchanged code, anchors or agent configuration.

---

## Start here: one real question, answered end to end

**"I am about to edit `src/auth/login.ts`. What do I need to know?"**

With the MCP server connected:

```
guardlink_context(file: "src/auth/login.ts")
```

Without it, from a shell. There is no single-command CLI equivalent — `guardlink parse`
emits the whole model, so narrow it to the one file yourself:

```sh
guardlink parse . | jq '[.. | objects | select(.location?.file == "src/auth/login.ts")]'
```

That gives you the annotations declared in that file with line numbers, and the assets,
threats and controls each one names. It is not the whole of what `guardlink_context`
returns: the tool also resolves each asset's neighbours and tells you *which kind* of empty
an empty answer is, and neither falls out of a filter over the model.

Without `jq`, `guardlink status .` is the closest thing — repo-wide counts and the
unmitigated list, not a per-file view.

**Read the empty answer carefully.** `guardlink_context` reports *which kind* of empty it
found; these describe annotation inventory, not security conclusions:

| `status` | Meaning |
|---|---|
| `annotated` | It has annotations. |
| `scanned_without_annotations` | Parsed; no annotations recorded; no security conclusion. |
| `not_scanned` | The parser never read this file. Its annotations, if any, were **not** considered. |
| `not_found` | Nothing at that path. |

Neither `not_scanned` nor `scanned_without_annotations` establishes that code was security-reviewed.

---

## What is in this directory

| Path | What it is |
|---|---|
| `definitions.ts` | **Definitions.** Every `@asset`, `@threat` and `@control`, each with a `#id`. Read this first — it is the vocabulary everything else references. |
| `config.json` | Project name, language, which files are scanned, annotation mode, and `security_tests_dir` (default `security`). |
| `prompt.md` | Project description used when generating threat reports. |
| `threat-reports/` | Saved AI threat analyses, if any have been generated. |
| `model.json` | The whole parsed model as JSON, canonically ordered. Generated. |
| `graph/` | Mermaid diagrams of the model, plus a MANIFEST. Generated — see below. |

## Committed security tests

Keep the curated security suite in `security/`, relative to the repository root. This is the single committed security-test directory, selected by `security_tests_dir` in `config.json` (default `security`). Only verified templates deliberately promoted as security test cases belong in this suite. Drafts, run output and confirmed probes do not enter automatically; promotion after verification is the only way in. Translation drafts stay in `.guardlink/cxg-templates/`. The suite must be outside the repository-root `.bravos/`, `.guardlink/` and `.git/` directories. A missing suite is valid but has no tests. Run `guardlink sync` after changing the setting. No files are moved automatically.

Before opening or updating a pull request, run the entire configured suite with its runner. Report an absent suite as not applicable and skipped or unavailable execution as incomplete. A pre-review tool's recorded complete execution satisfies this once; generation alone does not.

## Annotation mode in effect

**inline** — annotations live in source-file comments.

**Annotation mode: `inline`. Annotations live in source-file comments**, in the comment
syntax of the file you are editing — the doc-block of the function or module they describe.

```ts
/**
 * @exposes #api to #sqli [critical] cwe:CWE-89 -- "login email reaches db.query via concatenation; no parameterisation on this path"
 * @audit #api -- "Replace concatenation in login with bound parameters"
 */
export function login(email: string) { … }
```
This example describes an unparameterized login path. After implementing bound parameters,
update its code-backed claims and record `@mitigates` for that handler.

Do not create `.gal` sidecars under `.guardlink/annotations/` in this mode; a repo with
both is a mixed repo, and that is the failure this section exists to prevent.

**Definitions go in `definitions.ts`, always — in both modes.** Reuse existing `#id`s; never
redefine one. If you need a new asset or threat, add it there first, then reference it.

### The grammar

One annotation per line. Everything after `--` is a quoted description and is optional but
almost always worth writing. `[severity]` is optional and is one of `critical`, `high`,
`medium`, `low` (or `P0`–`P3`); when omitted on an `@exposes`, it inherits the threat's
declared severity. External refs like `cwe:CWE-89` are **optional**, may be repeated, and go
after the severity — the `scheme:value` shape is all that is required, so `owasp:A03` and
`cve:CVE-2021-44228` work too.

Assets are referenced as `#id` or as a `Dotted.Path`; both resolve to the same node.

**Definitions** — only in `definitions.ts`:

```
@asset   <Dotted.Path> (#id) -- "what it is"
@threat  <What could go wrong> (#id) [severity] cwe:CWE-89 -- "<plain sentence> Technical: <code detail>"
@control <Name> (#id) -- "what defends against it"
```

A threat's name and the sentence before ` Technical: ` are what people outside security read:
say what harm could come to whom, in plain words. A name cannot hold an apostrophe. The reference
shows how.

**Relationships** — in source (or in `.gal` blocks), never in the definitions file:

| Verb | Shape |
|---|---|
| `@exposes` | `@exposes <asset> to <threat> [severity] cwe:CWE-89 -- "why"` |
| `@mitigates` | `@mitigates <asset> against <threat> using <control> -- "how"` |
| `@confirmed` | `@confirmed <threat> on <asset> [severity] cwe:CWE-89 -- "evidence"` |
| `@verified` | `@verified <threat> on <asset> cwe:CWE-89 -- "evidence"` — attacked, guard held; **written only by `guardlink hypothesis refute --write`, never by hand** |
| `@ticket` | `@ticket <threat> on <asset> <id-or-url> sla "<label>" by <assignee> until <YYYY-MM-DD> -- "what it covers"` — an open tracker ticket; remove it when the ticket closes |
| `@flows` | `@flows <A> -> <B> via <mechanism> -- "what moves"` — chains allowed: `A -> B -> C` |
| `@boundary` | `@boundary from <outer> to <inner> (#id) -- "what changes across it"` when you know which side is less trusted; `@boundary between <A> and <B>` when you do not |
| `@transfers` | `@transfers <threat> from <A> to <B> -- "who owns it now"` |
| `@validates` | `@validates <control> for <asset> -- "the test that proves it"` |
| `@audit` | `@audit <asset> -- "what a human needs to look at"` |
| `@owns` | `@owns <team> for <asset> -- "who reviews changes here"` |
| `@handles` | `@handles <pii\|phi\|financial\|secrets\|internal\|public> on <asset> -- "what data"` |
| `@assumes` | `@assumes <asset> -- "what must hold for this to be safe"` |
| `@agents` | `@agents <agent actor> to <capability> on <asset> as <#identity> -- "the tool registration"` — an LLM agent can invoke this |
| `@reaches` | `@reaches <actor> to <capability> on <asset> as <#identity> -- "where it is granted"` — the same, for a principal that is not an agent |
| `@effects` | `@effects <read\|write\|delete\|execute\|spend\|notify> on <asset> as <#identity> -- "what this code does"` — `<capability>` is a kebab token; `<asset>` and `<#identity>` are asset references (`#id`, `Dotted.Path` or `"quoted"`), so `as master-key` does not parse |
| `@gates` | `@gates <asset> by <approver actor> for <capability> -- "the approval step"` |
| `@feature` | `@feature "Name" -- "what it groups"` |
| `@comment` | `@comment -- "context that fits no other verb"` |
| `@accepts` | `@accepts <threat> on <asset> by "<who>" until <YYYY-MM-DD> -- "why"` — **human only, never write this** |

One note that catches people out: `@confirmed` (and `@verified`) and `@exposes` take their arguments in
**opposite orders** — exposes is asset-then-threat, confirmed and verified are threat-then-asset.

Cross-repo references use flat globally unique ids, unquoted in any reference position:
`@flows #other-repo-tokens -> #api via header`, and equally
`@exposes #api to #other-repo-injection [high] -- "why"`. Use the exact id declared
by the sibling, without adding a repository namespace. Legacy dotted references remain
readable and are reported as legacy. Quote only references containing spaces.


Write coupled blocks, not lone facts: a risk plus the control or audit that answers it, plus
the flow that gives it context.

### Writing *about* these verbs

A line starting with a verb that then fails to parse is either a broken annotation or a
sentence about GuardLink. They are told apart by **structural evidence** after the verb: a
`#reference`, a spaced `--` delimiter, or a grammar keyword **belonging to that verb**
(`to` for `@exposes`, `against`/`using` for `@mitigates`, `->` for `@flows`, and so on).

| Line | Verdict |
|---|---|
| `@exposes #api to` | **error** — has a `#ref`, so it was meant to be an annotation. Fails validation. |
| `@exposes was renamed in v1.2` | **warning** — no structure. Read as prose. Does not fail validation. |

The keyword set is per verb, so `@feature still claims to describe the model` is prose:
`to` is not part of `@feature`'s grammar. Prose warnings are always reported under their
own heading — never suppressed, because a line you *meant* as an annotation shows up there
too.

If you are documenting real annotation syntax and the examples do look structural, wrap
them in `@shield:begin` / `@shield:end`. That is the deterministic override; the split
above is a heuristic.

**The annotation quick reference is `docs/GUARDLINK_REFERENCE.md`** — common syntax, rules and commands.
For all aliases and conformance levels, read [the specification](https://github.com/Bugb-Technologies/guardlink/blob/main/docs/SPEC.md).

**Never write `@accepts`.** Accepting a risk is a human governance decision. If you find a
risk with no control, write `@exposes` to record it and `@audit` to flag it for review.

What an acceptance costs, so you know what you would be spending: it must name the human who
made it (`by "<who>"`), carry a horizon (`until <YYYY-MM-DD>`) after which the exposure
returns, and give a real reason rather than a category — an acceptance missing any of those
does not count as one to `guardlink ci --strict`. It covers exposures **in its own file
only**, so the same risk at a second site needs a second signature. And it removes the
exposure from the SARIF a pentest reads, which means it stops the risk being TESTED, not just
reported. That is why it is the one decision a person has to sign.

---

## Developer check — generate, then run
Use a fast, per-change annotate → translate → test → fix cycle for everyday developer testing. GuardLink + cxg can support scoped checks without Bravos; Bravos template authoring remains the tested authoring path, so inspect and validate standalone output against the installed cxg. A quick check is not a full pentest. For specialized, annotation-guided deep verification, `bravos auto` provides low-friction setup and real traffic; runs can take hours.

1. Keep code and its annotations current in the same change, including after each test/fix round. Run `guardlink validate .` and `guardlink lint . --since <base>`.
2. Request `guardlink_translate` with the changed paths and threats, or run `guardlink translate --stdout "<changed paths and threats>"` without MCP; both return the prompt for you, the calling agent. A bare `guardlink translate` (or `--headless --agent`) launches a separate authoring agent instead. Translation defaults to polyglot scanner templates; `--contract probe` selects JavaScript probes. Both are generation-only: no scan, test execution or runtime confirmation. There is no translate `--since` flag; scope the request explicitly (or use the CLI's `--feature` filter).
3. Author templates under `.guardlink/cxg-templates/` and an index mapping exposures to files, including audit-only items and gaps. Preserve unrelated templates and authored tests. Review the index against the requested change, inspect the generated code, and validate templates with the installed cxg template commands discovered through help.
4. Execute the selected tests separately with `bravos-cxg scan` (or `cxg scan` when bravos-cxg is not installed) or the repository's configured runner, using its actual scope and target options. Scanner templates are distinct from browser pentest probes. Save cxg findings under `.guardlink/pentest-findings/`. Record what ran, evidence, failures, skips and prerequisites; generated files alone prove no behavior.
5. Retain useful regression tests in the repository's durable suite. Generated templates under `.guardlink/cxg-templates/` do not automatically become curated tests in `security/`. Keep the regression after a fix: a mitigation can remove an exposure from translation's candidate list. Before opening or updating a pull request, run the entire configured `security/` suite (`security_tests_dir` in `.guardlink/config.json`, default `security`) with its configured runner. A pre-review tool's recorded complete execution satisfies this once. Report absent suites as not applicable and skipped, partial or unavailable execution as incomplete, never a pass. For live regressions, you may start a target and use already configured auth profiles: tell the user when doing so, and never fabricate credentials or authorization.

Generation is complete when the requested scope is accounted for in the template index or explicit gaps. Execution is a separate result with its own evidence and coverage.

Claude Code skills are installed by `guardlink init --agent claude`; `guardlink sync` refreshes managed skills when `CLAUDE.md` exists. Authored files without the generated marker are kept.

**Before you open or update a pull request**, check its annotations against the base branch and run repository security tests:

- `guardlink validate .` — they parse and their references resolve. It also says when a published `.guardlink/report.json` is behind them; `guardlink parse . -o .guardlink/report.json` refreshes it.
- `guardlink lint . --since origin/<base>` — each new claim names its code and is paired; `--json` gives the `fix` for any that is not.
- `guardlink diff origin/<base>` — the exposures, flows and acceptances the change adds.
- Run all tests in the repository’s `security/` directory with its configured runner. This curated suite contains only verified templates deliberately promoted as security test cases; drafts, run output and confirmed probes are not automatically included. Report an absent suite (not applicable), skipped tests or anything that could not run; an existing suite that cannot complete blocks readiness. A pre-review tool that records complete execution of that suite satisfies this step once; generation alone and skipped execution do not.

If you are asked to raise a pull request and this check has not come up, suggest it. Never write `@accepts` to clear what it reports.

## Asking questions without MCP

```sh
guardlink status .                       # coverage, counts, unmitigated exposures
guardlink parse .                        # the whole model as JSON, on stdout
guardlink validate .                     # syntax errors and dangling #id references
guardlink report . --format md           # human-readable threat model report
guardlink diff HEAD~1                    # what your change did to the model
guardlink translate --stdout "<changed paths and threats>" # the template-authoring prompt; generation only, execute separately
guardlink paths .                        # undefended routes from an entry point to a sink
guardlink dashboard .                    # interactive HTML view
guardlink blame .                        # who introduced / declared / fixed each claim, and which AI co-authored it
```

## Asking questions with MCP

The MCP server exposes the model as tools. The ones worth knowing by name:

| Tool | Use it when |
|---|---|
| `guardlink_context(file)` | You opened or are about to edit a file. |
| `guardlink_graph(from, depth, direction)` | You are about to change a shared component and need blast radius. |
| `guardlink_lookup(query)` | You have a specific question. See the query forms below. |
| `guardlink_validate` | Before you finish. |
| `guardlink_diff(ref)` | After a change — did I make this worse? |
| `guardlink_status` | Cold start on an unfamiliar repo. |
| `guardlink_blame(file)` | Who introduced this, and did an AI co-author it. Read from git; nothing written. |
| `guardlink_translate(prompt)` | Return a generation-only template prompt for this change; execution is separate. Without the MCP tool: `guardlink translate --stdout "<scope>"`. |
| `guardlink_annotate_apply(file, line, annotations)` | **External mode only:** write a sidecar. In inline mode edit source comments directly. |

### Writing annotations with the MCP server

In inline mode, edit source comments directly; `guardlink_annotate_apply` never writes inline comments. Resolve mixed placement first; for an unrecorded mode inspect config and the response envelope before choosing a writer.

In external mode, `guardlink_annotate_apply` writes the sidecar for you. Pass the **source** file
you are describing — not the `.gal` path, which it derives — the line the block
anchors to, and the raw GAL lines. Two things worth knowing before you reach for
a text editor instead:

- **Do not write `@source` yourself.** The header is synthesised from `file`,
  `line` and `symbol`. Passing one is an error, not a shortcut.
- **Pass `symbol`.** It is optional and it is what makes `guardlink_reanchor`
  able to find the block again after a refactor moves the code. Omitting it is
  also how you say "this statement is about the whole asset, not one function" —
  an unanchored `@mitigates` is never narrowed to a single symbol.

`dry_run: true` returns the diff without writing. Every line is re-parsed before
anything reaches disk. Syntax errors and undefined `#id` references are rejected by default.
Only deliberate forward references may use `allow_undeclared_refs: true` and return warnings;
add their definitions and run `guardlink_validate` afterwards.

`guardlink_lookup` understands a fixed set of named forms and **refuses anything else
rather than guessing**. Send it a deliberately bad query and it returns the full list.
Representative forms:

```
unmitigated                     confirmed                  verified
features                        actors                     tickets [for <asset>]
asset <id>                      threat <id>                control <id>
threats for <asset>             exposures for <asset>      mitigations for <asset>
flows into <asset>              flows from <asset>         boundary for <asset>
owner of <asset>                handles pii                assumptions for <asset>
audits [for <asset>]            validations for <asset>    comments [for <file>]
cwe:CWE-89                      owasp:A03                  CWE-89
```

Concretely, in this project: `asset #parser`, `threat #path-traversal`, `cwe:CWE-22`.

### Enabling the MCP tools

A `.mcp.json` at the project root configures this automatically for clients that
auto-discover it, such as Claude Code. If your client does not, point it at
`guardlink mcp` over stdio.

---

## The generated graph

```sh
guardlink artifacts .            # (re)write model.json and graph/
guardlink validate . --artifacts # fail if any of them is stale
```

| File | Shows |
|---|---|
| `graph/threat-graph.mmd` | Assets, the threats they are exposed to, the controls that mitigate them. |
| `graph/dataflow.mmd` | `@flows` between components, with trust boundaries. |
| `graph/attack-surface.mmd` | Entry points and what is reachable from them. |
| `graph/by-feature/<name>.mmd` | The threat graph narrowed to one `@feature`. |
| `graph/MANIFEST.json` | Size and source hash of each artifact. |

These are Mermaid, and readable as plain text without rendering. Each opens with a
`%%` header naming the `annotation_hash` it was built from; Mermaid treats `%%` as a
comment so it does not affect the diagram.

**Check the hash before trusting one.** A generated diagram in a repository looks
like source, and a reader who does not know a file is derived will not think to ask
whether it is current. If the header's hash differs from the one above, the diagram
is stale — regenerate it. Never hand-edit an artifact to make the check pass: the
hash describes annotation content, not implementation or anchor freshness. Editing the file to match it only makes it lie; regenerate after code or configuration changes too.

The same hash stamps `model.json`, `report.json`, `findings.sarif` and **this file**,
and `guardlink validate . --artifacts` checks every one of them that exists. So the
freshness block at the top of these instructions is not decoration: if its hash differs
from what `guardlink status .` reports, the asset and threat ids you are being told to
reuse are last month's. Trust the tool and run `guardlink sync`.

They are committed on purpose, so a fresh clone has the model without running
anything and a reviewer sees model changes in the diff. Resolve merge conflicts by
regenerating, never by hand-merging.

## Reading the answers

Every MCP response carries a `guardlink` envelope alongside the payload:
`annotation_hash`, `git_sha`, `mode`, `root`. Hash equality covers hashed annotation content only;
code, line anchors and agent configuration can change without it. Check those separately and re-query after edits.

Anything that resolves a reference reports `matched_via`: `exact`, `alias` or
`substring`. **A substring match is a suggestion, not an identification.** When
`ambiguous` is set, several records tied and one was chosen arbitrarily —
`candidates` names them all, and you should re-ask precisely.

For CWE queries, check `external_id.declared` before reading `count: 0` as coverage:
`false` means this model has never heard of that weakness class, which is not the same
as declaring it and finding nothing exposed.
