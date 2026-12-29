# GuardLink — Annotation Reference

> Canonical reference for **guardlink**. All agent instruction files point here.
> Full specification: [docs/SPEC.md](https://github.com/Bugb-Technologies/guardlink/blob/main/docs/SPEC.md)

## Quick Reference

```
DEFINE   @asset <Component.Path> (#id) -- "description"
         @threat <What could go wrong> (#id) [severity] cwe:CWE-NNN -- "<plain sentence> Technical: <code detail>"
         @control <Name> (#id) -- "description"
         @actor <Name> (#id) -- "a principal in the authz model — a role, not a person"

RELATE   @mitigates <Asset> against <#threat> using <#control> -- "how"
         @exposes <Asset> to <#threat> [severity] cwe:CWE-NNN -- "what's wrong"
         @confirmed <#threat> on <Asset> [severity] cwe:CWE-NNN -- "reproduction evidence"
         @verified <#threat> on <Asset> cwe:CWE-NNN -- "what was tried, and the guard held"
                   ^ WRITTEN BY `guardlink hypothesis refute --write` only, never by hand
         @accepts <#threat> on <Asset> by "<who>" until <YYYY-MM-DD> -- "why it is acceptable"
                   ^ HUMAN-ONLY — AI agents must use @audit instead. Needs a name, a horizon
                     and a real reason, or the gate does not count it as an acceptance
         @transfers <#threat> from <Source> to <Target> -- "who handles it"
         @entitles <#actor> to <capability> on <Asset> against <#threat> -- "by design + authz file:line"
                   ^ PROPOSED via `guardlink entitle --propose`, written only when a human accepts

REACH    @agents <#agent-actor> to <capability> on <Asset> as <#identity> -- "on the tool registration"
         @reaches <#actor> to <capability> on <Asset> as <#identity> -- "same, for a principal that is not an LLM agent"
         @effects <read|write|delete|execute|spend|notify> on <Asset> as <#identity> -- "on the code that acts"
         @gates <Asset> by <#approver-actor> for <capability> -- "on the approval step"
                   ^ all four are agent-writable; `on`, `as` and `for` are optional

TRACK    @ticket <#threat> on <Asset> <id-or-url> sla "<label>" by <assignee> until <YYYY-MM-DD> -- "what it covers"
                   ^ an open ticket in your tracker; `sla`, `by` and `until` are optional. Remove it when the ticket closes

FLOW     @flows <Source> -> <Target> [-> <Next> …] [via <mechanism>] -- "details"
         @flows <Client> -> <Asset> via GET./orders/<id> -- "an HTTP route, on its handler"
         @boundary from <Outer> to <Inner> (#id) -- "trust boundary, direction known"
         @boundary <AssetA> | <AssetB> (#id) -- "trust boundary"
         @boundary between <AssetA> and <AssetB> (#id) -- "trust boundary"

LIFECYCLE
         @validates <#control> for <Asset> -- "test evidence"
         @audit <Asset> -- "what needs review"
         @owns <team-id> for <Asset> -- "responsible team"
         @handles <pii|phi|financial|secrets|internal|public> on <Asset>
         @assumes <Asset> -- "unverified assumption"

METADATA @feature "Feature Name" -- "tag code with a feature for filtering"
         @artifact <name> (#id) sha256:<hex> file:<path> [format:<format>] [from:#parent]

COMMENT  @comment -- "security-relevant developer note"

PROTECT  @shield -- "reason"
         @shield:begin -- "reason"   ... code ...   @shield:end
```

## Severity

`[P0]` = critical, `[P1]` = high, `[P2]` = medium, `[P3]` = low

## External References

Append after severity: `cwe:CWE-89`, `owasp:A03:2021`, `capec:CAPEC-66`, `attack:T1190`

## Rules

1. **Annotate as you code.** When you write or modify security-relevant code (endpoints, auth, data access, validation, I/O, crypto, process spawning), add annotations in the same change. This is required, not optional.
2. **Define once, reference everywhere.** `@asset`, `@threat`, `@control` with `(#id)` go in `.guardlink/definitions.ts`. Relationship annotations can live inline in source comments or in standalone `.gal` files.
3. **Read definitions before adding.** Check for existing IDs first — avoid duplicates.
4. **Every `@exposes` needs a response.** Match with `@mitigates` (fix exists) or `@audit` (flag for human review). AI agents must NEVER write `@accepts` — that is a human-only governance decision. Use `@audit` instead.
5. **Use the full verb set.** `@flows` for data movement, `@handles` for data classification, `@boundary` for trust boundaries.
6. **`@entitles` is proposed, never written by hand.** An over-grant closes a real privilege escalation as by-design, so the claim goes through a review artifact: propose it (`guardlink entitle --propose`, or the `guardlink_entitlement_propose` MCP tool), and a human accepts it with `guardlink entitle` — acceptance is what writes the annotation, with their name next to it. An `@entitles` in source with no accepted proposal behind it is a validation error. The rationale must cite the authz code (`Authz: common/api/metadata.go:189`); without a `file:line` pointer the claim is **inert** — parsed but ignored — and accepting it takes an explicit acknowledgement of that. It never hides a finding and never gates testing; it only changes what triage recommends. Never propose one for an ownership question (IDOR, tenant isolation): both peers hold the capability, so entitlement cannot answer *whose object it was*.
7. **Declare what an embedded agent can reach.** When code hands an LLM agent a tool, an MCP server, file, shell or database access, write `@agents` on the registration, `@effects` on the code that acts and `@gates` on any approval step. `@reaches` is the same claim for a principal that is not an agent; naming one actor under both verbs is a validation error, because writing `@agents` about an actor is what marks it as an agent. The capability is the token an `@entitles` would use, so `guardlink lookup unentitled reaches` lists the capabilities no human approved (SPEC §3.2.1). `guardlink report` adds an **Agents and LLM Reach** section mapped to the OWASP Top 10 for LLM Applications (`--agents` writes it alone), and the dashboard's **Agents & Reach** page draws the reach map.
8. **Record tickets your tracker already holds.** `@ticket #threat on Asset SEC-42 sla "High" by owner until 2026-11-30` says a risk already has an open ticket in Jira, Linear, GitHub Issues or similar. GuardLink ships no connector: the line is the record, and removing it is how the ticket leaves the model. `sla` is the tracker's own priority word, kept verbatim. A ticket is not a control — the exposure stays open until a `@mitigates` covers it; once one does, `guardlink lint` notes it (`info`) and you choose whether to keep or remove the line. The dashboard's **Tickets** page, shown only when a `@ticket` exists, lists them with search and each pair's state; `guardlink lookup tickets` answers the same. Never invent an id, SLA, assignee or date (SPEC §3.2).
9. **Word a threat for people.** A `@threat`'s name is the title a manager or a developer outside security reads, often alone: what could go wrong, in about 8 plain words, sentence case (`A visitor could read any customer record`, not `SQL_Injection`). A name holds letters, digits, spaces, hyphens and underscores only, so write "the invoice of another customer", not "another customer's invoice": `validate` refuses the apostrophe. Its description opens with one plain sentence of 25 words or fewer on what harm could come to whom, then ` Technical: ` and the technical text, which names the code like any description. Say "could", use no acronyms or attack names before `Technical:`, and claim the worst realistic harm, no more. A threat for a rule of a security decision record opens `SDR-n Rk: <plain sentence> Technical: <the rule's own words>`; tools join it to the rule by that opening. Only `@threat` and `@exposes` (rule 10) work this way; every other verb's description describes the code. This is a recommended convention, not grammar (SPEC §2.13): a threat written otherwise stays valid. `guardlink lint` reports it as the warning `threat-not-plain` (one summary line for a whole tree, one line per threat added or reworded under `--since`), which never changes an exit code. The library's `splitThreatWording(description)` returns the plain sentence, the technical text and the record opening, so a reader never re-implements the split.
10. **Title each `@exposes` for its place.** A threat is a class, and one class occurs in many places. Open an exposure's description with a title for this one, as a vulnerability report would title it, then ` Technical: ` and the evidence: `-- "Opening the invoice page without signing in could expose every customer invoice. Technical: GET /invoices/:id reaches loadInvoice() with no session check"`. About 15 plain words: what someone could do here and what it leads to. The `#threat`, severity and `cwe:` still name the class, and the dashboard shows both. The title is outside the claim key, so adding one to a tested exposure, or rewording it, keeps the recorded result as long as the text after ` Technical: ` is unchanged (SPEC §2.13.1). An exposure with no title falls back to its threat's plain name. `guardlink lint` warns `exposes-no-title` (one summary line for a whole tree), which never changes an exit code. The library's `claimTitles(model)` returns the title, where it came from and the remaining text.

### Definitions file

`guardlink sync` uses the `definitions` path in `.guardlink/config.json` when generating instructions. That path is relative to `.guardlink/`. If the setting is absent, sync uses the detected language's default. `guardlink validate` warns when the configured file is missing.

### Artifact digests

Put one declaration per file in the doc-block next to its converter, evaluator, or loader.

```ts
/**
 * @artifact Evaluation Weights (#evaluation-weights) sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad file:"models/evaluation weights.gguf" format:gguf
 */
```

Replace the example digest with the SHA-256 of your file. Use a path relative to the project root, with forward slashes. Quote paths containing spaces. Optional formats are `gguf`, `safetensors`, and `openvino`. Add `from:#base-weights` to cite another artifact declaration in the same project.

Run `guardlink verify-artifacts .` after generating or downloading the release files. It works offline and exits 1 on a mismatch, a missing file, or an incomplete check. Use `--json` for CI output. The model and reports carry the declarations and their source locations. See [the artifact verification contract](SPEC.md#59-artifact-declarations-and-local-verification).

`guardlink diff <ref>` and `guardlink lint . --since <ref>` report added, removed, and modified artifact claims, with a separate line for each changed SHA-256 digest. The lines show the artifact name, path, and shortened old and new digests. JSON output carries the full digests.

### Release evidence packs

Save release metadata in `.guardlink/releases/<release>.json`. Use the same artifact IDs as in the project annotations. List release files in `artifacts`. GuardLink follows each `from:` reference to include its ancestors. Declare a file in `roots` when your lineage intentionally starts there.

```json
{
  "schema": "guardlink.release/v1",
  "artifacts": ["#evaluation-weights"],
  "roots": ["#base-weights"],
  "converter": {
    "repository": "https://example.org/tools/model-converter",
    "commit": "0123456789abcdef0123456789abcdef01234567"
  },
  "calibration_sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  "evaluation_runs": ["eval-001"],
  "licenses": {
    "#base-weights": "Apache-2.0",
    "#evaluation-weights": "Apache-2.0"
  }
}
```

```sh
guardlink release-pack model-v1 . --output ./model-v1-evidence
```

Run this after the model files are in place. The new directory contains `README.txt`, a CycloneDX 1.6 `ml-bom.cdx.json`, and the `threat-model.json` snapshot. Incomplete evidence still produces a pack and exits 1. The summary shows which files matched, which parent links are missing, and which fields came from your declarations. Generate a second pack at a new path to compare the files. See [the release pack contract](SPEC.md#510-release-evidence-packs).

### Standalone `.gal` Files

Use the same GAL syntax without language comment prefixes. Definitions still belong in `.guardlink/definitions.*`; `.gal` files are for externalized relationship annotations:

```text
@source file:src/auth/login.ts line:42 symbol:authenticate
@exposes #api to #xss [P1] cwe:CWE-79 -- "User bio rendered without escaping"
@audit #api -- "Review sanitization before release"
```

`@source` sets the logical code location for the following annotations until the next `@source`. `symbol:` is optional.

**Convention:** always place a `@source` directive before any annotations in a `.gal` file. Annotations that appear before the first `@source` are anchored to the `.gal` file's own physical location rather than to a source-code location, which is usually not what you want and makes dashboards / reports display the `.gal` path instead of the underlying source file.

**Sidecars need one extra step that inline annotations do not: export the model.**

```sh
guardlink parse . -o .guardlink/report.json
```

GuardLink reads `.gal` sidecars. Nothing downstream of it does. A consumer — the code graph, a
dashboard, a CI job — looks for that JSON export and, failing to find one, falls back to scraping
inline source comments itself; a `.gal` is not one of those, so it is skipped. Measured on a fresh
repository (2026-09-16): the same two `@exposes` and one `@accepts` gave `exposures 2, acceptances
1` written inline and `exposures 0, acceptances 0` written in sidecars, while the consuming surface
still reported itself *present* — a correctly annotated repository rendering a green, empty
dashboard.

Re-export whenever the annotations change. `guardlink validate .` and `guardlink status .` both
report the export as missing, stale, or carrying no provenance stamp; the three are different
answers and are reported as three, because an export with no `metadata.annotation_hash` is not
known to be current and is not known to be stale.

**An inline repository that publishes the export has the same step.** Consumers read an export in
preference to the source comments, so once `.guardlink/report.json` exists, an annotation written
inline after it reaches nobody until the export is cut again. `validate` and `status` check a
published export whatever the mode, and the agent block's pre-PR step (below, under
*Agent instruction files*) names the command. Neither writes it: a check that writes is not a check.

**A `.gal` that yields nothing now says which kind of nothing it is.** An empty sidecar
(`empty-gal`), one holding text that names no GuardLink verb (`unrecognised-gal`), and one whose
`@source` points at a file that is not on disk (`missing-gal-source`) are three different mistakes
with three different fixes, and each is a warning rather than a silent zero. A sidecar whose lines
*are* verb-shaped and fail to parse keeps its existing, more precise diagnostic
(`malformed-annotation`, `prose-like`, `unknown-verb`) instead of gaining a vaguer second one.

## When Writing Code

| Situation | Annotation |
|-----------|------------|
| Writing new endpoint/handler | Trace `@flows`, boundaries and controls; add `@exposes` plus its control or audit only when entry, input, sink and absent/bypassed control are supported |
| New service/component | `@asset` in definitions, then reference in source |
| New role / permission tier | `@actor` in definitions, then `guardlink entitle --propose` for each capability it holds by design |
| Code hands an LLM agent a tool / MCP server / file, shell or DB access | `@agents #agent to <capability> on Asset` on the registration + `@effects <effect> on Asset` where the code acts + `@gates Asset by #approver` on any approval step |
| A CI runner or service account holds a capability | `@reaches #actor to <capability> on Asset` |
| A risk already has an open ticket in your tracker | `@ticket #threat on Asset <id-or-url> sla "<label>" by <assignee> until <YYYY-MM-DD>` |
| Finding needs privilege X, and X is allowed to do that | Propose an entitlement (`guardlink entitle --propose … --rationale "by design + authz file:line"`) — do not write `@entitles` yourself |
| Security gap exists | `@exposes Asset to #threat` + `@audit Asset` |
| Threat verified exploitable | `@confirmed #threat on Asset [severity] -- "pentest/scan evidence"` |
| Threat attacked and the guard held | `guardlink hypothesis refute <file:line> --evidence "…" --write` (writes `@verified`; never write it by hand) |
| Risk with no fix yet | `@audit Asset` + `@comment` explaining potential controls. NEVER `@accepts`. |
| Implementing a fix | `@mitigates Asset against #threat using #control` |
| Processing sensitive data | `@handles pii on Asset` |
| Proprietary algorithm | `@shield:begin` ... `@shield:end` (only if human requests it) |
| Tagging code to a feature | `@feature "SSO Login" -- "Single sign-on flow"` |
| Unsure which annotation | `@comment -- "describe what you see"` |

## CLI Commands

```bash
# Core
guardlink init [dir]                    # Initialize .guardlink/ and agent instruction files
guardlink parse [dir]                   # Parse annotations → ThreatModel JSON (with reach_analysis when the model declares reach; SPEC §5.5)
guardlink status [dir]                  # Risk grade + coverage summary
guardlink validate [dir] [--strict]     # Syntax errors, dangling refs, unmitigated exposures
guardlink validate [dir] --code-graph   # Also check each @boundary, and the declared agent reach (gate-not-on-route,
                                        #   effect-unreached-by-agent, agent-tool-undeclared), against an optional code graph
                                        #   (warnings only, each a claim to check)
guardlink reach [dir] [--drafts]        # The same reach check on its own; --drafts prints draft @agents/@effects for agent tools
                                        #   with no declared reach. Prints text, writes nothing, never drafts @accepts/@entitles
guardlink lookup <query...> [-d dir]    # The guardlink_lookup forms as JSON, e.g. lookup unentitled reaches
                                        #   (--fail-on-found exits 1 when the query returns anything)
guardlink verify [dir] [targets...]     # Lock claims to the code beneath them → .guardlink/verified.json
guardlink verify-artifacts [dir] [--json]  # Check declared SHA-256 digests against local files
guardlink release-pack <release> [dir] -o <directory>  # Export model lineage, digests and threat model
guardlink ci [dir] [--strict]           # The gate: parse errors, unmitigated exposures, confirmed
                                        #   exploits, unqualified acceptances, anchor drift, stale claims
guardlink ci . --strict --severity critical,high   # Gate on risk findings at these severities only
guardlink ci . --strict --scope services/api       # Gate on findings under these paths only
guardlink ci . --min-coverage 40                   # Fail below this file coverage — gates without --strict
guardlink ci . --expiring-within 30                # Days of notice before an @accepts lapses (0 = never)

# Reports & Export
guardlink report [dir]                  # Generate threat-model.md + optional JSON
guardlink report . --agents             # Agent threat model alone: reach map, unentitled reaches, ungated mutations, OWASP LLM mapping
guardlink report . --code-graph         # Also add a measured-route column per declared reach, from an optional code graph (a claim to check)
guardlink dashboard [dir]               # Interactive, self-contained HTML dashboard (no network at render time); --code-graph adds the measured route
guardlink sarif [dir] [-o file]         # SARIF 2.1.0 for GitHub Advanced Security / VS Code; @exposes and @confirmed results carry guardlink/threatId, and @exposes results also carry guardlink/claimKey; each also carries its declared context — CWE/OWASP taxa, boundaries and assumptions on its asset, the @flows chain into it — and the run carries the flow/boundary graph (SPEC §6.6)
guardlink sarif [dir] --profile pentest [--baseline old.sarif]   # the same results, then covered exposures (guardlink/mitigated-exposure, with suppressions), one guardlink/boundary-claim per @boundary and one guardlink/agent-reach per reach and per mutating effect appended after them; every claim carries its hypothesis-ledger state; --baseline sets baselineState (SPEC §6.8)
guardlink diff [ref]                    # Compare threat model against a git ref (default: HEAD~1)
guardlink paths [dir] [--all]           # Undefended source-to-sink routes, derived from @flows (no LLM)

# AI-Powered Analysis
guardlink threat-report <fw> [focus…] [--shape full|executive|pr|audit]  # AI threat report (see frameworks below); free text is a focus, the shape is the audience
guardlink threat-reports                # List saved threat reports
guardlink annotate <prompt> [--playbook map|exploitable|chains|diff|coverage|verify|logic] [--mode inline|external]  # Launch coding agent; the playbook is the method, the prompt is scope; the gate checks the result
guardlink lint [dir] [--since <ref>] [--json]   # Check annotation evidence; with --since, check new claims and list artifact changes
guardlink hypothesis list|next|refute|confirm   # What happened when an exposure was tested (see below)
guardlink hypothesis boundaries|support|contradict   # ...and when a declared @boundary was tested
guardlink translate --stdout "<changed paths and threats>" # Print the scanner-template prompt for you to author; review/validate, then run separately
guardlink ask <query>                   # Ask questions about the threat model and codebase
guardlink config <show|set|clear>       # Manage LLM provider / CLI agent configuration

# Governance & Maintenance
guardlink review [dir]                  # Interactive review of unmitigated exposures (accept/remediate/skip)
guardlink review --list [--severity X]  # List reviewable exposures without prompting
guardlink review . --list --format json # Same, with the ids a scripted decision needs
guardlink review . --accept <id> --by "<name>" --justification "<why>" --until 2027-01-31   # all three required
guardlink review . --remediate <id> --justification "<planned fix>"
guardlink review . --from decisions.json               # {"decisions":[{id,decision,by,justification,until}]}
guardlink entitle [dir]                 # Review proposed @entitles claims (accept/reject/defer)
guardlink entitle --list [--status X]   # List entitlement proposals and their decisions
guardlink entitle --propose --actor "#ns-admin" --capability configure-archival-destination \
    --asset "#archival-fs" --threat "#path-traversal" --file common/api/metadata.go --line 189 \
    --rationale "By design: namespace config. Authz: common/api/metadata.go:189"
guardlink clear [dir] [--dry-run]       # Remove all annotations from source files
guardlink sync [dir]                    # Sync agent instruction files with current threat model
guardlink unannotated [dir]             # The annotation worklist: in-scope files with no annotations
guardlink unannotated . --excluded      # ...and each file left out, with its reason
guardlink unannotated . --json          # The whole worklist as JSON (guardlink.annotation-worklist/v1)
guardlink feature list [dir]            # List all @feature tags with stats
guardlink feature show <name>           # Show threat model for a specific feature

# Attribution (read from git; nothing written)
guardlink blame [dir] [--file f] [--json] [--identity name|email|hash]   # who introduced / declared / fixed each claim, and which AI co-authored it
guardlink parse . --blame               # same, attached to each record of the JSON model
guardlink status . --blame              # top people and AI tools by exposures introduced
guardlink report . --blame              # adds an Attribution section
guardlink dashboard . --blame           # adds an Attribution page
guardlink dashboard . --since v1.2.0    # adds a "what changed since <ref>" strip and marks new claims

# Interactive
guardlink tui [dir]                     # Interactive TUI: slash commands + AI chat
guardlink mcp                           # Start MCP server (stdio) for Claude Code, Grok Build, etc.
guardlink gal                           # Display GAL annotation language quick reference

# Feature filtering (--feature flag on report, dashboard, status, translate)
guardlink report . --feature "SSO Login"          # Report filtered to feature
guardlink dashboard . --feature "SSO,Payments"    # Dashboard filtered to features
guardlink status . --feature "SSO Login"           # Status filtered to feature
```

## The annotation worklist

`unannotated_files` — what `guardlink unannotated`, `guardlink_unannotated`, the coverage
playbook, the dashboard and file coverage count — is the **annotation worklist**: scanned files
in the annotation scope that carry no annotation. Every other file is left out with one reason,
the first that applies:

| reason | left out because |
|---|---|
| `guardlink-data` | `.guardlink/**` or a `.gal` sidecar |
| `built-in-exclude` | under the parser's own excludes (`node_modules`, `dist`, `build`, `tests`, `vendor`, `.claude/worktrees`, …) |
| `gitignored` | untracked and matched by `.gitignore` (a tracked file stays in scope) |
| `linguist-vendored`, `linguist-generated` | `.gitattributes` sets the attribute |
| `config-exclude` | `.guardlink/config.json` `exclude` matches it |
| `asset` | an image, font, audio or video file |
| `unsupported-extension` | GuardLink reads no comments in that file type |
| `outside-config-include` | `.guardlink/config.json` has an `include` and none of it matches |
| `generated-output` | a source map, a `*.min.js`/`*.min.css` bundle, or Next.js build output (`_next/`, and a directory holding `_next/` beside its HTML) |
| `asset` | an SVG under an asset directory (`assets/`, `public/`, `static/`, `images/`, `icons/`, …) |
| `not-scanned` | listed by git but not reached by the scan (a link to a file scanned at its own path) |

`include` and `exclude` patterns read like `.gitignore`: a pattern without `/` (`dist`,
`*.min.js`) matches at any depth, one with `/` is relative to the root, and a matched directory
covers everything under it. The last two defaults can be overridden: `-linguist-generated` in
`.gitattributes` keeps a file the generated rule would drop, and
`"worklist": { "keep": ["templates/**/*.svg"] }` in `.guardlink/config.json` keeps any path the
generated-output or asset-SVG rule would drop. SVG is not excluded as a format, since an SVG can be a
template.

**Another checkout nested in the tree is not scanned at all.** Claude Code's desktop app keeps one
git worktree per session under `.claude/worktrees/<name>/`, a full copy of the repository with its
own `.guardlink/definitions.ts`; parsed as source, it reported every definition id as a duplicate
and every exposure twice. The parser, `clear`, the worklist, the scan fingerprint, `init`'s scope
detection, agent-config discovery and the analyst's `search_codebase` all skip, wherever it sits:
`.claude/worktrees/`, and any directory holding a `.git` **file** — the marker git writes for a
linked worktree (under `.worktrees/`, `worktrees/` or anywhere else) and for a submodule. A
repository root has a `.git` directory, which marks nothing, so a folder of repositories still
reads them all; and the root being scanned is never tested, since the scan may itself be running
inside a worktree. git takes the same view: `ls-files` lists a nested checkout as one `dir/` entry
and never descends. The rule lives in `src/parser/nested-checkouts.ts` and nowhere else.

**Discovery is not narrowed.** A file left out is still parsed: an annotation already written in
it stays in the model, and the file stays in `annotated_files`. The model records the scanned files
it left out in `annotation_scope`. `guardlink unannotated --json` adds the repository's other files,
so a consumer planning annotation work gets one partition (`worklist`, `annotated`, `excluded` with
`reason`, `detail` and `annotated: true` where a left-out file declares annotations) and applies no
scope policy of its own. Outside a git work tree `view` is `walk` and `.gitignore` and
`.gitattributes` are not read.

## Playbooks, the evidence bar and the gate

`guardlink annotate` and `guardlink threat-report` used to leave the method to whoever typed the
prompt: "annotate all the threats" got a shallow pass and only an expert prompt got a deep one.
Now the tool owns the method and the prompt supplies scope and intent.

**Annotate playbooks** (`--playbook`, or inferred from the prompt by rule and announced on stderr;
`exploitable` when nothing matches):

| id | what it does |
|---|---|
| `map` | Architecture first: assets, flows, boundaries, data classes. Writes no `@exposes`. |
| `exploitable` | Default. Map → hypothesise → verify each path by reading it → write. |
| `chains` | Start from the open exposures, follow the flows, ask what each enables next. |
| `diff` | Only the files this branch changed (`--since <ref>`, default HEAD). |
| `coverage` | The unannotated files, entry points first, structure before claims. |
| `verify` | Re-read every existing claim against the code; flag what no longer holds. |
| `logic` | Business invariants: learn the product's intent, walk each user journey, check every state change is guarded for owner, tenant, role, state and limits. |

**The evidence bar**, shared by every playbook: an `@exposes` must name the entry point, the
attacker-controlled input, the sink and the absent control, in the code's own names. What cannot
meet the bar is written as `@audit`. Severity never outranks the threat's declared severity;
within the band, rate the instance by impact, reach and ease, and say why when you rate it lower
(`lint` notes an unexplained lower rating at level `info`, `exposes-severity-unexplained`).
A `@threat` the run adds or rewords gets the warning `threat-not-plain` when its name or its
description has no plain wording (rule 9 above); a warning never fails the gate.
`@confirmed` needs evidence in hand. `@accepts` and `@entitles` are never written by an agent, and `@verified` only by `hypothesis refute --write`.

**Intent and invariants.** Pattern playbooks find dangerous calls; the `logic` playbook finds
broken rules. It reads the product's intent first (an intent file such as `.guardlink/intent.md`,
or the owners' README), records actors (`@actor`), the assets that matter (`@handles`), and each
rule that must never break as a threat named for what breaking it could do
(`@threat A customer could see data of another customer (#inv-tenant-isolation) [high]`).
For a logic claim the sink is the state change and the absent control is the missing ownership,
tenant, role, state or limit check. Something the product does on purpose is not an exposure:
cite the intent in an `@audit`, or ask "intended?" in one when nothing says so. The owners decide.

**The gate.** When a terminal agent returns, `guardlink annotate` parses the tree, finds what the
run added, and lints it against the bar. Violations are sent back to the agent once
(`--gate-retries`); what still fails is removed from the tree and printed so nothing is lost, and
the command exits 1. `--no-gate` skips it. `guardlink lint . --since HEAD` runs the same check
for a session the CLI did not launch; without `--since` it lints the whole tree and does not
hold a person's `@accepts` against them.

**Report shapes** (`--shape`): `full` (the framework's own structure), `executive` (one page),
`pr` (what this change adds), `audit` (controls, evidence, owners). Every report ends with a
````json guardlink-findings```` block the dashboard and the CLI read; ids that name nothing in
the model are reported on stderr.

**Skills.** `guardlink init` writes each playbook as `.claude/skills/guardlink-<kind>-<id>/SKILL.md`
so a developer's own agent session runs the same method. A skill file without the generated marker
is treated as authored and left alone.

## Hypotheses (`guardlink hypothesis`)

An `@exposes` is a hypothesis; `@confirmed` is the hypothesis with evidence. The third state —
tested and **not** exploitable — used to have nowhere to go: the exposure stayed open forever or
was deleted with the reasoning. `.guardlink/hypotheses.json` (schema `guardlink.hypotheses/v1`)
records what happened when an exposure was tested, keyed by the claim key, with the evidence, who,
when, and the code hash beneath the claim at that moment.

```bash
guardlink hypothesis list [dir] [--state untested|confirmed|refuted|retest] [--json]
guardlink hypothesis next [dir] [-n 10] [--intake] [--json]  # what to test next; --intake prints a brief for bugb intake
guardlink hypothesis refute  src/x.ts:12 --evidence "POST /login with payload X returned 400 from validateEmail()" [--write]   # --write inserts @verified beneath the @exposes
guardlink hypothesis confirm src/x.ts:12 --evidence "request … response …" [--write]   # --write inserts the @confirmed line beneath the @exposes
guardlink hypothesis confirm --from-scan .guardlink/pentest/<report>.json [--write]     # cxg findings joined to claims; --write inserts only uncontested key-verified ones
```

- **Evidence is required.** A refutation needs what was tried and what came back; a confirmation
  needs evidence in hand (a request and response, a reproduction, a scan with proof), the same
  bar the gate holds `@confirmed` to. Scan evidence is redacted before it is stored.
- **Outcomes expire with the code.** An outcome holds while the claim's anchor hash is the one it
  was recorded against. When the code beneath the claim changes, a refutation lapses to
  `untested` (the old outcome stays attached) and a confirmation becomes `retest`. Earlier
  outcomes are kept in the entry's history.
- **Where it shows.** `guardlink status` prints a `Hypotheses:` line and notes refuted exposures
  beside the exposure count. The dashboard does not count a refuted exposure as open (grade,
  KPIs, the what-to-do list), badges it `refuted`, and shows the evidence in the drawer; a
  `retest` row stays open with a badge saying why. Threat reports see `hypothesis` on each
  exposure and treat refuted as not an open risk. `guardlink lint` treats a refuted exposure as
  paired.
- **`@verified` puts a refutation in source.** `refute --write` writes
  `@verified #threat on Asset -- "<evidence>"` beneath the `@exposes`, the way `confirm --write`
  writes `@confirmed`. The ledger stays the record: `guardlink validate` warns `verified-stale`
  when no current refuted outcome backs the line (the code changed, or none was recorded), and a
  later `confirm --write` replaces the `@verified` in place. A refutation is refused while an
  `@confirmed` for the same pair is still in the source; removing it is a person's act after the
  fix. `@verified` is not a control: it covers nothing and never closes an exposure on its own.
  `guardlink_lookup("verified")` lists every line.
- **The queue.** `next` puts retests first, then untested exposures by severity, then those on an
  undefended path (`guardlink paths`), then unowned ones. No AI: the ledger is bookkeeping and
  the ranking is arithmetic. Testing stays with bugb and cxg.
- **`-n` bounds every renderer, and every entry carries its claim key.** The table, `--intake` and
  `--json` print the same first `n` of the same queue, so a bounded brief is `-n 3 --intake` and
  the whole queue is `-n <big>`. Each `guardlink.hypotheses-next/v1` entry carries `key`, the same
  claim key `guardlink.hypotheses-list/v1` records carry and `confirm --from-scan` joins on — so a
  consumer addresses a queued claim by key rather than joining back to `hypothesis list` on
  (asset, threat, file, line), which is positional and collides. The schema stays `/v1`: `key` is
  additive, and a consumer tells whether a build carries it by the field's presence.
  **A bounded queue says so, in all three renderers.** The table header reads `3 of 142 to test`,
  the brief names both numbers above the list and again on the line that hands it to `bugb intake`
  (with the `-n <count>` that asks for the rest), and the payload carries `total`, the queue length
  before the bound — so a page cannot be read as the whole set, by a person or by a consumer.
  `total` is additive exactly as `key` is, and the schema stays `/v1` for the same reason. A run
  that hides nothing is unchanged: no marker, no notice.
- **A declared boundary is a claim too.** A `@boundary` says trust changes between two sides and,
  in its description, what holds the line, which a probe can test from the outer side. Write it
  `@boundary from <outer> to <inner>` when you know which side is less trusted: the export then
  states the outer side as declared (`basis: "declared"`) instead of inferring it, which it cannot
  do at all when both sides are declared assets. A directed side that names no declared asset and
  no `@flows` endpoint fails `guardlink validate` (`unresolved-boundary-side`). The ledger
  records that against the boundary's claim key as `supported` (refused where the boundary says)
  or `contradicted` (it got through), with the same evidence rule (a contradiction is held to the
  confirmation's bar) and the same expiry (supported lapses to `unverified`, contradicted becomes
  `retest`). A boundary outcome never moves an exposure, and nothing is written into source for
  one; record what got through as an `@exposes` on the inner side.

  ```bash
  guardlink hypothesis boundaries [dir] [--state unverified|supported|contradicted|retest] [--json]   # guardlink.boundary-claims/v1
  guardlink hypothesis contradict '#http-boundary' --evidence "GET /export with no session returned 200 and the data"
  guardlink hypothesis support src/app.ts:12 --evidence "GET /admin without a session redirected to /login (302)"
  ```

  A target is the boundary's claim key, its `#id`, or the `file:line` of its `@boundary`. Under
  `confirm --from-scan`, a finding whose claim key names a boundary records that boundary
  `contradicted` (or `supported`, when the finding carries `boundary_outcome: "supported"`). A
  finding can also carry `boundary_claim_key` (or `boundaryClaimKey`, at either level or in
  `properties`) beside an exposure's key, and then reports on both claims. A boundary key alone
  never falls to the coarse exposure joins. A ledger holding a boundary outcome reads as corrupt
  to a GuardLink older than this, which refuses to write it rather than dropping the entry.
- **A stamped claim key resolves the join, before anything coarser is tried.** A finding carrying
  the claim key is looked up across the whole model. A key matches at most one claim, so that
  lookup is the answer. If it names no claim the finding is **stale**: the claim it was tested
  against is not in the model any more, deleted or with its asset, threat, refs, description or
  file edited. Nothing is recorded, no by-hand target is offered (any claim standing there now is
  a *different* claim), and the command exits non-zero.
- **Forward it however your scanner already holds it.** `guardlink sarif` emits the key twice per
  `@exposes` result: as `partialFingerprints['guardlink/claimKey']` — the mechanism, SARIF's own
  stable-identity map and the only stamp location SARIF defines — and as `properties.claimKey`,
  the mirror for consumers without a SARIF library. `--from-scan` accepts it under any of
  `guardlink/claimKey`, `claimKey` or `claim_key`, and from either level — a finding's top level or
  its `annotation` object — either spread onto that level or left as a nested `properties` or
  `partialFingerprints` map. So copying either emitted surface wholesale works, spread or nested,
  at either level. One shared definition (`CLAIM_KEY_NAMES` and `CLAIM_KEY_SURFACES` in
  `src/parser/claim-key.ts`) backs the emitter, the reader's accepted placements and the hint text
  — names *and* surfaces, because sharing only the names left the containers written twice and the
  disagreement moved there. What the product advertises is always what the reader takes. The two
  precedence orders are separate, each keeping the earliest-accepted first, so a report carrying a
  key in both surfaces resolves to the `partialFingerprints` one, as it always did.
- **A stamp has to look like a claim key.** Those names include free-form bags another tool may
  also write a `claim_key` into, so a value counts as the stamp only if it is shaped like one —
  sha256 hex, then the ordinal. That splits three situations the output keeps apart: no stamp (the
  coarse joins apply), a well-formed key naming no claim (**stale**), and a value that is not a key
  at all (**malformed** — reported with the value and the field it arrived in, never joined,
  because guessing from the coarse tiers would confirm on what was just rejected). All of
  ambiguous, stale, malformed and unmatched exit non-zero. Every candidate is collected before the
  check runs, so a foreign `claim_key` sitting beside our own emitted `claimKey` in a forwarded bag
  cannot bury it: the key is the first *valid* candidate in precedence order, and the unshaped ones
  are reported as a note that changes neither the join nor the exit status.
- **A scan-derived `@confirmed` is built from external text.** Every value in its description comes
  from the report, and the line goes into a file whose annotations are line-oriented, so all of them
  are collapsed to one line at a single boundary, quote-escaped, and the finished line is re-parsed
  before it is written — a line that does not read back as exactly one `@confirmed` is refused. The
  host language's comment syntax is a second grammar the text passes through, so **both** block
  delimiters are broken, derived from the target file's form: the closer, which left intact ends the
  doc-block and puts report text in code position, and the **opener**, which in a language whose
  comments nest (Rust, Swift, Kotlin, Scala, Dart, Haskell, OCaml) starts a nested comment that
  swallows the real closer and leaves the file inside an unterminated one. The re-parse cannot see
  either, because it reads the annotation outside the comment it lands in. Breaking the opener is
  unconditional — inert where comments do not nest, and a table of which languages nest would be one
  more per-language fact to keep in step.
- **`--write` only inserts an uncontested key-verified confirmation.** An `@confirmed` in source is
  a claim that the exposure was tested and proven — later scans, reviewers and `guardlink sarif`
  read it, and unlike a ledger entry it never expires. A location- or CWE-joined confirmation may be
  about a different exposure than the probe tested, and a **contested** one (two well-formed keys
  naming different claims, resolved by precedence) leaves identity in doubt, so `--from-scan
  --write` skips either, names it and prints the by-hand command; the outcome is still in the
  ledger. Withholding is a fact about a **claim**, not about a finding: several findings can join to
  one claim — a stamped one beside an unstamped one during a scanner rollout — and a claim whose
  confirmation reached the source is not withheld, so it is neither reported as skipped nor counted
  toward the exit status. Those skips are reported **after** the writes, at the line each withheld claim occupies
  once they have landed — an insertion shifts every claim below it in that file, and with
  consecutive `@exposes` a pre-write number names a *different* claim, so the handed-out command
  would have recorded a confirmation against an exposure the probe never tested. Every `file:line`
  command the tool prints is still position-dependent (GAP-77): correct when printed, stale after
  the next write or edit. The line it does write states that the scan stamped the claim's own key,
  so the reason survives the code that enforces it. One claim gets one write: two findings carrying
  the same claim key — two probe templates against one exposure — fold into one ledger entry and one
  insertion. A confirmation **already in the source**, from an earlier run or a re-import of the same
  report, is reported as already there and is a **success**; `writeConfirmedLine` says so as a typed
  outcome rather than an error message, so the distinction cannot drift with the wording. **A
  `--write` that skipped anything exits non-zero**, a
  partially written run included: the reader of that exit code is an orchestrator that never sees
  the skip lines on stderr, and a `0` after a half-landed write is indistinguishable from a
  complete one. The manual `confirm <file:line> --evidence … --write` path is never withheld —
  it is human evidence about a named target, with no join to qualify — and it reads the same typed
  outcome, so re-running it against a claim whose source already carries the confirmation says so
  and exits 0.
- **Only an unstamped finding falls to the coarse joins** — annotation location, then asset and
  threat, then CWE — where one that fits more than one claim is reported as ambiguous, never
  guessed, and one that fits none is listed as unmatched. An ambiguous finding's candidates are
  by-hand targets like the withheld ones, so they are printed **after** the writes, at the line each
  candidate occupies once this run has landed — a key-verified write higher up the same file moves
  them, and with consecutive `@exposes` the shifted line holds a different claim. Those match where a claim *sits*, not
  which claim it *is*, so a sibling that came to occupy the tested line satisfies them: same file,
  same line, same asset, same threat, hence the same `threatId`. The order is the point. Were a
  coarse join allowed to run first and the key left only a veto, a claim whose file was edited
  above it — same claim, same key, new line — would be declared stale while it is alive, and a
  finding carrying nothing but a key would be called unmatched.
- **Every confirmation says which identity joined it**, in one of three ways, because each
  establishes something different. `joined by claim-key` is key-verified: one stamp, naming this
  claim. `joined by claim-key, CONTESTED` means the report carried more than one well-formed key
  naming different claims, so the winner came from precedence rather than agreement. Anything else
  is labelled *NOT key-verified* — it matched where the claim sits, not which claim it is — and a
  report that carried no stamps at all says so once at the top. The provenance is persisted on the
  ledger entry's scan source (`joined_by`), so the distinction survives the import. None of the
  three may read like another: that identity is exactly how GAP-58 would reopen unnoticed.
- **What it costs, and the bound.** The key names the claim, not the code, so it is unmoved by a
  line shift and by any edit to the code beneath it — the ordinary drift that makes the ledger
  expire an outcome costs no confirmation here. Measured on GuardLink's own model at `899b815`:
  115 exposures, **115 distinct claim keys**, no collisions. The bound is repeats — two
  byte-identical claims in one file (same verb, asset, threat, refs *and* description) share a
  digest and are told apart only by an ordinal in document order, so deleting the earlier one
  hands `<digest>:0` to the survivor and a stamp against the first joins to the second. Of those
  115 exposures, **none** relies on an ordinal above zero; across all 669 claims in the model
  exactly one does, and it is not an exposure. Separately, rewording a claim's own description
  re-keys it, so a stamp from before the rewording is reported as stale.
- **A `@confirmed` result carries no claim key.** The verb is part of the digest, so an `@exposes`
  and the `@confirmed` proving it hold different keys, and the ledger keys entries by exposure
  only — a confirmed claim's state comes from the annotation, never from an entry. A key stamped
  from a confirmed result could join to nothing, so none is emitted.

## Threat Report Frameworks

```bash
guardlink threat-report stride          # STRIDE (Spoofing, Tampering, Repudiation, Info Disclosure, DoS, Elevation)
guardlink threat-report dread           # DREAD risk scoring
guardlink threat-report pasta           # PASTA (Process for Attack Simulation and Threat Analysis)
guardlink threat-report attacker        # Attacker-centric (personas, kill chains, attack trees)
guardlink threat-report rapid           # RAPID threat model
guardlink threat-report general         # General-purpose comprehensive analysis
guardlink threat-report "<custom>"      # Custom prompt — any free-text analysis instructions
```

## AI Agent Flags

All AI commands (`threat-report`, `annotate`) support:

```bash
--claude-code     # Run via Claude Code CLI (inline)
--codex           # Run via Codex CLI (inline)
--gemini          # Run via Gemini CLI (inline)
--cursor          # Open Grok Build (formerly Cursor) with prompt on clipboard
--windsurf        # Open Windsurf IDE with prompt on clipboard
--clipboard       # Copy prompt to clipboard only
--stdout          # Print prompt to stdout — useful for piping into other tools or CI
--mode <m>        # Annotation placement mode: inline (default) or external
```

Additional `threat-report` flags:

```bash
--thinking        # Enable extended thinking / reasoning mode
--web-search      # Enable web search grounding (OpenAI Responses API)
--provider <p>    # Direct API: anthropic, openai, openrouter, deepseek
--model <m>       # Override model name
```

## TUI Commands

Run `guardlink tui` for the interactive terminal interface:

```
/init [name]             Initialize project
/parse                   Parse annotations, build threat model
/status                  Risk grade + summary stats
/validate                Check for errors + dangling refs
/exposures [--all]       List open exposures by severity (--asset --severity --threat --file)
/show <n>                Detail view + code context for exposure
/scan                    Coverage scanner — find unannotated symbols
/assets                  Asset tree with threat/control counts
/files                   Annotated file tree with exposure counts
/view <file>             Show all annotations in a file with code context
/threat-report <fw>      AI threat report (frameworks above or custom text)
/threat-reports          List saved reports
/annotate <prompt>       Launch coding agent to annotate codebase (use --mode external for .gal files)
/model                   Set AI provider (API or CLI agent)
/report                  Generate markdown + JSON report
/dashboard               Generate HTML dashboard + open browser
/diff [ref]              Compare model vs git ref (default: HEAD~1)
/paths [--all]           Undefended entry-to-sink routes through the flow graph
/sarif [-o file]         Export SARIF 2.1.0
/gal                     GAL annotation language guide
/feature                 List all @feature tags
(freeform text)          Chat about your threat model with AI
```

## Critical Syntax Rules

1. **@boundary requires TWO assets**: `@boundary between #A and #B` or `@boundary #A | #B`.
2. **@flows is ONE path per line, joined by arrows**: `@flows <source> -> <target> via <mechanism>`. A chain `A -> B -> C` is two flows sharing the mechanism; commas are not supported. An HTTP route is the mechanism `METHOD./path` (`via GET./orders/<id>`), written on the handler that serves it. Full definition: SPEC §3.2 `@flows`.
3. **@exposes / @mitigates / @confirmed require defined #id refs**: Every `#id` must have a definition in `.guardlink/definitions.*`.
4. **Severity in square brackets**: `[P0]` `[P1]` `[P2]` `[P3]` or `[critical]` `[high]` `[medium]` `[low]`. Goes AFTER the threat ref on `@exposes`; on `@confirmed` it reflects **verified** impact (optional but recommended).
5. **Descriptions in double quotes after --**: `-- "description text here"`.
6. **IDs use parentheses in definitions, hash in references**: Define `(#sqli)`, reference `#sqli`.
7. **Asset references**: Use `#id` or `Dotted.Path` — no spaces or special chars.
8. **External refs space-separated after severity**: `cwe:CWE-89 owasp:A03:2021 capec:CAPEC-66` (on `@threat`, `@exposes`, `@confirmed`, `@verified`).
9. **@comment always needs -- and quotes**: `@comment -- "your note here"`.
10. **One annotation per comment line.** Do NOT put two @verbs on the same line.
11. **@entitles capability is ONE identifier, not prose**: `configure-archival-destination`, not `"can configure archival"`. It is the join key, and prose would not join.
12. **@agents / @reaches use the same capability token as @entitles**, and **@effects takes one of six effects**: `read`, `write`, `delete`, `execute`, `spend`, `notify`. Egress is `@flows … -> External.X`, not an effect. `@gates` needs `by <actor>`. The `on <asset>` and `as <identity>` of all three are **asset references** like any other (`#id`, `Dotted.Path`, or `"quoted"`), not tokens like the capability: write `@effects execute on #ext-mcp as #gateway-process`, never `as gateway-process`, which fails the whole line.
13. **@ticket's ref is one token or a quoted string.** `SEC-42`, `jira:SEC-42` and a bare `https://…` URL all work; quote a ref with spaces. `sla` takes a quoted label. Only the description wraps onto a continuation line.

## Routine developer checks

Keep code and code-backed annotations current in the same change; preserve human-owned `@accepts`/`@entitles` and reproduction provenance. After validate/lint, scope `guardlink translate` to the changed paths and threats (or use its `--feature` filter). The CLI launches an authoring agent; the `guardlink_translate` MCP tool returns a prompt and output locations to the calling agent. Both are generation-only. Review the template index and validate the generated code, then run selected scanner templates separately with `cxg scan` or the configured runner. Browser pentest probes use a different runtime contract.

Generated `.guardlink/cxg-templates/` files do not automatically become durable tests in the configured `security_tests_dir` suite (default `security/`). Retain useful regressions after a fix: mitigation can remove an exposure from future translation candidates. Record execution, failures, skips and coverage separately from generated files. Live regression execution may start a target and use existing configured auth profiles, with notice to the user; it must never fabricate credentials or authorization. This is a later execution step, not translation behavior.

`guardlink init --agent claude` installs a standalone translate skill; `guardlink sync` refreshes managed skills when `CLAUDE.md` exists and preserves authored files without the generated marker.

## MCP Tools

When connected via `.mcp.json`, use:
- `guardlink_parse` — parse annotations, return threat model
- `guardlink_lookup` — query threats, controls, exposures by ID (try `unmitigated`, `confirmed`, `verified`, `actors`, `entitlements`, `agents`, `unentitled reaches`, `effects for #db`, `gates`, `ungated effects`, `tickets for #api`)
- `guardlink_suggest` — get annotation suggestions for a file
- `guardlink_validate` — check for syntax errors
- `guardlink_status` — coverage stats
- `guardlink_entitlement_propose` — propose an `@entitles` claim into `.guardlink/entitlement-proposals.json` (writes nothing to source)
- `guardlink_entitlement_list` — see proposals and their decisions; a rejected claim must not be re-filed
- `guardlink_blame` — who introduced, declared and fixed each claim, and which AI tool co-authored those commits (read from git; optional `file`)

There is deliberately no entitlement *accept* tool. Acceptance is a human decision recorded by name, through `guardlink entitle`.

## Reach in the exports: what a consumer reads

`@agents`, `@reaches`, `@effects` and `@gates` (SPEC §3.2.1) reach a dashboard, an IDE plugin,
a canvas or a scanner through three outputs. All three key a claim by the same claim key.

| Output | What it holds | Read it for |
|---|---|---|
| The model JSON — `guardlink parse`, `report --format json`, `.guardlink/model.json`, MCP `guardlink_parse` | `reaches[]` (each with `agent: true\|false`), `effects[]`, `gates[]`, and the derived `reach_analysis` (SPEC §5.5): `version`, `summary`, `unentitled_reaches` with near misses, and every `mutating_effects` row with `gated`, its gates and the gates that miss it | The reach map (actor × asset, effect in each cell), the Excessive Agency list, the ungated mutations, the gated money path |
| `guardlink lookup` / `guardlink_lookup` | `reaches`, `agents`, `unentitled reaches`, `effects`, `gates`, `ungated effects`, each `for <actor>` or `for <asset>` | One question at a time, from an agent or a CI step (`--fail-on-found`) |
| `guardlink sarif --profile pentest` | One `guardlink/agent-reach` result per reach and per mutating effect, with the actor, capability, asset, effect, `gated` and gates in `properties` (SPEC §6.8) | Targets for a scanner or a pentest run |

Two rules decide what is where:

- **An entitlement never changes what is tested.** The SARIF lists every reach, entitled or not,
  and does not say which are entitled. The unentitled subset is `reach_analysis.unentitled_reaches`;
  join it to the SARIF on `claim_key` = `properties.claimKey`.
- **A gate suppresses nothing.** A gated effect stays in the SARIF with `gated: true` and its gates,
  because the gate is what a probe should try to get past.

`reach_analysis` is written only when the model declares a reach, effect or gate, so a model
without them exports exactly what it did before. Its `version` is `1`; a renamed or removed key
bumps it, an added one does not. A merged estate report does not carry it.

## Coding-agent configuration

GuardLink reads the repository's coding-agent configuration into the model (SPEC §5.6): what Claude Code,
Grok Build (formerly Cursor), Copilot and VS Code, Codex and Gemini CLI may run, read, write or call without asking, each row
generated from the line that grants it. Do not write `@agents` or `@reaches` for those agents — `validate`
reports a hand-written one — and never write the `@entitles` that approves one: propose it.

```bash
guardlink lookup "agent config"                          # what each coding agent can do here, who granted it, who approved it, and each hook or task that runs on its own
guardlink lookup "unentitled coding-agent reach"         # capabilities no cited @entitles covers
guardlink lookup "what can claude-code run without asking"
guardlink report --agents                                # the "Coding agents configured in this repository" section
guardlink entitle --from-config --propose                # one cited proposal per unentitled capability, for a human to accept
guardlink diff HEAD~1                                    # new reach, bypass modes, hooks, and same-name MCP launch changes
guardlink --no-agent-config parse .                      # leave it out of one run; .guardlink/config.json "agent_config": {"enabled": false} for good
```

`guardlink validate` also checks it: hidden Unicode in instruction files, skills and commands
(`hidden-unicode`, an error when it decodes to text), a GuardLink block with no provenance stamp or a stale
one (`agent-block-unstamped`, `agent-block-stale` — run `guardlink sync`), a block whose pre-PR lines differ
from `pre_pr` (`agent-block-pre-pr-stale` — the same fix), configuration it could not read,
and hand-written coding-agent reach.

## Agent instruction files

`guardlink init` and `guardlink sync` write one block, between `<!-- guardlink:begin -->` and
`<!-- guardlink:end -->`, into each agent instruction file (`CLAUDE.md`, `AGENTS.md`,
`.cursor/rules/guardlink.mdc`, `.cursorrules`, `.windsurfrules`, `.clinerules`,
`.github/copilot-instructions.md`, `.gemini/GEMINI.md`).

**Text outside the markers is preserved, in every file.** `sync` replaces what is between the
markers and the one line break that ends the block, and nothing else: text before the block, text
after it and the blank lines between them stay byte for byte, so another tool may keep its own
section in the same file. That includes `.cursor/rules/guardlink.mdc`, whose frontmatter is kept
as it is. One exception, taken once: a `guardlink.mdc` written by GuardLink 2.3.0 or earlier has
GuardLink's frontmatter and no markers, so there is no boundary to preserve around, and it is
replaced whole the first time.

**A note after the footer is kept.** GuardLink never renders anything after its footer line
(`_Generated by \`guardlink sync\`…_`). A note another tool appends there, inside the block (such
as a workspace member line), is carried into the rewritten block verbatim, separated by one blank
line on each side. Everything before the footer is still rewritten.

**Before you open or update a pull request**, the block tells the agent to check the annotations
the change adds against its base branch, starting with GuardLink's deterministic verbs:

```bash
guardlink validate .                          # they parse and resolve; a published report.json is not behind them
guardlink lint . --since origin/<base>        # each new claim names its code and is paired (--json: a fix per violation)
guardlink diff origin/<base>                  # the exposures, flows and acceptances the change adds
```

Then run all tests in the repository's configured `security_tests_dir` directory (default `security/`) with its configured runner. Report an absent suite as not applicable, and report skipped or unavailable execution; an existing suite that cannot complete blocks readiness. A pre-review tool that records complete execution satisfies this once; generation alone and skipped execution do not. This built-in duty precedes contributions and uses no `pre_pr` slot.

The block also suggests the check when asked to raise a pull request without it.

### Security-test directory configuration

`security_tests_dir` in `.guardlink/config.json` selects the single committed security-test directory. It defaults to `security`, relative to the repository root; `init` need not write the default.

```json
{ "security_tests_dir": "checks/security" }
```

This is a curated suite: only verified templates deliberately promoted as security test cases belong there. Promotion after verification is the only way in; drafts, run output and confirmed probes are not automatically promoted. `.guardlink/` owns the threat model and GuardLink state; `.guardlink/cxg-templates/` remains unreviewed translation scratch, and `.guardlink/pentest-findings/` holds imported findings. This setting creates or moves no content and does not change translation's draft output location.

The value must be a non-empty relative directory below the repository root and outside its top-level `.bravos/`, `.guardlink/` and `.git/` directories. This reserved-root rule is applied after slash and dot-segment normalization; nested names such as `qa/.bravos/suite` are allowed. A directory that does not exist yet is valid and contains no tests. Absolute paths (including Windows drive and UNC paths), parent (`..`) segments, outward-pointing or dangling symlinks, and characters that could break generated instructions are refused with a `security_tests_dir` error. Run `guardlink sync` after changing it to refresh agent guidance and `.guardlink/README.md`.

`init --force` preserves a customized directory; explicit `init --reset` discards it with the rest of the old configuration and renders the resulting default. Reset can repair an invalid old setting, while containment checks still apply to the default. A repository path that has not been created yet resolves to the default because it has no configuration or suite to inspect.

CLI configuration refusals print one concise `error:` message on stderr and exit 1. Library callers can catch `SecurityTestsConfigError`, an `Error` subclass whose message still identifies `security_tests_dir`. Unexpected runtime errors are not converted into configuration refusals.

Before opening or updating a pull request, run the entire configured suite with its runner, after validate/lint/diff and before contributed commands. Report an absent suite as not applicable; skipped, unavailable or partial execution is incomplete, and an existing suite that cannot complete blocks readiness. A pre-review tool's recorded complete execution satisfies this once; generating templates does not.

Consumers can import `readSecurityTestsDir(root)` from `guardlink` or `guardlink/parser`. It returns the validated, normalized repository-relative path without a trailing slash. `parseProject({ root })` returns it as `config.security_tests_dir`; `guardlink parse` and MCP `guardlink_parse` expose the same `config` alongside the model, including when the key is omitted. Use the same value for CI and pre-PR tests rather than introducing another folder setting.

**Other tools add a line to that step** with `pre_pr` in `.guardlink/config.json`, instead of writing
a block of their own into the same files:

```json
"pre_pr": [
  { "command": "other-tool check --format json", "why": "what it checks" }
]
```

| Key | Type | Rendered as |
|---|---|---|
| `command` | string, required, at most 200 characters | a code span, after GuardLink's checks and the repository suite duty |
| `why` | string, optional, at most 200 characters | text after the command; empty is the same as absent |

Each entry becomes one line, in order, labelled with where it came from. At most five are rendered.
An entry is refused — not rendered, and reported by `init` and `sync` as `pre_pr[<i>]: <reason>` —
when it is not an object, has no string `command`, or either string is empty, too long, or contains
a line break or other control character, a backtick, an HTML comment delimiter (`<!--`, `-->`) or
hidden Unicode: each of those would let the configuration change the block's structure or say
something a reviewer does not see. Run `guardlink sync` after changing `pre_pr`: the block's stamp
does not cover it, so `guardlink validate` compares the lines instead and reports a block that does
not carry what `pre_pr` configures (`agent-block-pre-pr-stale`).

## Attribution (`guardlink blame`)

Every relationship claim sits on a span of code. `guardlink blame` reads git history for each
one and answers four questions, without writing anything — not a note, not a trailer:

| Question | How it is answered |
|---|---|
| Who introduced the code beneath the claim? | The oldest commit in the span's line history (`git log -L`). For a file-header claim the span is the whole file, so it is the commit that added the file, and the record says `granularity: file`. |
| Who declared the claim? | `git blame` of the annotation line — for a `.gal` sidecar, the line in the sidecar. |
| Who declared the fix? | The earliest-declared `@mitigates` that covers the exposure; `time_to_fix_days` is the gap. |
| Did an AI co-author those commits, and which model? | Commit trailers and bot author identities. |

**AI attribution is declared, never detected.** A commit is credited to an AI tool only when its
author or a `Co-Authored-By` / `Co-authored-by` / `Assisted-by` trailer matches a rule. A commit
with no trailer stays human, and a `Co-authored-by` that matches no rule is a human co-author. The
granularity is the commit: a co-authored commit means the tool was involved, not that it wrote
every line. The shipped rules:

| Tool | Recognised by | Model |
|---|---|---|
| Claude Code | `Co-Authored-By: Claude … <noreply@anthropic.com>` | the name, e.g. `Claude Opus 5 (1M context)` |
| GitHub Copilot coding agent | bot **author** `Copilot <…+Copilot@users.noreply.github.com>`; the human co-author becomes the author | — |
| Codex CLI | `Co-authored-by: Codex <noreply@openai.com>` | — |
| Grok Build (formerly Cursor) | `Co-authored-by: Cursor <cursoragent@cursor.com>` | — |
| Gemini CLI | `Co-authored-by: gemini-cli <model> <…gemini-cli@users.noreply.github.com>` | what follows the tool token |
| aider | author name suffix ` (aider)`, or a co-author trailer naming aider | text in parentheses |
| Warp | `Co-Authored-By: Warp <agent@warp.dev>` | — |
| Kernel style | `Assisted-by: AGENT:MODEL [tool…]` (Linux, Fedora, LLVM, QEMU, …) | after the colon |

Add your own, or override a vendor's, in `.guardlink/config.json`; user rows are matched first.
Patterns are anchored, case-insensitive regular expressions, capped at 256 characters:

```json
{
  "blame": {
    "identity": "name",
    "tools": [{ "tool": "corp-bot", "email": "bot@corp\\.example" }],
    "ignore_revs": ".git-blame-ignore-revs"
  }
}
```

- `identity` — `name` (default), `email`, or `hash` (12 hex of the email's sha256). Author emails are
  personal data and the dashboard embeds the model in a file people commit, so `hash` is the setting
  for a shared dashboard. `guardlink blame --identity` overrides it for one run. Names and emails are
  read through git's `.mailmap`, so one person who committed under two identities is one row once the
  repository maps them.
- `ignore_revs` — passed to `git blame --ignore-revs-file` when the file exists, so a mass reformat does
  not become the introducer of everything it touched.

Every degraded answer is explicit in `status`: `no-git` (not a checkout), `uncommitted` (the line or
its span has changes git has not seen), `shallow` (history truncated; every introduction is a lower
bound, as is one computed for a file with uncommitted edits), `no-anchor`, `file-missing`, `error`.

The dashboard's Attribution page (`guardlink dashboard --blame`) adds the analysis: a quarterly trend of
introductions (human vs AI-assisted) and fixes, exposures per 100 commits per person and per model
(each identity's commit count comes from one history walk; `computeBlame({ history: false })`
skips it), a severity-weighted risk score, the age of the oldest open exposure, the files most
rewritten under open exposures, and a click on any identity that narrows the claims table. The
dashboard also links every `file:line` and commit to the repository's web host when `.git/config`
names a GitHub, GitLab or Bitbucket origin, and shows verified / stale / unverified per claim
when a ledger exists. The Exposures page charts the model itself — the asset × threat matrix over
the claims table, then severity × status, threats by frequency, control coverage (including
controls nothing uses), the files with the most open exposures, open risk per owning team
(`@owns`) with the exposed assets nobody owns, open exposure per data classification (`@handles`),
and with `--blame` people × quarter and AI tool × severity — with every cell linking into the
filtered table. `--since <ref>` adds a strip to the Overview saying what changed since a tag,
branch or commit: exposures added and resolved, newly confirmed, new mitigations, and verified
claims gone stale in files that changed.

Attribution is opt-in and computed at run time. Without `--blame` every command's output is exactly
what it was; with it, exposures, confirmed findings and mitigations carry a `blame` field that is
invisible to the annotation hash and never written to `.guardlink/model.json`. The JSON payload of
`guardlink blame --json` (`guardlink.blame/v1`) keys every entry with the ledger claim key, so it
joins to `.guardlink/verified.json`. It works whether one person or the whole team runs GuardLink:
the evidence is in git, not in the annotations.

## What an acceptance costs

`@accepts` is the only verb a human writes to make a finding go away without changing any code, so
it is the one the gate has to be hardest on. Four things it must be:

```
@accepts <#threat> on <Asset> by "<who>" until <YYYY-MM-DD> -- "<why this risk is acceptable here>"
```

| | Rule | Default |
|---|---|---|
| **attributed** | `by <who>` — a name a reviewer can go and ask | required; **never defaulted** |
| **justified** | a reason, not a category | ≥ 24 characters |
| **expiring** | `until <YYYY-MM-DD>`; after it, the exposure returns | required, ≤ 365 days out; **never defaulted** |
| **scoped** | covers exposures **in its own file**, and no others | not configurable |

**Neither `--by` nor `--until` has a default on an unattended path.** `--by` used to fall back to
`git config user.name` and then `$USER`, which filled a signature field with whatever name a
laptop happened to hold and rendered identically to a real one; `--until` used to default to the
`max_horizon_days` *ceiling*, so the cheapest call took the longest lease the policy allowed. Both
are now the caller's to state, and `applyReviewAction` refuses an acceptance without them — which
covers the CLI, the `--from` batch and the MCP tool alike. At a TTY the prompts still help: the
local git identity is **offered for a human to confirm**, and the expiry prompt suggests
`acceptance.default_horizon_days` (90) rather than the ceiling.

**Which register you are looking at.** Everything GuardLink reports about acceptances is read from
`@accepts` annotations in your repository. It has never read the server decision log
(`POST /v1/decisions`), whose author is an authenticated principal rather than free text and which
is what the acceptance-deadline scan reads. The two guarantee opposite things, so every surface
that shows an acceptance says which one it came from: `guardlink ci` (text and the JSON
`summary.acceptance_register`), `guardlink validate`, `guardlink status`, `guardlink report`, the
dashboard, `guardlink_lookup("acceptances")`, and `runs[0].properties.acceptance_register` in the
SARIF.

**Accepted is not refuted.** Since the hypothesis ledger landed, an exposure can also be `refuted`
— tested and found not exploitable — and the two states sit side by side in `guardlink status` and
in the dashboard's exposures table, both of them "not open". They are not the same claim and they
do not come from the same place. A **refutation** was measured: `.guardlink/hypotheses.json` holds
the evidence, who recorded it, when, and the hash of the code beneath the claim, and the outcome
lapses by itself when that code moves. An **acceptance** was signed: an `@accepts` comment whose
signer is free text nobody verified and whose expiry is a date someone typed. So each names its
own register wherever they appear together — the `status` lines, the dashboard status labels, the
badge tooltips and the drawer advice — because a reader who cannot tell them apart reads the weaker
claim as the stronger one.

An acceptance that fails any of the first three **does not count as an acceptance** to
`guardlink ci --strict`: its exposures are reported as unmitigated, and the acceptance itself is
listed with what is wrong with it. `guardlink validate` reports the same thing as a warning
(`acceptance-unqualified`). Nothing is rejected at parse time — an annotation the parser drops is
invisible to the check that exists to name it.

**Why per-file scope.** An acceptance used to match on `(asset, threat)` alone, like a mitigation.
A mitigation may legitimately reach across files: a control is code, it runs, and a filter at a
trust boundary really does defend a handler downstream of it. An acceptance is a person saying *"I
read this risk, at this site, and I sign for it"* — and that does not travel to a file they never
opened. Measured on OWASP NodeGoat: one `@accepts` at `app/data/user-dao.js:17` also silenced the
identical pair at `artifacts/db-reset.js:12`, in the gate **and** in the SARIF a pentest probes
from, so a site nobody had reviewed stopped being something that would ever be tested.

`guardlink review` prints the blast radius before it asks for the justification:

```
  Silences: 1 exposure(s) in this file; 1 more on the same asset+threat elsewhere,
            which this does NOT cover — in the gate AND in the SARIF a pentest reads
```

**Policy**, in `.guardlink/config.json`. A project may move a threshold; scope and expiry semantics
are not settings:

```json
{ "acceptance": { "min_justification": 40, "require_author": true, "require_expiry": true, "max_horizon_days": 90, "warn_days": 30 } }
```

**`@confirmed` is not silenceable.** A reproduced exploit fails `guardlink ci --strict` regardless
of any `@accepts` or `@mitigates` on the same pair — `@accepts` has never removed one from the SARIF
export either. The way to clear it is to delete the annotation once the exploit no longer
reproduces: a visible deletion in a diff, which is what re-verification looks like, rather than a
line someone appends.

## Adopting the gate without deleting it

`guardlink ci --strict` on a repository that has just been annotated is red on day one and green
never, which is how a gate gets deleted rather than adopted. Two narrowings, both additive:

```bash
guardlink ci . --strict --severity critical,high    # gate on these risk severities
guardlink ci . --strict --scope services/api,libs/auth
```

`--severity` narrows **risk** findings — unmitigated exposures and confirmed exploits — and nothing
else. Drift, parse errors, stale claims and unqualified acceptances carry no severity: they are
about whether the model can be read and trusted at all, and a team that gates on `critical` has not
said their annotations need not parse. An exposure written with no severity always counts, so the
threshold is not something you pass by forgetting a bracket, and a misspelled level is an error
rather than a filter that matches nothing and exits 0.

`--scope` narrows everything, because everything has a file. Both echo what they dropped, in the
text output and in `summary.filters` of the JSON — a green gate that only looked at part of the
repository says so.

### The coverage floor: has anybody looked?

Every check the gate runs counts things that are **wrong**, and a count of things that are wrong is
silent about whether anybody looked. A repository with zero annotations and a repository whose every
risk is mitigated produced the same line and the same exit code, so a pipeline could be green
because the work was finished or because it never started.

`guardlink ci` now always prints the denominator:

```
Annotation coverage: 0% — 0 of 12 source file(s) annotated, 0 annotation(s)
```

and `--min-coverage <percent>` turns it into a condition:

```bash
guardlink ci . --min-coverage 40                     # whole repository
guardlink ci . --min-coverage 40 --scope services/api  # just the part this pipeline owns
```

**It is opt-in and it gates on its own, without `--strict`.** Opt-in because a floor that appeared
on upgrade would turn a green pipeline red for a change nobody made. Without `--strict` because
`--strict` says *treat findings in this model as blocking* while a floor says *this model has to say
something before its findings mean anything* — behind `--strict` it would be unreachable for
everyone running the gate advisory, which is a floor nobody can fail. `--min-coverage 0` is a real
value and prints the verdict without ever failing; a value outside 0..100 is refused rather than
clamped. With `--scope`, the floor measures the scoped area only, so a fully annotated `web/` cannot
carry an untouched `services/api/` over the bar.

Coverage is **file** coverage — files carrying at least one annotation, over source files scanned —
and the JSON says so in `summary.coverage` (`kind`, `annotated_files`, `source_files`, `percent`,
`annotations`, `floor`, `below_floor`) rather than making a consumer infer a denominator.

### Acceptances that are about to lapse

An acceptance that has **expired** stops covering: its exposures return as unmitigated and
`--strict` fails. `guardlink ci` now says so on the way there, rather than printing an unqualified
green tick eleven days before a signature on a critical exposure runs out.

```
Acceptances: 3 in the model; 1 do not count as acceptances; 1 lapsing within 14 days — source: @accepts annotations in this repository

⚠  1 acceptance(s) lapsing within 14 days — covering today, uncovered after:
   src/api.ts:7  #sqli on #api — 11 day(s) left, until 2026-09-25 by Grace Hopper
   Nothing failed on this. When one lapses it stops covering, its exposure(s)
   return as unmitigated, and --strict fails there rather than here.
```

**It warns and never gates.** Nothing is wrong with an acceptance doing what its author signed it to
do, and a red build on a date nobody chose — no commit, no review, just the calendar — is a gate
teams delete rather than act on. The exit code moves when the acceptance actually lapses, on the
`exposures` predicate that was already load-bearing.

The window is **14 days** by default, per project in `.guardlink/config.json`
(`acceptance.warn_days`, clamped to 0..365) and per run with `--expiring-within <days>`; `0` asks
for no warning at all. That default is not chosen here — it is the server register's
`DEFAULT_ACCEPTANCE_WARN_DAYS`, which is what the acceptance-deadline scan warns at. The two
registers describe the same event for the same team, and two components disagreeing about whether a
risk acceptance is in trouble is a worse defect than either of them being silent.

Only acceptances that **currently count** are warned about. One that is already expired is reported
as expired, and one that does not qualify is reported as not qualifying; telling a reader that a
record covering nothing will shortly stop covering nothing is noise in front of the finding that
matters. The JSON carries `summary.expiring_acceptances`, `summary.acceptance_warn_days` and the
findings themselves in `expiring_acceptances`.

## Stale claims and the verification ledger

Every relationship annotation is bound at parse time to the declaration beneath it — the function a doc-block sits on, the statement an inline comment precedes, the whole file for a header block — and that declaration's non-comment tokens are hashed. `guardlink verify` records the hash in `.guardlink/verified.json` with who verified it and when. On every later parse, `guardlink ci` and `guardlink status` compare the current hash with the recorded one.

| State | Meaning |
|---|---|
| `verified` | hash matches the ledger |
| `stale` | the code beneath the claim changed after it was verified |
| `unverified` | no ledger entry yet — every claim starts here; never fails a build |

Commit the ledger. It needs no git history to read, so it works on a depth-one CI checkout. Re-locking a stale claim is an explicit act: `guardlink verify --stale`, `guardlink verify --all`, or `guardlink verify src/file.ts:33`. The default `guardlink verify` only locks new claims and prunes entries whose claim is gone.

Put claims on the function that implements the control, not in the file header. A file-header claim is bound to the whole file and goes stale on any edit to it.
