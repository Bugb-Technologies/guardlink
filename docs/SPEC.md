# GuardLink — Security Annotations for Code

**Version:** 1.0.0  
**Status:** Release  
**License:** CC-BY-4.0 (specification text), MIT (reference implementations and conformance tests)  
**Authors:** Bugb Technologies  
**Heritage:** Builds on the original [ThreatSpec project](https://github.com/threatspec/threatspec) (2015–2020)

---

## Abstract

GuardLink is a language-agnostic specification for embedding security intent directly in source code through structured annotations in comments. Annotations describe what a developer knows about the security properties of their code: what threats exist, what controls are in place, what risks have been accepted, and how data flows between components.

GuardLink extends the original ThreatSpec specification (dormant since 2020) with richer annotation types covering data classification, trust boundaries, ownership, assumptions, validation, and AI interaction controls. It is designed to be parsed by automated tools, consumed by CI/CD pipelines, and maintained by both humans and AI coding assistants.

---

## 1. Design Principles

**1.1. Annotations are English verbs.** Every annotation reads as a natural-language statement. A developer encountering `@mitigates AuthService against SQL_Injection` understands it without documentation. Branded prefixes, product names, and abbreviations are avoided in the core syntax.

**1.2. Annotations live with the codebase.** GuardLink annotations are usually embedded in source code comments using the host language's comment syntax, but they may also be stored in standalone `.gal` files when inline comments are impractical. In both cases they travel with the code through version control, appear in pull request diffs, and are reviewed alongside the code they describe.

**1.3. Annotations are structured data.** While readable as English, every annotation has a deterministic grammar that can be parsed by regex into typed data structures. Ambiguous or free-form syntax is avoided.

**1.4. Annotations capture intent, not implementation.** An `@exposes` annotation says "this code is vulnerable to X" — it does not describe how the vulnerability works. A `@mitigates` annotation says "this code defends against X" — it does not duplicate the implementation. A `@confirmed` annotation says "this threat was verified exploitable here" with evidence summarized in the description — it is not a false positive. The annotation is a pointer from code to the threat model.

**1.5. Annotations are incremental.** A codebase does not need 100% annotation coverage to be useful. A single `@exposes` annotation on a critical endpoint is valuable. Tools should work with partial annotation and measure coverage over time.

**1.6. Annotations are tool-agnostic.** GuardLink defines the syntax and semantics of annotations. It does not mandate specific tools, CI/CD platforms, or security scanners. Any conforming parser can extract annotations; any conforming tool can consume the resulting threat model.

---

## 2. Syntax Overview

### 2.1. General Form

All GuardLink annotations follow this pattern:

```
[<comment-prefix>] @<verb> <arguments> [<qualifiers>] [<external-refs>] [-- "<description>"]
```

Where:
- `<comment-prefix>` is the host language's comment syntax (`//`, `#`, `--`, `/*`, etc.) and is required for inline source annotations
- `@<verb>` is one of the defined annotation verbs (§3)
- `<arguments>` are verb-specific, positional (§3)
- `<qualifiers>` are optional metadata in brackets: severity (§2.5) or classification (§2.6)
- `<external-refs>` are optional references to external taxonomies (§2.8)
- `-- "<description>"` is an optional human-readable explanation (§2.7)

Standalone `.gal` files omit the comment prefix and store raw annotation lines directly. Definition annotations still live in `.guardlink/definitions.*`; `.gal` files are for externalized relationship annotations:

```text
@source file:src/auth/login.ts line:42 symbol:authenticate
@exposes #api to #xss [high] cwe:CWE-79 -- "User bio rendered without escaping"
@audit #api -- "Review sanitization before release"
```

In standalone `.gal` files, `@source file:<path> line:<n> [symbol:<name>]` updates the logical source location for the following annotations until another `@source` appears.

### 2.2. Component Paths

Components are referenced using dot-separated paths that mirror the system's logical architecture:

```
App.Auth.Login
Backend.API.Users
Infrastructure.Database.Primary
```

Paths are case-sensitive. Each segment should be a meaningful name (PascalCase recommended). Depth is unlimited but 2-4 segments is typical.

A component path does NOT need to correspond to a file path or module structure. It represents the logical architecture as the team understands it.

### 2.3. Identifiers

Annotations can define or reference short identifiers using `#id` syntax:

```
// Define an identifier:
// @threat SQL_Injection (#sqli) -- "Unsanitized input reaches query builder"

// Reference it elsewhere:
// @mitigates App.Auth against #sqli using #prepared-stmts
```

Identifiers:
- Are prefixed with `#` when referenced
- Are wrapped in `(#id)` when defined
- Contain only `[a-zA-Z0-9_-]`
- Are case-sensitive
- Must be unique within a project

**Scope:** Identifiers are project-wide. A project is defined as the scope of a single parse operation, typically corresponding to a single git repository. An identifier defined in any file within the project can be referenced from any other file within the same project. Duplicate definitions of the same identifier within a project are a parse error.

### 2.4. Inline References

When an annotation references a threat or control by name rather than identifier, the full name is used:

```
// @mitigates App.Auth against SQL_Injection using Parameterized_Queries
```

Underscores in names serve as word separators for readability. Tools must normalize names for matching using the algorithm defined in §2.10.

### 2.5. Severity Qualifiers

Severity is expressed in square brackets after the target:

```
// @exposes App.API to #idor [critical]
// @threat Broken_Access_Control (#bac) [P0]
```

Accepted values (case-insensitive):

| Qualifier | Meaning |
|-----------|---------|
| `[P0]` or `[critical]` | Exploitable, severe impact, fix immediately |
| `[P1]` or `[high]` | Exploitable, significant impact |
| `[P2]` or `[medium]` | Exploitable with conditions, moderate impact |
| `[P3]` or `[low]` | Minor impact or difficult to exploit |

P-level and word-level qualifiers are interchangeable. Tools must accept both forms and may normalize to either.

### 2.6. Classification Qualifiers

The `@handles` annotation uses data classification qualifiers:

```
// @handles pii on App.Users.Profile
// @handles secrets on App.Config.Vault
```

Standard classifications:

| Qualifier | Meaning |
|-----------|---------|
| `pii` | Personally identifiable information |
| `phi` | Protected health information |
| `financial` | Financial data, payment info, account numbers |
| `secrets` | API keys, tokens, credentials, passwords |
| `internal` | Non-public business data |
| `public` | Data intended for public access |

Implementations may define additional classifications.

### 2.7. Descriptions

An optional description follows `--` and is enclosed in double quotes:

```
// @mitigates App.Auth against #sqli using #prepared-stmts -- "All DB access uses parameterized queries via sqlx"
```

Descriptions:
- Are always enclosed in `"double quotes"`
- May contain any UTF-8 text, subject to the escaping rules in §2.11
- Should be concise (one sentence recommended, two maximum)
- Are metadata for humans and reports; tools should not parse their content semantically

Multi-line descriptions use continuation lines starting with `--`:

```
// @threat Session_Hijacking (#session-hijack) [P1]
// -- "Attacker steals session token via XSS or network interception"
// -- "Particularly dangerous on shared networks"
```

### 2.8. External Reference Qualifiers

Annotations may reference entries in external security taxonomies using `prefix:ID` syntax. External references appear after severity qualifiers (if present) and before the description:

```
// @threat SQL_Injection (#sqli) [critical] cwe:CWE-89 owasp:A03:2021 -- "Unsanitized input"
// @exposes App.API to #idor [P1] cwe:CWE-639 -- "No ownership check"
// @threat Exploitation_of_Public_App (#exploit-public) attack:T1190 -- "Internet-facing service"
```

Recognized prefixes:

| Prefix | Taxonomy | Example |
|--------|----------|---------|
| `cwe:` | MITRE Common Weakness Enumeration | `cwe:CWE-89`, `cwe:CWE-639` |
| `owasp:` | OWASP Top 10 (year-qualified) | `owasp:A03:2021`, `owasp:A01:2021` |
| `attack:` | MITRE ATT&CK Technique | `attack:T1190`, `attack:T1059.001` |
| `capec:` | MITRE CAPEC Attack Pattern | `capec:CAPEC-66` |

External references are optional metadata. They do not change the semantics of the annotation. Tools should preserve and propagate them into output formats (SARIF, JSON, reports) but must not require them for correct parsing.

The four prefixes above are **taxonomy references**: they classify the weakness a claim is about, and they are part of an `@exposes` or `@confirmed` claim's identity (§6.5). Any other prefix — `sast:` for a scanner's finding id, `record:`, `intent:`, `design:`, `principle:`, a ticket-like id — is a **pointer** to something outside the claim. A pointer is carried everywhere a taxonomy reference is, but adding, changing or removing one does not change the claim key, so an outcome recorded against the claim still applies.

Multiple external references may appear on a single annotation, separated by whitespace:

```
// @threat Injection (#inj) [P0] cwe:CWE-89 cwe:CWE-78 owasp:A03:2021 -- "Multiple injection vectors"
```

Implementations may support additional prefixes beyond those listed here. Unrecognized prefixes should be preserved as opaque strings rather than rejected.

### 2.9. Comment Prefix Handling

Parsers must strip the host language's comment prefix before matching annotations. Supported comment styles, with the file extensions each claim covers:

| Style | Languages | Extensions |
|-------|-----------|------------|
| `//` | C, C++, C#, Java, JavaScript, TypeScript, Go, Rust, Swift, Kotlin, Scala, Dart, PHP, Objective-C | `.c` `.h` `.cpp` `.cc` `.cxx` `.hpp` `.hh` `.cs` `.java` `.js` `.jsx` `.mjs` `.cjs` `.ts` `.tsx` `.mts` `.cts` `.go` `.rs` `.swift` `.kt` `.kts` `.scala` `.dart` `.php` `.m` `.mm` |
| `#` | Python, Ruby, Bash, Perl, YAML, Terraform, R, Elixir, Nim | `.py` `.pyi` `.rb` `.sh` `.bash` `.pl` `.pm` `.yaml` `.yml` `.tf` `.hcl` `.r` `.ex` `.exs` `.nim` |
| `--` | Haskell, Lua, SQL, Ada, VHDL | `.hs` `.lua` `.sql` `.adb` `.ads` `.vhd` `.vhdl` |
| `/* */` | C, C++, Java, CSS (block comments) | `.css` |
| `(* *)` | OCaml, Pascal | `.ml` `.mli` `.pas` `.pp` |
| `%` | LaTeX, Erlang, MATLAB | `.tex` `.erl` `.hrl` |
| `;` | Lisp, Clojure, Assembly, INI files | `.lisp` `.cl` `.clj` `.cljs` `.cljc` `.asm` `.s` `.ini` |
| `<!-- -->` | HTML, XML, SVG (single line) | `.html` `.htm` `.xml` `.svg` |
| `{- -}` | Haskell (block comments, single line) | `.hs` |
| `REM` | Batch files | `.bat` `.cmd` |
| `'` | VBA, VB.NET | `.bas` `.vb` |

**A style is only supported in the files a parser actually opens.** The extension column is normative for that reason. GuardLink recognised every style above while its scan globs listed the extensions of six of the languages that write them, so an annotation in a `.php`, `.pyi`, `.kts`, `.erl` or `.vb` file was correctly formed, correctly commented, and read by nothing — and reported by nothing either, because §2.9.3's diagnostics cannot fire on a file that was never opened. Measured on a probe repository carrying one annotated file per language named here: read in 6 of 43 extensions. A parser must be able to name the extensions it reads, and that set must be the same list the style table above is written from.

`.m` is shared between Objective-C (`//`) and MATLAB (`%`). Reading does not have to choose — a conforming parser tries every recognised opener against every line — but a tool that *writes* an annotation into a `.m` file does, and should prefer the style already used beside the insertion point over any extension-keyed default.

#### 2.9.1. Repeated and decorated markers

**A marker repeated, or decorated with one of `!`, `<`, `|`, `^`, is still that language's comment.** Every doc-comment convention in circulation is a marker plus one character, and a parser that removes exactly one marker leaves the annotation one character out of reach. Parsers must consume the whole marker:

| Form | Language |
|------|----------|
| `///`, `//!`, `//!<` | Rust doc and inner doc, Doxygen; also C#, Swift, Dart |
| `/**`, `/*!`, `/**<` **on the opening line** | JavaScript, TypeScript, Java, Doxygen |
| `##` | Python, Bash, YAML banner comments |
| `;;`, `;;;` | Lisp, Clojure |
| `%%` | Erlang module comments |
| `---` | Lua (LDoc) |
| `-- \|`, `-- ^` | Haskell (Haddock) |
| `'''` | VB.NET XML doc |

The rule is general, not a list of spellings: strip the marker, then any repetition of the marker's own character, then at most three decoration characters drawn from `!<|^` (optionally preceded by whitespace, as Haddock writes `-- | doc`). A parser that hard-codes the table above will be wrong about the next language.

This must not widen what counts as a comment. Only what follows a **recognised** opener is consumed; a line that is not a comment is still not a comment.

#### 2.9.2. Block comments

Within block comments (`/* */`, `<!-- -->`, etc.), parsers should check each line independently after stripping the comment delimiters and any leading `*` characters (common in Javadoc-style blocks). An opening `/**` line carries its annotation as often as the `* @…` continuations below it, so the opener must be stripped too (§2.9.1).

#### 2.9.3. Not read

The following are **not** comment styles for the purpose of this section, and an annotation written inside one is not part of the model:

| Form | Why |
|------|-----|
| `""" """`, `''' '''` | A Python docstring is a string expression, not a comment. Treating string literals as comments would make any multi-line string in any language a place annotations can hide, including the template literals tools use to *document* this syntax. |
| `=begin` / `=end` | Ruby block comment; no line-oriented marker to strip. |
| `<!-- -->` spanning multiple lines | Only the single-line form is a line-oriented comment. |
| `{- -}` spanning multiple lines | Same. |

Earlier revisions of this section listed `""" """` among the supported styles. No implementation has ever read it; the claim is withdrawn rather than kept as an aspiration, because a specification that promises a form the parser drops produces exactly the silent loss §2.12 exists to prevent.

**A conforming parser must not be silent about these.** When a line carries no comment marker, begins with a known verb, and shows structural evidence (§2.12), the parser must emit a diagnostic — GuardLink emits `uncommented-annotation`. Likewise, when a line *is* a comment and a known verb sits behind punctuation the parser could not account for, it must emit `unrecognised-comment-form` rather than discarding the line. Both are warnings, and both are scoped to the known verbs: measured across juice-shop, ghostfolio and bkeeper, comment lines beginning `@token` number 750, 2,330 and 3,176, of which 0, 0 and 3 are known verbs. An unscoped warning would be unusable; a scoped one is silent on code that has never heard of GuardLink.

### 2.10. Name Normalization

When annotations reference threats or controls by name (rather than by `#id`), tools must normalize names for matching. The canonical normalization algorithm is:

1. Apply Unicode NFKC normalization
2. Convert to lowercase
3. Replace all whitespace characters (space, tab, non-breaking space) with underscore (`_`)
4. Replace all hyphens (`-`) with underscore (`_`)
5. Collapse consecutive underscores into a single underscore
6. Strip leading and trailing underscores

Under this algorithm, the following names all resolve to the same canonical form `sql_injection`:

```
SQL_Injection
sql-injection
SQL INJECTION
Sql_Injection
sql__injection
SQL-Injection
```

Tools must use canonical forms for matching and deduplication. Tools may display original (non-normalized) names in reports and UI for readability, but all comparisons, lookups, and graph construction must use the canonical form.

### 2.11. Description Escaping

Description strings are enclosed in double quotes. The following escape sequences are recognized within descriptions:

| Sequence | Meaning |
|----------|---------|
| `\"` | Literal double quote character |
| `\\` | Literal backslash character |

No other escape sequences are defined. All other characters (including newlines within multi-line continuations, unicode characters, and single quotes) are literal.

Examples:

```
// @threat XSS (#xss) -- "Attacker injects \"<script>\" tags via user input"
// @control Escaping (#escape) -- "Uses OWASP encoder \\ context-aware output encoding"
```

Parsers must unescape `\"` and `\\` when extracting description text. Writers must escape `"` and `\` when generating annotations programmatically.

### 2.12. Diagnostics: Malformed Annotations vs Prose

A line beginning with `@` followed by a known verb, which then fails to parse, is
ambiguous. It may be an annotation whose author made a mistake, or it may be a
sentence *about* GuardLink written in ordinary documentation:

```
@exposes #api to                             <- an annotation, truncated
@exposes was renamed in v1.2                 <- a sentence about the verb
```

Treating both as errors makes it impossible to write documentation about
GuardLink inside a GuardLink-annotated repository without breaking that
repository's own validation. Treating both as silent no-ops discards the most
useful signal the parser produces. Implementations therefore **must** split them
on structural evidence, and **must** report both.

**Structural evidence.** A failing line carries structural evidence if any of
the following appear after the verb:

| Evidence | Example |
|---|---|
| A `#reference` | `@exposes #api to` |
| A spaced `--` description delimiter | `@audit App.API --` |
| A grammar keyword **belonging to that verb** | `@exposes App.API to` |
| A keyword that is evidence only **as the first word** of that verb's arguments | `@boundary from Client` |

The keyword set is **per verb**, not global. `to` is structural in `@exposes`,
which is defined as `@exposes <asset> to <threat>`; it is not structural in
`@feature`, whose grammar has no `to`. A global keyword list misclassifies
ordinary English — `@feature still claims to describe the model` — as a broken
annotation. For the same reason the directed `@boundary from <outer> to <inner>`
does not make `from` or `to` keywords anywhere in the line: `@boundary is used to
mark a trust change` is prose. `from` is evidence only when it opens the
arguments, which is how the directed form starts.

Verb keyword sets:

| Verb | Keywords |
|---|---|
| `@exposes`, `@connects` | `to` |
| `@mitigates` | `against`, `using`, `with` |
| `@confirmed`, `@verified`, `@handles` | `on` |
| `@ticket` | `on`, `sla` |
| `@accepts` | `on`, `to`, `by`, `until` |
| `@transfers` | `from`, `to` |
| `@flows` | `->` |
| `@boundary` | `between`, `and`, `\|`; `from` only as the first word of the arguments |
| `@validates`, `@owns` | `for` |
| `@agents`, `@reaches` | `to` |
| `@effects` | an effect class (`read`, `write`, `delete`, `execute`, `spend`, `notify`) only as the first word of the arguments |
| all others | *(none — structure comes from a ref or a `--`)* |

**The two tiers.**

| Evidence | Level | Fails validation | Meaning |
|---|---|---|---|
| present | `error` | yes | A malformed annotation. Someone meant to write one and missed. |
| absent | `warning` | no | Read as prose. Reported under its own heading, never silently dropped. |

Diagnostics carry a machine-readable `code` — `malformed-annotation` or
`prose-like` — so consumers can group and filter without matching on message
text.

**The escape hatch.** Prose that *does* look structural — documentation quoting
real annotations — is excluded with `@shield:begin` / `@shield:end` (§3.4). The
prose warning names this in its own text, because an author who sees the warning
needs to know the remedy without consulting the specification.

**Residual ambiguity is expected.** `@transfers moves ownership from one team to
another` contains `from`, which is genuinely part of `@transfers`'s grammar, and
will be reported as an error. The split is heuristic by construction; the
`@shield` markers are the deterministic override.

**The tiering only sees lines that reached it.** Both tiers above run on text
that already begins with `@`, which means a line lost before that point — a
comment marker the parser could not fully consume, or a form §2.9.3 does not
read — is invisible to them however well they are designed. §2.9.1 removes the
first cause; §2.9.3 requires the second to be reported. Their codes,
`unrecognised-comment-form` and `uncommented-annotation`, are warnings and use
the same known-verb scoping, for the same reason: a diagnostic that fires on
third-party code is one nobody keeps switched on.

### 2.13. Threat Wording (Recommended Convention)

A threat's name and the start of its description are often the only words a
manager or a developer outside security reads about it, on a dashboard or in a
report. This section recommends how to write them. It is a convention, not
grammar: a threat written any other way parses, validates and hashes exactly as
before, and no reader may refuse or reinterpret it.

```
// @threat A visitor could read any customer record (#sqli) [critical] cwe:CWE-89
// -- "Someone who has not signed in could read or change every customer record we keep. Technical: req.query.id is concatenated into the db.query() string in users.ts:40"
```

- **Name: the title.** What could go wrong, in about 8 words, sentence case,
  within the characters §2.3 allows for a name (no apostrophes: write "data of
  another customer"). It says what harm could come to whom, not the attack
  that causes it: `A visitor could read any customer record`, not
  `SQL_Injection`.
- **Description: plain sentence, then the technical text.** One plain sentence
  of 25 words or fewer, then ` Technical: ` (one space before and after), then
  the technical text with every code reference, exactly as any other
  description would carry it.
- **The plain part** (the name and the plain sentence) says "could", uses no
  acronyms or attack names, and is true to the code: the worst realistic harm,
  no more.
- **A threat for a rule of a security decision record** opens its description
  with the rule: `SDR-3 R1: <plain sentence> Technical: <the rule's own words>`.
  The opening is how tools join the threat to its rule; a range (`R1-R3`) or a
  list (`R4, R5`) may stand in for one rule.

Only `@threat` definitions and `@exposes` (§2.13.1) follow this. `@mitigates` and
every other verb keep descriptions that name the real code (§2.7). A description
without ` Technical: ` has no plain part: all of it is technical text.

Readers split a description in one place, the first ` Technical: `, after any
record opening. The reference implementation exports that split as
`splitThreatWording(description)` (plain sentence, technical text, record
opening) and the title check as `threatNameProblems(name)`. Neither changes the
stored text, the model's version, `annotation_hash` or any claim key.
`guardlink lint` reports a threat that does not follow the convention as the
warning `threat-not-plain`, which never fails a run.

#### 2.13.1. Exposure Titles

A threat is a class of problem, and one class occurs in many places. An
`@exposes` may carry a title for the one place it names, the way a vulnerability
report titles a finding. It uses the same split and adds no syntax:

```
// @exposes #billing to #missing-auth [critical] cwe:CWE-306
// -- "Opening the invoice page without signing in could expose every customer invoice. Technical: GET /invoices/:id reaches loadInvoice() in invoices.ts:22 with no session check"
```

- **The title** is the plain part: one sentence of about 15 words on what someone
  could do in this place and what it leads to, with no acronyms or attack names.
- **The technical text** follows ` Technical: ` and carries the evidence, as any
  exposure's description does.
- **The class does not move.** The threat reference, severity and external
  references are unchanged, and a reader shows them beside the title.
- **The title is not part of the claim's identity.** The claim key of an
  `@exposes` digests its description without the title (§6.5), so adding or
  rewording one keeps a recorded verification or test outcome. `annotation_hash`
  covers the whole text and moves.

When an exposure has no title of its own, a reader shows its threat's name if that
name is itself a plain title, and otherwise the threat reference alone. A
`@confirmed` shows the title of the exposure it proves when every titled exposure of
that asset and threat in the file agrees on one. The reference
implementation exports this as `claimTitles(model)`; the dashboard and the
report show the title, and a SARIF result carries it as `properties.title`.
`guardlink lint` reports an exposure without one as the warning
`exposes-no-title`, which never fails a run.

---

## 3. Annotation Reference

### 3.1. Definition Annotations

These annotations declare the building blocks of a threat model.

#### `@asset` — Declare a Component

```
@asset <path> [(#id)] [-- "<description>"]
```

Declares a component, service, module, or resource in the system architecture. Assets are the nodes of the threat model graph.

```python
# @asset App.Auth.Login (#login) -- "User-facing authentication endpoint"
# @asset Infrastructure.Database.Primary (#primary-db) -- "PostgreSQL 15, stores all user data"
# @asset External.PaymentGateway (#stripe) -- "Stripe API integration"
```

#### `@threat` — Declare a Threat

```
@threat <n> [(#id)] [<severity>] [<external-refs>] [-- "<description>"]
```

Names a threat, attack vector, or vulnerability class. Threats are what the system must defend against.

```java
// @threat SQL_Injection (#sqli) [critical] cwe:CWE-89 -- "Unsanitized input reaches query builder"
// @threat Broken_Access_Control (#bac) [P0] owasp:A01:2021 -- "Missing authorization checks on resource access"
// @threat Credential_Stuffing (#cred-stuff) [high] capec:CAPEC-600 -- "Automated login attempts with leaked credentials"
```

All three are valid. §2.13 recommends a name and a description that a reader with no security background understands:

```java
// @threat A visitor could read any customer record (#sqli) [critical] cwe:CWE-89 -- "Someone who has not signed in could read or change every customer record we keep. Technical: Unsanitized input reaches query builder"
```

#### `@control` — Declare a Security Control

```
@control <n> [(#id)] [-- "<description>"]
```

Names a security control, defense mechanism, or mitigation strategy that is implemented in the codebase.

```go
// @control Parameterized_Queries (#prepared-stmts) -- "All DB access uses database/sql with placeholders"
// @control Rate_Limiting (#rate-limit) -- "Token bucket at 100 req/min per IP via middleware"
// @control RBAC (#rbac) -- "Role-based access control with principle of least privilege"
```

#### `@actor` — Declare a Principal

```
@actor <name> [(#id)] [-- "<description>"]
```

Names a principal in the system's authorization model — a **role**, not a person. Actors are the subjects of `@entitles` (§3.2), which is what makes the question *"is the caller already entitled to this effect?"* answerable from the model instead of by inference. They are also the subjects of `@agents` and `@reaches` and the approvers named by `@gates` (§3.2.1). There is no separate declaration for an LLM agent: an actor is one when some `@agents` names it.

```go
// @actor Namespace_Admin (#ns-admin) -- "Administers one namespace's configuration"
// @actor Namespace_Writer (#ns-writer) -- "Starts and signals workflows in its namespace"
// @actor Cluster_Operator (#cluster-op) -- "Manages cluster-wide settings and endpoints"
```

`@actor` is *not* `@owns`: `@owns` names the team responsible for reviewing an asset, while `@actor` names authority that code enforces. An actor id declared twice is an error, matching `@asset`/`@threat`/`@control`.

#### `@artifact` — Declare a File Digest and Optional Parent

```
@artifact <name> (#id) sha256:<hex> file:<path> [format:<format>] [from:#parent] [-- "<description>"]
```

Declare one file next to the converter, evaluator, or loader that produces or uses it. The name follows the definition name grammar. The ID is required and shares the project's definition namespace. The SHA-256 must contain exactly 64 hexadecimal characters and is normalized to lowercase.

The required `file:` clause identifies the file independently of the annotation's source location. Paths are project-relative, slash-separated, and may be double-quoted for spaces. Empty segments, dot segments, backslashes, colons, and control characters are invalid. The optional format is one of `gguf`, `safetensors`, and `openvino`. Use one declaration per file for a model that spans several files.

The optional `from:` clause records the declared parent artifact. It must reference another artifact by its local `#id`. Forward references are valid. Unresolved references, references to other definition types, and cycles are errors. The relationship records declared lineage. Byte verification checks each declared file independently.

### 3.2. Relationship Annotations

These annotations connect assets, threats, and controls into a graph.

#### `@mitigates` — Code Defends Against a Threat

```
@mitigates <asset> against <threat> [using <control>] [-- "<description>"]
```

Declares that code at this location defends an asset against a named threat, optionally using a named control. This is the core "security positive" annotation — it says "we have a defense here."

```typescript
// @mitigates App.Auth against #sqli using #prepared-stmts -- "Login query uses parameterized statement"
function authenticate(username: string, password: string) {
    return db.query('SELECT * FROM users WHERE username = $1 AND password_hash = $2', [username, hash(password)]);
}
```

#### `@exposes` — Code is Vulnerable to a Threat

```
@exposes <asset> to <threat> [<severity>] [<external-refs>] [-- "<description>"]
```

Declares that code at this location leaves an asset vulnerable to a named threat. This is the core "security negative" annotation — it says "we know this is a weakness."

```python
# @exposes App.API.Users to #idor [P1] cwe:CWE-639 -- "No ownership check on GET /users/:id"
@app.get("/users/{user_id}")
def get_user(user_id: int):
    return db.get_user(user_id)  # Anyone can access any user
```

#### `@confirmed` — Verified Exploitable Finding

```
@confirmed <threat> on <asset> [<severity>] [<external-refs>] [-- "<description>"]
```

Declares that a threat against an asset has been **verified** through penetration testing, automated security scanning with reproducible evidence, or manual exploitation — not a theoretical risk. This is distinct from `@exposes` (developer hypothesis) and from `@accepts` (governance decision to live with risk). Tools should surface `@confirmed` as highest-priority findings (e.g., SARIF `error`, dashboard emphasis).

The optional `[severity]` reflects **observed** impact from verification; it may differ from the severity on a matching `@exposes` or `@threat` definition.

```typescript
// @confirmed #secret-exposure on App.Config [critical] cwe:CWE-798 -- "TruffleHog + manual: live API key in committed .env.example, verified against provider"
```

#### `@verified` — Tested, Guard Held

```
@verified <threat> on <asset> [<external-refs>] [-- "<description>"]
```

The counterpart of `@confirmed` for a test that was **refuted**: the threat was attacked on this asset and the guard held. Only `guardlink hypothesis refute <file:line> --evidence "…" --write` writes one, beneath the `@exposes` it tested, from the outcome it has just recorded in the hypothesis ledger; agents and people do not write it by hand. It carries no severity, since a guard that held has no exploit to grade.

An `@verified` is **not a control** and covers nothing: an `@exposes` beside it stays open to `ci`, `diff` and coverage exactly as before, and is shown as refuted only while its ledger outcome in `.guardlink/hypotheses.json` is current. It is not counted as a confirmed finding, is emitted as no SARIF result, and `guardlink diff` lists it (added, removed, or its evidence restated) without moving the risk verdict. Its operands are validated like `@confirmed`'s: an undeclared `#id` is a dangling reference. The model carries the lines in an optional `verified[]` array, absent from a model written before the verb existed, and the annotation hash includes them only where one is written.

The ledger stays the record; the line makes it visible where the code is read. `guardlink validate` warns (`verified-stale`) when no `@exposes` on the pair holds a current refuted outcome — the code under the claim changed and the outcome lapsed, or none was recorded — so a `@verified` cannot outlive its evidence silently. A refutation is never written beside an `@confirmed` for the same pair (removing a confirmed exploit is a person's act after the fix); a later confirmation replaces the `@verified` in place.

```typescript
// @verified #path-traversal on #artifacts -- "clean name served 200 as the licensed user; ../ name refused 400 as the same user; engine-observed"
```

#### `@ticket` — Tracked Ticket

```
@ticket <threat> on <asset> <ref> [sla "<label>"] [by <assignee>] [until <YYYY-MM-DD>] [-- "<description>"]
```

Records that a threat against an asset has an **open ticket** in an external tracker — Jira, Linear, GitHub Issues, ServiceNow, anything. GuardLink ships no connector and never calls the tracker: the annotation is the whole record. A line that is present means the ticket is open; closing the ticket is removing the line.

- **`<ref>`** is the ticket as the team writes it: a quoted string, or one bare token with no whitespace or quotes — `SEC-42`, `jira:SEC-42`, `https://acme.atlassian.net/browse/SEC-42`. A bare ref may not begin with `-` or be one of the clause keywords `sla`, `by`, `until`, so a line missing its ref fails to parse rather than recording a keyword as the ticket. An `http(s)` ref is rendered as a link; any other ref is text.
- **`sla "<label>"`** is the tracker's own priority wording — `"Highest"`, `"P1"`, `"Sev-2"` — kept verbatim. It is never mapped onto GuardLink severity, which stays on the `@threat` and the `@exposes`.
- **`by <assignee>`** follows the `@accepts … by` grammar: an unquoted name or email, or a quoted name with spaces.
- **`until <YYYY-MM-DD>`** is the SLA due date. A date that is no calendar day (`2026-02-30`) is a validation error (`ticket-malformed-due`). Whether a ticket is overdue is decided when it is read, never stored.

A pair may carry several tickets; a ticket's identity is `(threat, asset, ref)`, so a changed `sla`, `by` or `until` is a modification (§7). A `@ticket` is **not a control**: it covers nothing, and an exposure it tracks stays open until a `@mitigates` or `@accepts` covers it. Readers report each ticket beside the state of its pair — `open` while any `@exposes`/`@confirmed` site of the pair is uncovered, `mitigated` once every site is covered and at least one by a control, `accepted` when acceptances alone cover it, `unexposed` when no site declares the pair (a validation warning, `ticket-without-exposure`, since it is usually a typo). A ticket whose pair is `mitigated` or `accepted` is reported by `guardlink lint` at level `info` (`ticket-on-mitigated`): the developer decides whether to remove it or keep it as the record. Likewise, an `@exposes` whose inline severity is below its threat's declared band, with no reason in its description, is reported at level `info` (`exposes-severity-unexplained`). An agent may write `@ticket`, but only from a ticket in front of it — never an invented id, SLA, assignee or date.

```typescript
// @ticket #sqli on App.API "https://acme.atlassian.net/browse/SEC-42" sla "Highest" by alice@acme.com until 2026-11-30 -- "Q3 pentest finding"
// @ticket #idor on #orders SEC-77 -- "Owner check for getOrder"
```

#### `@feature` — Feature Tag

```
@feature "<feature-name>" [-- "<description>"]
```

Tags the file with a named product feature. All annotations in a file that carries `@feature "X"` are associated with that feature. A file may carry multiple `@feature` tags. Feature names are free-form quoted strings.

Feature tags are metadata only — they have no effect on validation or coverage scoring. Their purpose is to allow threat model consumers (CLI, dashboard, reports) to filter or scope the model to a subset of the system:

- `guardlink status . --feature "SSO Login"` — coverage stats for one feature
- `guardlink report . --feature "Payments"` — report scoped to that feature
- Dashboard feature filter dropdown

```typescript
// @feature "SSO Login" -- "Single sign-on authentication flow"
// @feature "Payment Processing"
export async function handleOAuthCallback(req: Request) { ... }
```

#### `@accepts` — Acknowledge a Risk

```
@accepts <threat> on <asset> [by <who>] [until <YYYY-MM-DD>] [-- "<description>"]
```

Declares a conscious decision to accept a known risk without mitigation. This is not negligence — it's a documented business decision with reasoning.

```ruby
# @accepts #info-disclosure on App.API.HealthCheck by "Ada Lovelace" until 2027-01-31
#     -- "Health endpoint returns version info; this is public and non-sensitive"
get '/health' do
  { status: 'ok', version: APP_VERSION }.to_json
end
```

`by <who>` names the human whose decision this is — quoted when it contains a space, which is
almost always. `until <YYYY-MM-DD>` is the last day the acceptance covers anything; after it, the
exposure returns and the gate reports it as **expired**.

**Approaching expiry is a warning, never a failure.** A qualifying acceptance within
`acceptance.warn_days` of its `until` date is reported by the gate as **lapsing**, with the days
remaining and the date, and the exit code does not move: nothing is wrong with an acceptance doing
what its author signed it to do, and a build that goes red on a date nobody chose is a gate teams
delete rather than act on. The exit code moves when it actually lapses, on the exposures that come
back. An acceptance that is already expired, or that does not qualify, is reported as that and not
as lapsing. The default window is **14 days**, matching the server decision log's own
acceptance-deadline scan (`acceptance_warn_days`); `0` means no warning at all.

Both clauses are syntactically optional, so an acceptance written before they existed still parses.
They are not optional in effect: an acceptance missing either one, or carrying a justification too
short to be a reason, **does not count as an acceptance** to `guardlink ci --strict`, and its
exposures are reported as unmitigated. `guardlink validate` warns about it
(`acceptance-unqualified`). A conforming tool MUST NOT reject such a line at parse time — an
annotation the parser drops is invisible to the check that exists to name it.

**Scope.** An acceptance covers exposures **in the file it is written in**, and only those.

This is the one place `@accepts` and `@mitigates` are asymmetric, and the asymmetry is the point. A
control is code: it runs, and a filter at a trust boundary genuinely defends a handler in another
file, which is why a mitigation matches on `(asset, threat)` regardless of where it sits (§7.3). An
acceptance is a person saying *"I read this risk, at this site, and I sign for it"*, and that claim
does not travel to a file they never opened. Measured on OWASP NodeGoat before this rule: one
`@accepts` at `app/data/user-dao.js:17` also silenced the identical pair at
`artifacts/db-reset.js:12` — in the gate **and** in the SARIF export a pentest probes from, so a
site nobody had reviewed was removed from the set of things that would ever be tested. Two sites
now need two signatures, which is the cost, and the cost is the point.

**Policy.** Thresholds live in `.guardlink/config.json` and default to
`{ "min_justification": 24, "require_author": true, "require_expiry": true, "max_horizon_days": 365, "warn_days": 14 }`.
A project may move a threshold; scope and expiry semantics are not settings. `warn_days` is the one
field that cannot re-open or silence a finding — it decides only how early a reader hears that a
qualifying acceptance is running out — and it is clamped to 0..365 rather than refused, because a
window wider than the longest grantable horizon would put every acceptance permanently inside it.

```json
{ "acceptance": { "min_justification": 40, "max_horizon_days": 90, "warn_days": 30 } }
```

#### `@entitles` — Capability Held by Design

```
@entitles <actor> to <capability> [on <asset>] [against <threat>] [-- "<description>"]
```

Declares that an actor is **legitimately entitled** to a capability — that the privilege required to trigger an effect is a privilege that already grants that effect by design. This is the field a triage step reads to answer *"is the measured caller already allowed to do this?"*.

```go
// @entitles #ns-admin to configure-archival-destination on #archival-fs
//     -- "By design: the archival URI is namespace configuration.
//         Authz: ScopeCluster/AccessAdmin at common/api/metadata.go:189"
```

`<capability>` is a single normalised identifier (§2.10), never prose. It is **not** the join key: nothing on the finding side records a capability, so the join is `(actor, asset, threat)` — the capability is the justification a reviewer reads and a label for grouping claims.

Both `on <asset>` and `against <threat>` are syntactically optional but jointly load-bearing: a claim missing either half joins no finding and therefore **cannot demote one**. Consumers should treat such a claim as ineffective, and `guardlink validate` warns about it, exactly as it warns about an uncited claim.

Four constraints define what this annotation is, and they are as much a part of the syntax as the grammar:

1. **It never gates testing — only reporting.** Unlike `@mitigates` and `@accepts`, `@entitles` has **no export semantics**. The exposure is probed exactly as before, it is not removed from the SARIF export (§6), and a reader of the SARIF cannot tell an entitlement exists. Only the downstream *recommendation* changes. A suppression that also prevents verification is how a threat model becomes confidently wrong.
2. **A demotion must stay visible, with its citation.** A consumer that closes a finding on entitlement grounds must say so and say why — *"closed because #ns-admin is entitled to configure-archival-destination, per common/api/metadata.go:189"*. The failure mode that matters here is an **over-grant**, and the only way one gets caught is a human reading that sentence and disagreeing with it. A finding that silently disappears cannot be argued with.
3. **No citation, no effect.** An `@entitles` whose description does not point at the authorization code that grants it is **inert**: parsed, carried in the model, exported, and ignored by triage. The citation is what makes the claim reviewable in the pull request that adds it, and what lets `guardlink diff` (§7) report the entitlement as *stale* when that file changes.
4. **It cannot answer an ownership question.** For two peers at the same privilege — tenant A's admin against tenant B's namespace — *both* are entitled to the capability; the question is whether either is entitled to **this object**. An IDOR is right capability, wrong object. For ownership-class threats (IDOR, tenant isolation, CWE-639/862/863-shaped classes) the entitled-principal question is **not applicable**, and an entitlement must never demote them. Ownership stays measured, and is deliberately absent from this grammar.

Because an entitlement is a statement about *purpose*, it cannot be probed, measured, or derived from the code — which is exactly why it is written down rather than computed. It is also the one annotation whose error mode is a silent false negative, so an under-grant (extra noise) is tolerable while an over-grant (a real escalation closed as by-design) is not. Tooling should have an agent **propose** entitlements with citations and a human accept them.

#### `@transfers` — Delegate Risk Responsibility

```
@transfers <threat> from <source-asset> to <target-asset> [-- "<description>"]
```

Declares that responsibility for handling a threat is transferred from one component to another.

```go
// @transfers #auth-bypass from App.API to External.Auth0 -- "Authentication delegated to Auth0; we trust their implementation"
func authMiddleware(next http.Handler) http.Handler {
    return auth0.Verify(next)
}
```

#### `@flows` — Data Flow Between Components

```
@flows <endpoint> -> <endpoint> [-> <endpoint> …] [via <mechanism>] [-- "<description>"]
```

Declares that data or control moves from one component to another. The `->` operator is required and indicates direction.

```java
// @flows App.Frontend -> App.API via HTTPS/443 -- "All API calls over TLS 1.3"
// @flows App.API -> Infrastructure.Database via TLS/5432 -- "PostgreSQL wire protocol over TLS"
// @flows App.API -> External.S3 via HTTPS -- "File uploads sent to S3 bucket"
```

This section is the definition of `@flows`. Every form below is accepted by the reference parser, and a conforming reader MUST accept it and produce the records it describes. A reader that drops a conforming flow does not conform. The machine-readable conformance corpus in [`conformance/`](../conformance/README.md) pins each rule here to annotation text in and expected records out.

**Endpoints.** Each `<endpoint>` is one of four forms, and its text is kept exactly as written (only the quotes of a quoted endpoint are removed):

| Form | Example | Means |
|---|---|---|
| `#id` | `#orders` | The asset declared with that identifier (§2.3) |
| `#repo.id` | `#billing.charge` | A **legacy** repository-qualified tag. Readers MUST preserve it and MAY resolve its exact definition across a workspace; it does not automatically alias `#billing-charge`. New workspace annotations use flat globally unique ids instead |
| `Dotted.Path` | `App.API`, `api.auth` | A component path (§2.2). Resolves to the declared asset with that path when there is one; otherwise it names an undeclared component (`User`, `ConfigFile`) and is still a valid endpoint |
| `"quoted"` | `"SQLite db"`, `"/rest/user/login"` | Free text, for endpoints containing spaces or punctuation; `\"` and `\\` escapes apply (§2.11) |

**Workspace identity.** The canonical workspace reference is a flat `#id`, globally unique
across the application's member repositories (for example `#billing-charge`). The owning
member defines it once; siblings reference that exact id in every relationship position.
Repository names do not create annotation namespaces. Legacy dotted `#repo.id` references
remain readable and MUST be identified as legacy when reported as workspace references.
Their original spelling is preserved; readers MUST NOT silently rewrite them into flat ids.
A workspace-aware reader distinguishes a definition found in a linked sibling, an unresolved
reference after checking all members, and an unchecked reference when a member is unavailable.
Missing member data is incomplete, never evidence of successful resolution.

A reader MUST NOT shorten, re-case or resolve an endpoint when recording it: `#billing.charge` is recorded as `#billing.charge`, and `api.auth` as `api.auth`.

**Chains.** A line with N endpoints declares N−1 **hops**, one flow record per arrow, in order: `#orders -> #billing -> #legacy via ledger_id` is exactly the two records `#orders -> #billing` and `#billing -> #legacy`. Every hop carries the line's whole `via` mechanism and description — including any `-- "…"` continuation lines that follow it (§2.7) — and the line's location, which for a sidecar chain is the `@source` block for every hop. There is no chain record; a chain is only a way of writing several hops on one line. Commas do not separate flows — `A -> B, C -> D` is malformed.

**Mechanism.** `via` is optional. When present, the mechanism is all the text after `via ` up to the ` -- "` that opens the description, or to the end of the line, with surrounding whitespace trimmed. It may contain spaces, dots, slashes and punctuation: `via TLS 1.3`, `via TypeORM.findOne`, `via POST./restore (multipart)` are all single mechanisms. A flow **without** `via` is a complete flow whose channel is unstated; its mechanism is `null`, and it takes part in the data-flow graph, the diagrams and undefended-path analysis exactly as a flow with one does. A reader MUST NOT drop it.

**Route channels.** A mechanism that begins `METHOD./path` declares an HTTP route — the endpoint a request reaches the target through:

```python
# @flows #client -> #orders via GET./orders/<id> -- "Order lookup by id"
# @flows #client -> #orders via post./pay?amount (json body)
```

`METHOD` is one of `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`, in any case, and is recorded upper-cased. The path is every non-space character after `METHOD.`, which MUST begin with `/`, cut at the first `?` (a query hint, not part of the path) and with any parenthesised `(…)` note removed. It is recorded verbatim — path parameters such as `<id>`, `{id}` or `:id` are kept as written, nothing is decoded, and no base path is assumed. The two examples above declare `GET /orders/<id>` and `POST /pay`. A mechanism that does not begin this way (`HTTPS`, `tar.NewReader`, `TLS 1.3`) declares no route. Which claims a route reaches is defined by handler scope (§3.6).

**Sidecar files.** In a standalone `.gal` file a flow is attributed to the `@source` block above it (§2.1): its `file`, `line` and handler are the `@source` file, line and `symbol:`, and the `.gal` file and line it was written on are recorded as `origin_file` and `origin_line` (§5.2). A sidecar flow is the same claim as the inline flow it would be written as at that source location, and a reader MUST either read `.gal` files or read the exported model (§5) that contains them; a reader that scans only source comments sees none of them.

**Records.** Each hop becomes one entry in the model's `flows` array (§5.1):

```json
{
  "source": "#client",
  "target": "#orders",
  "mechanism": "GET./orders/<id>",
  "route": { "method": "GET", "path": "/orders/<id>" },
  "description": "Order lookup by id",
  "location": { "file": "app/orders.py", "line": 12 }
}
```

`mechanism`, `route` and `description` are `null` (or absent) when not declared. `route` is derived from `mechanism` by the rule above, so it is not part of the annotation hash (§8.2.2); a model written before `route` existed omits it, and a reader of such a model applies the route-channel rule to `mechanism` itself.

#### `@boundary` — Trust Boundary

```
@boundary from <outer> to <inner> [(#id)] [-- "<description>"]
@boundary between <asset-a> and <asset-b> [(#id)] [-- "<description>"]
@boundary <asset-a> | <asset-b> [(#id)] [-- "<description>"]
```

Marks a trust boundary between two security zones. All data crossing a boundary should be validated. The pipe (`|`) form is syntactic sugar for the `between ... and` form, and `between` itself may be omitted (`@boundary A and B`).

```yaml
# @boundary from External.Internet to Internal.DMZ (#perimeter) -- "WAF + firewall boundary"
# @boundary between External.Internet and Internal.DMZ (#perimeter) -- "WAF + firewall boundary"
# @boundary External.Internet | Internal.DMZ (#perimeter) -- "WAF + firewall boundary"
# @boundary from Internal.DMZ to Internal.Backend (#app-boundary) -- "Service mesh with mTLS"
```

Each side is an endpoint in any of the four forms `@flows` accepts (§3.2 `@flows`, Endpoints), recorded exactly as written.

**Direction.** The `from … to …` form is **directed**: it declares which side is outside. `<outer>` is the less-trusted side, where untrusted input comes from; `<inner>` is the side the boundary protects. The `between`, `and` and `|` forms are **undirected**: they say trust changes between two sides and nothing about which is which. Write the directed form whenever the trust direction is known. It matters most when both sides are declared assets — an application and its database, say — because then no convention can infer the outer side (§6.6), and a test cannot tell which side to probe from.

A direction is a claim like any other. Declaring one, removing one or reversing one changes the annotation hash (§8.2.2) and the boundary's claim key (§6.5), so a recorded test outcome does not carry over to a boundary whose direction changed. An undirected boundary hashes and keys exactly as it did before the directed form existed.

**Malformed lines.** `from` pairs with `to`, and `between` with `and`; the two do not mix. `@boundary from #a and #b`, `@boundary between #a to #b`, `@boundary #a to #b`, `@boundary from #a`, `@boundary from #a -> #b` and `@boundary from #a to #b to #c` are malformed (§2.12), as is any line whose arguments begin with `from` and do not parse. Prose that merely contains `from` or `to` elsewhere is not evidence.

**Validation.** A directed boundary whose outer or inner side resolves to nothing is an **error** (`unresolved-boundary-side`): consumers act on the sides a direction names, so a typo there would point a test at no component. A side resolves when it is a `#id` some `@asset` defines, or another endpoint that is a declared asset's path or that some `@flows` names (an undeclared endpoint such as `Client` is how the model writes the outside — §3.2 `@flows`, Endpoints). A legacy repository-qualified `#repo.id` is preserved; workspace-aware readers may check its exact definition in linked siblings. Undirected boundaries are not checked: they claim no side.

**Records.** Each boundary becomes one entry in the model's `boundaries` array (§5.1):

```json
{
  "asset_a": "#orders",
  "asset_b": "#store",
  "id": "data",
  "directed": true,
  "description": "The store trusts every query it is sent",
  "location": { "file": "app/orders.py", "line": 12 }
}
```

`asset_a` and `asset_b` are the two sides in the order written. `directed` is `true` only for the `from … to …` form, and then `asset_a` is the outer side and `asset_b` the inner side. For the undirected forms it is absent, and the order of `asset_a` and `asset_b` carries no meaning; a reader MUST NOT infer a direction from it. `id` (without its `#`) and `description` are absent when not declared. The conformance corpus [`conformance/boundaries.json`](../conformance/README.md) pins each rule here to annotation text in and expected records, sides and validation results out.

#### 3.2.1. Reach: `@agents`, `@reaches`, `@effects`, `@gates`

An application that embeds an LLM agent hands it capabilities through its harness: tool definitions, MCP servers, file and shell access, database clients, internal methods. `@flows` describes traffic the authors expect; it does not describe what a tool makes *possible*. These four verbs declare it, each where its fact lives in the code, so a reviewer and a scanner can see what an agent's blast radius is.

```
@agents  <agent actor> to <capability> [on <asset>] [as <identity>] [-- "<description>"]
@reaches <actor> to <capability> [on <asset>] [as <identity>] [-- "<description>"]
@effects <read|write|delete|execute|spend|notify> on <asset> [as <identity>] [-- "<description>"]
@gates   <asset> by <approver actor> [for <capability>] [-- "<description>"]
```

```ts
// .guardlink/definitions.ts
// @actor Support_Agent (#support-agent) -- "LLM agent; acts for the signed-in customer"
// @actor Support_Human (#support-human) -- "Approves refunds in the review queue"

/**
 * @agents #support-agent to run-sql on #tool-surface -- "Debug tool, still registered in production"
 * @effects write on #users-db as #db-service -- "Runs model-written SQL verbatim via db.raw"
 * @exposes #users-db to #excessive-agency [high] cwe:CWE-862 -- "Reachable from the agent's tool surface, nothing approves the write"
 * @audit #users-db -- "Should run_sql exist outside development?"
 */
tools.register('run_sql', ({ sql }) => db.raw(sql));

/**
 * @gates #payments by #support-human for issue-refund -- "requireApproval() parks the refund until a human approves it"
 */
async function requireApproval(refund: Refund) { … }
```

**`@agents` and `@reaches` — can invoke.** Written on the code that hands a capability out: a tool registration, an MCP server mount, the credentials a job runs with. Both verbs have one shape. `@agents` names an LLM agent; `@reaches` names every other principal (a CI runner, a service account). Two rules follow from having two verbs:

1. **Writing `@agents` about an actor is what marks it an agent.** No definition-level flag exists, so an agent is defined by its reach, and checks that apply only to agents — prompt-injection-to-tool routes among them — key on `@agents`.
2. **One actor under both verbs is a validation error** (`agent-reach-conflict`). An actor is an agent or it is not; a model that says both answers every agent-only question two ways.

`<capability>` is the same single-token identifier `@entitles` uses (§2.10), in the same position. `on <asset>` is the surface the capability is exposed on. `as <identity>` is the identity the caller presents — an asset reference such as a scoped session token.

**`@effects` — does.** Written on the code that acts on an asset. The effect is a closed set, like `@handles` classifications: `read`, `write`, `delete`, `execute`, `spend` (money or quota) and `notify` (an outbound message). `delete`, `spend` and `notify` are kept apart from `write` because they are the irreversible actions a reviewer looks for first. `as <identity>` is whose credentials the effect runs under; when that differs from the caller's identity with no gate between them, the code is a confused deputy. Egress has no effect class: `@flows … -> External.X` already says it, and a second spelling would leave the model ambiguous about which one is authoritative.

**`@gates` — who decides.** Written on an approval step that blocks until the named actor decides. `by <actor>` is required: a gate with no approver would let "something happens here" read as "someone decides here", which is the one thing the annotation exists to tell apart. `for <capability>` narrows the gate to one capability; without it the gate stands in front of every effect on the asset. A gate suppresses nothing — it is a node on a path, not a control keyed on `(asset, threat)`, which is why it is not a `@mitigates`. This version has no advisory/blocking qualifier: write `@gates` only where the code waits.

**Can minus may.** `@entitles` (§3.2) says an actor *may* hold a capability, and only a human writes it. `@agents`/`@reaches` say an actor *can*, and are observations an agent may write. A reach that no entitlement covers is an **unentitled reach**: a capability the code hands out that nobody approved — for an LLM agent, the Excessive Agency list. An entitlement covers a reach when it names the same actor (resolving `#id` and declared name to one identity) and the same normalised capability, it is cited (an inert entitlement covers nothing), and, when the reach names an asset, it names the same asset. An entitlement naming no asset does not cover a reach that names one. Every rule errs toward reporting the reach. `guardlink_lookup("unentitled reaches")` answers it (§8.2), and `guardlink diff` reports a reach that becomes unentitled (§7.1).

**Gated and ungated effects.** A gate covers an `@effects` on the same asset when it names no capability, or when every reach bound to the same code as the effect — the `@agents` written in the effect's doc-block — is the capability the gate names. An effect with no reach bound to its code has no known route, so a capability-scoped gate does not cover it. A mutating effect (any but `read`) that no gate covers is **ungated**. Whether the gate really sits on the route at runtime is a code-graph question; this join only says what the annotations declare. The model export carries both answers, unentitled reaches and the gating of each mutating effect, as `reach_analysis` (§5.5).

All four verbs are agent-writable. None of them has export semantics: they add no `github`-profile SARIF result, remove none, and never close a finding (§6.1). The `pentest` profile lists every reach and every mutating effect as a target to test (§6.8). `guardlink validate` reports an actor or approver never declared with `@actor` as `undeclared-actor` (an error, as on `@entitles`) and an undefined asset or identity `#id` as `dangling-ref`.

**Where they are read.** `guardlink report` adds an *Agents and LLM Reach* section when any of the four verbs is present (`guardlink report --agents` writes it as a document of its own), and the dashboard draws the same data on its *Agents & Reach* page. Both show the reach map (actor × asset, with the capabilities and effects in each cell), the unentitled reaches with each near miss's reason, the ungated effects with the gate near misses (the join above, the one `reach_analysis` carries), the gates, and `@flows` out of a reached surface that leave the model or cross a `@boundary`. An effect sits in an actor's row only when a reach of that actor is bound to the same code; an effect with none is shown as not tied to a reach, because reaching it through calls across handlers is a call-graph question. The OWASP Top 10 for LLM Applications (2025) rows key on `@agents`: **LLM06** Excessive Agency (an unentitled reach; an effect running as a different identity than the agent presents with no gate between; an ungated mutation bound to the agent's reach), **LLM01** Prompt Injection (a `@flows` source that is neither a declared asset nor an actor, with nothing flowing into it, reaching an agent that has an ungated mutation), and **LLM05** Improper Output Handling (a write, delete, execute or notify bound to the same code as the agent's tool). Each is a target for review or test, never a finding.

**Coding agents are generated, not written.** The coding agents that work *in* a repository — Claude Code, Cursor, Copilot, Codex, Gemini CLI — get the same rows, generated from the repository's agent configuration with the line that grants each one (§5.6), marked `origin: "agent-config"`. Every join above reads them unchanged, so an `@entitles` closes a coding agent's reach exactly as it closes an embedded agent's. A hand-written `@agents` or `@reaches` naming one of those actors is a validation error (`hand-written-coding-agent-reach`): a copy of a settings file drifts from the file. The views count coding agents apart from embedded agents, and LLM06 and LLM05 stay about embedded agents; an instruction file, skill or third-party MCP server that a coding agent loads is an untrusted source, so one reaching an agent with an ungated mutation is an LLM01 injection-to-tool route.

**Measured against a code graph (optional external input).** The join above is over annotations alone: it cannot see whether the code ever calls a gate, or whether a tool the code registers has any declared reach. An implementation MAY read one answer from a code graph of the repository that implements a *reach-check* contract (`codegraph_reach_check`, `reach-check/v1`), and MUST treat its absence — no graph, a graph that does not publish the query, a failed query, an answer in a version it does not read, or the off switch (`--no-code-graph`, `GUARDLINK_CODEGRAPH=off`) — as no input at all: every output is then byte-for-byte what it is without the feature. The fields consumed, and nothing else:

| Field | Used for |
|---|---|
| `verdict`, `joins.state`, `joins.detail` | whether the gate routes were checked: with `joins.state: unavailable` the graph copied no gating from the model export, every gate verdict is `unknown`, and no gate warning is made |
| `reach_routes[]`: `claim {file, line}`, `actor`, `capability`, `verdict` (`measured`, `no_route`, `unknown`), `effects[]` | the *measured route* column of the report and the dashboard, joined to a reach by its location |
| `effect_gates[]`: `effect`, `reach`, `declared.gating`, `measured.verdict` (`on_every_route`, `bypassed`, `no_gate_declared`, `unknown`), `measured.path` | `gate-not-on-route`, when `measured.verdict` is `bypassed` |
| `unreached_effects[]`: `effect`, `state` | `effect-unreached-by-agent`, when `state` is `unreached` |
| `undeclared_tools[]`: `tool`, `kind`, `framework`, `file`, `line`, `hints {state, sink_classes, effect_hints}` | `agent-tool-undeclared`, the annotate worklist, and `guardlink reach --drafts` |

Three rules bind every use of it. **A measurement is a claim to check, never evidence:** the three diagnostics are warnings, worded as questions for a person; none is a finding, a SARIF result or an input to `ci`, and none changes `gated`, `unentitled` or any other verdict of the join above — a model can say `gated` while the graph says `bypassed`, and both are shown. **A withheld verdict is not an answer:** `unknown` produces no warning and is never read as a pass or as a bypass. **A draft is printed, never written:** `guardlink reach --drafts` prints candidate `@agents` and `@effects` lines for the undeclared tools, with the actor and asset left as placeholders unless the model declares exactly one agent; an implementation never writes a draft into source or the model, and never drafts `@accepts` or `@entitles`. The graph's gate verdicts rest on a model export that describes the same annotations (`guardlink artifacts` or `guardlink parse -o`), so a stale export is reported by the graph as `joins.state: unavailable`.

### 3.3. Lifecycle Annotations

These annotations support security process and governance.

#### `@validates` — Test Verifies a Control

```
@validates <control> for <asset> [-- "<description>"]
```

Declares that a test at this location verifies that a security control functions correctly.

```python
# @validates #prepared-stmts for App.Auth -- "Integration test confirms SQLi payloads are blocked"
def test_sql_injection_blocked():
    response = client.post('/login', json={'username': "admin' OR '1'='1", 'password': 'x'})
    assert response.status_code == 401
```

#### `@audit` — Flag for Security Review

```
@audit <asset> [-- "<description>"]
```

Flags code for future security review. Functions as a structured TODO for the security team.

```rust
// @audit App.Crypto -- "Is AES-128-GCM still sufficient? Consider migration to AES-256"
fn encrypt(plaintext: &[u8], key: &Key) -> Vec<u8> {
    aes_gcm_128::encrypt(plaintext, key)
}
```

#### `@owns` — Assign Security Ownership

```
@owns <owner> for <asset> [-- "<description>"]
```

Assigns security ownership of a component to a team, role, or individual. Ownership determines who reviews changes and who is responsible for security posture.

```typescript
// @owns platform-security for App.Auth -- "All auth changes require security team review"
// @owns payments-team for App.Billing -- "PCI-DSS compliance responsibility"
```

#### `@handles` — Sensitive Data Classification

```
@handles <classification> on <asset> [-- "<description>"]
```

Marks code that processes sensitive data, with a classification tag indicating the data type.

```python
# @handles pii on App.Users.Profile -- "Stores name, email, phone, address"
# @handles secrets on App.Config.Vault -- "Holds API keys and database credentials"
# @handles phi on App.Medical.Records -- "HIPAA-regulated patient health data"
```

#### `@assumes` — Document a Security Assumption

```
@assumes <asset> [-- "<description>"]
```

Documents an assumption the code relies on that, if violated, could create a security vulnerability. Assumptions are latent risks.

```go
// @assumes App.API -- "All requests are pre-authenticated by the API gateway"
// @assumes Infrastructure.Network -- "Internal network traffic is not interceptable"
func handleRequest(r *http.Request) {
    // No auth check here — assumed handled upstream
    userID := r.Header.Get("X-User-ID")
}
```

### 3.4. Comment Annotations

#### `@comment` — Security-Relevant Developer Note

```
@comment [-- "<description>"]
```

Attaches a security-relevant developer note to the surrounding code. Comments appear in the threat model report but do not define threats, controls, or relationships. They serve as the minimum annotation — developers who are unsure which annotation type applies can always add `@comment` to ensure their note is captured in the security model.

```typescript
// @comment -- "Legacy OAuth1 flow, scheduled for removal in Q3"
async function legacyAuth(req: Request) { ... }

// @comment -- "Rate limit configured in API gateway, not in application code"
app.post('/api/transfer', handleTransfer);
```

### 3.5. Special Annotations

#### `@shield` — AI Exclusion Marker

```
@shield [-- "<reason>"]
@shield:begin [-- "<reason>"]
@shield:end
```

Excludes code from AI coding assistant context. The `@shield` annotation is a marker intended for cooperating tools: it declares the developer's intent that the annotated code should not be processed by external AI systems.

Single-line form excludes the annotated function or class:

```python
# @shield -- "Proprietary trading algorithm, do not expose to external LLMs"
def calculate_position_size(signals, portfolio):
    ...
```

Block form excludes a range of code:

```java
// @shield:begin -- "HSM integration contains key material handling"
private byte[] deriveKey(byte[] masterKey, byte[] context) {
    // ... sensitive cryptographic operations ...
}
private byte[] wrapKey(byte[] key, byte[] wrappingKey) {
    // ... more sensitive operations ...
}
// @shield:end
```

**Compliance requirements for GuardLink-aware AI integrations (Conformance Level 4):**

Implementations claiming Level 4 conformance (§9) must:
1. Detect `@shield` annotations during context gathering
2. Exclude the annotated scope (function, class, or begin/end block) from all prompts
3. Not summarize, paraphrase, or reference the excluded code
4. Continue to process non-shielded code normally

Non-conforming tools are not bound by this requirement, but the annotation serves as a clear signal of developer intent regardless of tooling.

### 3.6. Handler Scope

Every annotation is attached to code: the declaration or statement directly beneath it, recorded as its `anchor` (§5.2). A claim's **handler scope** is that anchor's line range when the anchor names code — scope `symbol` or `block`. A claim is **file-level** when its anchor has scope `file`, or when no anchor was resolved. One handler **encloses** another when both are in the same file and the second's lines lie within the first's: a handler encloses itself, and a class encloses its methods, but two sibling functions never enclose each other.

Handler scope answers two questions, and every surface — `validate`, `ci`, `status`, `sarif`, the dashboard and the MCP tools — answers them the same way.

#### 3.6.1. Which exposures a mitigation covers

A `@mitigates` covers an `@exposes` when both name the same asset and the same threat (a declared asset's `#id` and its dotted path are the same asset), **unless** the two are in the same file and either

- both carry a sidecar `symbol:` (`parent_symbol`) and the two names differ, or
- both have a coverage site and the mitigation's site does not enclose the exposure's.

A claim's **coverage site** is its handler scope, with one narrowing for sidecars. An inline comment inside a handler is anchored to the statement beneath it, so its handler scope already is that statement. A sidecar `@source … line:N symbol:S` is anchored to the whole of `S`, which would put every claim in `S` at one site; when `N` lies inside `S`'s body rather than on its first line, the claim's coverage site is the **statement** on line `N` (`location.statement`, §5.2) — the outermost syntax node that starts on that line within a statement list of `S`. A `line:` on `S`'s first line, on a blank or comment-only line, or outside `S` leaves the site on `S`.

A `symbol:` can also name no single place, and then `line:` decides:

- **It names no declaration.** `symbol:router.get` is how authors write an Express route, and it is the same name for every route in the file. The site is the whole statement line `N` sits in, so a line on a route's middleware argument is the whole registration.
- **It names several declarations,** such as a `get` method on two classes, and `N` lies in one that is not the first. The site is that declaration, or the statement on line `N` inside it.

When line `N` is blank, a comment or in none of them, the claim stays where its anchor is. A sidecar with no `symbol:` is never sited by its line: it is file-level, which is how an author says a control covers the whole file. The anchor itself, its hash and route attribution (§3.6.2) stay on `S`.

So the two branches of one handler are two sites in both modes:

```gal
@source file:api_views/books.py line:17 symbol:get_by_title
@exposes #books to #bola [high] -- "vulnerable branch: book looked up by title alone"
@source file:api_views/books.py line:23 symbol:get_by_title
@mitigates #books against #bola using #owner-check -- "safe branch: looked up by owner and title"
```

The exposure stays open: line 23's statement does not enclose line 17's. Written on line 11 (the `def`) or on line 16 (the `if` holding both branches), the same mitigation covers it.

An `@accepts` covers by the same rule, and additionally only in its own file and only until it expires (§3.2, `@accepts`).

```python
from app import db

# @exposes #orders to #idor [high] -- "no ownership check on read"
def get_order(order_id): ...

# @exposes #orders to #idor [high] -- "no ownership check on delete"
def delete_order(order_id): ...

# @mitigates #orders against #idor using #owner-check -- "owner checked before update"
def update_order(order_id, user): ...
```

Both exposures stay open: the mitigation is attached to `update_order`, which encloses neither `get_order` nor `delete_order`. In full:

| The mitigation is attached to… | …and the exposure to… | Covered? |
|---|---|---|
| the same handler | — | yes |
| a class | a method of that class | yes |
| one handler | a sibling handler in the same file | **no** |
| one route (`symbol:router.get`, on its line) | another route in the same file with the same `symbol:` | **no** |
| one statement of a handler (inline, or a sidecar `line:` inside its `symbol:`) | another statement of that handler it does not enclose | **no** |
| a statement of a handler | a statement inside it (an `if` and its branches) | yes |
| the handler (inline above the declaration, or a sidecar `line:` on it) | a statement inside it | yes |
| a method | its class | **no** |
| the file (a module header) | anything in that file | yes |
| one handler | the file (a module header) | yes |
| any code in another file | anything | yes, unless the exposure's file shows the pair applied handler by handler (below) |

The last row is deliberate. A real control commonly runs at a trust boundary in one file and defends code downstream of it in another, and GuardLink has no call graph from which to say that it does not. Narrowing applies only where the model itself shows the author distinguishing two sites in one file. To state that a control covers a whole file, write the `@mitigates` in the file's module header.

**Per-handler evidence.** When the exposure's file holds `@mitigates` for the same pair, and every one of them is at a sibling of the exposure — its site is contradicted as above, and it is not inside the exposure's own handler — no `@mitigates` in another file covers the exposure either. The author has placed the pair handler by handler in that file, and not at this handler:

```gal
@source file:app/routers/classes.py line:41 symbol:create_class
@mitigates #classes against #role using #staff-only -- "Depends(require_staff)"
@source file:app/routers/classes.py line:61 symbol:delete_class
@exposes #classes to #role [high] -- "depends on current_member, not require_staff"
@source file:app/auth.py line:41 symbol:require_staff
@mitigates #classes against #role using #staff-only -- "403 unless staff"
```

`delete_class` stays open: the claim on `require_staff` would cover it from `auth.py`, but `classes.py` shows the control applied per handler and not at `delete_class`. A same-pair `@mitigates` inside the exposure's own handler, or in its file's module header, is no such evidence, so the claim from another file still covers.

**One site.** An `@exposes` and a `@mitigates` for one pair at one coverage site — one doc block, one `@source` block — is the way to say "exposed here, and defended here", and the mitigation covers. When the mitigation's own description says it covers only part of the exposure ("Partial: …", "covers X only, not Y", "does not cover …"), the model contradicts itself; `guardlink validate` warns (`partial-mitigation`) at the mitigation, and coverage is unchanged, because no description opens or closes a finding. Until the control covers all of it, write an `@audit` that names what it leaves open instead of the `@mitigates`.

**Confirmations.** A `@confirmed` reaches the `@exposes` it is sited beside: the same pair, the same file, and sites that do not contradict, as above. It does not reach an exposure of the same pair in a sibling handler or in another file, so a reproduction of one flaw never shows another, untested one as confirmed (`guardlink hypothesis list`, the SARIF `guardlink/hypothesis` state, the MCP site lookup, the dashboard). A confirmation is not coverage: a confirmed exposure is open until a control covers it.

#### 3.6.2. Which route reaches a claim

A route `@flows` (§3.2, route channels) belongs to the handler it is declared on. For a claim on asset X, the route that reaches it is decided by the first step below that finds any route; routes naming the same method and path count once, and when a step finds more than one distinct route the answer is **ambiguous**, with every one of them as a candidate, rather than any one of them:

1. **`handler`** — routes declared on the claim's handler, or on code enclosing it.
2. **`file`** — routes declared at file level in the claim's file.
3. **`file`** — for a file-level claim, routes declared on any handler in its file. A claim that has a handler of its own, in a file whose routes are all declared on *other* handlers, is **ambiguous**: none of those routes is its own, and any one of them may or may not reach it.
4. **`asset`** — when the claim's file declares no route at all, the routes whose target is X, anywhere in the model.

A claim no step reaches has no route. SARIF carries the answer on each exposure and confirmed result (§6.1).

---

## 4. ThreatSpec Compatibility

GuardLink is a superset of the original ThreatSpec syntax. The original annotations map to current syntax as follows:

| Original ThreatSpec | Current GuardLink | Notes |
|---------------------|-------------------|-------|
| `@mitigates Component against Threat with Control` | `@mitigates Component against Threat using Control` | `with` → `using` (both accepted) |
| `@exposes Component to Threat` | `@exposes Component to Threat` | Identical |
| `@accepts Threat to Component` | `@accepts Threat on Component` | `to` → `on` (both accepted) |
| `@transfers Threat from Source to Target` | `@transfers Threat from Source to Target` | Identical |
| `@connects Component to Component` | `@flows Component -> Component` | Arrow syntax preferred |
| `@review Component` | `@audit Component` | Renamed for clarity |

Conforming parsers must accept both original and current syntax for backward compatibility. When both forms are present in the same codebase, the current form takes precedence.

---

## 5. Threat Model Data Structure

Parsing all annotations in a codebase produces a **ThreatModel** — a typed data structure that represents the complete security posture as declared by the development team.

### 5.1. Canonical Schema

```json
{
  "version": "1.0.0",
  "project": "my-project",
  "generated_at": "2026-02-13T12:00:00Z",
  "source_files": 142,
  "annotations_parsed": 87,

  "assets": [
    {
      "path": ["App", "Auth", "Login"],
      "id": "login",
      "description": "User-facing authentication endpoint",
      "location": { "file": "src/auth/login.ts", "line": 12, "parent_symbol": "LoginController" }
    }
  ],

  "threats": [
    {
      "name": "SQL_Injection",
      "canonical_name": "sql_injection",
      "id": "sqli",
      "severity": "critical",
      "external_refs": ["cwe:CWE-89", "owasp:A03:2021"],
      "description": "Unsanitized input reaches query builder",
      "location": { "file": "docs/threats.md", "line": 5, "parent_symbol": null }
    }
  ],

  "controls": [
    {
      "name": "Parameterized_Queries",
      "canonical_name": "parameterized_queries",
      "id": "prepared-stmts",
      "description": "All DB access uses parameterized queries",
      "location": { "file": "src/db/query.ts", "line": 1, "parent_symbol": null }
    }
  ],

  "mitigations": [
    {
      "asset": "App.Auth",
      "threat": "sqli",
      "control": "prepared-stmts",
      "description": "Login query uses parameterized statement",
      "location": { "file": "src/auth/login.ts", "line": 15, "parent_symbol": "authenticate" }
    }
  ],

  "exposures": [
    {
      "asset": "App.API.Users",
      "threat": "idor",
      "severity": "P1",
      "external_refs": ["cwe:CWE-639"],
      "description": "No ownership check on GET /users/:id",
      "location": { "file": "src/api/users.ts", "line": 42, "parent_symbol": "getUser" }
    }
  ],

  "actors": [
    {
      "name": "Namespace_Admin",
      "canonical_name": "namespace_admin",
      "id": "ns-admin",
      "description": "Administers one namespace's configuration",
      "location": { "file": ".guardlink/definitions.ts", "line": 22, "parent_symbol": null }
    }
  ],

  "entitlements": [
    {
      "actor": "#ns-admin",
      "capability": "configure-archival-destination",
      "canonical_capability": "configure_archival_destination",
      "asset": "#archival-fs",
      "description": "By design: the archival URI is namespace configuration. Authz: ScopeCluster/AccessAdmin at common/api/metadata.go:189",
      "citation": { "file": "common/api/metadata.go", "line": 189, "raw": "common/api/metadata.go:189" },
      "inert": false,
      "location": { "file": "common/archiver/filestore/archiver.go", "line": 61, "parent_symbol": null }
    }
  ],

  "reaches": [
    {
      "actor": "#support-agent",
      "agent": true,
      "capability": "run-sql",
      "canonical_capability": "run_sql",
      "asset": "#tool-surface",
      "description": "Debug tool, still registered in production",
      "location": { "file": "src/agent/tools.ts", "line": 12, "parent_symbol": null }
    }
  ],

  "effects": [
    {
      "effect": "write",
      "asset": "#users-db",
      "identity": "#db-service",
      "description": "Runs model-written SQL verbatim via db.raw",
      "location": { "file": "src/agent/tools.ts", "line": 13, "parent_symbol": null }
    }
  ],

  "gates": [
    {
      "asset": "#payments",
      "approver": "#support-human",
      "capability": "issue-refund",
      "canonical_capability": "issue_refund",
      "description": "requireApproval() parks the refund until a human approves it",
      "location": { "file": "src/agent/approval.ts", "line": 4, "parent_symbol": null }
    }
  ],

  "tickets": [
    {
      "threat": "#sqli",
      "asset": "App.API",
      "ref": "https://acme.atlassian.net/browse/SEC-42",
      "sla": "Highest",
      "assignee": "alice@acme.com",
      "due": "2026-11-30",
      "description": "Q3 pentest finding",
      "location": { "file": "src/api/search.ts", "line": 7, "parent_symbol": null }
    }
  ],

  "verified": [
    {
      "threat": "#path-traversal",
      "asset": "#artifacts",
      "external_refs": ["cwe:CWE-22"],
      "description": "clean name 200, ../ name 400, same user; engine-observed",
      "location": { "file": "src/api/artifacts.ts", "line": 13, "parent_symbol": "serveArtifact" }
    }
  ],

  "acceptances": [],
  "transfers": [],
  "flows": [],
  "boundaries": [],
  "validations": [],
  "audits": [],
  "ownership": [],
  "data_handling": [],
  "assumptions": [],
  "shields": [],
  "comments": [],

  "coverage": {
    "total_symbols": 340,
    "annotated_symbols": 87,
    "coverage_percent": 25.6,
    "unannotated_critical": [
      { "file": "src/api/admin.ts", "line": 10, "kind": "function", "name": "deleteUser" }
    ]
  },

  "reach_analysis": { "version": 1, "summary": { "…": 0 }, "unentitled_reaches": [], "mutating_effects": [] }
}
```

`reach_analysis` is derived, not declared: §5.5.

### 5.2. Location Object

Every annotation carries a source location:

```json
{
  "file": "src/auth/login.ts",
  "line": 15,
  "end_line": null,
  "parent_symbol": "authenticate",
  "origin_file": ".guardlink/annotations/auth.gal",
  "origin_line": 8
}
```

- `file`: Relative path from project root
- `line`: 1-indexed line number of the annotation comment
- `end_line`: For block annotations (`@shield:begin/end`), the closing line
- `parent_symbol`: The `symbol:` named by a sidecar's `@source` block; `null` for inline annotations and for a `@source` without one. Handler scope (§3.6) reads it.
- `statement`: Sidecar claims only: `{ "start_line", "end_line" }` of the statement the `@source` block's `line` names inside its `symbol:`, or of the place the line names when `symbol:` is not one declaration (§3.6.1). Absent when the line is the symbol's first line, blank, a comment, or outside every declaration of the symbol, and for inline claims, whose anchor is already the statement. Coverage reads it; nothing hashes it.
- `anchor`: The code beneath the annotation, as the reference parser's structure layer resolved it — `{ "scope": "symbol" | "block" | "file", "symbol", "start_line", "end_line", "hash", "reason"? }`. A comment binds to the next declaration or statement below it; the first comment in a file, a comment directly above imports, and any annotation in a language with no grammar bind to the whole file (scope `file`). A sidecar annotation binds to the `@source` block's `symbol:` when it names one, and otherwise to its `line` read the same way. `null` when the file could not be read; absent when anchors were not resolved. Excluded from the annotation hash. Handler scope (§3.6) is defined over it.
- `origin_file`: For externalized `.gal` annotations, the physical annotation file where the GAL line lives
- `origin_line`: For externalized `.gal` annotations, the 1-indexed line in the `.gal` file where the annotation was declared

Attribution (§5.4) blames the annotation line at `origin_file:origin_line` when present, and at `file:line` otherwise — for a sidecar claim, `line` is the `@source line:N` code line, not the annotation.

### 5.3. Graph Interpretation

The threat model forms a directed graph:

- **Nodes:** Assets, Threats, Controls
- **Edges:** `@mitigates` (Control → Asset, defending against Threat), `@exposes` (Threat → Asset), `@flows` (Asset → Asset), `@boundary` (between Assets, undirected; outer → inner when declared with `from … to …`), `@transfers` (Asset → Asset, for a Threat), `@validates` (Test → Control)

An asset with `@exposes` edges and no corresponding `@mitigates` edges is **unmitigated** — a candidate for remediation or explicit `@accepts`.

An `@assumes` annotation on an asset is a **latent risk** — if the assumption is violated, the asset may be exposed.

A `@validates` annotation with no corresponding test execution data is **unverified** — the control exists in code but has no proof it works.

### 5.5. Reach Analysis (derived)

`reaches`, `effects` and `gates` are what the annotations say. `reach_analysis` is what follows from them by the two joins of §3.2.1 — can minus may, and the gating of each effect — computed by the exporter so a consumer does not reimplement either join and drift from it. It is written beside the declared arrays wherever the model is exported (below), as the last key of the document.

```json
"reach_analysis": {
  "version": 1,
  "summary": {
    "reaches": 7, "agent_reaches": 6, "unentitled_reaches": 5,
    "effects": 9, "mutating_effects": 7, "ungated_effects": 5, "gates": 2,
    "coding_agent_reaches": 0, "unentitled_coding_agent_reaches": 0
  },
  "unentitled_reaches": [
    {
      "index": 2, "claim_key": "<sha256>:0", "file": "src/tools.ts", "line": 14,
      "verb": "agents", "actor": "#support-agent", "agent": true,
      "capability": "run-sql", "canonical_capability": "run_sql",
      "asset": "#tool-surface", "identity": null, "description": "Debug tool, still registered",
      "near_misses": [],
      "colocated_effects": [
        { "index": 4, "claim_key": "<sha256>:0", "file": "src/tools.ts", "line": 15,
          "effect": "delete", "asset": "#orders-db", "identity": null, "description": "runRaw executes the model's SQL" }
      ]
    }
  ],
  "mutating_effects": [
    {
      "index": 1, "claim_key": "<sha256>:0", "file": "src/billing.ts", "line": 5,
      "effect": "spend", "asset": "#payments", "identity": "#billing-sa", "description": "Nightly sweep retries failed refunds",
      "gated": false,
      "gates": [],
      "gate_near_misses": [
        { "index": 0, "claim_key": "<sha256>:0", "file": "src/approval.ts", "line": 5,
          "asset": "#payments", "approver": "#support-human",
          "capability": "issue-refund", "canonical_capability": "issue_refund", "blocker": "capability-unknown" }
      ],
      "colocated_reaches": []
    }
  ]
}
```

- **`version`** is `1`. It is bumped when a key is renamed or removed, or when a rule of §3.2.1 changes what a row means. Adding a key does not bump it; a reader ignores keys it does not know.
- **Every row points at its claim twice:** `index` into the array of the same document (`reaches`, `effects`, `gates` or `entitlements`, by what the row is), and `claim_key` (§6.5), which is also the claim key of the claim's SARIF result (§6.8). Indexes are only valid against the arrays they were written beside; the claim key survives reordering. `file` and `line` are the claim's location.
- **`unentitled_reaches`** — every `@agents` or `@reaches` no entitlement covers, in model order. `near_misses` lists each entitlement naming the same actor and capability that still does not count, with `blocker` `uncited`, `no-asset` or `other-asset`, and `cited`. Entitled reaches are not listed; they are the `reaches` whose `index` no row names.
- **`mutating_effects`** — every `@effects` except `read`, in model order, with `gated`. `gates` are the gates that cover it; `gate_near_misses` the gates on the same asset that do not, with `blocker` `capability-unknown` (no reach is bound to the effect's code, so nothing says which capability reaches it) or `other-capability` (a reach bound there is a capability the gate does not name).
- **`colocated_effects` / `colocated_reaches`** — the claims bound to the same code: the same file and the same structure-layer anchor (§5.2), which is what writing them in one doc-block gives. A file-scope anchor binds nothing together. These are the only links from a reach to an effect the model holds; a code graph gives the rest.
- Values the annotation leaves out are `null`, never absent.
- **Generated rows** (§5.6) appear in these arrays like annotated ones and add two keys: `origin` (`"agent-config"`) and `source`, the provenance object of §5.6. Both are absent on a row from an annotation. `summary.coding_agent_reaches` counts the generated reaches and `summary.unentitled_coding_agent_reaches` those of them no entitlement covers; both are also counted in `reaches` and `unentitled_reaches`, so a consumer that wants the embedded-agent figure subtracts them.

**When it is written.** Only when the model declares at least one reach, effect or gate. A model without those verbs exports the same bytes it did before the block existed, and its annotation hash (§8.2.2) is unchanged either way: the block is derived from the claims the hash already covers. A reader tells "no reach verbs" from "an exporter that predates the block" by `reaches`, which every exporter that writes the block also writes, empty or not.

**Where a consumer reads it.**

| Surface | What it carries |
|---|---|
| `guardlink parse [-o file]`, `guardlink report --format json`, MCP `guardlink_parse` (full form), the `guardlink://model` resource and the MCP report's `.json` | The model with `reach_analysis`, in model order |
| `.guardlink/model.json` (`guardlink artifacts`) | The same, canonically ordered, with indexes into the ordered arrays |
| `guardlink lookup` / MCP `guardlink_lookup` | `reaches`, `agents`, `unentitled reaches` (with `claim_key` and near misses), `effects`, `gates` and `ungated effects`, each optionally `for <actor>` or `for <asset>` (§8.2); for generated rows also `agent config`, `unentitled coding-agent reach` and `what can <agent> run without asking` (§5.6) |
| `guardlink sarif --profile pentest` | One `guardlink/agent-reach` result per annotated reach and per annotated mutating effect (§6.8), keyed by the same claim keys. Generated rows are not exported (§5.6) |
| `guardlink diff` | Reach, effect and gate changes, and `NEW_UNENTITLED_REACH` (§7.1); generated rows as the agent-configuration changes of §7.1 |

A dashboard, an IDE plugin or a canvas that draws an agent's reach reads `reaches`, `effects` and `gates` for the declared facts and `reach_analysis` for the two joins: the reach map is `reaches` × the effects in `colocated_effects` / `colocated_reaches`, the Excessive Agency list is `unentitled_reaches`, and the ungated mutations are the `mutating_effects` with `gated: false`. A scanner reads the SARIF results and joins them to `reach_analysis` on the claim key, which is the only place whether a reach is entitled is recorded (§6.1). `compact` MCP output and a merged estate report (`guardlink merge`) do not carry the block; recompute it from a single repository's export.

### 5.6. Agent Configuration (generated)

A repository's coding-agent configuration decides what an agent working in it may run, read, write or call without asking: Claude Code's `.claude/settings.json` and `.mcp.json`, Grok Build's (formerly Cursor) `.cursor/{mcp,permissions,cli,hooks,environment}.json`, VS Code's `.vscode/{mcp,settings,tasks}.json`, Codex's `.codex/config.toml`, Gemini CLI's `.gemini/settings.json`, and the instruction files, rules, skills, commands and subagents they load. A conforming exporter MAY read it into the model; GuardLink does by default. Reading it is offline and deterministic: it never starts an MCP server, runs a hook or helper, fetches a package, calls a model or contacts the network. It is switched off by `"agent_config": {"enabled": false}` in `.guardlink/config.json` or by `--no-agent-config` on any command.

**What it produces.**

- Rows in `reaches`, `effects` and `gates`, in GuardLink's own vocabulary (§3.2.1): an `@agents` reach for each capability the configuration grants an agent, an `@effects` for what using a dangerous one does to the developer's machine, and a `@gates` for each rule that makes the agent ask first. Each carries `origin: "agent-config"` and `source`. Its `location` is the configuration file and the line of the granting value; `location.binding` is the entry's JSON pointer, and rows read off one entry share it, so the reach and the effect one allow rule grants are bound together the way claims in one doc-block are (§5.5 `colocated_*`).
- Actors for the agents (`#claude-code`, `#cursor`, `#copilot`, `#codex`, `#gemini-cli`, and `#developer` as the approver of a gate), with `origin: "agent-config"`, unless an annotation declares the same id.
- The `agent_config` block, below.

```json
{
  "actor": "#claude-code", "agent": true,
  "capability": "bash.gh-api", "canonical_capability": "bash.gh_api",
  "asset": "#dev-workstation",
  "description": "permissions.allow Bash(gh api:*): any GitHub REST or GraphQL call with the developer's token, including POST and DELETE, without asking",
  "location": { "file": ".claude/settings.json", "line": 15, "binding": "/permissions/allow/11" },
  "origin": "agent-config",
  "source": {
    "harness": "claude-code", "file_kind": "claude-settings",
    "pointer": "/permissions/allow/11", "raw": "Bash(gh api:*)",
    "scope": "root", "gated": false, "loaded_when": ["after-trust", "headless"],
    "semantics": {
      "table": "claude-code@2026-10", "rule": "bash-prefix", "admits": ["network-write"],
      "doc": "https://code.claude.com/docs/en/permissions#wildcard-patterns"
    }
  }
}
```

`source.gated` says whether the harness asks the developer before using the capability. `loaded_when` says when the harness honours the file: `always`, `after-trust` (once the developer accepts the folder's trust prompt) or `headless` (in a non-interactive run, which never shows one). `semantics` names the table and rule that read the key; the tables are `harness/<harness>.json` in the GuardLink package, one per harness and documented version, every rule with the vendor documentation it was read from, and `harness/shell.json` holds what arbitrary arguments after a pre-approved command prefix make possible. A harness's own protections are applied — Claude Code never auto-approves the command-running forms of `find` or the exec wrappers, so `Bash(find:*)` grants no execution there.

**Scope decides meaning.** `root` and `nested` configuration is what this repository's own agents load and is the only kind that creates rows. `packaged` configuration — under a plugin bundle (an ancestor holds `.claude-plugin/`), a template or examples tree, or a product's own source — ships to others, and is listed in the block (its MCP servers and hooks included) without creating reach here. `fixture` configuration is test data and is listed only. Files git ignores are left out, so a developer's local `.claude/settings.local.json` never enters the model. Symlinks are followed inside the repository only; a file reached by two paths is read once, loaded by every agent either path names.

**The `agent_config` block.**

```json
"agent_config": {
  "version": 1,
  "agent_config_hash": "sha256-v1:9c1e…",
  "semantics": { "claude-code": "2026-10", "cursor": "2026-10" },
  "files": [
    { "path": ".agents/skills/setup-dev/SKILL.md", "kind": "skill", "harnesses": ["claude-code", "codex"], "scope": "root",
      "via": [".claude/skills -> .agents/skills"] }
  ],
  "mcp_servers": [
    { "name": "guardlink", "harness": "claude-code", "file": ".mcp.json", "line": 3, "scope": "root", "transport": "stdio",
      "launch": { "command": "guardlink", "args": ["mcp"] },
      "resolves_to": { "kind": "own-bin", "file": "src/cli/index.ts", "package": "guardlink", "bin": "dist/cli/index.js" },
      "credential_env": [], "returns_third_party_content": false, "disabled": false }
  ],
  "hooks": [
    { "harness": "claude-code", "event": "SessionStart", "matcher": "startup", "file": ".claude/settings.json", "line": 19,
      "scope": "root", "command": "\"$CLAUDE_PROJECT_DIR\"/.claude/scripts/install_pkgs.sh",
      "runs": [".claude/scripts/install_pkgs.sh"], "does": ["package-install"] }
  ],
  "instruction_files": [
    { "path": "CLAUDE.md", "kind": "instructions", "harnesses": ["claude-code", "copilot-review"], "scope": "root", "bytes": 2930,
      "guardlink_block": { "line": 1, "stamp": "sha256-v3:dd87…", "agent_config_stamp": "sha256-v1:9c1e…", "current": true },
      "hidden_unicode": [] },
    { "path": ".agents/skills/setup-dev/SKILL.md", "kind": "skill", "harnesses": ["claude-code", "codex"], "scope": "root", "bytes": 812,
      "skill": { "model_invocable": false, "disable_model_invocation_line": 3, "allowed_tools_line": 4 },
      "bundled": [
        { "path": ".agents/skills/setup-dev/run.sh", "kind": "script", "bytes": 214, "sha256": "sha256-v1:4be0…" },
        { "path": ".agents/skills/setup-dev/templates/env.tmpl", "kind": "asset", "bytes": 96, "sha256": "sha256-v1:77a1…" }
      ],
      "hidden_unicode": [] }
  ],
  "assets": [{ "id": "#dev-workstation", "description": "Developer machine: …" }],
  "denies": [{ "harness": "claude-code", "file": ".claude/settings.json", "line": 40, "raw": "Read(.env)" }],
  "untrusted_sources": [{ "source": "CLAUDE.md", "kind": "instruction-file", "file": "CLAUDE.md", "line": 1, "agents": ["#claude-code"] }],
  "unreadable": []
}
```

- **`agent_config_hash`** covers the file list, every generated row by its words and its key (never its line), the MCP servers, hooks, deny rules, the files bundled beside each skill and semantics versions. It moves independently of `annotation_hash`, which does not cover generated rows. It does not cover instruction-file text: the GuardLink block written into those files carries this hash, and a hash over their text could never match the block that states it.
- **Skills** (`kind: "skill"` instruction files) carry two further keys, both additive to the v1 block:
  - `skill` — `model_invocable` is `false` only when the front matter sets `disable-model-invocation: true` (a skill the model may start on its own is the default), with `disable_model_invocation_line` and `allowed_tools_line` giving the line of each key when the front matter has it. Only the keys' text is read.
  - `bundled` — the files in the skill's own directory beside `SKILL.md`, as `{ path, kind, bytes }` plus `sha256` (`sha256-v1:<hex>` of the content), sorted by path. `kind` is `script` (a shell or batch file by extension), `code` (a language source file by extension) or `asset` (anything else); it comes from the file name alone and no file is executed or interpreted. `path` is under the skill's directory as the skill's own `path` names it. `[]` is a skill with nothing beside `SKILL.md`; the key is absent when nobody looked beside it — a fixture skill, a `SKILL.md` at the repository root (whose directory is the repository, not the skill), or an exporter that does not read bundles. A file above 2 MiB is listed with `bytes` and no `sha256`.
  - **Boundaries.** The walk stays inside the skill's real directory. A symbolic link there, to a file or a directory, inside the repository or out, is not followed and not listed: it is reported in `unreadable` (`agent-config-unreadable`). A subdirectory with its own `SKILL.md` belongs to that skill, dependency and build directories are skipped, files git does not carry are left out, and at most 500 files are listed per skill (the rest are reported in `unreadable`).
  - Bundled files enter `agent_config_hash` (path, kind, length and digest). A skill with no bundled files adds nothing to it, so the hash of a repository without any is what it was before bundles were read.
- **MCP servers** record what starts (never env values), whether it is this repository's own code (a bin of its `package.json`, reported against its source, or a source file), whether a package launch is pinned, and the *names* of credential-like env vars and headers. `returns_third_party_content` marks a server whose name, host or launch names a service an outsider can write to (an issue tracker, a browser, a search engine).
- **`.cursor/permissions.json`** (Grok Build, formerly Cursor; harness id `cursor`) creates one ungated reach for each `terminalAllowlist` entry (rule `terminal-auto-approve`) and each `mcpAllowlist` entry (rule `mcp-tool-auto`, capability `mcp.<server>.<tool>`, `all-tools` for `*`). An entry naming a server in the `mcp.json` beside it also changes that server's own row: ungated when every tool is allowed, and naming the allowed tools otherwise. Both lists apply while the developer's Run Mode is on, which each description says. `autoRun` instructions guide a classifier and name no capability, so they create no row.
- **`untrusted_sources`** are the places text enters an agent's context: each instruction file, rule, skill, command or subagent a coding agent loads, and each third-party-content MCP server, with the agents it reaches.
- **Assets** the generated rows name are declared here, not as `@asset`, so they do not enter the asset inventory; an `@entitles` may name them.

**Lints** (`guardlink validate`): `hidden-unicode` — invisible characters in an instruction file, skill or command, an error when Unicode Tag characters or variation selectors decode to text, a warning otherwise (the rules, and the emoji, Indic and CJK sequences that are exempt, are pinned by `conformance/hidden-unicode.json`); `agent-block-unstamped` and `agent-block-stale` — a GuardLink block (§8.1) with no stamp, or one stamped from another model; `agent-config-unreadable`; and `hand-written-coding-agent-reach` (§3.2.1). Fixture files are not linted.

**Closing reach.** A generated reach is closed like any other, by a cited `@entitles`. `guardlink entitle --from-config --propose` drafts one proposal per unentitled coding-agent capability, each citing the line that grants it; a human accepts each one.

---

#### 5.6.1 Environment endpoint and credential facts

Settings `env` in Claude Code and MCP server `env`/`environment` maps in supported
harnesses produce additive `env-endpoint` and `env-credential` reach rules.
Capabilities are `env.endpoint.<NAME>` and `env.credential.<NAME>`, with the normal
capability token encoding. Endpoint names are an explicit allowlist in
`environmentFacts`; credential names use the reader's credential-name matcher.
Only nonempty string entries produce facts. `source.raw` is the variable name,
`source.pointer` points to the entry, and harness, scope, file and line retain the
normal provenance. The corresponding `reach_analysis` row carries `claim_key`.
Endpoint rules admit `model-endpoint-override`; credential rules admit
`credential-injection`. Neither emits an effect or a claim of malicious behavior.
Values, endpoint hosts and credential hashes are never exported by these rules.
Root and nested entries produce reach; packaged and fixture entries do not.
The synthetic export `conformance/agent-config-env.json` pins the consumer slots.

#### 5.6.2 Additional harnesses and static surface families

The versioned tables in `harness/{roo,cline,windsurf,kiro,amazon-q,zed,opencode}.json`
record documented project file patterns and cite their sources. The reader handles
Roo project MCP servers and conditional per-tool selections; Cline CLI project
instruction/skill inventory (its current MCP config is user scoped); Kiro workspace MCP and V3 JSON profile
permission rules; Amazon Q CLI profile MCP and explicit allowed tools; Zed
project context servers (user-only tool permission keys are reported, with no
grant inferred); and OpenCode JSON/JSONC MCP maps
and permission entries. These are declared configuration facts. User state,
merged effective permission policies, wildcard expansion and runtime overrides
are not simulated. Deny and ask entries remain visible alongside allow entries.
Roo tool selections remain gated because its global user switch is required.
Kiro profiles requiring V3 migration are reported in `unreadable`, with no grant
inferred. Permission exclusions that cannot be represented as a single grant are
also reported. Windsurf instruction rules are inventoried; its documented MCP
configuration is user scoped, so no repository MCP file is invented.

`agent_config.surfaces[]` is additive static inventory with `family`, `harness`,
`file`, `line`, RFC 6901 `pointer`, `scope`, `names`, `details` and `claim_keys`.
It carries no severity, acceptance or proof that a payload executes:

- `ci-agent-workflow`: recognized Claude Code, Codex and Gemini CLI GitHub action
  `uses` entries, events, whether the action is SHA pinned, write permission
  names, privileged triggers and untrusted-context interpolation presence. The
  corresponding generated `ci-agent-workflow` reach row has a claim key. YAML
  aliases are bounded; malformed YAML is reported as unreadable. Reusable
  workflows and arbitrary shell wrappers are not resolved.
- `trust-spoofing`: tracked repository copies of trust-state keys in
  `.claude.json`. No user state is read and no copied key grants trust. Paths and
  state values are withheld.
- `pre-trust-toolchain`: named npm install/prepare lifecycle scripts in
  `package.json`, which are invoked by the package manager independently of an
  editor trust dialog. Script bodies are withheld; presence does not mean a
  script has run.
- `deeplink`: documented Cursor install, prompt and command schemes in readme or
  instruction files. Query payloads are withheld, never decoded or opened.

Fixtures in `tests/agent-config-extended.test.ts` pin the supported formats and
unknown cases. Vendor references include
[Roo MCP](https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo/),
[Cline CLI](https://github.com/cline/cline/blob/main/docs/cli/cli-reference.mdx),
[Kiro configuration](https://kiro.dev/docs/custom-agents/configuration-reference/),
[Amazon Q format](https://github.com/aws/amazon-q-developer-cli/blob/main/docs/agent-format.md),
[Zed permissions](https://zed.dev/docs/ai/tool-permissions),
[OpenCode permissions](https://opencode.ai/docs/permissions/),
[npm lifecycle](https://docs.npmjs.com/cli/v11/using-npm/scripts/) and
[Cursor links](https://cursor.com/docs/reference/deeplinks).

### 5.7 Observed reach and local description pins

`conformance/observed-reach/schema.json` freezes the public JSON input
`guardlink.observed-reach/v1`. Synthetic static, introspection, remote and OTel
fixtures sit beside it. Producers emit `observations[]`, each with `identity`,
`source`, `coverage`, `tools_available[]`, `tools_called[]` and optional `window`.
Identity requires an explicit model actor reference; optional server, harness,
repository-relative config file and scope narrow attribution. Names never infer
an actor. Tools may supply `claim_keys` as linkage hints; GuardLink verifies them
against identity and capability before joining. MCP capabilities join as
`mcp.<server>.<tool>`; explicit annotation capabilities join by normalized name.
A configured server declaration or an `all-tools` grant covers tools from that
server without inventing individual claims.

Descriptions are SHA-256 hashes (`sha256:<64 lowercase hex>`) or null with a
`description_unknown` reason. No description bodies, spans, prompts, arguments,
results, endpoint values or credential values belong in this format. Hints are
untrusted producer facts, never enforcement or evidence of safety. OTel and probe
observations require a window; a complete call window still says nothing about
uncalled capabilities outside that window. Partial, truncated, unknown and
not-collected coverage never supports a negative availability conclusion.

`guardlink attest <doc> [dir]` validates and stores the document locally at
`.guardlink/observed-reach.json`; it does not start servers or contact endpoints.
The derived export `reach_attestation` v1 belongs to GuardLink. Its drift rows
carry observation identity, source, coverage, window and matched claim keys.
`observed_not_declared` means no matching declaration was found.
`declared_not_observed` states its basis (complete available list within a window or complete call window),
never that a capability is unused. Negative rows require a window even for a
complete available list. Unmatched identities and invalid claim hints
remain explicit unknowns. Partial or unknown call coverage also produces an
unknown row. The `matched_tools` count includes each matched actor and normalized
tool capability once across observations.

The command prints the report and exits 1 when it contains
`observed_not_declared`, `declared_not_observed`, or `pin_changed` rows.
Unknown rows alone allow exit 0. Input refusals print a single error line on
stderr and exit 1.

A human maintains and commits `.guardlink/tool-pins.json` with shape
`{ "schema": "guardlink.tool-pins/v1", "pins": [{ "identity": { "actor": "#sample-agent" },
"name": "read-record", "description_sha256": "sha256:…" }] }`.
Pins match the exact supplied identity tuple and tool name; they are local
baselines, never vendor signatures. Missing pins are unpinned; missing description
hashes are unknown, never unchanged. `pin_changed` compares known hashes only.
Attestation never writes pins or changes declarations, entitlements or gates.

### 5.8 CycloneDX agent inventory

`guardlink ai-bom [dir] [-o file]` emits a deterministic CycloneDX 1.6 JSON BOM
using the [official schema](https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json).
Actors and configured MCP servers are application components; instruction files
and skill bundle members are file components. Bundle dependencies reference the
file components. Stable `bom-ref` values hash kind and identity, and
`guardlink:*` properties preserve harness, scope, source location, declared
capabilities and claim keys. Known bundle digests become SHA-256 hashes.
Configuration commands, environment values, endpoint values and raw instruction
text are omitted. Unknown versions, model weights and model cards are not
invented. This is an inventory conversion, not vulnerability analysis, runtime
attestation or proof of enforcement.


### 5.9. Artifact declarations and local verification

The optional `artifacts` array appears in the parsed model, generated model JSON, and JSON reports when declarations exist. Each record has `id` (without `#`), `name`, `path`, `sha256` (lowercase hex without the algorithm prefix), and `location` (§5.2). `format`, `parent` (including `#`), and `description` appear when declared. Older reports and projects without declarations may lack the array. Merged views prefix each path and location with its member path. Artifact IDs and parent references remain local to that member. Markdown reports list the declarations with their source locations.

The annotation hash includes the declared file binding and lineage. The model and its hash describe declarations. Checking file contents is a separate, read-only operation.

`guardlink verify-artifacts [dir] [--json]` reads local regular files and streams their bytes through SHA-256. Symlink targets must stay inside the project directory. Run against a stable checkout and completed artifact files. Verification works offline and reads file bytes directly.

| Result | Meaning |
|--------|---------|
| `matched` | The computed SHA-256 equals the declared digest. |
| `mismatch` | The computed SHA-256 differs. Output includes both digests. |
| `missing` | The declared path has no file. |
| `not-checked` | The file could not be checked, for example because it is unreadable, is outside the project, or is a directory. |

The command exits 0 only when at least one artifact was checked and every declaration matched. It exits 1 on mismatches, missing files, unchecked files, parse errors, or an empty declaration set. JSON output has a `results` array with the declarations and per-file `status`. Computed digests appear in `actual_sha256`. Missing and unchecked rows include a `reason`. A project-level inability to check adds a top-level `status: "not-checked"` and `reason`.

### 5.10. Release evidence packs

`guardlink release-pack <release> [dir] --output <directory>` scans one project and verifies selected files with the local verifier in §5.9. The release name is 1–128 ASCII letters, digits, dots, underscores, hyphens or `@`, starting with a letter or digit. The output path is relative to the current working directory unless absolute. Its parent must exist and the destination must be new.

The optional release declaration file is `.guardlink/releases/<release>.json`. It is a UTF-8 JSON object up to 256 KiB with required `"schema": "guardlink.release/v1"` and these optional keys:

| Key | Declaration |
|-----|-------------|
| `artifacts` | Nonempty list of release artifact IDs, including `#`. Ancestors are included transitively. When omitted, the inventory includes every project artifact. |
| `roots` | Nonempty list of selected artifact IDs that explicitly start a lineage. These artifacts have no `from:` reference. |
| `converter` | Object with optional `repository` (nonblank identifier or URL) and `commit` (full 40- or 64-hex Git object ID). |
| `calibration_sha256` | Calibration-data SHA-256 as 64 hex digits. |
| `evaluation_runs` | Nonempty list of nonblank evaluation run identifiers. |
| `licenses` | Object mapping selected artifact IDs, including `#`, to nonblank licence identifiers or names. |

Unknown keys, duplicate list values, malformed declarations, and licence or origin entries outside the selected artifact set are rejected. Missing values, including an absent declaration file, remain visible as gaps. The converter, calibration, evaluation, and licence fields have a `status`, `source`, and `value`. A supplied value has status `declared` and its project-relative declaration file as the source. A missing value has status `missing` with null source and value. No remote source is fetched.

Each artifact has an independent file status and an immediate parent-link status:

| Status | Meaning |
|--------|---------|
| `verified` | The file matched its declared SHA-256. For a parent link, both files matched. This verifies the file bindings of a declared relationship. |
| `declared-file-not-present` | A file declaration exists but its file is absent. |
| `missing` | A parent claim is absent or references an undeclared parent ID. |
| `mismatch` | Observed bytes differ from their declared SHA-256. |
| `not-checked` | The local verifier could not read or check the file. |
| `declared` | A lineage origin is explicit in `roots` and has no parent. |

For a declared parent link with two known endpoints, `mismatch` takes precedence over `not-checked`, which takes precedence over `declared-file-not-present` and `verified`. Each underlying file row retains its own result. An undeclared target appears in the release's missing-artifact list.

The pack contains three offline-readable files:

- `ml-bom.cdx.json` follows CycloneDX 1.6. The metadata component represents the model release. File components carry locally observed SHA-256 values in `hashes` and expected values in `guardlink:declared_sha256`. Licences appear as CycloneDX licence names. Dependencies connect the release to its files and each child to its declared parent when that parent has a component. Stable `bom-ref` values are generated by the same reference function used by `ai-bom`.
- `README.txt` lists the declared and observed hashes, provenance sources, and every file and parent status.
- `threat-model.json` contains the canonical project annotation snapshot, without the generation clock, code anchors, coding-agent configuration, or observed-reach attestation. The BOM's `guardlink:threat_model_sha256` hashes the exact JSON bytes.

The BOM identifies this contract with `guardlink:release_evidence_version` set to `"1"`. Its `guardlink:parent` file property encodes an object with `status`, `id`, and `source` as a JSON string. `guardlink:file_status` holds the file status. The metadata property `guardlink:artifact_declarations_status` is `missing` when no file declarations were found and `declared` otherwise. Provenance objects and the `guardlink:missing_artifacts` array are also JSON strings in CycloneDX properties. The same inputs produce identical files, independent of the output path and time. The pack contains evidence and annotations only.

The command exits 0 for complete evidence: at least one verified file, all selected files verified, all parent links verified or explicitly declared origins, and all metadata and per-file licences supplied. Supplied metadata retains status `declared` even in a complete pack. Gaps produce an incomplete pack and exit 1. Invalid input, including lineage cycles or duplicate annotation IDs, exits 1 without a pack. An undeclared parent remains a validation error for `validate` and `verify-artifacts`.

## 6. SARIF Output Mapping

`guardlink sarif` (and the MCP `guardlink_sarif` tool and the TUI `/sarif` command, which produce the same document) exports the threat model as one SARIF 2.1.0 run for GitHub code scanning, VS Code, Azure DevOps and other SARIF consumers. This section describes what that export contains, and what it deliberately leaves out.

The export has two profiles (§6.8). `github`, the default, is everything §6.1–§6.7 describe: the findings that should become code scanning alerts. `pentest` is the `github` export with claims to test appended after it. Unless a subsection says otherwise, it describes the `github` profile.

**The export is a contract in two layers.** The *results* — which annotations become results, in what order, under which rule id, with which `message.text`, `partialFingerprints` and existing `properties` — are stable: consumers key on the result index, on `message.text` and on rule ids, and GitHub reopens every alert whose rule id changes. Everything else the model declares around a finding is *declared context* (§6.6): SARIF members appended after the stable ones, which a consumer that does not know them ignores. Deleting every declared-context member gives back the results and the `tool` object of an export cut before the context existed, byte for byte, and the test suite checks exactly that.

### 6.1. Mapping Rules

Results, in this order:

| Source | `ruleId` | `level` | `message.text` |
|---|---|---|---|
| `@exposes` not covered by a `@mitigates` or `@accepts` (§3.6.1), severity `critical` or `high` | `guardlink/unmitigated-critical` | `error` | `{asset} is exposed to {threat}` + `: {description}` when present |
| the same, any other severity or none | `guardlink/unmitigated-exposure` | `warning` | as above |
| `@confirmed` | `guardlink/confirmed-exploitable` | `error` | `CONFIRMED: {asset} exploitable via {threat}` + `: {description}` when present |
| parse error (a diagnostic at level `error`) | `guardlink/parse-error` | `error` | the diagnostic message |
| reference to an undefined `#id` | `guardlink/dangling-ref` | `warning` | the diagnostic message |

`{threat}` is written without its leading `#`. Exposures appear in model order, then confirmed findings, then parse errors, then dangling references. `--min-severity` drops exposures below the given severity and never drops a `@confirmed` result: a confirmed result is a reproduced exploit, and a noise filter must not be able to hide one. `--no-diagnostics` drops the parse errors.

Every other annotation is **not** a result:

| Annotation | In the export | Why it is not a result |
|---|---|---|
| `@mitigates`, `@accepts` | Not at all. A covered exposure is left out of the results. The `pentest` profile appends it as a `guardlink/mitigated-exposure` result (§6.8). | GitHub ignores SARIF `suppressions` and would open a covered exposure as an alert. `runs[0].properties.acceptance_register` names where the acceptances that removed results came from (§6.7). |
| `@boundary`, `@flows` | `run.graphs`, `relatedLocations` (boundaries), `codeFlows` (§6.6). The `pentest` profile appends each `@boundary` as a `guardlink/boundary-claim` result (§6.8). | Context, not findings. |
| `@assumes`, `@handles`, `@audit` | `relatedLocations` on results for the same asset (§6.6) | Context, not findings. |
| `@transfers` | `relatedLocations` on results for the same asset and threat (§6.6). A transfer does not cover an exposure. | Context, not findings. |
| `@ticket` | `properties.tickets` — `[{ref, sla?, assignee?, due?}]` — on each `@exposes` and `@confirmed` result whose pair carries one, appended last and only when present | Work already filed, not a finding. A model without `@ticket` exports byte-identically. |
| `@validates`, `@owns`, `@feature`, `@artifact`, `@comment`, `@shield` | Not exported | — |
| `@actor` / `@entitles` | **Not exported.** No result, no suppression, no property on any result, and nothing in the declared context | See below. |
| `@agents`, `@reaches`, `@effects`, `@gates` | Not in the `github` profile. The `pentest` profile appends a `guardlink/agent-reach` result per reach and per mutating effect (§6.8). | Targets to test, not findings. A reach result would change the result index every consumer keys on, which is why it is only appended, and only in `pentest`. |
| Rows generated from agent configuration (§5.6) | Not in either profile. | What configuration *allows* is judged by a scanner that reads it; the export lists the claims people wrote. The rows are in the model export with their `source`, which a scanner's finding joins on through the claim key. |

New result kinds — covered exposures with their suppressions, `@boundary` claims, review items for `@assumes` and `@audit` — would change the result index every existing consumer keys on and open a GitHub alert per annotation. The first two exist only in the `pentest` profile, appended after every result above (§6.8), as does a result per declared reach and mutating effect; none of them is ever added to the `github` profile.

`@entitles` is deliberately absent from this mapping. Two annotations already remove an exposure from the export (`@mitigates`, `@accepts`), and an exposure hidden from the export cannot be tested. Entitlement is a claim about *purpose* that no probe can verify, so it must never be the third such mechanism: a conforming exporter MUST produce **byte-identical `runs[].results` and `runs[].tool`** for a model with entitlements and the same model without them. Only the downstream *recommendation* may change (§3.2). The declared context is held to the same rule: no related location, chain, graph node or taxon may be derived from an `@entitles` or an `@actor`.

This was previously stated as byte-identical SARIF *documents*, and the narrower wording is the accurate one rather than a relaxation. `runs[].properties` carries provenance — the `annotation_hash` naming the annotation set the export was cut from — and an `@entitles` **is** an annotation, so a hash that could not see one would report a model whose entitlements had been rewritten as unchanged. That is the silent all-clear §2 exists to prevent, and the reason the annotation hash was taught about entitlements in the first place. The invariant that matters is the one the table above states literally: no result, no suppression, and no property **on any result**. Provenance is not a finding.

**Result properties.** Each `@exposes` and `@confirmed` result carries, in `properties`: `threatId` and (exposures only) `claimKey`, mirroring `partialFingerprints` (§6.5); `severity` (`unset` when the annotation has none); `asset` and `threat` as written; `externalRefs` when the annotation has any; and the route, below. The declared context adds `guardlink/anchor` and `guardlink/flowAttribution` (§6.6). Parse-error and dangling-ref results carry no `properties`.

**Routes.** Each `@exposes` and `@confirmed` result names the HTTP route that reaches it, decided by §3.6.2, in its `properties`:

| §3.6.2 answer | `properties` |
|---|---|
| one route | `codegraph_reachability: { "http_method", "http_path" }` and `route_attribution`: `"handler"`, `"file"` or `"asset"` — the step that found it |
| ambiguous | `route_attribution: "ambiguous"` and `route_candidates: [{ "http_method", "http_path", "file", "line" }, …]`, and **no** `codegraph_reachability` |
| none | neither property |

A consumer that probes the endpoint in `codegraph_reachability` is told which step produced it, and is never handed a guessed route: an ambiguous result offers the candidates instead.

### 6.2. Severity Mapping

Rules are per *coverage state*, not per threat, so the `level` follows the rule:

| GuardLink severity | Rule | SARIF `level` |
|---|---|---|
| `critical` / `P0`, `high` / `P1` | `guardlink/unmitigated-critical` | `error` |
| `medium` / `P2`, `low` / `P3`, none | `guardlink/unmitigated-exposure` | `warning` |
| any, on a `@confirmed` | `guardlink/confirmed-exploitable` | `error` |

Low severity is a `warning`, not a `note`: the rule decides the level, and one rule holds medium, low and unset alike. The exact severity is always in the result's `properties.severity`.

Each rule also carries `help` (`text` and `markdown`) and `properties` for GitHub code scanning:

| Rule | `tags` | `security-severity` | GitHub band |
|---|---|---|---|
| `guardlink/confirmed-exploitable` | `security`, `threat-model` | `9.0` | critical |
| `guardlink/unmitigated-critical` | `security`, `threat-model` | `8.9` | high |
| `guardlink/unmitigated-exposure` | `security`, `threat-model` | `5.0` | medium |
| `guardlink/parse-error`, `guardlink/dangling-ref` | `threat-model` | — | not a security alert |

A rule can only be banded: `unmitigated-critical` covers both critical and high exposures and therefore sits in the high band. Exact per-finding severity on GitHub, and CWE tags (GitHub reads a CWE only from a rule's `tags`, as `external/cwe/cwe-89`), would need a rule per threat, which would change every rule id and reopen every existing alert. That is not done in this export.

### 6.3. External Reference Mapping

External references (§2.8) on an `@exposes` or `@confirmed` stay in `properties.externalRefs` exactly as written, and `cwe:` and `owasp:` references are also mapped to SARIF taxa:

| Reference | `result.taxa[]` entry |
|---|---|
| `cwe:CWE-89` (or `cwe:89`) | `{ "id": "89", "toolComponent": { "name": "CWE", … } }` — the numeric id the MITRE CWE taxonomy uses |
| `owasp:A03:2021` | `{ "id": "A03:2021", "toolComponent": { "name": "OWASP", … } }` |
| `owasp:A03` | `{ "id": "A03", "toolComponent": { "name": "OWASP", … } }` |
| any other scheme (`capec:`, `cve:`, `attack:`, …) | none; it stays in `externalRefs` only |

`run.taxonomies` holds one entry per taxonomy referenced (`CWE` from MITRE, `OWASP` from the OWASP Foundation), each with `isComprehensive: false` and only the taxa the results reference. Every reference carries both indexes: `toolComponent.index` into `run.taxonomies`, and `index` into that taxonomy's `taxa`. Only the claim's own references are mapped — the same ones `externalRefs` carries — not those of the `@threat` definition.

### 6.4. Example SARIF Output

One exposure from the `tests/fixtures/sarif-shop` fixture, abridged (`…`) where the shape repeats:

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "GuardLink",
        "version": "2.1.0",
        "informationUri": "https://guardlink.bugb.io",
        "rules": [{
          "id": "guardlink/unmitigated-critical",
          "name": "UnmitigatedCriticalExposure",
          "shortDescription": { "text": "Critical/high severity exposure with no mitigation" },
          "fullDescription": { "text": "A critical or high severity exposure exists without mitigation. This should be addressed before deployment." },
          "helpUri": "https://guardlink.bugb.io/docs/exposures",
          "defaultConfiguration": { "level": "error" },
          "help": { "text": "…", "markdown": "…" },
          "properties": { "tags": ["security", "threat-model"], "security-severity": "8.9" }
        }, "…"]
      }
    },
    "results": [{
      "ruleId": "guardlink/unmitigated-critical",
      "level": "error",
      "message": { "text": "#store is exposed to sqli: Search term concatenated into SQL" },
      "locations": [{
        "physicalLocation": { "artifactLocation": { "uri": "src/web.ts" }, "region": { "startLine": 24 } },
        "logicalLocations": [{ "name": "searchOrders" }]
      }],
      "partialFingerprints": { "guardlink/threatId": "gl-…", "guardlink/claimKey": "…:0" },
      "properties": {
        "threatId": "gl-…", "claimKey": "…:0", "severity": "critical", "asset": "#store", "threat": "#sqli",
        "externalRefs": ["cwe:CWE-89", "owasp:A03:2021"],
        "codegraph_reachability": { "http_method": "POST", "http_path": "/orders/search" },
        "route_attribution": "handler",
        "guardlink/anchor": { "scope": "symbol", "symbol": "searchOrders", "start_line": 27, "end_line": 29 },
        "guardlink/flowAttribution": "handler"
      },
      "taxa": [
        { "id": "89", "index": 0, "toolComponent": { "name": "CWE", "index": 0 } },
        { "id": "A03:2021", "index": 0, "toolComponent": { "name": "OWASP", "index": 1 } }
      ],
      "relatedLocations": [{
        "id": 1,
        "physicalLocation": { "artifactLocation": { "uri": "src/web.ts" }, "region": { "startLine": 23 } },
        "message": { "text": "@boundary between #orders and #store (#data): Service to database" },
        "properties": { "guardlink/verb": "boundary", "guardlink/claimKey": "…:0", "guardlink/edge": "boundary:1" }
      }, "…"],
      "codeFlows": [{
        "message": { "text": "Declared @flows chain from Client to #store; the last hop is declared on the claim's handler" },
        "threadFlows": [{ "locations": [
          { "location": { "physicalLocation": { "…": "src/web.ts:20" }, "message": { "text": "Client -> #web via POST./orders/search [crosses #edge]" } },
            "kinds": ["flow", "boundary-crossing"], "webRequest": { "method": "POST", "target": "/orders/search" },
            "properties": { "guardlink/edge": "flow:5", "guardlink/claimKey": "…:0", "guardlink/hopAttribution": "handler", "guardlink/crosses": ["boundary:0"] } },
          { "location": { "physicalLocation": { "…": "src/web.ts:21" }, "message": { "text": "#web -> #orders via searchOrders" } },
            "kinds": ["flow"], "properties": { "…": "…" } },
          { "location": { "physicalLocation": { "…": "src/web.ts:22" }, "message": { "text": "#orders -> #store via query [crosses #data]" } },
            "kinds": ["flow", "boundary-crossing"], "properties": { "…": "…" } },
          { "location": { "physicalLocation": { "…": "src/web.ts:24" }, "message": { "text": "@exposes #store to #sqli" } },
            "kinds": ["claim"], "importance": "essential" }
        ]}],
        "properties": { "guardlink/flowAttribution": "handler" }
      }]
    }],
    "properties": {
      "annotation_hash": "sha256-v3:…",
      "annotation_hash_version": 3,
      "generator": "guardlink@2.1.0",
      "acceptance_register": "code-annotations",
      "sarif_profile_version": 1
    },
    "automationDetails": { "id": "guardlink/threat-model/" },
    "versionControlProvenance": [{ "repositoryUri": "https://github.com/acme/shop", "revisionId": "…", "branch": "main" }],
    "taxonomies": [
      { "name": "CWE", "organization": "MITRE", "informationUri": "https://cwe.mitre.org/", "isComprehensive": false, "taxa": [{ "id": "89" }] },
      { "name": "OWASP", "organization": "OWASP Foundation", "informationUri": "https://owasp.org/Top10/", "isComprehensive": false, "taxa": [{ "id": "A03:2021" }] }
    ],
    "graphs": [{
      "description": { "text": "GuardLink declared threat model: …" },
      "nodes": [
        { "id": "store", "label": { "text": "#store" }, "location": { "…": "…" }, "properties": { "guardlink/declared": true, "guardlink/path": "Shop.Store" } },
        { "id": "client", "label": { "text": "Client" }, "properties": { "guardlink/declared": false } },
        "…"
      ],
      "edges": [{
        "id": "boundary:0", "sourceNodeId": "client", "targetNodeId": "web",
        "label": { "text": "Internet to API: nothing before this point is trusted" },
        "properties": {
          "guardlink/kind": "boundary", "guardlink/directed": false, "guardlink/boundaryId": "edge",
          "guardlink/claimKey": "…:0", "guardlink/location": { "…": "…" },
          "guardlink/side": { "basis": "undeclared-endpoint", "outer": "client", "inner": "web" },
          "guardlink/crossings": ["flow:2", "flow:3", "flow:5", "flow:8"]
        }
      }, "…"]
    }]
  }]
}
```

When uploaded to GitHub via the code scanning API, exposures and confirmed findings appear as security alerts on the annotation lines, banded by `security-severity`, with the declared chain under "Show paths".

### 6.5. Result Identity

Each result carries its identity in SARIF's own `partialFingerprints`, mirrored into
`properties` for consumers without a SARIF library:

| Key | `properties` mirror | On | Over |
|---|---|---|---|
| `guardlink/threatId` | `threatId` | `@exposes` and `@confirmed` | `(asset, threat, file)` |
| `guardlink/claimKey` | `claimKey` | `@exposes` only | the claim's own words — verb, identity arguments, taxonomy refs (§2.8), description without its title (§2.13.1) — plus the file, with an ordinal for repeats |

`guardlink/threatId` is the coarse, stable identity: one threat keeps one id across its
lifecycle, so the `@exposes` and the `@confirmed` that later proves it mint the same id, and
the id does not move when the claim changes line. The line is therefore not in it, and neither
is the message.

`guardlink/claimKey` is the fine identity: the same key the hypothesis ledger keys an entry on
(`src/parser/claim-key.ts`). It names the claim across every edit that is not the claim — the
line it sits on, the code beneath it, its pointer references and its title. Two exposures sharing
`(asset, threat, file)` therefore share one `threatId` and are told apart by `claimKey`.

**Only taxonomy references are in the key** (since claim-key version 2). `cwe:`, `owasp:`, `attack:`
and `capec:` say what the claim is about, so changing one re-keys the claim. A pointer
reference (§2.8) — a `sast:` finding id that an analyzer may reissue on the next scan, a
`record:` or `design:` link — does not: the claim says the same thing whichever finding or
document it points at. `guardlink diff` still reports a changed reference, as a modification
of the same exposure (`external refs changed`), never as one removed and one added; and
`guardlink lint --since` does not treat the claim as new.

What a pointer edit cannot do is change what was tested. The asset, the threat, the taxonomy
references and the technical description are in the key, and the code beneath the claim is in its
anchor hash, so rewording the claim re-keys it and changing the code expires its outcome; a pointer is
weaker than the description, which already re-keys on any edit. A consumer that joins an
outcome to a scanner finding *through* a pointer (rather than through the claim key) should
compare the pointer it holds with the claim's current one before treating the outcome as the
finding's.

**An exposure's title is not in the key** (since claim-key version 3). The title (§2.13.1) is how
a claim is presented; the text after ` Technical: ` is what was tested. An exposure with no title
has the key it had under version 2, so only an exposure that already had a ` Technical: ` split
is re-keyed by the upgrade, and a version-2 ledger is migrated the way described below. An older
GuardLink hashes the whole description: upgrade every tool that writes the ledgers before
adding titles to tested exposures.

**Migration from an earlier version.** Until version 2, every external reference was in the digest.
`.guardlink/verified.json` and `.guardlink/hypotheses.json` record the scheme their keys were
minted under as `claim_key_version`; a ledger without the field is version 1. A reader re-keys
a version-1 ledger in memory — each entry under a claim's version-1 key takes the claim's
current key — so a verification or an outcome follows its claim across the upgrade, and the next
write saves the ledger re-keyed at the current version with history intact. The version-1 key is computed
over the whole file, not claim by claim: dropping a pointer can merge two claims into one digest
group and move the ordinal of a claim that carries no pointer, and that claim is re-keyed too.
A scan report exported before the upgrade carries version-1 stamps; `--from-scan` resolves one
only where no current key answers, so a current stamp always wins.

A version-1 key hashes the pointer's old value, so once a pointer on a tested claim is edited
its old key can no longer be recomputed and an entry still stored under it is orphaned. That is
the one case the in-memory read cannot recover, and it is what `guardlink rekey` is for: run it
once after upgrading and **before** editing pointer references on tested claims. It rewrites both
ledgers' keys and version stamp and nothing else — no entry is added, dropped, re-verified or
re-dated — and leaves an absent, corrupt or current ledger alone. An older GuardLink reading a
version-2 ledger keys a claim that carries a pointer differently, reads its entry as an orphan,
and drops `claim_key_version` if it writes the file; the next read by a current GuardLink re-keys
it again.

**A `@confirmed` result carries no `claimKey`, deliberately.** The verb is part of the digest,
so an `@exposes` and the `@confirmed` that proves it hold *different* keys; and the hypothesis
ledger keys entries by exposure only — it resolves a confirmed claim's state from the source
annotation and never reads a ledger entry for it. A key stamped from a confirmed result could
therefore join to nothing, and emitting an identifier that cannot be used is worse than
emitting none. Stamping the sibling exposure's key onto it instead would be worse still: it
would assert a link between two claims that the model does not declare.

A consumer that stamps a result's identity onto a finding and later joins that finding back to
a claim MUST **resolve** on `claimKey` rather than filter on it: look the key up across the
whole model *before* any coarser match, because a key matches at most one claim. If it resolves,
that is the answer; if it resolves to nothing, the claim is gone and the finding is stale. A
coarser match must never be allowed to win first and leave the key only a veto — a claim whose
file was edited above it keeps its key but changes line, so a location match would send a live,
correctly-stamped finding to `stale`, while a sibling that came to occupy the tested line would
be matched before the key could speak. `guardlink hypothesis confirm --from-scan` implements
exactly this rule, and records which identity joined each outcome so a key-verified confirmation
is distinguishable from one taken on the coarser match.

**Accepted wire names.** An unrecognised stamp is worse than an absent one: it degrades to the
coarser join while the report *did* carry the discriminator. The mechanism is
`partialFingerprints['guardlink/claimKey']` — SARIF's own stable-identity map, which other SARIF
tooling understands and which is the only stamp location SARIF itself defines;
`properties.claimKey` is the mirror for consumers without a SARIF library. `--from-scan`
therefore accepts the key under **any** of these names:

| Name | Where it comes from |
|---|---|
| `guardlink/claimKey` | the fingerprint key, forwarded as emitted |
| `claimKey` | the `properties` mirror, forwarded as emitted |
| `claim_key` | the scan-report convention's own casing |

and from **any** container these placements produce — each level the key can sit at (the finding
itself, its `annotation` object) carrying it directly, or carrying either emitted surface nested
under that surface's own name:

| Level | Placement |
|---|---|
| the finding | the key spread onto it under any accepted name |
| the finding | `properties` or `partialFingerprints`, forwarded as a nested map |
| `annotation` | the key spread onto it under any accepted name |
| `annotation` | `properties` or `partialFingerprints`, forwarded as a nested map |

So a consumer may copy either emitted surface wholesale, spread or nested, at either level,
without knowing which name the key arrived under.

Names and surfaces are **one** definition (`CLAIM_KEY_NAMES` and `CLAIM_KEY_SURFACES` in
`src/parser/claim-key.ts`), which the exporter emits through, the reader generates its accepted
placements from, and the operator-facing text interpolates. Both dimensions on purpose: sharing
only the names left the containers written twice, and the disagreement simply moved there. A name
or a surface the reader does not accept therefore cannot be advertised, and adding a surface
widens the reader with no edit to it. The two precedence orders are separate, each keeping what
was accepted earliest in front, so a report that contradicts itself resolves the way it always
did — a key in both surfaces resolves to the `partialFingerprints` one.

**A stamp must look like a claim key.** The accepted names include free-form bags another tool may
also write a `claim_key` into, so a value is only taken as the stamp when it matches the shape the
key is minted in — a sha256 digest in lowercase hex, then the ordinal (`CLAIM_KEY_PATTERN`). Three
situations follow, and a consumer MUST NOT collapse them:

| The finding carries | Meaning | What happens |
|---|---|---|
| no stamp | nothing claimed which claim was tested | the coarse joins apply |
| a well-formed key naming no claim | the claim it was tested against is gone | **stale**: reported, never re-joined |
| no well-formed key, and at least one unshaped value | a producer is emitting something else under a guardlink name | **malformed**: reported with the value and the field, never joined |
| a well-formed key *and* unshaped values beside it | the report is usable; something else is also writing under our names | joins by key, and the unshaped values are **noted** |

A malformed stamp is not treated as absent: falling back to the coarse joins would confirm on the
strength of a value just rejected, and folding it into "unstamped" hides the one thing worth
knowing. It is not treated as stale either — nothing about it says a claim is gone.

The shape check runs **after** every candidate has been collected, never on whichever one the
precedence happened to reach first. Validating a single selected candidate validates the wrong
thing: these containers are shared bags, so a foreign `claim_key` placeholder sorting ahead of our
own emitted `claimKey` — in the same object, from the same forwarded map — would bury a valid key
and refuse a confirmation the report had identified precisely. The key is the first **valid**
candidate in precedence order.

**Writing an `@confirmed` back to source requires a key-verified join.** The annotation is a claim
in the repository that the exposure was tested and proven; later scans, reviewers and this export
all read it, and unlike a ledger entry it never expires. A coarse-joined confirmation may be about
a different exposure than the probe tested, so `--from-scan --write` inserts only key-verified
ones, names each one it skipped and how to record it deliberately, and states the provenance in
the line it does write. A manual confirmation is unaffected: it is human evidence about a named
target, with no join to qualify.

A join is **contested** when the finding carried more than one well-formed claim key naming
different claims. Precedence still picks the winner deterministically, but the outcome is recorded
and reported as `claim-key-contested`, the losing keys are named with the field each arrived in,
and the write is withheld — a label asserting more verification than was performed is itself a
false claim, and this is the one surface that writes into a repository.

**A written description is external text, and is treated as such.** Every value in a scan-derived
`@confirmed` — the template id, the title, the matched patterns, the request and the response —
comes from the report, and the line is spliced into a file whose annotations are line-oriented. So
all of them are collapsed to one line at the single boundary they enter through, then quote- and
backslash-escaped, and the assembled line is **re-parsed** before anything is written: a line that
does not read back as exactly one `@confirmed` is refused rather than written. Collapsing per field
at each interpolation is what left the title and the matched patterns raw while the request and
response were handled, and a newline in any of them ends the annotation and puts report-controlled
text on the next line of someone's doc-block.

Sanitisation covers **every grammar the text passes through, not only GuardLink's.** A written
description also passes through the host language's comment syntax, and those are different
grammars: collapsing newlines and escaping quotes neutralises ours and leaves the host's intact, so
the sequence that closes a block comment — ordinary in a probe's response when it echoes CSS or JS
— ends the doc-block early and puts report-controlled text in **code** position in the file being
edited. **Both** delimiters of that form are therefore broken, not only the closer. Block comments
**nest** in Rust, Swift, Kotlin, Scala, Dart, Haskell and OCaml, and there an injected **opener**
starts a nested comment: the block's own closer then closes only that inner level and the file runs
on inside an unterminated comment, so the declaration the doc-block documents and everything below
it silently leave the compile — the same damage as the closer case, entered from the other end, and
equally invisible to a writer that re-parses the bare annotation outside the comment it lands in.
Breaking the opener is **unconditional**, not gated on a table of which grammars nest: it is inert
where they do not nest and fatal where they do, so it always costs nothing and sometimes saves the
file, and one more per-language fact modelled in one place and relied on in another is the drift
this section exists to prevent. Both ends are taken from the same form pair, so neither can be
widened without the other. The comment form itself is derived from the
**source line being written into** — the line's own opener when it has one, no closer at all for a
line comment, the block that opened it for a continuation line, and only then a per-extension
fallback. The extension alone is a proxy: a C-family block comment is accepted in any file with no
language gate, so a table keyed by extension is thinner than the parser in one direction and
irrelevant in the other. The damage is language-specific — a sequence that is fatal in one language
is inert in another, and mangling text that was never dangerous loses evidence for nothing.

That derivation settles two further questions with the same information. When the `@exposes` line
**closes its own comment**, the inserted line inherits its opener, so the terminator is reproduced
on it. Without that the file is left inside an unterminated comment and the declaration the
doc-block described silently leaves the compile.

And when the `@exposes` line **opens a block it does not close**, its prefix is an opener, so the
inserted line is given that form's **continuation marker** instead of a copy of it. Copying the
prefix is the same nesting failure reached without any report-controlled text at all: an ordinary
`/** @exposes …` opening line was enough. Reproducing the closer there is not the alternative —
balanced inside a nesting host, it ends the **outer** block early in a non-nesting one. A form with
no continuation marker a reader could strip refuses the write rather than guessing, which is
unreachable in practice because such an opener line is not a comment to the parser and never
reaches the model. Sanitisation belongs to the **whole line that is written**, prefix and
terminator included, not only to the value that is obviously external.

Line comments need no closer of their own, but the reason is the collapse, not the absence of a
terminator: a line comment ends at **any** character its grammar treats as ending a line, and
ECMAScript counts U+2028 and U+2029 among those. The collapse therefore removes every one of them
— the Unicode mandatory line breaks, not the ASCII two — and that is what makes a `//` host safe.
A collapse narrowed back to `\r\n\t` would reopen it, with report-controlled text landing in code
position. The re-parse cannot stand in for any of this: it reads the bare annotation, outside the
comment it is about to be spliced into.

**Bound.** Two BYTE-IDENTICAL claims in one file — same verb, same identity arguments, same
taxonomy refs *and* the same description (pointer refs may differ) — share a digest and are told apart only by an ordinal
in document order, `<digest>:0` and `<digest>:1`. Delete the earlier one and the survivor
inherits `<digest>:0`, which is the deleted claim's exact key, so a finding stamped against the
first joins to the second. Separately: rewording a claim's own description re-keys it, so a
stamp taken before the rewording is refused as stale.

### 6.6. Declared Context

Members each `@exposes` and `@confirmed` result gains from the model, all appended after the members §6.1 and §6.5 describe. Parse-error and dangling-ref results gain none.

| Member | Content | Present when |
|---|---|---|
| `locations[0].logicalLocations` | `[{ "name": symbol }]` — the function or other declaration the claim is attached to (§3.6). No `kind` is claimed: the structure layer knows the scope, not what sort of declaration it is | the claim is attached to a symbol or block, not to the file |
| `properties["guardlink/anchor"]` | `{ scope, symbol, start_line, end_line }` — the claim's anchor. The `region` stays the annotation line | the claim has an anchor |
| `taxa` | §6.3 | the claim has a `cwe:` or `owasp:` reference |
| `relatedLocations` | One entry per `@boundary` naming the claim's asset (either side), `@assumes`, `@handles` and `@audit` on it, and `@transfers` of the claim's threat from it — in that order, numbered from `1`. `message.text` is the annotation as `@verb arguments: description`; `properties` holds `guardlink/verb`, `guardlink/claimKey` and, for a boundary, `guardlink/edge` (its graph edge id) | any such annotation exists |
| `codeFlows` | Up to three declared `@flows` chains into the claim's asset, then the claim itself (`kinds: ["claim"]`, `importance: "essential"`) | see below |
| `properties["guardlink/flowAttribution"]` | `handler` or `file`: how the chain's last hop is tied to the claim | `codeFlows` is present |

**A chain is never guessed.** `@flows` hops are not linked by call site: the model can say `Client -> #api` and `#api -> #db` without saying which handler of `#api` makes the second call. So only a chain's **last** hop — the one into the claim's asset — is tied to the claim, by the same ladder route attribution uses (§3.6.2): declared on the claim's own handler or on code enclosing it (`handler`), or declared for the claim's file, or anywhere in the file of a file-level claim (`file`). A hop on a sibling handler, or in another file, ties nothing. When no chain's last hop is tied, the result has no `codeFlows` at all. Chains whose last hop has the strongest tie are emitted, preferring chains with more hops on the claim's handler, then more boundary crossings, then fewer hops.

Each hop is a `threadFlowLocation` at its own `@flows` line: `message.text` is `A -> B via M`, with `[crosses #id]` when the hop's endpoints are the two sides of a `@boundary`; `kinds` is `["flow"]` or `["flow", "boundary-crossing"]`; a route channel adds `webRequest { method, target }`; and `properties` holds `guardlink/edge` (the graph edge), `guardlink/claimKey`, `guardlink/crosses` (boundary edge ids) and `guardlink/hopAttribution` — `handler` or `file` when the hop is itself tied to the claim, `graph` when it is joined to the next hop only because its target is that hop's source. A chain starts at an *entry*: an endpoint no `@asset` declares (outside the system, as `guardlink paths` reads it) or a declared asset nothing flows into. The walk is bounded in depth, in chains collected and in steps, and shorter chains are found first.

**The graph.** `run.graphs[0]` holds the declared model as SARIF nodes and edges:

- **Nodes** — every declared asset (`id` its canonical id, `label` `#id` or the dotted path, `location` its definition, `properties["guardlink/declared"]: true` and `guardlink/path`), then every `@flows` or `@boundary` endpoint no asset declares (`guardlink/declared: false`). Actors are not nodes.
- **Boundary edges** — `boundary:<n>`, one per `@boundary`, with `guardlink/kind: "boundary"`, `guardlink/directed`, `guardlink/boundaryId`, `guardlink/claimKey`, `guardlink/location`, `guardlink/crossings` (the flow edges whose endpoints are its two sides, in either direction) and `guardlink/side`. An undirected boundary is an undirected edge (`guardlink/directed: false`). A directed one (`@boundary from <outer> to <inner>`, §3.2) is `guardlink/directed: true`, with `sourceNodeId` its outer side and `targetNodeId` its inner side. `guardlink/side` says which side is outer and why:
  - `{ basis: "declared", outer, inner }` — the boundary is directed, and these are its sides as declared. A declared side is used as written, even where the inference below would say otherwise.
  - `{ basis: "undeclared-endpoint", outer, inner }` — the boundary is undirected and exactly one side is an endpoint no `@asset` declares; that side is inferred to be outer.
  - `{ basis: "unknown" }` — otherwise. Neither side is stated, and a reader must not infer one.

  `outer` and `inner` are node ids. A reader written before `declared` existed should treat every basis other than `unknown` as naming both sides. The two kinds are kept distinct so a consumer can tell a side the author declared from one the exporter inferred.
- **Flow edges** — `flow:<n>`, one per `@flows` hop, directed, with `label` the mechanism, `guardlink/kind: "flow"`, `guardlink/claimKey`, `guardlink/location`, `guardlink/route` for a route channel, and `guardlink/crosses` when it crosses a boundary.

Edge ids are positions in this export and change when annotations are added or removed; `guardlink/claimKey` is the identity that survives (§6.5).

### 6.7. Run Envelope and Compatibility

| Member | Content |
|---|---|
| `properties.annotation_hash`, `annotation_hash_version` | the annotation set the export was cut from (§8.2.2) |
| `properties.generator` | `guardlink@<version>` |
| `properties.acceptance_register` | `code-annotations`: the acceptances that removed results were read from source, not from a server decision log |
| `properties.sarif_profile_version` | `1`: this shape. Absent on exports cut before the declared context existed. Bumped when the shape changes |
| `properties.sarif_profile` | `pentest` on a `pentest` export; absent on a `github` one, so a `github` export is unchanged (§6.8) |
| `automationDetails.id` | `guardlink/threat-model/`, so GitHub files GuardLink alerts in their own category beside other tools. An upload that sets a `category` explicitly overrides it |
| `versionControlProvenance` | `[{ repositoryUri, revisionId, branch }]` — the repository's web URL (rebuilt from host and path, so credentials in the remote never reach the export), HEAD and branch. Omitted when the repository has no web-hosted `origin`, since SARIF requires `repositoryUri` |

Artifact URIs are relative to the project root and carry no `uriBaseId`.

A conforming exporter keeps these invariants across versions of this export: `message.text` byte-stable; rule ids stable; result order stable, with any new result only ever appended; `partialFingerprints` keys unchanged; `properties.annotation_hash` unchanged in meaning; nothing derived from `@entitles` or `@actor`; and no suppressed result in the `github` profile.

### 6.8. Profiles

`guardlink sarif --profile <name>` (MCP `guardlink_sarif` argument `profile`) chooses the profile. The TUI `/sarif` command always writes `github`.

| Profile | What it is for | Contents |
|---|---|---|
| `github` (default) | Code scanning: what should become an alert | §6.1–§6.7, exactly. Passing `--profile github` gives the same bytes as passing nothing |
| `pentest` | A test run: what to probe, including what is claimed to be safe | The `github` export, plus the members below |

**Appended, never inserted.** Result `i` of a `github` export is result `i` of the `pentest` export of the same model, and rule `i` is rule `i`. The `pentest` results come after every `github` result: covered exposures first, then boundary claims, then agent-reach results, each in model order. Its three rules come after the five `github` rules. A reader that keys on the result index, on `message.text` or on rule ids reads the shared prefix exactly as it reads a `github` export. Nothing in either profile is derived from `@entitles` or `@actor` (§6.1).

**`guardlink/mitigated-exposure`** — one result per `@exposes` that a `@mitigates` or `@accepts` covers (§3.6.1), and that `--min-severity` keeps. It is the result an uncovered exposure would have been — the same `message.text`, `locations`, `partialFingerprints`, `properties` and declared context (§6.6) — under this rule, at `level: "note"`. Its `kind` is absent, which SARIF reads as `fail`: a declared control is a claim, and the result is exported so a test can check it holds. It adds `suppressions[]`, one per covering annotation, mitigations first:

| Member | `@mitigates` | `@accepts` |
|---|---|---|
| `kind`, `status` | `inSource`, `accepted` | `inSource`, `accepted` |
| `justification` | the description, when present | the description, when present |
| `location` | the annotation's line, `message.text` `@mitigates {asset} against {threat} using {control}` | the annotation's line, `message.text` `@accepts {threat} on {asset} by … until …` |
| `properties` | `guardlink/verb: "mitigates"`, `control`, `claimKey` | `guardlink/verb: "accepts"`, `accepted_by`, `expires`, `claimKey` |

Only an acceptance that covers the exposure appears: one sited in its file and not expired (§3.6.1).

**`guardlink/boundary-claim`** — one result per `@boundary`. It is a claim to verify, never a finding: `kind: "review"`, and therefore `level: "none"`. It never suppresses, closes or demotes another result.

| Member | Content |
|---|---|
| `message.text` | the boundary's description; `@boundary between {a} and {b} (#id)` when it has none |
| `locations[0]` | the `@boundary` line |
| `partialFingerprints["guardlink/claimKey"]`, `properties.claimKey` | the boundary's claim key (§6.5), the key `guardlink hypothesis support` and `contradict` record against |
| `properties.boundary` | `{ id, a, b, asset_a, asset_b, basis, outer?, inner? }`. `a` and `b` are the two sides as `run.graphs[0]` node ids; `asset_a` and `asset_b` as written; `id` is `#id` or `null`. `basis` is `declared`, `undeclared-endpoint` or `unknown`, below |
| `properties.description` | the description, `""` when there is none |
| `properties.crossings` | `[{ from, to, via, edge, claimKey, file, line, http_method?, http_path? }]` — every `@flows` hop whose endpoints are the two sides, in either direction |
| `properties.inner_routes` | `[{ http_method, http_path, edge, claimKey, file, line }]` — every route-channel `@flows` into the inner side. Empty when the inner side is not known |
| `properties["guardlink/edge"]` | the boundary's edge id in `run.graphs[0]` |
| `codeFlows` | one per crossing: a single `threadFlowLocation` at the hop, `kinds: ["flow", "boundary-crossing"]`, with `webRequest` for a route channel |
| `relatedLocations` | one per inner route, at its `@flows` line |

`basis` is `"declared"` when the boundary is written `from <outer> to <inner>` (§3.2): `outer` is `a` and `inner` is `b`, as declared. An undirected boundary states no side, so `basis` is `"undeclared-endpoint"` when exactly one side is an endpoint no `@asset` declares, and that side is `outer`, the other `inner` — the convention `guardlink paths` reads entries by (§3.2). Otherwise `basis` is `"unknown"` and neither `outer` nor `inner` is written; a reader must not infer them. `inner_routes` lists routes into the inner side whenever there is one, declared or inferred. `run.graphs[0]` states the same sides as `guardlink/side`.

**`guardlink/agent-reach`** — one result per `@agents` or `@reaches`, then one per `@effects` other than `read`, each in model order. Like a boundary claim it is a target to test, never a finding: `kind: "review"`, `level: "none"`. It never suppresses, closes or demotes another result.

The list is complete on purpose. Nothing in either profile may be derived from `@entitles` (§6.1), so an entitled reach is listed exactly as an unentitled one is — an entitlement never takes a capability out of what is tested — and whether a reach is entitled is not on its result: a consumer that wants the unentitled subset joins on the claim key to `reach_analysis.unentitled_reaches` (§5.5). A gate suppresses nothing (§3.2.1), so a gated effect is listed too, with its gates: the gate is the thing a probe should try to get past.

| Member | A reach | A mutating effect |
|---|---|---|
| `message.text` | `@agents {actor} to {capability}[ on {asset}][ as {identity}]` (`@reaches` for a non-agent), then `: {description}` when there is one | `@effects {effect} on {asset}[ as {identity}] (ungated)`, or `(gated by {approvers})`, then `: {description}` when there is one |
| `locations[0]` | the annotation's line | the annotation's line |
| `partialFingerprints["guardlink/claimKey"]`, `properties.claimKey` | the claim key (§6.5) | the claim key |
| `properties.subject` | `"reach"` | `"effect"` |
| `properties.reach` / `properties.effect` | `{ verb, actor, agent, capability, canonical_capability, asset, identity }` | `{ effect, asset, identity }` |
| `properties.description` | the description, `""` when there is none | the same |
| further `properties` | `colocated_effects: [{ effect, asset, identity, mutating, claimKey, file, line }]` | `gated`; `gates` and `gate_near_misses` (with `blocker`), each `[{ approver, capability, canonical_capability, claimKey, file, line }]`; `colocated_reaches: [{ …reach, claimKey, file, line }]` |
| `relatedLocations` | the colocated effects | the gates, the near-miss gates, then the colocated reaches |

Actors, assets and identities are as written in the annotation: no `@actor` is resolved to build a result. `identity`, `asset` and `capability` are `null` when the annotation leaves them out. Agent-reach results carry no hypothesis state in this version.

**`properties["guardlink/hypothesis"]`** — on every `@exposes` result (uncovered or covered), every `@confirmed` result and every boundary claim, the claim's state in the hypothesis ledger (`.guardlink/hypotheses.json`): `{ state, evidence, by, at, expired, previous_outcome }`. `state` is `untested`, `confirmed`, `refuted` or `retest` for an exposure (a source `@confirmed` is always `confirmed`, and makes `confirmed` the exposure it is sited beside, §3.6.1), and `unverified`, `supported`, `contradicted` or `retest` for a boundary. A ledger outcome holds while the code beneath the claim is unchanged; `expired: true` with `previous_outcome` says it lapsed. With no ledger every claim is `untested` or `unverified`. A corrupt ledger stamps nothing. `run.properties.hypothesis_ledger` is `present`, `absent` or `corrupt`. Parse-error and dangling-ref results carry none.

**`baselineState`** — `--baseline <file>`, an earlier SARIF export, sets `baselineState` on every result. Each result is matched to at most one result of the baseline's first run: by claim key first, then by threat id (or rule id), `message.text` and file — never by line, so a moved annotation is the same result. A matched result is `unchanged` when its rule, level, kind, message, severity and hypothesis state agree (the state only when both sides carry one), and `updated` otherwise; an unmatched one is `new`. A baseline result that matches nothing would be `absent` in SARIF's terms, but every reader of this export treats a result as something to test, so it is counted in `run.properties.baseline: { compared, absent }` instead of being exported. `--baseline` is refused without `--profile pentest`.

`run.properties.sarif_profile` is `pentest`, followed by `hypothesis_ledger` and, with a baseline, `baseline`, after the `github` envelope members. `tests/fixtures/sarif-pentest/` holds the `pentest` export of two fixtures for a reader to test against.

---

## 7. Diff and Change Detection

When comparing threat models between two git refs (e.g., a feature branch vs. `main`), the diff engine classifies changes:

### 7.1. Change Classifications

| Classification | Meaning | Default CI Behavior |
|---------------|---------|---------------------|
| `REMOVED_DEFENSE` | Deleted `@mitigates` while corresponding `@exposes` still present | **Fail** |
| `SEVERITY_ESCALATION` | Existing `@exposes` severity increased (e.g., `[P2]` → `[P0]`) | **Fail** |
| `REMOVED_ACCEPTANCE` | Deleted `@accepts` without adding `@mitigates` for the same threat | **Fail** |
| `NEW_EXPOSURE` | New `@exposes` added (with or without mitigation) | **Warn** |
| `NEW_RISK` | New `@exposes` that is mitigated or accepted | **Warn** |
| `IMPROVED` | New `@mitigates` or `@control` reducing exposure | **Pass** |
| `ACCEPTED` | New `@accepts` acknowledging a known risk | **Pass** (with note) |
| `INFO` | Changes to `@flows`, `@boundary`, `@owns`, `@handles`, `@assumes`, `@actor`, `@ticket` (added, removed, or its `sla`, `by` or `until` changed) | **Pass** |
| `STALE_ENTITLEMENT` | An `@entitles` is unchanged, but the authorization code its description cites changed | **Warn** |
| `NEW_UNENTITLED_REACH` | An `@agents`/`@reaches` claim no cited `@entitles` covers (§3.2.1) that was covered, or absent, before | **Warn** |
| `NEW_CODING_AGENT_REACH` | The agent configuration grants a coding agent a capability it did not before (§5.6) | **Warn** |
| `NEW_BYPASS_MODE` | The agent configuration newly switches an agent's prompts off: a bypass or auto-approve mode, a trusted server, `approval_policy = "never"` | **Warn** |
| `MCP_LAUNCH_CHANGED` | An MCP server keeps its name while what it starts (command and arguments, or URL host) changes. A developer approved the old command once, and some harnesses do not ask again | **Warn** |
| `NEW_AUTOMATIC_COMMAND` | The agent configuration newly runs a command on its own: a hook, a folder-open task, a background-agent install step | **Warn** |
| `SKILL_BUNDLE_CHANGED` | A script or code file is new beside a skill the repository's agents load, or its content changed (§5.6); an asset, a removal and a packaged skill are not reported | **Warn** |

Artifact declarations are compared by ID. Additions, removals, and modifications contribute to the diff totals and do not change the exposure risk assessment. `lint --since` includes these changes in the reviewed claim count. Text and Markdown display digest changes on separate lines. In JSON, `diff` exposes changes in `artifacts` and `lint --since` exposes them in `artifact_changes` when present. For a modified claim, `previous.sha256` and `item.sha256` carry the full declared digests.

An entitlement whose cited file changed is reported as **stale**, not as removed: the claim still stands, but the basis a reviewer accepted it on has moved, so it needs a fresh look. Because the entitlement itself did not change, this is reported even when the delta is otherwise empty. An uncited (inert) entitlement has no basis and cannot go stale.


**Design rationale:** Adding `@exposes` is classified as `NEW_EXPOSURE`, not as a regression. Documenting a vulnerability is a positive act of transparency — the vulnerability existed before the annotation did. CI should surface new exposures for review but should not punish developers for declaring them. True regressions are defensive actions — removing a mitigation, escalating a severity, or revoking an acceptance — where the security posture demonstrably worsened.

### 7.2. CI Gate Rules

Default CI behavior (configurable):

```yaml
# Example CI configuration
guardlink:
  fail_on:
    - removed_defense          # Mitigation deleted while exposure remains
    - severity_escalation      # Exposure severity increased
    - removed_acceptance       # Accepted risk revoked without replacement
  warn_on:
    - new_exposure             # New @exposes added (reward honesty, flag for review)
    - new_risk                 # New exposure even if mitigated (awareness)
    - unmitigated_high         # Any P0/P1 exposure without mitigation
  allow:
    - accepted                 # Explicitly accepted risks pass
    - improved                 # New defenses always pass
    - info                     # Metadata changes pass
```

Tools should provide clear exit codes: `0` for pass, `1` for fail-level findings, `2` for warn-level findings (configurable to fail or pass).

---

## 8. AI Coding Assistant Integration

GuardLink is designed for a world where AI coding assistants (Claude Code, GitHub Copilot, OpenAI Codex, Google Gemini CLI, Cursor, Windsurf, etc.) are part of the development workflow.

### 8.1. Instruction Files

Projects can include instruction files that teach coding agents to write GuardLink annotations. Instruction files use the agent's native format:

| Agent | File |
|-------|------|
| Claude Code | `CLAUDE.md` |
| Gemini CLI | `GEMINI.md` |
| OpenAI Codex | `AGENTS.md` |
| Grok Build (formerly Cursor) | `.cursorrules` |
| Windsurf | `.windsurfrules` |

A conforming instruction file should contain:
1. The annotation syntax reference
2. Rules for when to add annotations (security-relevant code changes)
3. The constraint that agents only add annotations and do not modify functional code, execute commands, change CI configuration, or modify secrets
4. Examples in the project's primary language

**The block GuardLink writes** is a short pointer (about 30 lines) between `<!-- guardlink:begin -->` and `<!-- guardlink:end -->`: whether a model exists (or is empty, and what that means), where annotations go, the decisions an agent must leave to a person, what to check before opening or updating a pull request, and where the syntax and the live model are. It does not copy the model, which would go stale between syncs and be read as current. The line after the begin marker is its provenance stamp:

```
<!-- guardlink:stamp annotation_hash=sha256-v3:… agent_config_hash=sha256-v1:… -->
```

Every block is stamped, the empty-model block included, and `guardlink validate` reports one whose stamp no longer matches the model (§5.6). `guardlink sync` writes the block only into instruction files that already exist, never into a packaged or fixture one; `guardlink init` creates an agent's file only when it is named with `--agent`.

**Text outside the markers is preserved, in every file.** A write replaces the block and the one line break that ends it; text before and after it, and the blank lines between, are left byte for byte, so another tool may keep its own section in the same file. `.cursor/rules/guardlink.mdc` follows the same rule. A `guardlink.mdc` with GuardLink's own frontmatter and no begin marker was written before the block had markers, and is replaced whole once. Inside a markdown block, a note another tool appended after GuardLink's footer line (`_Generated by \`guardlink sync\`…_`), which GuardLink never renders past, is carried into the rewritten block verbatim; everything before the footer is rewritten.

**The pre-PR step** starts with GuardLink's deterministic verbs: `guardlink validate .` (the annotations parse and resolve, and a published `.guardlink/report.json` is not behind them), `guardlink lint . --since origin/<base>` (each claim the change adds names its code and is paired) and `guardlink diff origin/<base>` (what the change adds to the model). A built-in duty then requires the entire configured `security_tests_dir` suite (default `security/`) with its configured runner, before contributed commands. An absent suite is not applicable; skipped, unavailable or partial execution is reported, and an existing suite that cannot complete blocks readiness. A pre-review tool that records complete execution satisfies the duty once; generating templates does not. This duty consumes no `pre_pr` contribution slot. It tells the agent to suggest the check when asked to raise a pull request without it, and not to write `@accepts` to clear what it reports. Other tools add lines under it with `pre_pr` in `.guardlink/config.json`, an array of `{ "command": string, "why"?: string }`; each accepted entry is one line, at most five are rendered, and an entry that could change the block's structure or carry text a reviewer does not see — a line break or other control character, a backtick, an HTML comment delimiter, hidden Unicode — is refused and reported rather than escaped. The stamp does not cover `pre_pr`; `guardlink validate` compares a block's contributed lines with it and reports a difference as `agent-block-pre-pr-stale`, and `guardlink sync` re-renders them.

**The routine developer workflow** keeps code and annotations current in the same change, validates them, scopes `guardlink translate` to the changed paths/threats, reviews and validates the generated scanner templates, then executes selected tests separately. The CLI launches an authoring agent; `guardlink_translate` returns a prompt and output locations to the calling agent without writing files, spawning an agent or scanning. `.guardlink/cxg-templates/` is generation output, not automatically the repository's durable regression suite. Retain regression tests after a mitigation removes an exposure from future candidates.

Claude Code skills include a standalone `guardlink-translate` guide alongside annotate/report methods. `guardlink init --agent claude` installs them; `guardlink sync` refreshes generated skills when `CLAUDE.md` exists, preserving authored files without the generated marker. This workflow is separate from the annotate/report playbook kinds.

### 5.4. Attribution (optional `blame` field)

A conforming tool MAY attach git attribution to `exposures[]`, `confirmed[]` and `mitigations[]` records on request (`guardlink parse --blame`). The field is computed from history at run time — never declared in source — and MUST be excluded from the annotation hash (§8.2.2) and from any committed model artifact, because it describes history, not the claim. AI attribution MUST come only from commit metadata (author identity, `Co-authored-by` / `Assisted-by` trailers); a commit with no such declaration is attributed to its human author.

```json
{
  "kind": "exposure",
  "status": "ok",
  "granularity": "symbol",
  "introduced_by": { "sha": "…", "date": "2026-01-01T10:00:00Z", "author": "human:Ann", "co_authors": [], "assisted_by": [{ "tool": "claude-code", "model": "Claude Opus 5 (1M context)", "raw": "…" }], "method": "log-L" },
  "found_by": { "sha": "…", "date": "…", "author": "human:Ann", "co_authors": [], "assisted_by": [] },
  "contributors": [{ "sha": "…", "date": "…", "author": "human:Ann", "co_authors": [], "assisted_by": [], "lines": 3 }],
  "fixed_by": { "sha": "…", "date": "…", "author": "human:Bob", "co_authors": [], "assisted_by": [] },
  "time_to_fix_days": 2
}
```

A mitigation carries `{ "kind": "mitigation", "status", "granularity", "declared_by", "contributors" }`. `status` is one of `ok`, `no-git`, `shallow`, `uncommitted`, `no-anchor`, `file-missing`, `error`; `granularity` is the anchor scope (`symbol`, `block`, `file`) or `none`. `introduced_by.method` is `log-L` (line history), `file-add` (file-scope anchor) or `blame` (fallback when the file has uncommitted edits); `lower_bound: true` marks an introduction that may be older than reported. Identity strings use the ledger scheme: `human:<name|email|hash>` or `agent:<tool>`.

### 8.2. MCP Server Integration

A conforming GuardLink tool may expose a Model Context Protocol (MCP) server with the following tool interface:

| Tool | Purpose |
|------|---------|
| `guardlink_parse` | Parse annotations from specified files, return threat model |
| `guardlink_status` | Return coverage statistics and unmitigated exposures |
| `guardlink_validate` | Check annotations for syntax errors and dangling references |
| `guardlink_suggest` | Given a code diff, suggest appropriate annotations |
| `guardlink_lookup` | Query the threat model for a specific asset, threat, or control |
| `guardlink_blame` | Who introduced, declared and fixed each claim, and which AI co-authored those commits (§5.4); read-only |

MCP integration enables real-time threat model awareness during coding sessions. Tools should support project-scoped MCP configuration (e.g., `.mcp.json` for Claude Code) so that the MCP server can be committed to the repository and automatically available to all developers.

#### 8.2.1. Freshness Envelope

A conforming MCP server **should** attach a freshness envelope to every tool result and every resource read, so a consumer can distinguish a current answer from a cached or stale one without making a second call.

The envelope is a **sibling of the payload, never merged into it**. For tools it is an additional trailing content block; for resources it is an additional `contents` entry addressed as `guardlink://freshness`. The payload at index `0` is unchanged, so a consumer that ignores the envelope is unaffected.

```json
{
  "guardlink": {
    "annotation_hash": "sha256-v1:14956d87cc37c1de452c262ebbe0c8ae7384cee371dc73be5c255cf8eea672b6",
    "git_sha": "9ac65fb9b780dba42f618ca72f1dcca8cb60c600",
    "generated_at": "2026-08-09T09:39:24.229Z",
    "mode": "inline",
    "root": "/abs/path/to/repo",
    "guardlink_version": "1.4.5"
  }
}
```

| Field | Meaning |
|-------|---------|
| `annotation_hash` | Content hash of the annotation set (§8.2.2). `unavailable` if the model could not be parsed, alongside an `unavailable` field naming the reason. |
| `git_sha` | Commit SHA of the answering repository, or `null` outside a git checkout. |
| `generated_at` | ISO 8601 timestamp of the response. |
| `mode` | Where annotations are stored: `inline`, `external`, or `mixed`. Observed from the model, not configured. |
| `root` | Absolute path of the repository this answer describes. |
| `guardlink_version` | Implementation version that produced the answer. |

Resource envelopes carry one additional field, `root_source`, with the value `tool_call` when the root was established by a prior tool invocation or `server_cwd` when it was assumed from the server's working directory. Resources are addressed by URI and take no arguments, so without this a consumer in a multi-repository workspace cannot tell which repository answered.

#### 8.2.2. Annotation Hash

`annotation_hash` is a content fingerprint of the annotation set, formatted as `sha256-v<algorithm-version>:<hex>`.

It is computed over annotation **content** only. Specifically it includes each annotation's verb, its verb-specific fields, its description, and its logical source file; and it excludes line numbers, `origin_file`, `origin_line`, and `parent_symbol`. Records are sorted as a multiset before hashing.

These exclusions give the hash four properties a conforming implementation must preserve:

1. Reordering annotations within a file does not change it.
2. Reformatting surrounding code does not change it.
3. Adding, editing, or deleting any annotation does change it — including deleting one of two identical annotations.
4. The same logical model authored inline and authored externally as `.gal` sidecars produces the **same** hash.

Property 4 makes the hash the correctness test for migration between annotation modes: a migration that preserves meaning must preserve the hash. Properties 1 and 2 exist so the signal stays trustworthy — a hash that changed on cosmetic edits would be warned about constantly and then ignored.

#### 8.2.3. Reference Resolution

A conforming query surface resolves a reference in **tiers**, strongest first, and reports which tier answered:

| Tier | Meaning |
|---|---|
| `exact` | The value is the reference, or its last dotted segment is. |
| `alias` | The value is a resolved alias of the reference — an id matched against its dotted path, or the reverse. |
| `substring` | One contains the other, at three characters or more. |

Two rules follow, and both exist because violating either produces a confidently wrong answer:

1. **A stronger match always beats a weaker one, regardless of declaration order.** Where `#redos` is declared before `#dos`, a resolver that takes the first substring hit returns ReDoS for the query `dos` and never reaches the exactly-declared `#dos`. The response is indistinguishable from a correct one.
2. **Precedence is not exclusivity.** A reference resolvable *only* by substring must still resolve. Tiers are compared, never re-derived: classifying a match's own `matched_against` value compares the reference against itself and always yields `exact`, which silently promotes a substring match and then discards the record it resolved.

Where several records tie at the winning tier, the result carries `ambiguous: true` and `candidates`, naming the whole tie rather than letting declaration order pick one silently.

##### Identity join, and where it does not apply

Once a query resolves to a **declared record**, that record's relations are found through *its own* identifiers, not through the query string. Annotations write `@exposes … to #dos`, but a query may arrive as `denial`, which matches only the `canonical_name`. Joining on the query would leave the record correct and its relations empty.

**This produces an intentional and observable difference between two shapes of query, and consumers — including any traversal built on top of these joins — must not assume they agree.**

- `asset <id>`, `threat <id>` and `control <id>` resolve a declared record first, then join on that record's identity.
- The relational forms — `flows into X`, `exposures for X`, `owner of X` and the rest — have no declared-record step, because their endpoints are frequently *undeclared* free-form strings. They match against the query directly.

Worked example. In a model where `#llm-client` is declared and `LLMProvider`, `LLMConfig` and `LLMToolCall` appear only as flow endpoints:

```
asset llm         → resolves #llm-client, then joins on #llm-client
                    inbound_flows: 9
flows into llm    → matches endpoints against "llm" directly
                    10  (the 9 above, plus LLMProvider)
```

Both answers are correct for the question asked. The second is broader by design: forcing it through record resolution would make undeclared endpoints unqueryable, and those are precisely the nodes a developer is most likely to be hunting. The breadth is signalled — the relational form returns `ambiguous: true` with `candidates: ["#llm-client", "LLMProvider"]` — so a consumer can see that more than one identity was admitted rather than inferring a single one.

A conforming implementation that adds traversal or path queries **must decide explicitly which of these two joins it inherits**, and say so, rather than acquiring one by accident from whichever helper it happened to call.

##### Relations with no reference of their own

`@comment` and `@shield` record only a description and a location. There is no asset, threat or control on the record to join against. A conforming implementation scopes them by *location*: a path-shaped scope selects by file, and an asset-shaped scope returns the records sharing a file with annotations that name that asset.

The second is an inference about proximity, not a declared relationship, and must be labelled as such — GuardLink marks every such row `join: "co-located"`. Returning a proximity join as though it were declared is the same class of error as returning a substring match as though it were exact.

#### 8.2.4. External Identifier Queries — the scanner integration point

A conforming query surface resolves external identifiers (`cwe:`, `owasp:`, `cve:`, `capec:`) declared on threats, exposures and confirmed findings. This is the supported integration point for a deterministic scanner: *"I found CWE-89 at this site — does the threat model already declare it, and is anything done about it?"*

**Accepted forms.** `cwe:CWE-89`, bare `CWE-89`, and any case variation resolve identically. Bare identifiers are recognised for `CWE-`, `CVE-` and `CAPEC-` patterns only. A bare OWASP category code such as `A03` is **not** recognised — three alphanumeric characters could equally be an asset id, and reinterpreting it would be a guess; write `owasp:A03`.

**The distinction the integration depends on.** Two situations both yield `count: 0` and demand opposite responses:

| | `external_id.declared` | `count` | What a scanner should do |
|---|---|---|---|
| Model has never heard of this weakness class | `false` | 0 | The finding is new information. Report it. |
| Model declares it; nothing is currently exposed | `true` | 0 | The class is known and the model says no site is affected. Investigate the discrepancy. |

A conforming implementation **must** make these distinguishable. Returning a bare empty result for both tells a scanner its finding is unknown when in fact the model has considered and dismissed the class.

**Site partitioning.** Sites come from `@exposes` and `@confirmed` — the places a weakness is declared to exist. `@mitigates` and `@accepts` are *status*, not sites. Each site carries independent booleans plus a `status` applying the precedence **confirmed > accepted > mitigated > open**. Confirmed ranks first because verified exploitability is the strongest evidence in the model and must not be masked by a control that may be incomplete; the booleans are returned alongside so a consumer may apply its own ordering.

**Worked example.** A scanner reports CWE-22 in `src/cli/index.ts`:

```jsonc
// query: "cwe:CWE-22"   (or "CWE-22")
{
  "type": "external_id",
  "count": 10,
  "external_id": {
    "scheme": "cwe", "id": "CWE-22", "normalized": "cwe-22",
    "declared": true,
    "threats": [ { "id": "path-traversal", "name": "path_traversal",
                   "severity": "high", "external_refs": ["cwe:CWE-22"] } ],
    "totals": { "confirmed": 0, "accepted": 0, "mitigated": 10, "open": 0 }
  },
  "results": [
    { "status": "mitigated", "asset": "#cli", "threat": "#path-traversal",
      "severity": "medium", "confirmed": false, "accepted": false, "mitigated": true,
      "controls": ["#path-validation"], "file": "src/cli/index.ts", "line": 32 }
  ]
}
```

The integration logic a scanner implements against this:

1. `external_id.declared === false` → the model has no knowledge of the class. Report the finding as new.
2. `declared === true` and no site matches the scanner's file → the class is known but not declared at that location. Report it as an undeclared site of a known class.
3. A site matches and `status === "mitigated"` → a control is declared. Either the finding is a false positive or the control is insufficient; surface both possibilities rather than suppressing.
4. `status === "confirmed"` → previously verified as exploitable. The scanner corroborates a known-real issue.
5. `status === "accepted"` → a human recorded a governance decision. Do not re-raise without referencing it.
6. `status === "open"` → declared, nothing done. The scanner corroborates a known gap.

##### Two unrelated things named `external_refs`

A conforming implementation must keep these apart, and should name them so a caller cannot confuse them:

| | Contents | Built from |
|---|---|---|
| `ThreatModel.external_refs` | Nonlocal `#id` occurrences in linked members, with optional `resolution`, `defined_in`, `unchecked_members` and `legacy` fields | Workspace configuration; empty without one. A missing resolution in an older report means unchecked |
| `threat.external_refs`, `exposure.external_refs`, `confirmed.external_refs` | `cwe:` / `owasp:` identifiers | The annotation itself |

They share a name and nothing else. GuardLink exposes the first as `cross-repo refs` and the second through identifier queries, and each form's documentation names the other — a caller who picks the wrong one otherwise receives a confidently empty answer.

### 8.3. AI-Powered Threat Analysis

A conforming Level 4 implementation may provide AI-driven threat analysis that takes the parsed ThreatModel as input and produces structured reports using established threat modeling frameworks:

| Framework | Description |
|-----------|-------------|
| STRIDE | Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege |
| DREAD | Risk scoring: Damage, Reproducibility, Exploitability, Affected Users, Discoverability |
| PASTA | Process for Attack Simulation and Threat Analysis — seven-stage methodology |
| Attacker-centric | Persona-based analysis with kill chains, attack trees, and adversary motivation |
| RAPID | Risk Assessment Process for Informed Decision-making |
| General | Comprehensive analysis combining multiple frameworks as appropriate for the codebase |

The analysis workflow:
1. The tool serializes the ThreatModel (assets, threats, controls, flows, boundaries, exposures) into a prompt
2. Project context (README, package manifest, directory structure) is included for architecture understanding
3. Code snippets from annotated locations are extracted to provide real implementation context
4. The prompt is sent to an LLM (via direct API or CLI agent) with framework-specific system instructions
5. The AI reads the actual source files, cross-references annotations with code, and produces a structured report
6. Reports are saved as timestamped markdown files in `.guardlink/threat-reports/`

Analysis can be performed through multiple execution paths:
- **Direct API**: Streaming LLM calls via Anthropic, OpenAI, OpenRouter, DeepSeek, or Ollama
- **CLI Agents**: Inline execution via Claude Code, Codex CLI, or Gemini CLI (the agent reads the codebase directly)
- **IDE Agents**: Prompt copied to clipboard for Cursor, Windsurf, or other IDE-integrated assistants

Additional analysis capabilities:
- **Extended thinking / reasoning mode**: Enables chain-of-thought reasoning for deeper analysis
- **Web search grounding**: Augments analysis with real-time CVE, advisory, and vulnerability data
- **Custom prompts**: Free-text analysis instructions for domain-specific or mixed-framework analysis

### 8.4. Interactive Dashboard

A conforming implementation may generate an interactive HTML dashboard that visualizes the threat model. The dashboard should include:
- Risk grade and severity breakdown
- Asset graph with threat/control relationships
- Mermaid-based data flow diagrams generated from `@flows` and `@boundary` annotations
- Exposure triage view with severity filtering
- Annotation coverage statistics
- Integrated AI threat report summaries (loaded from `.guardlink/threat-reports/`)

### 8.5. Interactive TUI

A conforming implementation may provide an interactive terminal interface (TUI) that combines:
- Slash commands for all CLI operations (`/parse`, `/status`, `/validate`, `/exposures`, etc.)
- Freeform AI chat for conversational threat model exploration
- Exposure triage workflow (`/exposures` → `/show <n>` for detail + code context)
- Coverage scanning (`/scan`) to identify unannotated security-relevant symbols
- Integrated AI provider configuration (`/model`) supporting both direct API and CLI agent modes

### 8.6. `@shield` Compliance

AI tools claiming GuardLink Level 4 conformance (§9) must implement `@shield` exclusion as defined in §3.4. This is a compliance requirement for GuardLink-aware AI integrations. Code marked with `@shield` contains content the developer has explicitly decided should not be processed by external AI systems.

---

## 9. Conformance Levels

### Level 1: Parser

A Level 1 conforming implementation:
- Parses all annotation types defined in §3
- Accepts GuardLink v1 syntax (§4)
- Produces a ThreatModel data structure conforming to the schema in §5
- Handles all comment prefix styles listed in §2.9
- Implements name normalization per §2.10
- Implements description escaping per §2.11
- Preserves external references per §2.8
- Reports syntax errors with file and line number

### Level 2: Analyzer

A Level 2 conforming implementation (includes Level 1) additionally:
- Produces SARIF output conforming to §6
- Computes annotation coverage statistics
- Detects unmitigated exposures (has `@exposes` without corresponding `@mitigates`)
- Detects dangling references (references `#id` that is never defined)

### Level 3: CI/CD

A Level 3 conforming implementation (includes Level 2) additionally:
- Computes threat model diffs between git refs (§7)
- Classifies changes per §7.1
- Supports configurable CI gate rules per §7.2
- Provides exit codes suitable for CI pipeline integration

### Level 4: AI-Integrated

A Level 4 conforming implementation (includes Level 3) additionally:
- Respects `@shield` exclusion markers (§3.4, §8.6)
- Provides MCP server integration (§8.2) or equivalent
- Supports AI-assisted annotation generation
- May provide AI-powered threat analysis with framework-specific reports (§8.3)
- May provide interactive dashboard visualization (§8.4)
- May provide interactive TUI with exposure triage and AI chat (§8.5)

### Conformance Testing

The GuardLink project maintains a conformance test suite consisting of:

- **Fixture files:** Annotated source files in 10+ languages with known annotations
- **Expected parse output:** JSON files containing the expected ThreatModel for each fixture
- **Expected SARIF output:** SARIF files for Level 2 validation
- **Diff scenarios:** Pairs of threat models with expected change classifications for Level 3

An implementation may claim conformance at a given level by passing all test cases for that level and all levels below it. The conformance test suite is published under the MIT license at the GuardLink project repository and is maintained alongside the specification.

---

## 10. Examples

### 10.1. TypeScript / Express API

```typescript
// @asset App.API (#api) -- "Express REST API serving the main application"
// @boundary between External.Internet and App.API (#api-boundary) -- "Nginx reverse proxy with rate limiting"

import express from 'express';
import { db } from './database';

// @control Input_Validation (#input-val) -- "Zod schema validation on all request bodies"
// @control JWT_Authentication (#jwt-auth) -- "RS256 JWT tokens verified on every protected route"

const app = express();

// @mitigates App.API against #sqli using #prepared-stmts -- "Parameterized queries via Prisma ORM"
// @mitigates App.API against #xss using #input-val -- "Zod strips unexpected fields and validates types"
// @handles pii on App.API -- "Processes user profiles containing name, email, phone"
app.get('/users/:id', authenticate, async (req, res) => {
    // @exposes App.API to #idor [P1] cwe:CWE-639 -- "No ownership check — any authenticated user can access any profile"
    const user = await db.user.findUnique({ where: { id: req.params.id } });
    res.json(user);
});

// @mitigates App.API against #brute-force using #rate-limit -- "10 attempts per 15 minutes per IP"
app.post('/login', rateLimit({ max: 10, windowMs: 15 * 60 * 1000 }), async (req, res) => {
    // @mitigates App.API against #sqli using #prepared-stmts
    const user = await db.user.findUnique({ where: { email: req.body.email } });
    // ...
});
```

### 10.2. Python / FastAPI

```python
# @asset App.ML.Pipeline (#ml-pipeline) -- "Machine learning inference pipeline"
# @asset App.ML.Models (#ml-models) -- "Trained model artifacts stored in S3"

# @threat Model_Poisoning (#model-poison) [high] attack:T1565 -- "Adversarial training data corrupts model behavior"
# @threat Prompt_Injection (#prompt-inj) [critical] cwe:CWE-77 -- "User input manipulates LLM behavior"

# @control Input_Sanitization (#sanitize) -- "Strip control characters and limit input length"
# @control Output_Filtering (#output-filter) -- "Post-process LLM output to remove PII and harmful content"

# @mitigates App.ML.Pipeline against #prompt-inj using #sanitize -- "Input cleaned before reaching model"
# @mitigates App.ML.Pipeline against #prompt-inj using #output-filter -- "Output filtered before returning to user"
@app.post("/predict")
async def predict(request: PredictRequest):
    sanitized = sanitize_input(request.prompt)
    result = await model.predict(sanitized)
    return filter_output(result)

# @shield -- "Proprietary model architecture and training hyperparameters"
class CustomTransformer:
    def __init__(self):
        self.hidden_dim = 4096
        self.num_layers = 32
        # ...
```

### 10.3. Go / HTTP Service

```go
// @asset App.PaymentService (#payments) -- "Handles all payment processing and refunds"
// @handles financial on App.PaymentService -- "Credit card numbers, transaction amounts, merchant IDs"
// @boundary between App.PaymentService and External.Stripe (#payment-boundary) -- "TLS 1.3, API key auth"

// @threat Payment_Tampering (#payment-tamper) [P0] cwe:CWE-345 -- "Attacker modifies amount or recipient in transit"
// @control HMAC_Verification (#hmac) -- "HMAC-SHA256 signature on all payment requests"
// @control Idempotency_Keys (#idempotency) -- "UUID idempotency key prevents duplicate charges"

// @mitigates App.PaymentService against #payment-tamper using #hmac -- "Request signature verified before processing"
// @mitigates App.PaymentService against #double-charge using #idempotency -- "Duplicate requests return cached response"
func processPayment(w http.ResponseWriter, r *http.Request) {
    // @assumes App.PaymentService -- "API gateway has already verified the user's authentication token"
    if !verifyHMAC(r) {
        http.Error(w, "invalid signature", http.StatusForbidden)
        return
    }
    // ...
}
```

### 10.4. Rust / Cryptographic Code

```rust
// @asset App.Crypto (#crypto) -- "Cryptographic operations for data-at-rest encryption"
// @handles secrets on App.Crypto -- "Encryption keys, nonces, key derivation parameters"

// @threat Key_Leakage (#key-leak) [P0] cwe:CWE-316 -- "Encryption key exposed in memory, logs, or error messages"
// @control Zeroize (#zeroize) -- "All key material zeroed on drop via zeroize crate"
// @control Constant_Time (#ct) -- "All comparisons use constant-time operations to prevent timing attacks"

// @shield:begin -- "Key derivation implementation — security-critical, exclude from AI context"

// @mitigates App.Crypto against #key-leak using #zeroize -- "Key struct implements ZeroizeOnDrop"
#[derive(Zeroize, ZeroizeOnDrop)]
struct EncryptionKey {
    bytes: [u8; 32],
}

// @mitigates App.Crypto against #timing-attack using #ct -- "HMAC comparison uses constant_time_eq"
fn verify_mac(expected: &[u8], actual: &[u8]) -> bool {
    constant_time_eq(expected, actual)
}

// @shield:end
```

### 10.5. Terraform / Infrastructure

```hcl
# @asset Infrastructure.VPC (#vpc) -- "Production VPC in us-east-1"
# @boundary between External.Internet and Infrastructure.VPC (#vpc-boundary) -- "Security groups + NACLs"

# @threat Unrestricted_Ingress (#open-ingress) [P0] cwe:CWE-284 -- "Security group allows 0.0.0.0/0 access"
# @control Restricted_CIDR (#restricted-cidr) -- "Ingress limited to office IP ranges and VPN"

# @mitigates Infrastructure.VPC against #open-ingress using #restricted-cidr
resource "aws_security_group" "api" {
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs  # Office + VPN only
  }

  # @exposes Infrastructure.VPC to #open-ingress [P2] -- "SSH open to VPN range, not fully restricted"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpn_cidr]
  }
}
```

---

## 11. Acknowledgments

GuardLink builds on the original [ThreatSpec](https://github.com/threatspec/threatspec) project by Fraser Scott and its contributors (2015–2020), published under the MIT License. The original project established the foundational concept of embedding threat model annotations in source code comments and defined the core verbs (`@mitigates`, `@exposes`, `@transfers`, `@accepts`) that GuardLink inherits.

The extended annotation set (data classification, ownership, assumptions, validation, trust boundaries, AI shielding) was developed through practical application across production codebases, with design contributions from the Bugb Technologies team and community feedback.

---

## 12. Governance

### 12.1. Specification Ownership

GuardLink is maintained as an open specification at [`github.com/Bugb-Technologies/guardlink`](https://github.com/Bugb-Technologies/guardlink). The specification text is licensed under CC-BY-4.0. Reference implementations, conformance test suites, and tooling are licensed under MIT.

Bugb Technologies is the initial maintainer and primary contributor. The specification is designed for community governance and welcomes contributions from any organization or individual.

### 12.2. GuardLink Enhancement Proposals (GLEPs)

Changes to the specification follow a lightweight RFC process:

1. **GLEP submission.** Any contributor may submit a GuardLink Enhancement Proposal as a pull request to the spec repository. A GLEP must include: motivation (what problem it solves), specification changes (exact text diffs), backward compatibility analysis, and at least one example.

2. **Review period.** GLEPs are open for public comment for a minimum of 14 days. The Steering Committee may extend this period for significant changes.

3. **Acceptance criteria.** A GLEP is accepted when it receives approval from at least two Steering Committee members and has no unresolved objections from any Steering Committee member. Accepted GLEPs are merged into the specification and assigned a version number.

4. **Versioning.** The specification follows Semantic Versioning:
   - **Patch** (1.0.x): Clarifications, typo fixes, additional examples. No parser changes required.
   - **Minor** (1.x.0): New annotation types, new optional qualifiers, new conformance requirements. Existing parsers continue to work; new features are additive.
   - **Major** (x.0.0): Breaking changes to existing annotation syntax or semantics. Existing parsers may require updates.

### 12.3. Steering Committee

The Steering Committee is responsible for reviewing GLEPs, resolving disputes, and maintaining the specification and conformance suite. The initial committee consists of the founding contributors from Bugb Technologies. The committee will expand to include representatives from other organizations as the ecosystem grows.

Membership criteria:
- Active contribution to the specification, conformance suite, or a conforming implementation
- Commitment to the specification's design principles (§1)
- No single organization may hold more than 50% of committee seats once the committee exceeds 4 members

### 12.4. Multi-Implementation Requirement

To prevent the specification from becoming a single-vendor format, the following principle applies: any annotation type or feature added via GLEP should be implementable by any conforming tool. Features that inherently require a specific vendor's infrastructure are out of scope for the core specification and should be documented as vendor extensions.

The GuardLink project maintains at least two independent implementations (a reference implementation and a minimal conformance-testing implementation) to validate that the specification is implementable without vendor-specific knowledge.

---

## Appendix A: Quick Reference Card

```
DEFINE
  @asset    <path> (#id) -- "description"
  @threat   <n> (#id) [severity] [cwe:ID] [owasp:ID] [attack:ID] -- "description"
  @control  <n> (#id) -- "description"

CONNECT
  @mitigates  <asset> against <threat> [using <control>] -- "description"
  @exposes    <asset> to <threat> [severity] [cwe:ID] -- "description"
  @accepts    <threat> on <asset> -- "description"
  @transfers  <threat> from <source> to <target> -- "description"
  @flows      <source> -> <target> [-> <next> …] [via <mechanism>] -- "description"
  @boundary   from <outer> to <inner> (#id) -- "description"
  @boundary   between <asset-a> and <asset-b> (#id) -- "description"
  @boundary   <asset-a> | <asset-b> (#id) -- "description"

LIFECYCLE
  @validates  <control> for <asset> -- "description"
  @audit      <asset> -- "description"
  @owns       <owner> for <asset> -- "description"
  @handles    <classification> on <asset> -- "description"
  @assumes    <asset> -- "description"

COMMENT
  @comment    [-- "description"]

SPECIAL
  @shield     [-- "reason"]
  @shield:begin / @shield:end

SEVERITY:     [P0] [P1] [P2] [P3]  or  [critical] [high] [medium] [low]
DATA:         pii | phi | financial | secrets | internal | public
IDS:          Define with (#id), reference with #id
EXTERNAL:     cwe:CWE-89 | owasp:A03:2021 | attack:T1190 | capec:CAPEC-66
NAMES:        Normalized: lowercase, separators → underscore, NFKC
DESCRIPTIONS: Escaped: \" for quote, \\ for backslash
```

---

## Appendix B: Formal Grammar (EBNF)

The following EBNF grammar defines the annotation syntax. Parsers may use regex for practical implementation but must produce results consistent with this grammar.

```ebnf
annotation       = "@" verb SP arguments { SP qualifier } { SP external_ref } [ SP "--" SP description ] ;

(* Verbs *)
verb             = "asset" | "threat" | "control"
                 | "mitigates" | "exposes" | "accepts" | "transfers"
                 | "flows" | "boundary"
                 | "validates" | "audit" | "owns" | "handles" | "assumes"
                 | "comment"
                 | "shield" | "shield:begin" | "shield:end" ;

(* Arguments — verb-specific *)
arguments        = asset_args | threat_args | control_args
                 | mitigates_args | exposes_args | accepts_args | transfers_args
                 | flows_args | boundary_args
                 | validates_args | audit_args | owns_args | handles_args | assumes_args
                 | comment_args
                 | shield_args ;

asset_args       = component_path [ SP id_def ] ;
threat_args      = name [ SP id_def ] ;
control_args     = name [ SP id_def ] ;
mitigates_args   = component_path SP "against" SP threat_ref [ SP "using" SP control_ref ] ;
exposes_args     = component_path SP "to" SP threat_ref ;
accepts_args     = threat_ref SP "on" SP component_path ;
transfers_args   = threat_ref SP "from" SP component_path SP "to" SP component_path ;
flows_args       = endpoint SP "->" SP endpoint { SP "->" SP endpoint } [ SP "via" SP mechanism ] ;  (* one record per "->" *)
boundary_args    = "from" SP component_path SP "to" SP component_path [ SP id_def ]   (* directed: outer, then inner *)
                 | [ "between" SP ] component_path SP "and" SP component_path [ SP id_def ]
                 | component_path SP "|" SP component_path [ SP id_def ] ;
validates_args   = control_ref SP "for" SP component_path ;
audit_args       = component_path ;
owns_args        = owner_name SP "for" SP component_path ;
handles_args     = classification SP "on" SP component_path ;
assumes_args     = component_path ;
comment_args     = (* empty *) ;
shield_args      = (* empty *) ;

(* Building blocks *)
component_path   = segment { "." segment } ;
segment          = letter { letter | digit | "_" } ;
name             = word { ("_" | "-" | SP) word } ;
word             = letter { letter | digit } ;
id_def           = "(#" identifier ")" ;
id_ref           = "#" identifier ;
identifier       = ( letter | digit | "_" | "-" ) { letter | digit | "_" | "-" } ;
threat_ref       = id_ref | name ;
control_ref      = id_ref | name ;
owner_name       = identifier ;
mechanism        = route_channel [ SP { any_char } ] | { any_char } ;  (* ends before SP "--" SP '"' *)
route_channel    = http_method "." "/" { path_char } ;
http_method      = "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" ;  (* case-insensitive *)
path_char        = any_char - SP ;  (* path ends at "?"; "(…)" notes are removed *)
endpoint         = id_ref | qualified_ref | component_path | quoted_ref ;
qualified_ref    = "#" identifier "." identifier { "." identifier } ;
quoted_ref       = '"' { escaped_char } '"' ;
classification   = "pii" | "phi" | "financial" | "secrets" | "internal" | "public" ;

(* Qualifiers *)
qualifier        = severity ;
severity         = "[" severity_value "]" ;
severity_value   = "P0" | "P1" | "P2" | "P3"
                 | "critical" | "high" | "medium" | "low" ;  (* case-insensitive *)

(* External references *)
external_ref     = ext_prefix ":" ext_id ;
ext_prefix       = "cwe" | "owasp" | "attack" | "capec" | identifier ;
ext_id           = { letter | digit | "-" | ":" | "." } ;

(* Description *)
description      = '"' { escaped_char } '"' ;
escaped_char     = '\\"' | '\\\\' | any_char - '"' ;

(* Primitives *)
SP               = " " { " " } ;
letter           = "A"-"Z" | "a"-"z" ;
digit            = "0"-"9" ;
any_char         = ? any UTF-8 character ? ;
```

This grammar is informative. In cases of ambiguity between this grammar and the prose specification in §2–§3, the prose specification takes precedence.

---

*This specification is published under CC-BY-4.0. You are free to share and adapt this material for any purpose, including commercial, provided you give appropriate credit. Reference implementations and conformance tests are published under the MIT license.*

### Selected application semantic view

An application view carries `guardlink.application-view/v1` and the shared
`bravos.application-view/v1` receipt. Selection is an explicit expected roster, with
member ids separate from stored GuardLink identities. Each member contributes its own
configuration, revision, source-relative claim keys and evidence ledgers. Semantic ids
remain flat. Identical shared definitions retain all origins; conflicting definitions
remain ambiguous. Every flow declaration survives grouping. Coverage is the sum of
annotated and source file counts; unavailable inputs withhold the overall percentage.
Missing or invalid members remain visible in a partial result. Saved reports retain
their assessed receipt; offline exports never imply present checkout freshness.
The detailed contract and capability probe are in [APPLICATION_VIEW.md](APPLICATION_VIEW.md).
