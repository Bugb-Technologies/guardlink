# vampi-branches

The shape of VAmPI's `api_views/books.py` `get_by_title`, reduced: one handler
with two branches of the same object lookup. Line 17 is the vulnerable branch
(book looked up by title alone); line 23 is the safe branch (looked up by owner
and title). External annotation mode: the sidecar places the `@exposes` at
`line:17` and the `@mitigates` at `line:23`, both with `symbol:get_by_title`.

Before SPEC §3.6.1 sited sidecar claims at their statement, both claims
anchored to the whole of `get_by_title`, so the safe branch's mitigation
covered the vulnerable branch and `guardlink validate` reported no unmitigated
exposure. `tests/coverage-statement-site.test.ts` pins the corrected answer on
every surface.

The application code here is never run; it only has to parse.
