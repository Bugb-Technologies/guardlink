/**
 * GuardLink Diff — is a moved file's code the same code?
 *
 * Most claims sit on the whole file (a module header, or a sidecar `symbol:`
 * that names a route registration rather than a declaration), and the anchor
 * hash of such a claim covers every token of the file. Moving a file across
 * directories rewrites its relative imports, `'../config'` becoming
 * `'../../config'`, so that hash always moves with it, even though the code
 * still imports the same module and does the same thing.
 *
 * This compares the two versions token for token, comments skipped, as the
 * anchor hash does, with one difference: in JavaScript and TypeScript a
 * relative module specifier (an `import`/`export … from`, a `require()`, an
 * `import()`) is compared by the module it resolves to, not by how it is
 * spelled, and a module that moved in the same change resolves to its new
 * path. Importing a different module, adding an import, or changing any other
 * token is a different file. Other languages compare every token as written.
 *
 * @comment -- "Pure function over two file contents and a rename map; no I/O. Parses with the structure layer's grammars and never runs the code"
 */
import { createHash } from 'node:crypto';
import { extname, posix } from 'node:path';
import type { Node } from 'web-tree-sitter';
import { languageForExtension } from '../structure/grammars.js';
import { loadLanguage, parseWith } from '../structure/runtime.js';
import { isCommentType } from '../structure/hash.js';

const SCRIPT_LANGUAGES = new Set(['typescript', 'tsx', 'javascript']);
const MODULE_EXTENSION = /\.(?:[cm]?[jt]sx?)$/;

/** A module path without its extension or a trailing `/index`, so `./a`, `./a.js` and `./a/index.ts` name one module. */
function moduleStem(path: string): string {
  return path.replace(MODULE_EXTENSION, '').replace(/\/index$/, '');
}

/** True when `n` is the string a module specifier is written in. */
function isSpecifier(n: Node): boolean {
  const parent = n.parent;
  if (!parent) return false;
  if ((parent.type === 'import_statement' || parent.type === 'export_statement') && parent.childForFieldName('source')?.id === n.id) return true;
  if (parent.type !== 'arguments' || parent.namedChild(0)?.id !== n.id) return false;
  const call = parent.parent;
  if (call?.type !== 'call_expression') return false;
  const fn = call.childForFieldName('function');
  return fn?.type === 'import' || (fn?.type === 'identifier' && fn.text === 'require');
}

/**
 * The file's non-comment tokens in document order, each relative module
 * specifier replaced by `resolve(specifier)`. Walked with a cursor, as
 * structure/hash.ts walks, so a deeply nested file cannot exhaust the stack.
 */
function tokens(root: Node, script: boolean, resolve: (spec: string) => string): string[] {
  const out: string[] = [];
  const cursor = root.walk();
  try {
    let descending = true;
    for (;;) {
      if (descending && !isCommentType(cursor.nodeType)) {
        const specifier = script && cursor.nodeType === 'string' ? cursor.currentNode : null;
        const spec = specifier && isSpecifier(specifier) ? specifier.text.slice(1, -1) : null;
        if (spec !== null && (spec.startsWith('./') || spec.startsWith('../'))) {
          out.push(`\u0002module:${resolve(spec)}`);
        } else if (cursor.gotoFirstChild()) {
          continue;
        } else if (cursor.nodeText.trim() !== '') {
          out.push(cursor.nodeText);
        }
      }
      if (cursor.gotoNextSibling()) { descending = true; continue; }
      if (!cursor.gotoParent()) break;
      descending = false;
    }
  } finally {
    cursor.delete();
  }
  return out;
}

async function fingerprint(path: string, content: string, resolve: (spec: string) => string): Promise<string> {
  const language = languageForExtension(extname(path));
  const loaded = language ? await loadLanguage(language) : null;
  // No grammar: no way to tell code from comment, so the text itself must match.
  if (!language || !loaded?.ok) return `text:${createHash('sha256').update(content).digest('hex')}`;
  const tree = parseWith(loaded.language, content);
  try {
    const list = tokens(tree.rootNode, SCRIPT_LANGUAGES.has(language), resolve);
    return `code:${createHash('sha256').update(list.join('\u0001')).digest('hex')}`;
  } finally {
    tree.delete();
  }
}

/**
 * True when the file at `oldPath` (as `oldContent`) and at `newPath` (as
 * `newContent`) hold the same code under the rule above. `renames` is every
 * file the change moved, old path → new path, so an import of a module that
 * moved too still names the same module. Paths are relative to the project root.
 */
export async function sameCodeAfterMove(
  oldPath: string, oldContent: string,
  newPath: string, newContent: string,
  renames: ReadonlyMap<string, string>,
): Promise<boolean> {
  if (oldContent === newContent) return true;
  if (extname(oldPath) !== extname(newPath)) return false;
  const movedStem = new Map([...renames].map(([from, to]) => [moduleStem(from), moduleStem(to)]));
  const at = (file: string, spec: string) => moduleStem(posix.normalize(posix.join(posix.dirname(file), spec)));
  const before = await fingerprint(oldPath, oldContent, spec => { const s = at(oldPath, spec); return movedStem.get(s) ?? s; });
  const after = await fingerprint(newPath, newContent, spec => at(newPath, spec));
  return before === after;
}
