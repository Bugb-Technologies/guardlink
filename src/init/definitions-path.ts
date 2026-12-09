import { readFileSync, realpathSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';
import { findHiddenUnicode } from '../agentconfig/hidden-unicode.js';
import { isPortableRelativePath } from '../parser/gal-path.js';
import type { ParseDiagnostic } from '../types/index.js';

const CONFIG_PATH = '.guardlink/config.json';

/**
 * @exposes #init to #prompt-injection [medium] cwe:CWE-77 -- "`config.definitions` reaches Markdown code spans in generated agent instructions"
 * @mitigates #init against #prompt-injection using #input-sanitize -- "Reject controls, hidden Unicode, and Markdown code, table and comment delimiters before rendering a path"
 * @flows ConfigFile -> #init via readConfiguredDefinitions -- "Read the configured definitions filename relative to .guardlink"
 */
export function readConfiguredDefinitions(root: string): { file: string } | { problem: string } | undefined {
  let config: unknown;
  try {
    config = JSON.parse(readFileSync(join(root, CONFIG_PATH), 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    return { problem: 'cannot read definitions from the configuration' };
  }
  if (!config || typeof config !== 'object' || !('definitions' in config)) return undefined;
  const file = config.definitions;
  const unsafeInMarkdown = /[`|\u007f-\u009f\u2028\u2029\ufeff]|<!--|-->/;
  if (typeof file !== 'string' || !file.trim() || !isPortableRelativePath(file)
    || unsafeInMarkdown.test(file) || findHiddenUnicode(file).length) {
    return { problem: 'definitions must name a relative file inside .guardlink/ using a path safe for generated instructions' };
  }
  return { file };
}

/**
 * @exposes #init to #path-traversal [low] cwe:CWE-22 -- "`realpathSync` and `statSync` query only path metadata for the file selected by config.definitions"
 * @mitigates #init against #path-traversal using #path-validation -- "Reject traversal in configured paths and check that a resolved target stays inside .guardlink before testing its file type"
 */
export function findDefinitionsDiagnostics(root: string): ParseDiagnostic[] {
  const setting = readConfiguredDefinitions(root);
  if (!setting) return [];
  const warning = (code: ParseDiagnostic['code'], message: string): ParseDiagnostic[] => [
    { level: 'warning', code, message, file: CONFIG_PATH, line: 1 },
  ];
  if ('problem' in setting) return warning('definitions-file-invalid', setting.problem);
  const display = `.guardlink/${setting.file}`;
  try {
    const base = realpathSync(join(root, '.guardlink'));
    const target = realpathSync(join(base, setting.file));
    const path = relative(base, target);
    if (!path || path === '..' || path.startsWith(`..${sep}`) || isAbsolute(path) || !statSync(target).isFile()) {
      return warning('definitions-file-invalid', `Configured definitions file ${display} must be a regular file inside .guardlink/.`);
    }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return warning('definitions-file-missing', `Configured definitions file ${display} is missing. Restore it or update definitions in ${CONFIG_PATH}.`);
    }
    return warning('definitions-file-invalid', `Could not check configured definitions file ${display}.`);
  }
  return [];
}
