/**
 * Which cxg executable guardlink runs and names in the commands it prints.
 * bravos-cxg is the Bravos edition of cxg and takes the same arguments; guardlink prefers it when it
 * is on PATH and otherwise uses the public cxg, so an install without Bravos keeps working.
 * @comment -- "Only the executable name is chosen here, from PATH lookup; callers still pass it to spawnSync with an argv array and shell: false"
 */
import { statSync } from 'node:fs';
import { delimiter, join } from 'node:path';

export const BRAVOS_CXG = 'bravos-cxg';
export const PUBLIC_CXG = 'cxg';

function onPath(name: string, env: NodeJS.ProcessEnv): boolean {
  const dirs = (env.PATH ?? env.Path ?? '').split(delimiter).filter(Boolean);
  const exts = process.platform === 'win32' ? (env.PATHEXT ?? '.EXE;.CMD;.BAT').split(';').filter(Boolean) : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      try {
        const st = statSync(join(dir, name + ext));
        if (st.isFile() && (process.platform === 'win32' || (st.mode & 0o111) !== 0)) return true;
      } catch { /* not here */ }
    }
  }
  return false;
}

/** `bravos-cxg` when it is installed, else `cxg`. */
export function cxgBinary(env: NodeJS.ProcessEnv = process.env): string {
  return onPath(BRAVOS_CXG, env) ? BRAVOS_CXG : PUBLIC_CXG;
}
