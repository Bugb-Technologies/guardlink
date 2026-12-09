import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { isPortableRelativePath } from '../parser/gal-path.js';
import type { ThreatModelArtifact } from '../types/index.js';

type ArtifactCheck =
  | { status: 'matched' | 'mismatch'; actual_sha256: string }
  | { status: 'missing' | 'not-checked'; reason: string };

export type ArtifactVerification = ThreatModelArtifact & ArtifactCheck;

/**
 * @exposes #cli to #path-traversal [high] cwe:CWE-22 -- "`artifact.path` selects a local file for `open()`"
 * @mitigates #cli against #path-traversal using #path-validation -- "Reject unsafe path syntax and require the symlink-resolved target to be inside the real project root before opening it"
 * @exposes #cli to #dos [medium] cwe:CWE-400 -- "`open()` and `file.createReadStream()` handle local paths that can name multi-gigabyte artifacts or special files"
 * @mitigates #cli against #dos using #resource-limits -- "Open only regular files and hash one file at a time as a stream"
 * @flows ModelArtifact -> #cli via createHash -- "Read raw bytes into SHA-256 and emit the digest rather than file contents"
 */
async function checkArtifact(root: string, artifact: ThreatModelArtifact): Promise<ArtifactCheck> {
  if (!isPortableRelativePath(artifact.path)) {
    return { status: 'not-checked', reason: 'Invalid project-relative path.' };
  }
  try {
    const target = await realpath(resolve(root, artifact.path));
    const rel = relative(root, target);
    if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
      return { status: 'not-checked', reason: 'Path resolves outside the project or to its root.' };
    }
    const beforeOpen = await lstat(target);
    if (!beforeOpen.isFile()) {
      return { status: 'not-checked', reason: 'Path is not a regular file.' };
    }
    const file = await open(target, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const before = await file.stat();
      if (!before.isFile() || before.dev !== beforeOpen.dev || before.ino !== beforeOpen.ino) {
        return { status: 'not-checked', reason: 'Path changed before it could be read.' };
      }
      const hash = createHash('sha256');
      for await (const chunk of file.createReadStream({ autoClose: false })) hash.update(chunk);
      const after = await file.stat();
      if (before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) {
        return { status: 'not-checked', reason: 'File changed while hashing.' };
      }
      const actual = hash.digest('hex');
      return { status: actual === artifact.sha256 ? 'matched' : 'mismatch', actual_sha256: actual };
    } finally {
      await file.close();
    }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return { status: 'missing', reason: 'File does not exist.' };
    }
    return { status: 'not-checked', reason: `Could not read file${code ? ` (${code})` : ''}.` };
  }
}

/** Verify expected digests offline. Each returned row preserves its declaration. */
export async function verifyArtifacts(root: string, artifacts: readonly ThreatModelArtifact[]): Promise<ArtifactVerification[]> {
  const realRoot = await realpath(root);
  const results: ArtifactVerification[] = [];
  for (const artifact of artifacts) {
    results.push({ ...artifact, ...await checkArtifact(realRoot, artifact) });
  }
  return results;
}
