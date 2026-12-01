import { readdir } from 'node:fs/promises';
import { join, relative } from 'node:path';

/** Directory names whose contents never reach the compiled helper. */
const EXCLUDED_DIRS = new Set(['test', 'testdata']);

async function walk(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!EXCLUDED_DIRS.has(entry.name)) files.push(...await walk(path));
    } else if (entry.isFile()) files.push(path);
  }
  return files;
}

/**
 * Root-relative, forward-slash paths of every file the source fingerprint
 * covers: what is compiled into the helper and what decides how it is built.
 * Tests and fixtures are left out, so a test-only edit does not invalidate
 * the staged helpers. Sorted by code unit, so the order is the same on every
 * platform and locale.
 */
export async function fingerprintInputs(root: string): Promise<string[]> {
  const files = [
    ...await walk(join(root, 'src')),
    ...await walk(join(root, 'scripts')),
    join(root, 'package.json'),
    join(root, 'bun.lock'),
    join(root, 'tsconfig.json'),
    join(root, 'tsconfig.build.json'),
  ];
  return files
    .map((file) => relative(root, file).replaceAll('\\', '/'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
