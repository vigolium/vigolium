import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';
import { fingerprintInputs } from '../fingerprint-inputs';

// scripts/test/ -> scripts/ -> the jstangle package root.
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

describe('source fingerprint inputs', () => {
  test('cover what is compiled into the helper and what decides how it is built', async () => {
    const inputs = await fingerprintInputs(root);
    for (const expected of [
      'src/index.ts',
      'src/worker.ts',
      'scripts/build-binaries.ts',
      'scripts/source-fingerprint.ts',
      'scripts/fingerprint-inputs.ts',
      'package.json',
      'bun.lock',
      'tsconfig.json',
      'tsconfig.build.json',
    ]) {
      expect(inputs, expected).toContain(expected);
    }
  });

  // Regression: the fingerprint used to hash every file under src/ and
  // scripts/ plus vitest.config.ts, so a test-only edit marked all five
  // platform helpers stale.
  test('leave out tests, fixtures and the test runner config', async () => {
    const inputs = await fingerprintInputs(root);
    expect(inputs.length).toBeGreaterThan(0);
    for (const entry of inputs) {
      const segments = entry.split('/');
      expect(segments, entry).not.toContain('test');
      expect(segments, entry).not.toContain('testdata');
      expect(entry.endsWith('.test.ts'), entry).toBe(false);
    }
    expect(inputs).not.toContain('vitest.config.ts');
  });

  test('are unique and sorted by code unit', async () => {
    const inputs = await fingerprintInputs(root);
    expect(new Set(inputs).size).toBe(inputs.length);
    expect(inputs).toEqual([...inputs].sort(byCodeUnit));
  });
});
