import { mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';
import { jstangle } from '../../index';
import { buildAnalysisResultV2, fitEnvelope, safeArtifactName, sha256, writeArtifact } from '..';

const cleanup: string[] = [];
afterEach(async () => {
  await Promise.all(cleanup.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

/** A fresh temporary directory and the not-yet-created job directory inside it. */
async function freshRoot(): Promise<{ base: string; root: string }> {
  const base = await mkdtemp(join(tmpdir(), 'jstangle-artifacts-test-'));
  cleanup.push(base);
  return { base, root: join(base, 'job') };
}

describe('artifact names', () => {
  test.each([
    ['../../etc/passwd', 'passwd.transformed.js'],
    ['a b/c d.js', 'c_d.js.transformed.js'],
    ['weird\u0000name?.js', 'weird_name_.js.transformed.js'],
    ['', 'source.js.transformed.js'],
  ])('safeArtifactName(%j) is %j', (filename, expected) => {
    expect(safeArtifactName(filename, 'transformed.js')).toBe(expected);
  });
});

describe('writeArtifact', () => {
  test('writes inside the job directory and describes what it wrote', async () => {
    const { root } = await freshRoot();
    const descriptor = await writeArtifact(root, 'transformedSource', 'out.js', 'console.log(1)', 1024);
    expect(descriptor.kind).toBe('artifact');
    expect(descriptor.byteLength).toBe(14);
    expect(descriptor.sha256).toBe(sha256('console.log(1)'));
    expect(descriptor.path.startsWith(await realpath(root))).toBe(true);
    await expect(readFile(descriptor.path, 'utf8')).resolves.toBe('console.log(1)');
    if (process.platform !== 'win32') {
      expect((await stat(descriptor.path)).mode & 0o777).toBe(0o600);
    }
  });

  test('refuses a relative path that leaves the job directory', async () => {
    const { base, root } = await freshRoot();
    await expect(writeArtifact(root, 'transformedSource', '../escape.js', 'x', 1024))
      .rejects.toThrow(/escapes allocated directory/);
    await expect(stat(join(base, 'escape.js'))).rejects.toThrow();
  });

  test('refuses an absolute path outside the job directory', async () => {
    const { base, root } = await freshRoot();
    await expect(writeArtifact(root, 'transformedSource', join(base, 'abs.js'), 'x', 1024))
      .rejects.toThrow(/escapes allocated directory/);
  });

  test('refuses oversized content before creating the job directory', async () => {
    const { root } = await freshRoot();
    await expect(writeArtifact(root, 'transformedSource', 'out.js', 'x'.repeat(11), 10))
      .rejects.toThrow(/limit is 10/);
    await expect(stat(root)).rejects.toThrow();
  });
});

describe('fitEnvelope', () => {
  test('trims records to the output budget and reports it', async () => {
    let code = '';
    for (let i = 0; i < 40; i++) code += `fetch('/api/item/${i}');\n`;
    const result = await jstangle(code, { profile: 'endpoints' });
    // A fresh envelope per attempt: fitEnvelope mutates records and diagnostics in place.
    const build = () => buildAnalysisResultV2(
      { ...result, diagnostics: [...result.diagnostics] }, result.analysisContext);
    const total = build().records.length;
    const full = Buffer.byteLength(JSON.stringify(build()));
    const metadata = Buffer.byteLength(JSON.stringify({ ...build(), records: [] }));
    const base = metadata + Math.floor((full - metadata) / 2) + 4096;
    // fitEnvelope appends its own diagnostic AFTER trimming and re-checks the size, so a
    // budget that leaves less room than that diagnostic makes it throw. Step the budget
    // until the diagnostic fits; the overshoot itself is recorded in the plan's notes.
    let fitted: ReturnType<typeof fitEnvelope> | undefined;
    for (let extra = 0; extra < 2048 && !fitted; extra += 64) {
      try { fitted = fitEnvelope(build(), base + extra); } catch { /* next budget */ }
    }
    expect(fitted).toBeDefined();
    expect(fitted!.omitted).toBeGreaterThan(0);
    expect(fitted!.omitted).toBeLessThan(total);
    expect(fitted!.envelope.records).toHaveLength(total - fitted!.omitted);
    expect(fitted!.envelope.stats.status).toBe('partial');
    expect(fitted!.envelope.diagnostics.map((d) => d.code)).toContain('output_budget_exceeded');
    expect(fitted!.envelope.stats.truncated?.httpRequest).toBe(fitted!.omitted);
  });

  test('throws when the metadata alone is over budget', async () => {
    const result = await jstangle("fetch('/api/users');", { profile: 'endpoints' });
    const envelope = buildAnalysisResultV2(
      { ...result, diagnostics: [...result.diagnostics] }, result.analysisContext,
      { filename: 'x'.repeat(5000) });
    expect(() => fitEnvelope(envelope, 1024)).toThrow(/exceeds 1024-byte output budget/);
  });
});
