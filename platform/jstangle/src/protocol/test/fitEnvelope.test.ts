import { describe, expect, test } from 'vitest';
import { jstangle } from '../../index';
import { buildAnalysisResultV2, fitEnvelope } from '..';

const HEADROOM = 4096; // fitEnvelope keeps this much of maxBytes for the frame.

describe('fitEnvelope output budget', () => {
  test('an over-budget envelope is trimmed at every budget, never rejected', async () => {
    const literals = Array.from({ length: 60 }, (_, index) => `p${index}: "/budget/path-${index}"`).join(',');
    const result = await jstangle(`const t = {${literals}};`, { profile: 'full' });
    // A fresh envelope per attempt: fitEnvelope mutates records and diagnostics in place.
    const build = () => buildAnalysisResultV2(
      { ...result, diagnostics: [...result.diagnostics] }, result.analysisContext);
    const bytes = (value: unknown) => Buffer.byteLength(`${JSON.stringify(value)}\n`);
    const total = build().records.length;
    const full = bytes(build());
    const metadata = bytes({ ...build(), records: [] });
    expect(total).toBeGreaterThan(20);
    expect(full - metadata).toBeGreaterThan(2048);

    // Budgets that leave room for about half the records, one byte apart, so
    // every alignment between "the last record dropped" and the limit occurs.
    const start = metadata + Math.floor((full - metadata) / 2) + HEADROOM;
    const rejected: number[] = [];
    for (let extra = 0; extra < 600; extra++) {
      const maxBytes = start + extra;
      let fitted: ReturnType<typeof fitEnvelope>;
      try {
        fitted = fitEnvelope(build(), maxBytes);
      } catch {
        rejected.push(maxBytes);
        continue;
      }
      expect(bytes(fitted.envelope)).toBeLessThanOrEqual(maxBytes - HEADROOM);
      expect(fitted.omitted).toBeGreaterThan(0);
      expect(fitted.omitted).toBeLessThan(total);
      expect(fitted.envelope.records).toHaveLength(total - fitted.omitted);
      expect(fitted.envelope.stats.status).toBe('partial');
      expect(fitted.envelope.diagnostics.filter((d) => d.code === 'output_budget_exceeded')).toHaveLength(1);
    }
    expect(rejected).toEqual([]);
  });

  test('an envelope within budget is returned untouched', async () => {
    const result = await jstangle(`fetch('/api/one');`, { profile: 'endpoints' });
    const envelope = buildAnalysisResultV2(result, result.analysisContext);
    const before = JSON.stringify(envelope);
    const fitted = fitEnvelope(envelope, 16 * 1024 * 1024);
    expect(fitted.omitted).toBe(0);
    expect(JSON.stringify(fitted.envelope)).toBe(before);
  });

  test('metadata alone over budget is still an error', async () => {
    const result = await jstangle(`fetch('/api/one');`, { profile: 'endpoints' });
    const envelope = buildAnalysisResultV2(
      { ...result, diagnostics: [...result.diagnostics] }, result.analysisContext, { filename: 'x'.repeat(5000) });
    expect(() => fitEnvelope(envelope, 1024)).toThrow(/exceeds 1024-byte output budget/);
  });
});
