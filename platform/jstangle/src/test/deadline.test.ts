import { describe, expect, test } from 'vitest';
import { jstangle } from '../index';

describe('analysis deadline', () => {
  test('an exhausted deadline yields a partial result with the time-budget diagnostic', async () => {
    const result = await jstangle("fetch('/api/users');", { profile: 'endpoints', limits: { deadlineMs: 0 } });
    expect(result.status).toBe('partial');
    expect(result.diagnostics.map((d) => d.code)).toContain('analysis_time_budget_reached');
    expect(result.extractedRequests).toHaveLength(0);
  });

  test('the same input completes under the default deadline', async () => {
    const result = await jstangle("fetch('/api/users');", { profile: 'endpoints' });
    expect(result.status).toBe('complete');
    expect(result.extractedRequests.map((r) => r.url)).toEqual(['/api/users']);
  });
});
