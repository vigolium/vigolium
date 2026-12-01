import { describe, expect, test, vi } from 'vitest';

vi.mock('../mapping', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../mapping')>()),
  getWebpackExtractedRequests: () => { throw new Error('merge exploded'); },
}));

import { jstangle } from '../index';

describe('cross-module merge failure', () => {
  test('is reported as a partial result instead of rejecting', async () => {
    const result = await jstangle('fetch("/api/kept");', { profile: 'endpoints' });
    expect(result.status).toBe('partial');
    expect(result.extractedRequests.some((r) => r.url === '/api/kept')).toBe(true);
    expect(result.diagnostics).toContainEqual(expect.objectContaining({
      stage: 'webpackMerge', code: 'internal_analysis_error', message: 'merge exploded',
    }));
  });
});
