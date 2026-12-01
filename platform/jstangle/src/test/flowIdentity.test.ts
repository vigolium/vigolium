import { describe, expect, test } from 'vitest';
import { jstangle } from '../index';
import { buildAnalysisResultV2 } from '../protocol';

describe('flow identity on single-line code', () => {
  test('two sinks on one line keep two browser-security flows', async () => {
    const result = await jstangle('eval(location.hash);eval(location.hash);', { profile: 'dom-security' });
    expect(result.domFlows).toHaveLength(2);
    expect(result.browserSecurityFlows).toHaveLength(2);
    expect(new Set(result.browserSecurityFlows.map((f) => f.id)).size).toBe(2);
  });

  test('DOM-flow records on one line have distinct ids', async () => {
    const result = await jstangle('a.innerHTML=location.hash;b.innerHTML=location.hash;', { profile: 'dom-security' });
    const ids = buildAnalysisResultV2(result, result.analysisContext).records
      .flatMap((record) => (record.kind === 'domFlow' ? [record.id] : []));
    expect(ids).toHaveLength(2);
    expect(new Set(ids).size).toBe(2);
  });

  test('ids are stable across runs of the same source', async () => {
    const code = 'eval(location.hash);';
    const first = await jstangle(code, { profile: 'dom-security' });
    const second = await jstangle(code, { profile: 'dom-security' });
    expect(first.browserSecurityFlows.map((f) => f.id)).toEqual(second.browserSecurityFlows.map((f) => f.id));
  });
});
