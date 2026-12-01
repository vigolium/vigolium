import { describe, expect, test } from 'vitest';
import { jstangle } from '../index';

// A bound that cuts a result must say so, and say so once: the diagnostic list
// is itself capped, so a code repeated per dropped item crowds out the rest.
describe('budgets and their diagnostics', () => {
  test('a limit diagnostic is reported once, not once per rejected variable', async () => {
    let code = '';
    for (let i = 0; i < 50; i++) code += `var base${i} = "/api/v${i}";\n`;
    code += 'fetch(base0 + "/users");';
    const result = await jstangle(code, { profile: 'endpoints', limits: { maxTrackedVariables: 5 } });
    expect(result.diagnostics.filter((d) => d.code === 'tracked_variable_limit_reached')).toHaveLength(1);
    expect(result.status).toBe('partial');
  });

  test('inlined eval payloads are charged to the AST node budget', async () => {
    const payload = Array.from({ length: 400 }, (_, i) => `a(${i});`).join(' ') + " fetch('/api/from-big-eval');";
    const code = `eval(${JSON.stringify(payload)}); fetch('/api/plain');`;
    const result = await jstangle(code, { profile: 'endpoints', limits: { maxAstNodes: 1000 } });
    const urls = result.extractedRequests.map((r) => r.url);
    expect(urls).toContain('/api/plain');
    expect(urls).not.toContain('/api/from-big-eval');
    expect(result.status).toBe('partial');
    expect(result.diagnostics).toContainEqual(
      expect.objectContaining({ stage: 'staticEval', code: 'ast_node_limit_reached' }));
  });
});
