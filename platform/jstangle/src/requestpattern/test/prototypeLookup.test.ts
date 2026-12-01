import * as t from '@babel/types';
import { describe, expect, test } from 'vitest';
import { jstangle } from '../../index';
import { extractURL } from '../extractRequest';

describe('bundle-derived names never resolve through Object.prototype', () => {
  test.each(['constructor', 'hasOwnProperty', 'toString', '__proto__'])(
    'extractURL leaves obj.%s unresolved',
    (name) => {
      const node = t.memberExpression(t.identifier('obj'), t.identifier(name));
      expect(extractURL(node, {})).toEqual([{ url: `\${${name}}`, queryParams: '' }]);
    },
  );

  test('a request-shaped call taking obj.constructor does not abort extraction', async () => {
    const result = await jstangle('registry.get(obj.constructor); fetch("/api/after");');
    expect(result.diagnostics.map((d) => d.code)).not.toContain('internal_analysis_error');
    expect(result.extractedRequests.some((r) => r.url === '/api/after')).toBe(true);
  });

  test('new x.constructor(url) is not a protocol request', async () => {
    const result = await jstangle('new thing.constructor("/socket/updates");');
    expect(result.diagnostics.map((d) => d.code)).not.toContain('internal_analysis_error');
    expect(result.extractedRequests.some((r) => r.method !== 'GET' && r.url === '/socket/updates')).toBe(false);
  });
});
