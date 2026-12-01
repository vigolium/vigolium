import { parse } from '@babel/parser';
import { describe, expect, test } from 'vitest';
import { createEngineState, runWithEngineState } from '../../context/engine-state';
import type { EngineState } from '../../context/engine-state';
import { buildStructuralIndex } from '../../structure';
import { clearTrackedVariables, getTrackedVariablesMap } from '../globalVariableTracking';
import { collectUrlModels } from '../urlModel';

function seededState(): EngineState {
  const state = createEngineState();
  state.trackedVariables.set('apiBase', new Set(['/api']));
  return state;
}

describe('getTrackedVariablesMap builds its map once per analysis', () => {
  test('consecutive calls share one frozen, null-prototype map', () => {
    const state = seededState();
    runWithEngineState(state, () => {
      const map = getTrackedVariablesMap();
      expect(getTrackedVariablesMap()).toBe(map);
      expect(Object.getPrototypeOf(map)).toBeNull();
      expect(map.apiBase).toEqual(['/api']);
      expect(Object.isFrozen(map)).toBe(true);
      expect(Object.isFrozen(map.apiBase)).toBe(true);
    });
  });

  test('a key written straight to the state map rebuilds it', () => {
    const state = seededState();
    runWithEngineState(state, () => {
      const before = getTrackedVariablesMap();
      state.trackedVariables.set('other', new Set(['/x']));
      const after = getTrackedVariablesMap();
      expect(after).not.toBe(before);
      expect(after.other).toEqual(['/x']);
      expect(after.apiBase).toEqual(['/api']);
    });
  });

  // An overwrite leaves the key count unchanged, so only the writer can say
  // the memoized map is stale.
  test('the URL model overwriting an existing key is visible to the next reader', () => {
    const ast = parse('const u = new URL(apiPath, location.origin); fetch(u);', { sourceType: 'unambiguous' });
    const state = createEngineState();
    runWithEngineState(state, () => {
      const index = buildStructuralIndex(ast);
      collectUrlModels(index, { apiPath: ['/api/v1'] });
      const before = getTrackedVariablesMap();
      const key = Object.keys(before).find((name) => name.endsWith(':u')) ?? '';
      expect(before[key]).toEqual(['/api/v1']);
      const keyCount = state.trackedVariables.size;

      // Same binding, so the same two keys are written again with a new value.
      collectUrlModels(index, { apiPath: ['/api/v2'] });
      expect(state.trackedVariables.size).toBe(keyCount);
      const after = getTrackedVariablesMap();
      expect(after).not.toBe(before);
      expect(after[key]).toEqual(['/api/v2']);
      expect(after[`${key}.href`]).toEqual(['/api/v2']);
      expect(before[key]).toEqual(['/api/v1']);
    });
  });

  test('clearTrackedVariables drops the memoized map', () => {
    const state = seededState();
    runWithEngineState(state, () => {
      const before = getTrackedVariablesMap();
      clearTrackedVariables();
      const after = getTrackedVariablesMap();
      expect(after).not.toBe(before);
      expect('apiBase' in after).toBe(false);
    });
  });

  test('two analyses never share a map', () => {
    const first = runWithEngineState(seededState(), () => getTrackedVariablesMap());
    const second = runWithEngineState(seededState(), () => getTrackedVariablesMap());
    expect(second).not.toBe(first);
    expect(second).toEqual(first);
  });
});
