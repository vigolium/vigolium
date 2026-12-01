import { describe, expect, test } from 'vitest';
import { createEngineState, runWithEngineState } from '../../context/engine-state';
import type { EngineState } from '../../context/engine-state';
import { clearTrackedVariables, getTrackedVariablesMap } from '../globalVariableTracking';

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
