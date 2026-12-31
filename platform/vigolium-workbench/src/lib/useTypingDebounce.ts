import { useCallback, useEffect, useState } from 'react';

export const TYPING_DEBOUNCE_MS = 250;

/**
 * Holds list-query params back while the user is typing in one of the
 * `typedKeys` text filters, so a word costs one search instead of one per key.
 *
 * Only a new non-empty typed value waits. Clearing a filter, going back to the
 * settled text, paging and dropdowns apply at once. The whole object is held,
 * not just the text, so the page reset that comes with a keystroke never pairs
 * with the previous search.
 *
 * `params` must be memoized. Returns the params to query with, and a function
 * that applies the typed text now (Enter).
 */
export function useTypingDebounce<T extends object>(
  params: T,
  typedKeys: readonly (keyof T)[],
): [T, () => void] {
  const [settled, setSettled] = useState(params);
  const typing = typedKeys.some((k) => params[k] && params[k] !== settled[k]);

  if (!typing && settled !== params) setSettled(params);

  useEffect(() => {
    if (!typing) return;
    const timer = setTimeout(() => setSettled(params), TYPING_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [typing, params]);

  const applyNow = useCallback(() => setSettled(params), [params]);

  return [typing ? settled : params, applyNow];
}
