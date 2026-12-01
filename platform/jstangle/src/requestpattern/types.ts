export interface ExtractedRequest {
  type: 'extractedRequest';
  url: string;
  method: string;
  params: string;
  body: string;
  headers: string[];
  cookies: string[];
}

/**
 * Map of variable names to their resolved values.
 * Values are stored as arrays to support multiple values (e.g., from conditionals).
 */
export type TrackedVariableMap = Record<string, string[]>;

/**
 * Own-property lookup. Keys come from the analysed bundle, so `constructor`,
 * `toString` or `__proto__` must never resolve through Object.prototype.
 */
export function trackedValues(map: TrackedVariableMap, key: string): string[] | undefined {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

/**
 * Context for resolving values within a function
 */
export interface ResolutionContext {
  /** Current function we're in: "CommentsService.getComments" */
  currentFunction?: string;
  /** Index of call site to use for parameter resolution */
  callSiteIndex?: number;
  /** Index of parent function's call site (for nested resolution) */
  parentCallSiteIndex?: number;
  /** Babel lexical scope used for binding-qualified value lookup. */
  scopeId?: number;
  scopeIds?: number[];
}
