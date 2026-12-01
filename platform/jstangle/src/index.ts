import type { ParseResult } from '@babel/parser';
import { parse, type ParserPlugin } from '@babel/parser';
import * as t from '@babel/types';
import debug from 'debug';
import {
  applyTransforms,
  applyTransformsToFixpoint,
  generate,
  levelAllows,
  type RewriteLevel,
  type Transform,
} from './ast-utils';
import { beautifyBundle, looksWorthBeautifying, unpackBundle, type BeautifyModule, type BeautifyResult, type UnpackedBundle } from './beautify';
import concatToPlus from './deobfuscate/concat-to-plus';
import controlFlowObject from './deobfuscate/control-flow-object';
import mergeStrings from './deobfuscate/merge-strings';
import { staticEval } from './staticeval';
import { analyzeDomXss, type DomFlow } from './domxss/taint';
import {
  AnalysisContext,
  runWithEngineState,
  type AnalysisLimits,
  type RequestPatternRecord,
} from './context';
import { buildFunctionMap, clearFunctionMap, getWebpackExtractedRequests } from './mapping';
import { collectTrackedVariablesFromIndex, createGlobalVariableTracking, clearTrackedVariables, getTrackedVariablesMap, snapshotTrackedVariables } from './requestpattern/globalVariableTracking';
import { collectUrlModels } from './requestpattern/urlModel';
import { createFetchRequestTransform } from './requestpattern/fetchRequest';
import { createAxiosRequestTransform, clearAxiosInstances } from './requestpattern/axiosRequest';
import { createProtocolRequestTransform } from './requestpattern/protocolRequest';
import { createGenericRequestPattern1Transform } from './requestpattern/genericRequestPattern1';
import { createGenericRequestPattern2Transform } from './requestpattern/genericRequestPattern2';
import { createGenericRequestPattern3Transform } from './requestpattern/genericRequestPattern3';
import { createGenericRequestPattern4Transform } from './requestpattern/genericRequestPattern4';
import { createJqueryAjaxTransform } from './requestpattern/jqueryAjax';
import { createJqueryMethodTransform } from './requestpattern/jqueryMethod';
import type { ExtractedRequest } from './requestpattern/types';
import { appendExtractedRequest, flushPendingPatterns, getExtractedRequests } from './requestpattern/utils';
import { createVariableContainsURLTransform } from './requestpattern/variableContainsURL';
import { createXhrRequestTransform } from './requestpattern/xhrRequest';
import { createModernClientTransform } from './requestpattern/modernClients';
import type {
  AnalysisCapability,
  AnalysisProfile,
  Diagnostic,
  ScanStatus,
  StageMetric,
} from './protocol';
import { sha256 } from './protocol';
import { buildStagePlan, type StageName } from './stages';
import { extractAssetReferences } from './assets';
import { analyzeBrowserCapabilities, analyzeGraphQL, extractPathLiterals } from './capabilities';
import { attachAuthSources } from './requestpattern/auth';
import { buildStructuralIndex } from './structure';

// Re-export tracking utilities for testing
export { getTrackedVariablesMap, clearTrackedVariables } from './requestpattern/globalVariableTracking';
// Re-export the rewrite-level surface so transports (CLI, worker) share one type.
export { isRewriteLevel, type RewriteLevel } from './ast-utils';

export interface JstangleResult {
  code: string;
  extractedRequests: ExtractedRequest[];
  domFlows: DomFlow[];
  requestPatterns: RequestPatternRecord[];
  assetReferences: import('./protocol').AssetReferenceFact[];
  graphqlOperations: import('./protocol').GraphQLOperationFact[];
  webSockets: import('./protocol').WebSocketFact[];
  eventSources: import('./protocol').EventSourceFact[];
  clientRoutes: import('./protocol').ClientRouteFact[];
  browserSecurityFlows: import('./protocol').BrowserSecurityFlowFact[];
  pathLiterals: import('./protocol').PathLiteralFact[];
  /** Records dropped by per-kind caps, keyed by record kind. */
  truncated: import('./protocol').TruncationCounts;
  diagnostics: Diagnostic[];
  stageMetrics: StageMetric[];
  profile: AnalysisProfile;
  status: ScanStatus;
  beautified?: BeautifyResult;
  /** Per-run state used to construct the typed v2 envelope. */
  analysisContext: AnalysisContext;
}

export interface Options {
  /**
   * @param progress Progress in percent (0-100)
   */
  onProgress?: (progress: number) => void;
  /** Optional instrumentation hook, awaited after each planned stage. */
  onStageComplete?: (stage: string) => void | Promise<void>;
  /**
   * When true, also unminify and (if a bundle) unpack the script into a single
   * readable, module-annotated document via webcrack. Off by default so the
   * discovery pipeline's per-script scans stay fast; enabled by the passive
   * js-beautify module. See ./beautify.
   */
  beautify?: boolean;
  /**
   * When true (and endpoints are requested), unpack a detected bundle with
   * webcrack and re-scan each recovered module independently, merging endpoints
   * with module-path provenance. Off by default: it adds a webcrack pass to the
   * endpoints path, so callers opt in. See the `bundleModuleScan` stage.
   */
  unpackModules?: boolean;
  /**
   * Internal. False inside a per-module re-scan: a recovered module that blows
   * its own (much smaller) node budget must not unpack itself, or webcrack runs
   * again on source webcrack just produced. `unpackModules: false` alone does
   * not prevent that, because the budget rescue bypasses it.
   */
  allowBundleRescue?: boolean;
  /** Named preset. The legacy profile preserves the historical API behavior. */
  profile?: AnalysisProfile;
  /**
   * Deobfuscation aggressiveness. `strict` runs only provably-safe transforms;
   * `standard` (default) matches historical behavior; `aggressive` additionally
   * inlines wrappers that may change obscure evaluation-order semantics.
   */
  rewriteLevel?: RewriteLevel;
  /** Explicit capabilities override the selected profile. */
  capabilities?: Iterable<AnalysisCapability>;
  /** Per-analysis resource and expansion limits. */
  limits?: Partial<AnalysisLimits>;
  /** Correlation identifier supplied by a transport, otherwise generated. */
  scanId?: string;
  /** URL and media metadata for source-aware provenance and replay. */
  sourceUrl?: string;
  filename?: string;
  mediaType?: string;
}

interface NormalizedOptions {
  onProgress: (progress: number) => void;
  onStageComplete: (stage: string) => void | Promise<void>;
  beautify: boolean;
  unpackModules: boolean;
  allowBundleRescue: boolean;
  profile: AnalysisProfile;
  rewriteLevel: RewriteLevel;
  capabilities?: Iterable<AnalysisCapability>;
  limits?: Partial<AnalysisLimits>;
  scanId: string;
  sourceUrl?: string;
  filename?: string;
  mediaType?: string;
}

function normalizeOptions(options: Options): NormalizedOptions {
  return {
    onProgress: () => { },
    onStageComplete: () => { },
    beautify: false,
    unpackModules: false,
    allowBundleRescue: true,
    profile: 'legacy',
    rewriteLevel: 'standard',
    scanId: crypto.randomUUID(),
    ...options,
  };
}

class AnalysisLimitError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'AnalysisLimitError';
  }
}

// Count nodes without building Babel scopes. This cheap iterative gate runs
// once immediately after parsing and prevents all later traversal-heavy stages
// from starting on adversarially dense ASTs.
function enforceAstBudget(ast: ParseResult<t.File>, context: AnalysisContext): void {
  const stack: t.Node[] = [ast];
  let count = 0;
  while (stack.length > 0) {
    const node = stack.pop()!;
    count++;
    if (count > context.limits.maxAstNodes) {
      context.astNodeCount = count;
      throw new AnalysisLimitError(
        'ast_node_limit_reached',
        `AST exceeds the configured ${context.limits.maxAstNodes} node limit`,
      );
    }
    if ((count & 0x7ff) === 0 && performance.now() > context.deadline) {
      context.astNodeCount = count;
      throw new AnalysisLimitError(
        'analysis_time_budget_reached',
        'Analysis deadline reached while admitting the parsed AST',
      );
    }
    for (const key of t.VISITOR_KEYS[node.type] ?? []) {
      const child = (node as unknown as Record<string, unknown>)[key];
      if (Array.isArray(child)) {
        for (let i = child.length - 1; i >= 0; i--) {
          if (t.isNode(child[i])) stack.push(child[i]);
        }
      } else if (t.isNode(child)) {
        stack.push(child);
      }
    }
  }
  context.astNodeCount = count;
}

/** Character offset of a flow's sink (its last path step), falling back to the line. */
function sinkPosition(flow: DomFlow): number {
  return flow.path[flow.path.length - 1]?.location?.offset ?? flow.line;
}

/**
 * Filter a transform list by the context's rewrite level, then run it to a
 * bounded fixpoint. Shared by the deobfuscate and staticEval stages so
 * `minLevel` gating is applied uniformly.
 */
function runLeveledFixpoint(
  ast: ParseResult<t.File>,
  context: AnalysisContext,
  candidates: Transform[],
): void {
  const transforms = candidates.filter((tr) => levelAllows(context.rewriteLevel, tr.minLevel));
  applyTransformsToFixpoint(ast, transforms, {
    maxPasses: context.limits.maxDeobfuscatePasses,
    deadline: context.deadline,
  });
}

// Markers for a module that actually issues requests. A substring test over a
// few hundred module strings costs microseconds, and it is a far better use of
// the module budget than source order: a bundler emits application code before
// vendor code, but neither ordering says which modules name routes.
const ENDPOINT_MARKERS = [
  'fetch(', 'axios', 'XMLHttpRequest', '.ajax', 'http.request', 'got(',
  '/api', '/graphql', 'superagent', 'ky.', '$.get', '$.post',
];

const VENDOR_PATH = /(^|\/)(node_modules|vendor|\.pnpm)\//;

/**
 * Rank modules so a truncated scan truncates the least valuable tail. Modules
 * that look like they issue requests come first, then first-party code, then
 * everything else. Ordering is stable within each tier.
 */
function orderModulesByEndpointLikelihood(modules: BeautifyModule[]): BeautifyModule[] {
  const rank = (mod: BeautifyModule): number =>
    (ENDPOINT_MARKERS.some((marker) => mod.content.includes(marker)) ? 0 : 2) +
    (VENDOR_PATH.test(mod.path) ? 1 : 0);
  // Decorate/sort/undecorate so rank - which substring-scans a whole module - is
  // paid once per module rather than once per comparison. Array#sort is stable,
  // so source order survives within a tier without an index tiebreak.
  return modules
    .map((mod) => ({ mod, rank: rank(mod) }))
    .sort((a, b) => a.rank - b.rank)
    .map((entry) => entry.mod);
}

/**
 * Unpack a detected bundle and re-scan each recovered module independently. Each
 * module is analyzed by a fresh nested jstangle run (its own isolated engine
 * state); its endpoints are merged into `context` with module-path provenance.
 */
async function scanBundleModules(
  context: AnalysisContext,
  normalized: NormalizedOptions,
  unpacked: UnpackedBundle,
): Promise<void> {
  if (unpacked.format === 'none' || unpacked.modules.length === 0) return;

  const cap = context.limits.maxBundleModules;
  const ordered = orderModulesByEndpointLikelihood(unpacked.modules);
  const scanned = ordered.slice(0, cap);
  if (unpacked.modules.length > cap) {
    context.partial = true;
    context.addDiagnostic({
      type: 'diagnostic', severity: 'warning', stage: 'bundleModuleScan',
      code: 'bundle_module_limit_reached',
      message: `Bundle had ${unpacked.modules.length} modules; re-scanned ${cap} (endpoint-bearing modules first)`,
      recoverable: true,
    });
  }

  // One module must not be able to spend the whole budget. Without its own node
  // ceiling a single pathological module inherits the full maxAstNodes and can
  // exhaust the deadline before the rest of the bundle is looked at.
  const perModuleAstNodes = Math.max(
    10_000,
    Math.floor(context.limits.maxAstNodes / Math.min(scanned.length, 16)),
  );

  // A module whose own re-scan was cut short is a hole in the merged result;
  // count the holes so the parent run can say it is incomplete.
  let failedModules = 0;
  let partialModules = 0;
  let unreached = 0;
  let truncatedRecords = 0;
  let reached = 0;

  for (const mod of scanned) {
    const remainingMs = context.deadline - performance.now();
    if (remainingMs <= 0) {
      context.partial = true;
      unreached = scanned.length - reached;
      break;
    }
    reached++;
    let sub: JstangleResult;
    try {
      sub = await jstangle(mod.content, {
        profile: 'endpoints',
        rewriteLevel: normalized.rewriteLevel,
        unpackModules: false, // never recurse
        allowBundleRescue: false, // nor via the budget rescue
        sourceUrl: normalized.sourceUrl,
        filename: mod.path,
        limits: {
          ...normalized.limits,
          maxAstNodes: perModuleAstNodes,
          deadlineMs: remainingMs,
        },
      });
    } catch (err) {
      debug('jstangle:bundle-module')('module scan failed: %s', mod.path, err);
      failedModules++;
      continue;
    }
    if (sub.status === 'failed') failedModules++;
    else if (sub.status === 'partial') partialModules++;
    for (const dropped of Object.values(sub.truncated)) truncatedRecords += dropped;
    for (const request of sub.extractedRequests) {
      appendExtractedRequest(context, request, {
        extractor: 'bundle-module', modulePath: mod.path, client: 'bundle', confidence: 'medium',
      });
    }
  }

  if (failedModules > 0 || partialModules > 0 || unreached > 0 || truncatedRecords > 0) {
    context.partial = true;
    context.addDiagnostic({
      type: 'diagnostic', severity: 'warning', stage: 'bundleModuleScan',
      code: 'bundle_module_scan_incomplete',
      message: `${failedModules} module(s) failed, ${partialModules} were partial, ${unreached} were not reached; ${truncatedRecords} record(s) were truncated inside modules`,
      recoverable: true,
    });
  }
}

export async function jstangle(
  code: string,
  options: Options = {},
): Promise<JstangleResult> {
  const normalized = normalizeOptions(options);
  normalized.onProgress(0);

  const requestedCapabilities = normalized.capabilities
    ? new Set(normalized.capabilities)
    : undefined;
  if (normalized.beautify) requestedCapabilities?.add('beautifiedCode');
  const context = new AnalysisContext({
    scanId: normalized.scanId,
    profile: normalized.profile,
    source: code,
    sourceUrl: normalized.sourceUrl,
    filename: normalized.filename,
    mediaType: normalized.mediaType,
    capabilities: requestedCapabilities,
    limits: normalized.limits,
    rewriteLevel: normalized.rewriteLevel,
  });
  return runWithEngineState(context.engineState, async () => {
  // Backward compatibility: `{ beautify: true }` historically meant the full
  // legacy analysis plus Webcrack.
  if (normalized.beautify && !context.capabilities.has('beautifiedCode')) {
    (context.capabilities as Set<AnalysisCapability>).add('beautifiedCode');
  }

  // Clear state from previous runs
  if (context.has('endpoints')) {
    clearTrackedVariables();
    clearFunctionMap();
    clearAxiosInstances();
  }

  const isBookmarklet = /^javascript:./.test(code);
  if (isBookmarklet) {
    code = code
      .replace(/^javascript:/, '')
      .split(/%(?![a-f\d]{2})/i)
      .map(decodeURIComponent)
      .join('%');
  }

  let ast: ParseResult<t.File> | null = null;
  let outputCode = '';
  let domFlows: DomFlow[] = [];
  let beautified: BeautifyResult | undefined;

  // Unpack the bundle at most once per run: the bundleModuleScan and beautify
  // stages both need it, and webcrack is the single heaviest operation.
  let unpackedBundle: Promise<UnpackedBundle> | undefined;
  const unpackShared = () => (unpackedBundle ??= unpackBundle(code));

  // The budget rescue applies to a whole-file parse only. A per-module re-scan
  // opts out, so one dense module cannot pay for a second webcrack pass over
  // source the first pass just produced.
  const rescuingBudget = () => context.astBudgetRejected && normalized.allowBundleRescue;

  interface Stage {
    name: StageName;
    enabled: boolean;
    fatal: boolean;
    requires: string[];
    mutatesAst: boolean;
    costClass: 'light' | 'medium' | 'heavy';
    run: () => void | Promise<void>;
  }

  const stageRuns: Record<StageName, () => void | Promise<void>> = {
    parse: () => {
      const filename = normalized.filename?.toLowerCase() ?? '';
      const plugins: ParserPlugin[] = filename.endsWith('.tsx')
        ? ['jsx', 'typescript']
        : filename.endsWith('.ts')
          ? ['typescript']
          : ['jsx'];
      ast = parse(code, {
        sourceType: 'unambiguous',
        allowReturnOutsideFunction: true,
        errorRecovery: true,
        plugins,
      });
      if (ast.errors?.length) {
        debug('jstangle:parse')('Errors', ast.errors);
        context.addDiagnostic({
          type: 'diagnostic', severity: 'warning', stage: 'parse',
          code: 'parse_recovery_used',
          message: `Babel recovered from ${ast.errors.length} parse error(s)`,
          recoverable: true,
        });
      }
      enforceAstBudget(ast, context);
      context.engineState.astNodeAllowance = Math.max(0, context.limits.maxAstNodes - context.astNodeCount);
    },
    // DOM-XSS taint analysis on the pristine AST, so snippet offsets and line
    // numbers line up with the original source. Isolated in try/catch: this
    // stage runs before request extraction/deobfuscation, so a failure here
    // must never abort the rest of the pipeline.
    domFlows: () => {
      if (!ast) return;
      try {
        const taintStats = { dropped: 0, stoppedAtCap: false };
        domFlows = analyzeDomXss(ast, code, {
          maxFlows: context.limits.maxDomFlows,
          maxFunctionDepth: context.limits.maxTaintFunctionDepth,
          maxResolutionDepth: context.limits.maxTaintResolutionDepth,
          deadline: context.deadline,
        }, taintStats);
        // Records `analysis_time_budget_reached` when the walk stopped at the deadline, so the
        // result says it is partial rather than reading as a complete taint pass.
        context.checkBudget('domFlows');
        if (context.has('browserSecurityFlows')) {
          for (const flow of domFlows) {
            if (flow.flowType === 'domXss') continue;
            context.addBrowserSecurityFlow({
              kind: 'browserSecurityFlow',
              id: `browser-flow-${sha256([flow.flowType, flow.source, flow.sink, sinkPosition(flow)].join('|')).slice(0, 20)}`,
              flowType: flow.flowType,
              source: flow.source,
              sink: flow.sink,
              confidence: flow.confidence,
              evidence: flow.snippet,
              path: flow.path,
              provenance: {
                extractor: 'binding-aware-browser-taint', confidence: flow.confidence,
                ...(flow.line ? { start: { line: flow.line } } : {}), evidence: flow.snippet,
              },
            });
          }
        }
        // analyzeDomXss stops at maxDomFlows itself, so the list is never over
        // the cap; what the cap cost is in the stats it filled in.
        if (taintStats.dropped > 0 || taintStats.stoppedAtCap) {
          context.noteTruncated('domFlow', 'domFlows', 'dom_flow_limit_reached',
            `DOM flows were limited to ${context.limits.maxDomFlows}`, Math.max(1, taintStats.dropped));
        }
      } catch (err) {
        debug('jstangle:domxss')('analysis failed', err);
        domFlows = [];
        throw err;
      }
    },
    // Essential deobfuscation (concat->plus, string merging, control flow object
    // inlining). Run as a bounded fixpoint so a change made by one transform can
    // be picked up by an earlier one on the next pass (e.g. concat->plus exposes
    // a `+` chain that merge-strings then folds). control-flow-object is a
    // `standard`+ transform and opts into impure-arg inlining only at aggressive.
    deobfuscate: () => {
      if (ast) runLeveledFixpoint(ast, context, [
        concatToPlus,
        mergeStrings,
        controlFlowObject({ allowImpureArgs: context.rewriteLevel === 'aggressive' }),
      ]);
    },
    // Bounded static value recovery: fold pure decoder chains (fromCharCode,
    // atob, reversed strings, literal string methods, JSON.parse) and parse
    // eval/Function payloads so recovered endpoint strings feed extraction.
    // Runs a small fixpoint with merge-strings so folded fragments coalesce.
    staticEval: () => {
      if (ast) runLeveledFixpoint(ast, context, [staticEval, mergeStrings]);
    },
    structuralIndex: () => {
      if (ast) context.structuralIndex = buildStructuralIndex(ast);
    },
    // Build function map (framework-aware mapping) BEFORE request extraction
    functionMapping: () => {
      if (ast) buildFunctionMap(ast, code, context.structuralIndex);
    },
    // Global variable tracking
    valueTracking: () => {
      if (context.structuralIndex) collectTrackedVariablesFromIndex(context.structuralIndex);
      else if (ast) applyTransforms(ast, [createGlobalVariableTracking()]);
      // Fold URL/URLSearchParams mutations into their bindings before any
      // request extractor resolves them. The index exists only for endpoints.
      if (context.structuralIndex && code.includes('URL')) {
        collectUrlModels(context.structuralIndex, snapshotTrackedVariables());
      }
    },
    assetDiscovery: () => {
      if (ast) extractAssetReferences(ast, context);
    },
    capabilityPacks: () => {
      if (!ast) return;
      if (context.has('graphqlOperations')) analyzeGraphQL(ast, context);
      if (context.has('realtimeProtocols') || context.has('clientRoutes') || context.has('browserSecurityFlows')) {
        analyzeBrowserCapabilities(ast, context);
      }
    },
    // Request patterns (XHR, Fetch, axios, jQuery)
    requestClients: () => {
      if (!ast) return;
      applyTransforms(ast, [
        createXhrRequestTransform(context, ast, code),
        createFetchRequestTransform(context, ast, code),
        createAxiosRequestTransform(context, ast, code),
        createModernClientTransform(context, ast, code),
        createProtocolRequestTransform(context, ast, code),
        createJqueryAjaxTransform(context, ast, code),
        createJqueryMethodTransform(context, ast, code)] as Transform<unknown>[]);
    },
    // Request patterns (Generic)
    requestFallbacks: () => {
      if (!ast) return;
      applyTransforms(ast, [
        createGenericRequestPattern1Transform(context, ast, code),
        createGenericRequestPattern2Transform(context, ast, code),
        createGenericRequestPattern3Transform(context, ast, code),
        createGenericRequestPattern4Transform(context, ast, code),
        createVariableContainsURLTransform(context, ast, code),
      ] as Transform<unknown>[]);
    },
    // Name the storage slot behind each credential header. Needs the call
    // nodes the request stages retained, so it runs right after them.
    requestAuth: () => {
      if (ast) attachAuthSources(ast, context);
    },
    pathLiterals: () => {
      if (ast) extractPathLiterals(ast, context);
    },
    // Unpack the bundle and re-scan each recovered module independently, merging
    // endpoints with module-path provenance. Non-fatal. Runs when the caller asked
    // for it, or as the recovery path for a whole-file parse the AST budget
    // rejected. The decision lives here rather than in stageGates because gates
    // are evaluated when the plan is built, before any stage has run, and so
    // cannot observe a parse failure that happens later.
    bundleModuleScan: async () => {
      if (!normalized.unpackModules && !rescuingBudget()) return;
      await scanBundleModules(context, normalized, await unpackShared());
    },
    // Generate code
    generateCode: () => {
      if (ast) outputCode = generate(ast);
    },
    beautify: async () => {
      beautified = await beautifyBundle(code, await unpackShared());
    },
  };

  // Extra runtime gates for stages whose enablement depends on the source or
  // options (which the capability-only planner cannot see).
  const worthBeautifying = looksWorthBeautifying(code);
  const stageGates: Partial<Record<StageName, () => boolean>> = {
    beautify: () => worthBeautifying,
    // Source-only, because gates are evaluated before the loop runs. Whether the
    // scan is actually wanted is decided inside the stage body, which can see
    // whether the parse was rejected. scanBundleModules no-ops on a non-bundle,
    // so a false positive here costs one shared webcrack pass and nothing more.
    bundleModuleScan: () => worthBeautifying,
  };

  const stages: Stage[] = buildStagePlan(context.capabilities).map((planned) => ({
    ...planned,
    enabled: planned.enabled && (stageGates[planned.name]?.() ?? true),
    run: stageRuns[planned.name],
  }));

  // A stage that consumes only `source` needs no AST, so a fatal parse failure
  // does not stop it - that is exactly beautify and bundleModuleScan, and the
  // plan already says so via `requires`. Deriving it here keeps the knowledge
  // next to `fatal`/`produces` in planner.ts instead of in a chain of name
  // comparisons that the next source-only stage would have to be added to.
  const sourceOnly = (stage: Stage) => stage.requires.every((input) => input === 'source');

  for (let i = 0; i < stages.length; i++) {
    const stage = stages[i];
    if (!stage.enabled || (context.failed && !sourceOnly(stage))) {
      context.stageMetrics.push({
        stage: stage.name, durationMs: 0, status: 'skipped',
        costClass: stage.costClass, mutatesAst: stage.mutatesAst,
      });
      await normalized.onStageComplete(stage.name);
      normalized.onProgress((100 / stages.length) * (i + 1));
      continue;
    }
    const started = performance.now();
    try {
      if (!context.checkBudget(stage.name)) break;
      const stageResult = stage.run();
      // Do not yield between synchronous AST stages. The current Babel engine
      // is single-threaded; yielding here allowed a second library call to
      // clear and mutate legacy mapping state mid-analysis. Async stages (today
      // only beautification) are awaited normally.
      if (stageResult instanceof Promise) await stageResult;
      context.stageMetrics.push({
        stage: stage.name, durationMs: performance.now() - started, status: 'complete',
        costClass: stage.costClass, mutatesAst: stage.mutatesAst,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const limitError = err instanceof AnalysisLimitError;
      context.addDiagnostic({
        type: 'diagnostic', severity: stage.fatal ? 'error' : 'warning',
        stage: stage.name,
        code: limitError ? err.code : stage.name === 'parse' ? 'parse_unrecoverable' : 'internal_analysis_error',
        message,
        recoverable: limitError || !stage.fatal,
      });
      context.stageMetrics.push({
        stage: stage.name, durationMs: performance.now() - started, status: 'failed',
        costClass: stage.costClass, mutatesAst: stage.mutatesAst,
      });
      if (limitError && err.code === 'ast_node_limit_reached' && stage.name === 'parse') {
        // Route rather than reject: hand the input to the module scanner.
        context.astBudgetRejected = true;
      }
      if (stage.fatal) context.failed = true;
      else context.partial = true;
    }
    await normalized.onStageComplete(stage.name);
    normalized.onProgress((100 / stages.length) * (i + 1));
  }

  // A rescue that found something turns a dead run into a real, if incomplete,
  // one. `partial` is the honest status: the per-module view is real, the
  // whole-file view (cross-module base-URL resolution, DOM flows) never ran.
  const rescued = context.astBudgetRejected && context.requests.length > 0;
  if (rescued) {
    const modulePaths = new Set(
      context.requestOrigins.flatMap((origin) => origin.provenance.modulePath ?? []),
    );
    context.addDiagnostic({
      type: 'diagnostic', severity: 'warning', stage: 'bundleModuleScan',
      code: 'ast_budget_recovered_by_module_scan',
      message: `Whole-file AST exceeded the node budget; recovered ${context.requests.length} endpoint(s) from ${modulePaths.size} unpacked module(s)`,
      recoverable: true,
    });
  }

  // getWebpackExtractedRequests reads tracked-variable state produced by the
  // whole-file traversal, which never runs when the parse failed.
  if (context.has('endpoints') && !context.failed) {
    // Merge bundle-derived facts through the same canonical candidate store.
    // Pass the *full* multi-value tracked-variable map so branch alternatives
    // (e.g. a base URL that is /api/v1 or /api/v2) each expand into a distinct
    // endpoint instead of being truncated to the first value.
    //
    // This runs after the stage loop, so it needs its own guard: a throw here
    // would reject the whole analysis and discard what the stages produced.
    try {
      const trackedVars = getTrackedVariablesMap();
      const webpackRequests = getWebpackExtractedRequests(trackedVars, {
        maxAlternativesPerValue: context.limits.maxAlternativesPerValue,
        maxTemplateCombinations: context.limits.maxTemplateCombinations,
      });
      for (const request of webpackRequests) {
        appendExtractedRequest(context, request, {
          extractor: 'webpack-cross-module', client: 'bundle', confidence: 'medium',
        });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      context.partial = true;
      context.addDiagnostic({
        type: 'diagnostic', severity: 'warning', stage: 'webpackMerge',
        code: 'internal_analysis_error', message, recoverable: true,
      });
    }
  }

  if (context.has('requestEvidence') && !context.failed) flushPendingPatterns(context);

  // A rescue turns a dead run into a real but incomplete one: the per-module
  // view is real, the whole-file view (cross-module base URLs, DOM flows) is not.
  const status: ScanStatus = context.failed && !rescued
    ? 'failed'
    : context.partial || rescued
      ? 'partial'
      : 'complete';

  return {
    code: outputCode,
    extractedRequests: getExtractedRequests(context),
    domFlows,
    requestPatterns: [...context.requestPatterns],
    assetReferences: [...context.assetReferences],
    graphqlOperations: [...context.graphqlOperations],
    webSockets: [...context.webSockets],
    eventSources: [...context.eventSources],
    clientRoutes: [...context.clientRoutes],
    browserSecurityFlows: [...context.browserSecurityFlows],
    pathLiterals: [...context.pathLiterals],
    truncated: { ...context.truncated },
    diagnostics: [...context.diagnostics],
    stageMetrics: [...context.stageMetrics],
    profile: context.profile,
    status,
    beautified,
    analysisContext: context,
  };
  });
}
