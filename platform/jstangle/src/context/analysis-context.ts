import type { ExtractedRequest } from '../requestpattern/types';
import type { TracebackResult } from '../traceback/tracebackVariables';
import type {
  AnalysisCapability,
  AnalysisProfile,
  HttpClientKind,
  Provenance,
  Diagnostic,
  StageMetric,
  AssetReferenceFact,
  GraphQLOperationFact,
  WebSocketFact,
  EventSourceFact,
  ClientRouteFact,
  BrowserSecurityFlowFact,
  PathLiteralFact,
  TruncationCounts,
  AuthContext,
} from '../protocol';
import { createEngineState, type EngineState } from './engine-state';
import type { StructuralIndex } from '../structure';
import type { RewriteLevel } from '../ast-utils';

export interface RequestOrigin {
  client: HttpClientKind;
  provenance: Provenance;
  extractors: string[];
  /** Call node behind the canonical provenance (never serialized). */
  node?: object;
  /** Stable id of that call node; see callSiteId. */
  callSite?: string;
  /**
   * Every call site that emitted or shaped this request: each merged emission
   * plus related nodes such as the `axios.create` that supplied its baseURL.
   * Prefix/suffix suppression only folds a fact into one that shares all of
   * the folded fact's sites.
   */
  sites: Set<string>;
  /** Credential source recovered by the requestAuth stage. */
  auth?: AuthContext;
  alternatives: {
    url: string[];
    method: string[];
    params: string[];
    body: string[];
  };
}

export interface AnalysisLimits {
  maxRequests: number;
  maxDomFlows: number;
  maxDiagnostics: number;
  maxEvidenceRecords: number;
  maxOutputBytes: number;
  maxAlternativesPerValue: number;
  maxTemplateCombinations: number;
  maxTrackedVariables: number;
  maxValuesPerVariable: number;
  maxResolutionDepth: number;
  maxAstNodes: number;
  maxAssetReferences: number;
  maxTaintFunctionDepth: number;
  maxTaintResolutionDepth: number;
  /** Max passes of the deobfuscation transform list before stopping short of a fixpoint. */
  maxDeobfuscatePasses: number;
  /** Max unpacked bundle modules independently re-scanned for endpoints. */
  maxBundleModules: number;
  /** Max pathLiteral facts; extra literals are counted in `truncated`. */
  maxPathLiterals: number;
  /**
   * Max chunk URLs rendered from one loader runtime (a webpack chunk-filename
   * function, a Vite preload helper, a template import). Runtime chunks are
   * bounded by this instead of maxAssetReferences; extras count in `truncated`.
   */
  maxChunksPerRuntime: number;
  deadlineMs: number;
}

export const DEFAULT_LIMITS: AnalysisLimits = {
  maxRequests: 1_000,
  maxDomFlows: 100,
  maxDiagnostics: 100,
  maxEvidenceRecords: 500,
  maxOutputBytes: 16 * 1024 * 1024,
  maxAlternativesPerValue: 16,
  maxTemplateCombinations: 64,
  maxTrackedVariables: 10_000,
  maxValuesPerVariable: 16,
  maxResolutionDepth: 5,
  maxAstNodes: 500_000,
  maxAssetReferences: 256,
  maxTaintFunctionDepth: 8,
  maxTaintResolutionDepth: 80,
  maxDeobfuscatePasses: 5,
  // A CRA/Next build routinely emits several hundred to a few thousand modules,
  // so the old cap of 64 truncated the scan long before the deadline did. Work
  // stays bounded by remainingMs per module, and scanBundleModules orders
  // endpoint-bearing modules first so a truncated scan loses the least.
  maxBundleModules: 512,
  maxPathLiterals: 2_000,
  maxChunksPerRuntime: 2_000,
  deadlineMs: 60_000,
};

/** Runtime chunks are bounded per analysis at this many runtimes' worth of maxChunksPerRuntime. */
const CHUNK_RUNTIME_ALLOWANCE = 4;

const PROFILE_CAPABILITIES: Record<AnalysisProfile, AnalysisCapability[]> = {
  legacy: [
    'endpoints',
    'domFlows',
    'transformedCode',
    'requestEvidence',
    'diagnostics',
    'stageMetrics',
  ],
  endpoints: ['endpoints', 'diagnostics', 'stageMetrics'],
  'dom-security': ['domFlows', 'browserSecurityFlows', 'diagnostics', 'stageMetrics'],
  beautify: ['beautifiedCode', 'diagnostics', 'stageMetrics'],
  discovery: [
    'endpoints', 'transformedCode', 'assetReferences', 'graphqlOperations',
    'realtimeProtocols', 'clientRoutes', 'pathLiterals', 'diagnostics', 'stageMetrics',
  ],
  'discovery-lite': [
    'endpoints', 'assetReferences', 'graphqlOperations', 'realtimeProtocols',
    'clientRoutes', 'pathLiterals', 'diagnostics', 'stageMetrics',
  ],
  full: [
    'endpoints',
    'domFlows',
    'transformedCode',
    'beautifiedCode',
    'requestEvidence',
    'diagnostics',
    'stageMetrics',
    'assetReferences',
    'graphqlOperations',
    'realtimeProtocols',
    'clientRoutes',
    'browserSecurityFlows',
    'pathLiterals',
  ],
  inspect: [
    'endpoints',
    'domFlows',
    'transformedCode',
    'beautifiedCode',
    'requestEvidence',
    'diagnostics',
    'stageMetrics',
    'assetReferences',
    'graphqlOperations',
    'realtimeProtocols',
    'clientRoutes',
    'browserSecurityFlows',
    'pathLiterals',
  ],
};

export interface RequestPatternRecord {
  type: 'requestPattern';
  patternType: string;
  code: string;
  functionName: string;
  paramCount: number;
  literals: string[];
  callSites: TracebackResult['callSites'];
  tracedVariables: string[];
}

export interface AnalysisContextOptions {
  scanId: string;
  profile: AnalysisProfile;
  source: string;
  sourceUrl?: string;
  filename?: string;
  mediaType?: string;
  capabilities?: Iterable<AnalysisCapability>;
  limits?: Partial<AnalysisLimits>;
  rewriteLevel?: RewriteLevel;
}

export class AnalysisContext {
  readonly scanId: string;
  readonly profile: AnalysisProfile;
  readonly source: string;
  readonly sourceUrl?: string;
  readonly filename?: string;
  readonly mediaType?: string;
  readonly capabilities: ReadonlySet<AnalysisCapability>;
  readonly limits: AnalysisLimits;
  readonly rewriteLevel: RewriteLevel;
  readonly startedAt = performance.now();
  readonly engineState: EngineState = createEngineState();
  readonly deadline: number;
  readonly diagnostics: Diagnostic[] = [];
  readonly stageMetrics: StageMetric[] = [];
  readonly requests: ExtractedRequest[] = [];
  readonly requestOrigins: RequestOrigin[] = [];
  readonly requestPatterns: RequestPatternRecord[] = [];
  readonly pendingRequestEvidence: Array<{
    patternType: string;
    node?: object;
    build: () => TracebackResult;
  }> = [];
  readonly pendingEvidenceNodes = new WeakSet<object>();
  readonly retainedEvidenceNodes = new WeakSet<object>();
  evidenceBuilds = 0;
  readonly assetReferences: AssetReferenceFact[] = [];
  readonly graphqlOperations: GraphQLOperationFact[] = [];
  readonly webSockets: WebSocketFact[] = [];
  readonly eventSources: EventSourceFact[] = [];
  readonly clientRoutes: ClientRouteFact[] = [];
  readonly browserSecurityFlows: BrowserSecurityFlowFact[] = [];
  readonly pathLiterals: PathLiteralFact[] = [];
  /** Records dropped by a per-kind cap, keyed by record kind. */
  readonly truncated: TruncationCounts = {};
  structuralIndex?: StructuralIndex;
  astNodeCount = 0;
  readonly assetDedup = new Set<string>();
  readonly factDedup = new Set<string>();
  readonly requestDedup = new Map<string, number>();
  readonly patternDedup = new Set<string>();
  readonly claimedRequestNodes = new WeakSet<object>();
  private cachedSourceLines?: string[];
  /** Runtime-chunk facts admitted so far by addChunkReference. */
  private chunkReferences = 0;
  partial = false;
  failed = false;
  /**
   * Set when the whole-file parse was rejected for exceeding maxAstNodes -
   * and only for that. A tree too dense to traverse whole is the strongest
   * available signal that the input is a bundle and should be analyzed per
   * module, so this routes to bundleModuleScan instead of ending the run.
   * A syntactically broken input (`parse_unrecoverable`) or an exhausted
   * deadline still fails hard: neither has a per-module answer to fall back to.
   */
  astBudgetRejected = false;

  constructor(options: AnalysisContextOptions) {
    this.scanId = options.scanId;
    this.profile = options.profile;
    this.source = options.source;
    this.sourceUrl = options.sourceUrl;
    this.filename = options.filename;
    this.mediaType = options.mediaType;
    this.capabilities = new Set(
      options.capabilities ?? PROFILE_CAPABILITIES[options.profile],
    );
    this.rewriteLevel = options.rewriteLevel ?? 'standard';
    this.limits = { ...DEFAULT_LIMITS, ...options.limits };
    this.deadline = this.startedAt + this.limits.deadlineMs;
    this.engineState.maxResolutionDepth = this.limits.maxResolutionDepth;
    this.engineState.limits = {
      maxAlternativesPerValue: this.limits.maxAlternativesPerValue,
      maxTemplateCombinations: this.limits.maxTemplateCombinations,
      maxTrackedVariables: this.limits.maxTrackedVariables,
      maxValuesPerVariable: this.limits.maxValuesPerVariable,
    };
    // One diagnostic per limit code: a caller may hit the same limit once per
    // dropped item, and the diagnostic list is itself capped.
    const reported = new Set<string>();
    this.engineState.reportLimit = (code, message, stage = 'resolution') => {
      this.partial = true;
      if (reported.has(code)) return;
      reported.add(code);
      this.addDiagnostic({
        type: 'diagnostic', severity: 'warning', stage,
        code, message, recoverable: true,
      });
    };
  }

  has(capability: AnalysisCapability): boolean {
    return this.capabilities.has(capability);
  }

  checkBudget(stage: string): boolean {
    if (performance.now() <= this.deadline) return true;
    this.partial = true;
    this.addDiagnostic({
      type: 'diagnostic',
      severity: 'warning',
      stage,
      code: 'analysis_time_budget_reached',
      message: `Analysis deadline reached during ${stage}`,
      recoverable: true,
    });
    return false;
  }

  addDiagnostic(diagnostic: Diagnostic): void {
    if (!this.has('diagnostics')) return;
    if (this.diagnostics.length >= this.limits.maxDiagnostics) {
      this.partial = true;
      return;
    }
    this.diagnostics.push(diagnostic);
  }

  claimRequestNode(node: object): void {
    this.claimedRequestNodes.add(node);
  }

  isRequestNodeClaimed(node: object): boolean {
    return this.claimedRequestNodes.has(node);
  }

  get sourceLines(): string[] {
    this.cachedSourceLines ??= this.source.split('\n');
    return this.cachedSourceLines;
  }

  defaultOrigin(): RequestOrigin {
    return {
      client: 'generic',
      provenance: {
        extractor: 'legacy-unknown',
        confidence: 'low',
      },
      extractors: ['legacy-unknown'],
      sites: new Set(),
      alternatives: { url: [], method: [], params: [], body: [] },
    };
  }

  /**
   * Count a record dropped by a cap. The run becomes partial, and the first
   * drop per kind adds one diagnostic; later drops only bump the count, so a
   * file far over a cap cannot flood the diagnostic budget.
   */
  noteTruncated(kind: string, stage: string, code: string, message: string, count = 1): void {
    if (count <= 0) return;
    this.partial = true;
    const first = !this.truncated[kind];
    this.truncated[kind] = (this.truncated[kind] ?? 0) + count;
    if (first) {
      this.addDiagnostic({
        type: 'diagnostic', severity: 'warning', stage, code, message, recoverable: true,
      });
    }
  }

  addAssetReference(reference: AssetReferenceFact): void {
    const key = `${reference.assetType}\u0000${reference.url.rendered}`;
    if (this.assetDedup.has(key)) return;
    if (this.assetReferences.length >= this.limits.maxAssetReferences) {
      this.assetDedup.add(key);
      this.noteTruncated('assetReference', 'assetDiscovery', 'asset_reference_limit_reached',
        `Asset references were limited to ${this.limits.maxAssetReferences}`);
      return;
    }
    this.assetDedup.add(key);
    this.assetReferences.push(reference);
  }

  /** Runtime-chunk facts still admitted: a few runtimes' worth, however many a script declares. */
  get chunkReferencesRemaining(): number {
    return Math.max(0, this.limits.maxChunksPerRuntime * CHUNK_RUNTIME_ALLOWANCE - this.chunkReferences);
  }

  /**
   * Add a runtime-loaded chunk. The caller has already applied
   * maxChunksPerRuntime, so the dedup and the per-analysis chunk total apply
   * here: a 300-chunk webpack runtime must not be cut by the general
   * maxAssetReferences cap, but a script declaring runtime after runtime is.
   */
  addChunkReference(reference: AssetReferenceFact): boolean {
    const key = `${reference.assetType}\u0000${reference.url.rendered}`;
    if (this.assetDedup.has(key)) return false;
    if (this.chunkReferencesRemaining <= 0) {
      this.assetDedup.add(key);
      this.noteTruncated('assetReference', 'assetDiscovery', 'chunk_total_limit_reached',
        `Runtime chunks were limited to ${this.limits.maxChunksPerRuntime * CHUNK_RUNTIME_ALLOWANCE} per analysis`);
      return false;
    }
    this.assetDedup.add(key);
    this.chunkReferences++;
    this.assetReferences.push(reference);
    return true;
  }

  private addBoundedFact<T extends { id: string; kind: string }>(fact: T, target: T[], stage: string): void {
    if (this.factDedup.has(fact.id)) return;
    const total = this.graphqlOperations.length + this.webSockets.length + this.eventSources.length +
      this.clientRoutes.length + this.browserSecurityFlows.length;
    if (total >= this.limits.maxEvidenceRecords) {
      this.factDedup.add(fact.id);
      this.noteTruncated(fact.kind, stage, 'analysis_record_limit_reached',
        `Additional analysis records were limited to ${this.limits.maxEvidenceRecords}`);
      return;
    }
    this.factDedup.add(fact.id);
    target.push(fact);
  }

  addPathLiteral(fact: PathLiteralFact): void {
    if (this.factDedup.has(fact.id)) return;
    this.factDedup.add(fact.id);
    if (this.pathLiterals.length >= this.limits.maxPathLiterals) {
      this.noteTruncated('pathLiteral', 'pathLiterals', 'path_literal_limit_reached',
        `Path literals were limited to ${this.limits.maxPathLiterals}`);
      return;
    }
    this.pathLiterals.push(fact);
  }

  addGraphQLOperation(fact: GraphQLOperationFact): void {
    this.addBoundedFact(fact, this.graphqlOperations, 'graphql');
  }
  addWebSocket(fact: WebSocketFact): void {
    this.addBoundedFact(fact, this.webSockets, 'realtimeProtocols');
  }
  addEventSource(fact: EventSourceFact): void {
    this.addBoundedFact(fact, this.eventSources, 'realtimeProtocols');
  }
  addClientRoute(fact: ClientRouteFact): void {
    this.addBoundedFact(fact, this.clientRoutes, 'clientRoutes');
  }
  addBrowserSecurityFlow(fact: BrowserSecurityFlowFact): void {
    this.addBoundedFact(fact, this.browserSecurityFlows, 'browserSecurityFlows');
  }
}

export function capabilitiesForProfile(
  profile: AnalysisProfile,
): ReadonlySet<AnalysisCapability> {
  return new Set(PROFILE_CAPABILITIES[profile]);
}
