// Contract fixture: the analysis result envelope the engine produces for
// testdata/contract/input.js, committed as testdata/contract/analysis-result.v2.json.
//
// That fixture is decoded strictly (unknown fields are errors) by
// pkg/deparos/jstangle/contract_fixture_test.go. A change here means the Go
// structs in pkg/deparos/jstangle/types.go must be checked too: regenerate
// with UPDATE_CONTRACT_FIXTURE=1 and re-run the Go contract test in the same
// change.
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';
import { jstangle } from '../../index';
import { buildAnalysisResultV2, type AnalysisResultV2 } from '..';

const INPUT_PATH = fileURLToPath(new URL('../../../testdata/contract/input.js', import.meta.url));
const FIXTURE_PATH = fileURLToPath(new URL('../../../testdata/contract/analysis-result.v2.json', import.meta.url));

const REGENERATE =
  'contract fixture missing or stale; regenerate with: UPDATE_CONTRACT_FIXTURE=1 bunx vitest run src/protocol/test/contractFixture.test.ts';

const RECORD_KINDS = [
  'httpRequest',
  'domFlow',
  'assetReference',
  'graphqlOperation',
  'websocket',
  'eventSource',
  'clientRoute',
  'browserSecurityFlow',
  'pathLiteral',
] as const;

const SOURCE_URL = 'https://contract.test/app.js';
const FILENAME = 'app.js';

/** Build the envelope the way the worker does, minus the fields that vary per run. */
async function buildEnvelope(): Promise<AnalysisResultV2> {
  const code = await readFile(INPUT_PATH, 'utf8');
  const result = await jstangle(code, {
    profile: 'full',
    scanId: 'contract-fixture',
    sourceUrl: SOURCE_URL,
    filename: FILENAME,
  });
  const built = buildAnalysisResultV2(result, result.analysisContext, {
    sourceUrl: SOURCE_URL,
    filename: FILENAME,
    artifacts: [],
  });
  // Round-trip through JSON so the comparison sees exactly what goes on the wire.
  const envelope = JSON.parse(JSON.stringify(built)) as AnalysisResultV2;
  envelope.tool = { version: 'contract', sourceHash: 'contract' };
  envelope.stats.durationMs = 0;
  for (const metric of envelope.stats.stageMetrics) metric.durationMs = 0;
  return envelope;
}

describe('analysis result contract fixture', () => {
  test('analysis result envelope matches the committed contract fixture', async () => {
    const envelope = await buildEnvelope();

    const kinds = new Set(envelope.records.map((record) => record.kind));
    for (const kind of RECORD_KINDS) {
      expect(kinds, `record kind ${kind} missing; recordCounts=${JSON.stringify(envelope.stats.recordCounts)}`).toContain(kind);
    }

    if (process.env.UPDATE_CONTRACT_FIXTURE === '1') {
      await writeFile(FIXTURE_PATH, `${JSON.stringify(envelope, null, 2)}\n`);
      return;
    }

    let text: string;
    try {
      text = await readFile(FIXTURE_PATH, 'utf8');
    } catch {
      throw new Error(REGENERATE);
    }
    expect(envelope, REGENERATE).toEqual(JSON.parse(text));
  });
});
