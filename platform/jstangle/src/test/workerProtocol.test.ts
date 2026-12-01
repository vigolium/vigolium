import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, test } from 'vitest';
import { runWorker } from '../worker';
import {
  FrameProtocolError, FrameReader, writeFrame,
  type WorkerHelloRecord, type WorkerResultRecord,
} from '../protocol';

// Characterization tests for how runWorker treats malformed and failing jobs.
// src/protocol/test/workerRejection.test.ts already pins an unsupported
// profile, a declared length over the ceiling, a content frame shorter than
// declared, a missing artifactDir and an unknown message type; those cases are
// not repeated here.

/** 'frame' = answered with a failed workerResult and the worker lives on; 'rejected' = runWorker rejects. */
const INVALID_REQUEST_OUTCOME: 'frame' | 'rejected' = 'frame';
const LENGTH_MISMATCH_OUTCOME: 'frame' | 'rejected' = 'frame';
/** A message the worker cannot address a reply to (no usable job id) still ends the loop. */
const INVALID_HEADER_OUTCOME: 'frame' | 'rejected' = 'rejected';

type Outcome =
  | { kind: 'frame'; response: WorkerResultRecord }
  | { kind: 'rejected'; error: unknown }
  | { kind: 'ended' };

const cleanup: string[] = [];
afterEach(async () => {
  await Promise.all(cleanup.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

async function startWorker() {
  const artifactDir = await mkdtemp(join(tmpdir(), 'jstangle-worker-proto-'));
  cleanup.push(artifactDir);
  const input = new PassThrough();
  const output = new PassThrough();
  const responses = new FrameReader(output);
  const worker = runWorker(input, output);
  worker.catch(() => {}); // observed through send(); avoids an unhandled rejection
  const hello = await responses.readJSON<WorkerHelloRecord>();
  expect(hello?.type).toBe('workerHello');

  const job = (patch: Record<string, unknown> = {}, content = Buffer.from("fetch('/api/ok')")) => ({
    request: {
      type: 'analyze', id: 'job-1', profile: 'endpoints', artifactDir,
      contentLength: content.length, limits: { maxOutputBytes: 1024 * 1024 }, ...patch,
    },
    content,
  });
  const send = async (item: { request: unknown; content: Buffer }): Promise<Outcome> => {
    await writeFrame(input, item.request);
    await writeFrame(input, item.content);
    return Promise.race<Outcome>([
      responses.readJSON<WorkerResultRecord>().then(
        (response): Outcome => (response ? { kind: 'frame', response } : { kind: 'ended' })),
      worker.then((): Outcome => ({ kind: 'ended' }), (error): Outcome => ({ kind: 'rejected', error })),
    ]);
  };
  return { artifactDir, input, worker, job, send };
}

function expectInvalid(outcome: Outcome, expected: 'frame' | 'rejected'): void {
  expect(outcome.kind).toBe(expected);
  if (outcome.kind === 'frame') {
    expect(outcome.response.completion.status).toBe('failed');
    expect(outcome.response.error).toBeDefined();
    // A refused request, not an analysis that happened to throw.
    expect(outcome.response.error?.code).toBe('invalid_request');
    expect(outcome.response.completion.reasonCode).toBe('invalid_request');
  }
  if (outcome.kind === 'rejected') expect(outcome.error).toBeInstanceOf(FrameProtocolError);
}

describe('worker protocol failure paths', () => {
  test.each<[string, Record<string, unknown>]>([
    ['an unsupported rewrite level', { rewriteLevel: 'max' }],
    ['a negative content length', { contentLength: -1 }],
    ['a fractional content length', { contentLength: 1.5 }],
  ])('%s is refused as an invalid request', async (_label, patch) => {
    const { job, send } = await startWorker();
    expectInvalid(await send(job(patch)), INVALID_REQUEST_OUTCOME);
  }, 20_000);

  test.each<[string, Record<string, unknown>]>([
    ['an empty job id', { id: '' }],
    ['a 257-character job id', { id: 'x'.repeat(257) }],
  ])('%s ends the worker with a protocol error', async (_label, patch) => {
    const { job, send } = await startWorker();
    expectInvalid(await send(job(patch)), INVALID_HEADER_OUTCOME);
  }, 20_000);

  test('a content frame longer than the declared length is refused as an invalid request', async () => {
    const { job, send } = await startWorker();
    expectInvalid(await send(job({ contentLength: 3 })), LENGTH_MISMATCH_OUTCOME);
  }, 20_000);

  test('a request with no content frame ends the worker with a protocol error', async () => {
    const { input, worker, job } = await startWorker();
    await writeFrame(input, job().request);
    input.end();
    await expect(worker).rejects.toBeInstanceOf(FrameProtocolError);
    await expect(worker).rejects.toThrow(/has no content frame/);
  }, 20_000);

  test('a job whose analysis throws is answered as failed and the worker keeps serving', async () => {
    const { job, send } = await startWorker();
    // 1024 bytes is smaller than the envelope's own metadata, so fitEnvelope throws inside the job.
    const failed = await send(job({ id: 'job-fail', limits: { maxOutputBytes: 1024 } }));
    expect(failed.kind).toBe('frame');
    if (failed.kind !== 'frame') return;
    expect(failed.response.id).toBe('job-fail');
    expect(failed.response.error?.code).toBe('internal_analysis_error');
    expect(failed.response.completion.status).toBe('failed');
    expect(failed.response.completion.reasonCode).toBe('internal_analysis_error');

    const after = await send(job({ id: 'job-after' }));
    expect(after.kind).toBe('frame');
    if (after.kind !== 'frame') return;
    expect(after.response.id).toBe('job-after');
    expect(after.response.completion.status).toBe('complete');
  }, 20_000);

  test('a failing artifact write degrades the job to partial', async () => {
    const { artifactDir, job, send } = await startWorker();
    const notADirectory = join(artifactDir, 'not-a-dir');
    await writeFile(notADirectory, 'occupied');
    const outcome = await send(job({ id: 'job-art', profile: 'legacy', artifactDir: notADirectory }));
    expect(outcome.kind).toBe('frame');
    if (outcome.kind !== 'frame') return;
    expect(outcome.response.id).toBe('job-art');
    expect(outcome.response.completion.status).toBe('partial');
    expect(outcome.response.result?.diagnostics.map((d) => d.code)).toContain('artifact_write_failed');
  }, 20_000);

  test('end of input ends the worker cleanly', async () => {
    const { input, worker } = await startWorker();
    input.end();
    await expect(worker).resolves.toBeUndefined();
  }, 20_000);
});
