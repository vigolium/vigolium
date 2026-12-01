import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { afterEach, describe, expect, test } from 'vitest';
import { runWorker } from '../../worker';
import {
  FrameProtocolError,
  FrameReader,
  writeFrame,
  type WorkerAnalyzeRequest,
  type WorkerHelloRecord,
  type WorkerResultRecord,
} from '..';

const cleanup: string[] = [];
afterEach(async () => {
  await Promise.all(cleanup.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

async function startWorker() {
  const artifactDir = await mkdtemp(join(tmpdir(), 'jstangle-worker-test-'));
  cleanup.push(artifactDir);
  const input = new PassThrough();
  const output = new PassThrough();
  const responses = new FrameReader(output);
  const worker = runWorker(input, output);
  const hello = await responses.readJSON<WorkerHelloRecord>();
  expect(hello?.type).toBe('workerHello');

  /** Write one request frame and its content frame; return the worker's reply. */
  async function send(request: WorkerAnalyzeRequest, content: Buffer): Promise<WorkerResultRecord> {
    await writeFrame(input, request);
    await writeFrame(input, content);
    const response = await responses.readJSON<WorkerResultRecord>();
    if (response === null) throw new Error(`worker closed its output before answering ${request.id}`);
    return response;
  }

  return { artifactDir, input, responses, worker, send };
}

type StartedWorker = Awaited<ReturnType<typeof startWorker>>;

function expectInvalidRequest(response: WorkerResultRecord, id: string): void {
  expect(response.id).toBe(id);
  expect(response.completion.status).toBe('failed');
  expect(response.completion.reasonCode).toBe('invalid_request');
  expect(response.result).toBeUndefined();
}

/** The worker that refused a job must still run the next one, then stop cleanly. */
async function expectStillServes({ artifactDir, input, worker, send }: StartedWorker): Promise<void> {
  const content = Buffer.from("fetch('/api/after-rejection')");
  const response = await send({
    type: 'analyze', id: 'job-after-rejection', profile: 'endpoints', artifactDir,
    contentLength: content.length, limits: { maxOutputBytes: 1024 * 1024 },
  }, content);
  expect(response.id).toBe('job-after-rejection');
  expect(response.completion.status).toBe('complete');
  await writeFrame(input, { type: 'shutdown' });
  await worker;
}

describe('worker request rejection', () => {
  test('an unsupported profile is answered as failed and the worker keeps serving', async () => {
    const started = await startWorker();
    const content = Buffer.from("fetch('/api/alpha')");
    const response = await started.send({
      type: 'analyze', id: 'job-bad-profile', profile: 'nope' as never, artifactDir: started.artifactDir,
      contentLength: content.length,
    }, content);
    expectInvalidRequest(response, 'job-bad-profile');
    await expectStillServes(started);
  });

  test('a declared length over the ceiling is answered as failed', async () => {
    const started = await startWorker();
    const response = await started.send({
      type: 'analyze', id: 'job-over-ceiling', profile: 'endpoints', artifactDir: started.artifactDir,
      contentLength: 16 * 1024 * 1024 + 1,
    }, Buffer.from('12345'));
    expectInvalidRequest(response, 'job-over-ceiling');
    await expectStillServes(started);
  });

  test('a content frame shorter than the declared length is answered as failed', async () => {
    const started = await startWorker();
    const response = await started.send({
      type: 'analyze', id: 'job-length-mismatch', profile: 'endpoints', artifactDir: started.artifactDir,
      contentLength: 5,
    }, Buffer.from('abc'));
    expectInvalidRequest(response, 'job-length-mismatch');
    await expectStillServes(started);
  });

  test('a missing artifactDir is answered as failed', async () => {
    const started = await startWorker();
    const content = Buffer.from("fetch('/api/alpha')");
    const response = await started.send({
      type: 'analyze', id: 'job-no-artifact-dir', profile: 'endpoints', artifactDir: '',
      contentLength: content.length,
    }, content);
    expectInvalidRequest(response, 'job-no-artifact-dir');
    await expectStillServes(started);
  });

  test('an unknown message type still ends the worker', async () => {
    const { input, worker } = await startWorker();
    // Subscribe before writing so the rejection is never momentarily unhandled.
    const rejected = expect(worker).rejects.toBeInstanceOf(FrameProtocolError);
    await writeFrame(input, { type: 'bogus' });
    await rejected;
  });

  test('an input above the old 10 MiB limit is accepted', async () => {
    const started = await startWorker();
    const content = Buffer.from('var s="' + 'a'.repeat(11 * 1024 * 1024) + '";');
    const response = await started.send({
      type: 'analyze', id: 'job-above-old-limit', profile: 'beautify', beautify: true,
      artifactDir: started.artifactDir, contentLength: content.length,
      limits: { maxOutputBytes: 1024 * 1024 },
    }, content);
    expect(response.id).toBe('job-above-old-limit');
    expect(response.completion.reasonCode).not.toBe('invalid_request');
    expect(response.error?.code).not.toBe('invalid_request');
    await writeFrame(started.input, { type: 'shutdown' });
    await started.worker;
  }, 60_000);
});
