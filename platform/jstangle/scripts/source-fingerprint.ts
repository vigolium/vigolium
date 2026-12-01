#!/usr/bin/env bun

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { fingerprintInputs } from './fingerprint-inputs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export async function sourceFingerprint(): Promise<string> {
  // The helper binary is a Bun runtime plus the bundle, so the Bun that
  // compiles it is part of what the fingerprint identifies.
  if (typeof Bun === 'undefined') {
    throw new Error('source-fingerprint must run under bun: the Bun version is part of the fingerprint');
  }
  const hash = createHash('sha256');
  hash.update(`bun\0${Bun.version}\0`);
  for (const rel of await fingerprintInputs(root)) {
    hash.update(rel);
    hash.update('\0');
    hash.update(await readFile(join(root, rel)));
    hash.update('\0');
  }
  return `sha256:${hash.digest('hex')}`;
}

if (import.meta.main) process.stdout.write(`${await sourceFingerprint()}\n`);
