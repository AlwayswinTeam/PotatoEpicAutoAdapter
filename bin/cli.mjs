#!/usr/bin/env node
/*
 * PotatoEpicAutoAdapter CLI
 * Copyright (C) 2026 AlwayswinTeam
 * Licensed under LGPL-3.0-or-later.
 */

import fs from 'node:fs';
import path from 'node:path';
import { adaptRemoteVersion, adaptSnapshot, writeSigningArtifacts } from '../src/adapter.mjs';

const USAGE = `PotatoEpicAutoAdapter — Dynamic JS HTTP Signing & SHA-256 Auto-Adapter (LGPL-3.0)

Usage:
  potatoepic-auto-adapter --snapshot <dir> [--write] [--sign-path /api/account/me] [--pt <8hex>] [--hash-text <text>] [--export-slice <file>]
  potatoepic-auto-adapter --version <57267118414848-v146847> [--sign-path /api/account/me] [--pt <8hex>] [--hash-text <text>] [--export-slice <file>]

Options:
  --snapshot <dir>      Adapt from a local snapshot directory (verifying manifest SHA-256)
  --version <ver>       Fetch only index.html, mods/xzguns/bundle.js & js/account.js from CDN
  --base-url <url>      Override CDN base URL (default: bilibili toy CDN)
  --write               Write http-signing.json and http-signing.mjs into --snapshot dir
  --sign-path <path>    Dynamically invoke game JS to compute { pv, pt, ps } for pathname
  --pt <8hex>           Optional 8-char lowercase hex token tail for --sign-path
  --hash-text <text>    Compute SHA-256 via the game's dynamically executed JS kernel
  --export-slice <file> Write the extracted minimal signing JS slice to a file for audit
  -h, --help            Show this help message
`;

function parseArgs(argv) {
  const opts = {
    snapshot: null,
    version: null,
    baseUrl: undefined,
    write: false,
    signPath: null,
    pt: '',
    hashText: null,
    exportSlice: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      console.log(USAGE);
      process.exit(0);
    } else if (arg === '--snapshot') opts.snapshot = path.resolve(argv[++i]);
    else if (arg === '--version') opts.version = argv[++i];
    else if (arg === '--base-url') opts.baseUrl = argv[++i];
    else if (arg === '--write') opts.write = true;
    else if (arg === '--sign-path') opts.signPath = argv[++i];
    else if (arg === '--pt') opts.pt = argv[++i];
    else if (arg === '--hash-text') opts.hashText = argv[++i];
    else if (arg === '--export-slice') opts.exportSlice = path.resolve(argv[++i]);
    else throw new Error(`Unknown option: ${arg}`);
  }
  if (!opts.snapshot && !opts.version) throw new Error('Specify --snapshot <dir> or --version <ver>');
  if (opts.snapshot && opts.version) throw new Error('Choose either --snapshot or --version, not both');
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const result = opts.snapshot
    ? await adaptSnapshot(opts.snapshot)
    : await adaptRemoteVersion(opts.version, opts.baseUrl ? { baseUrl: opts.baseUrl } : {});

  if (opts.exportSlice && result.slice) {
    fs.mkdirSync(path.dirname(opts.exportSlice), { recursive: true });
    fs.writeFileSync(opts.exportSlice, result.slice.asyncCode, 'utf8');
  }

  let written = false;
  if (opts.write) {
    if (!opts.snapshot) throw new Error('--write requires --snapshot <dir>');
    written = writeSigningArtifacts(opts.snapshot, result);
  }

  if (result.metadata.status === 'unsupported') {
    console.error(`Adapter failed: ${result.metadata.reason}`);
    process.exitCode = 1;
    return;
  }

  const output = {
    version: result.metadata.snapshotVersion,
    status: result.metadata.status,
    extractionMode: result.metadata.extractionMode,
    buildVersion: result.metadata.buildVersion,
    buildKey: result.metadata.buildKey,
    httpSigning: result.metadata.httpSigning,
    sources: result.metadata.sources,
    sliceStats: result.metadata.sliceStats ?? null,
    dynamicVerification: result.metadata.dynamicVerification ?? null,
    ...(opts.write ? { written } : {}),
  };

  if (opts.signPath && result.dynamic) {
    output.httpSignature = await result.dynamic.invoke.signHttp(opts.signPath, opts.pt);
  }
  if (opts.hashText !== null && result.dynamic) {
    output.sha256 = {
      input: opts.hashText,
      hex: result.dynamic.invoke.sha256Hex(opts.hashText),
    };
  }

  console.log(JSON.stringify(output, null, 2));
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
