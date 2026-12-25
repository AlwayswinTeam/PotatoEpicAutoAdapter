/*
 * PotatoEpicAutoAdapter — High-level snapshot, source, and remote version adapter.
 * Copyright (C) 2026 AlwayswinTeam
 * Licensed under LGPL-3.0-or-later.
 */

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { extractBuildVersionFromHtml, hasAccountSigningWrapper, sliceSigningCode } from './slice.mjs';
import { executeSigningSlice, executeSigningSliceSync } from './sandbox.mjs';
import { createSigningHelpers, signingModule } from './runtime.mjs';

const BUNDLE_PATH = 'mods/xzguns/bundle.js';
const ACCOUNT_PATH = 'js/account.js';
const DEFAULT_CDN_BASE = 'https://www.bilibilitoy.com/toy/potatoepic/';

export const sha256Hex = (input) => createHash('sha256').update(input).digest('hex');
export const sha256Prefix8 = (input) => sha256Hex(input).slice(0, 16);

function responseText(bytes) {
  return Buffer.isBuffer(bytes) ? bytes.toString('utf8') : String(bytes);
}

/**
 * Extract pack entries (e.g. js/account.js inside js/pack3.js) without executing the pack.
 */
function extractPackAccountSource(packText) {
  const idx = packText.indexOf('"js/account.js"');
  if (idx === -1) return null;
  const startBracket = packText.lastIndexOf('[', idx);
  if (startBracket === -1) return null;
  // Locate the enclosing JSON array literal `[ ["js/...", "..."], ... ]` passed to the loader IIFE.
  const arrayStart = packText.indexOf('[[', Math.max(0, startBracket - 128));
  if (arrayStart === -1) return null;
  const tail = packText.slice(arrayStart);
  const endIdx = tail.lastIndexOf(']]');
  if (endIdx === -1) return null;
  try {
    const entries = JSON.parse(tail.slice(0, endIdx + 2));
    const found = entries.find((item) => Array.isArray(item) && item[0] === ACCOUNT_PATH && typeof item[1] === 'string');
    return found ? found[1] : null;
  } catch {
    return null;
  }
}

function buildBaseMetadata(version) {
  return {
    schemaVersion: 1,
    snapshotVersion: version,
    available: false,
    status: 'unavailable',
    extractionMode: 'dynamic-vm-slice',
    buildVersion: null,
    buildKey: null,
    algorithm: 'HMAC-SHA-256',
    keyEncoding: 'utf16-code-unit-low8',
    messageEncoding: 'utf16-code-unit-low8',
    pmMessage: 'String(message) + "|" + buildVersion',
    httpMessage: 'pathname + "|" + tokenTail + "|" + buildVersion',
    output: 'lowercase-hex-64',
    httpSigning: {
      enabled: false,
      signerExported: false,
      accountWrapper: false,
    },
    sources: [],
  };
}

/**
 * Adapt directly from in-memory source texts (async, executes unmodified sliced JS).
 */
export async function adaptFromSources({
  version = 'custom-v0',
  html,
  bundle,
  account = null,
  sources = null,
  timeout = 2000,
}) {
  const metadata = buildBaseMetadata(version);
  metadata.sources = sources ?? [
    { path: 'index.html', sha256: sha256Hex(html) },
    ...(bundle !== undefined && bundle !== null ? [{ path: BUNDLE_PATH, sha256: sha256Hex(bundle) }] : []),
    ...(account ? [{ path: ACCOUNT_PATH, sha256: sha256Hex(account) }] : []),
  ];

  let slice = null;
  let dynamic = null;
  try {
    if (!bundle) {
      metadata.reason = 'Gun bundle was not captured';
    } else {
      slice = sliceSigningCode(bundle);
      if (!slice) {
        metadata.reason = 'No pmSign kernel found in this build';
      } else {
        const buildVersion = extractBuildVersionFromHtml(html);
        dynamic = await executeSigningSlice(slice, buildVersion, { timeout });
        metadata.buildVersion = dynamic.buildVersion;
        metadata.buildKey = dynamic.buildKey;
        metadata.sliceStats = slice.stats;
        metadata.dynamicVerification = dynamic.verified;
        metadata.httpSigning.signerExported = dynamic.exported;
        metadata.httpSigning.accountWrapper = account ? hasAccountSigningWrapper(account) : false;
        metadata.httpSigning.enabled = metadata.httpSigning.signerExported && metadata.httpSigning.accountWrapper;
        metadata.available = true;
        metadata.status = 'available';
      }
    }
  } catch (error) {
    metadata.available = false;
    metadata.status = 'unsupported';
    metadata.buildKey = null;
    metadata.reason = error instanceof Error ? error.message : String(error);
  }

  return {
    metadata,
    slice,
    dynamic,
    helpers: createSigningHelpers(metadata),
    files: new Map([
      ['http-signing.json', JSON.stringify(metadata, null, 2) + '\n'],
      ['http-signing.mjs', signingModule(metadata)],
    ]),
  };
}

/**
 * Synchronous variant for drop-in compatibility with synchronous exporters.
 */
export function adaptFromSourcesSync({
  version = 'custom-v0',
  html,
  bundle,
  account = null,
  sources = null,
  timeout = 2000,
}) {
  const metadata = buildBaseMetadata(version);
  metadata.sources = sources ?? [
    { path: 'index.html', sha256: sha256Hex(html) },
    ...(bundle !== undefined && bundle !== null ? [{ path: BUNDLE_PATH, sha256: sha256Hex(bundle) }] : []),
    ...(account ? [{ path: ACCOUNT_PATH, sha256: sha256Hex(account) }] : []),
  ];

  let slice = null;
  let dynamic = null;
  try {
    if (!bundle) {
      metadata.reason = 'Gun bundle was not captured';
    } else {
      slice = sliceSigningCode(bundle);
      if (!slice) {
        metadata.reason = 'No pmSign kernel found in this build';
      } else {
        const buildVersion = extractBuildVersionFromHtml(html);
        dynamic = executeSigningSliceSync(slice, buildVersion, { timeout });
        metadata.buildVersion = dynamic.buildVersion;
        metadata.buildKey = dynamic.buildKey;
        metadata.sliceStats = slice.stats;
        metadata.dynamicVerification = dynamic.verified;
        metadata.httpSigning.signerExported = dynamic.exported;
        metadata.httpSigning.accountWrapper = account ? hasAccountSigningWrapper(account) : false;
        metadata.httpSigning.enabled = metadata.httpSigning.signerExported && metadata.httpSigning.accountWrapper;
        metadata.available = true;
        metadata.status = 'available';
      }
    }
  } catch (error) {
    metadata.available = false;
    metadata.status = 'unsupported';
    metadata.buildKey = null;
    metadata.reason = error instanceof Error ? error.message : String(error);
  }

  return {
    metadata,
    slice,
    dynamic,
    helpers: createSigningHelpers(metadata),
    files: new Map([
      ['http-signing.json', JSON.stringify(metadata, null, 2) + '\n'],
      ['http-signing.mjs', signingModule(metadata)],
    ]),
  };
}

function readSnapshotInputs(directory, manifest) {
  const manifestObj = manifest ?? JSON.parse(fs.readFileSync(path.join(directory, 'manifest.json'), 'utf8'));
  if (!/^\d+-v\d+$/.test(manifestObj.version)) throw new Error('Invalid snapshot version');

  const verifiedFile = (record) => {
    if (!record || (!record.sha256 && !record.sha256_8)) throw new Error('Signing input has no recorded digest');
    const file = path.join(directory, record.document ? 'index.html' : 'files/' + record.path);
    const bytes = fs.readFileSync(file);
    if ((record.sha256 && sha256Hex(bytes) !== record.sha256) || (record.sha256_8 && sha256Prefix8(bytes) !== record.sha256_8)) {
      throw new Error('Signing input differs from manifest: ' + record.path);
    }
    return { text: responseText(bytes), proof: { path: record.path, sha256: sha256Hex(bytes) } };
  };

  const sources = [];
  const doc = verifiedFile(manifestObj.files.find((r) => r.document));
  sources.push(doc.proof);

  const bundleRecord = manifestObj.files.find((f) => f.path === BUNDLE_PATH && !f.asset);
  const bundle = bundleRecord ? verifiedFile(bundleRecord) : null;
  if (bundle) sources.push(bundle.proof);

  const accounts = [];
  const accountRecord = manifestObj.files.find((f) => f.path === ACCOUNT_PATH && !f.asset);
  if (accountRecord) {
    const account = verifiedFile(accountRecord);
    sources.push(account.proof);
    accounts.push(account.text);
  }
  for (const file of manifestObj.files.filter(
    (f) => /(?:^|\/)pack\d+\.js$/.test(f.path) && Object.hasOwn(f.sources || manifestObj.sources?.[f.path] || {}, ACCOUNT_PATH),
  )) {
    const pack = verifiedFile(file);
    sources.push(pack.proof);
    const extracted = extractPackAccountSource(pack.text);
    if (!extracted) throw new Error('Recorded account.js is absent from its pack');
    accounts.push(extracted);
  }
  if (accounts.length > 1) throw new Error('Ambiguous account.js signing wrappers');

  return {
    version: manifestObj.version,
    html: doc.text,
    bundle: bundle?.text ?? null,
    account: accounts[0] ?? null,
    sources,
  };
}

/**
 * Adapt a local auto-dumper snapshot directory (async).
 */
export async function adaptSnapshot(directory, manifest = null, options = {}) {
  const inputs = readSnapshotInputs(directory, manifest);
  return adaptFromSources({ ...inputs, ...options });
}

/**
 * Adapt a local auto-dumper snapshot directory (sync).
 */
export function adaptSnapshotSync(directory, manifest = null, options = {}) {
  const inputs = readSnapshotInputs(directory, manifest);
  return adaptFromSourcesSync({ ...inputs, ...options });
}

/**
 * Dynamically fetch ONLY index.html, mods/xzguns/bundle.js, and js/account.js for a
 * remote PotatoEpic version, verify their SHA-256 hashes, and extract live HTTP signing.
 */
export async function adaptRemoteVersion(
  version,
  { baseUrl = DEFAULT_CDN_BASE, fetchImpl = globalThis.fetch, timeout = 30000 } = {},
) {
  if (!/^\d+-v\d+$/.test(version)) throw new Error(`Invalid PotatoEpic version: ${version}`);
  if (typeof fetchImpl !== 'function') throw new Error('fetch is unavailable in this environment');

  const root = `${baseUrl.replace(/\/+$/, '')}/${version}/`;
  const fetchText = async (rel, optional = false) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const res = await fetchImpl(root + rel, {
        signal: controller.signal,
        headers: {
          'user-agent': 'Mozilla/5.0',
          referer: 'https://www.bilibili.com/toy/potatoepic/index.html',
        },
      });
      if (!res.ok) {
        if (optional && res.status === 404) return null;
        throw new Error(`HTTP ${res.status} fetching ${rel}`);
      }
      const bytes = Buffer.from(await res.arrayBuffer());
      return { text: bytes.toString('utf8'), proof: { path: rel, sha256: sha256Hex(bytes) } };
    } finally {
      clearTimeout(timer);
    }
  };

  const [doc, bundle, account] = await Promise.all([
    fetchText('index.html'),
    fetchText(BUNDLE_PATH),
    fetchText(ACCOUNT_PATH, true),
  ]);

  const sources = [doc.proof, bundle.proof, ...(account ? [account.proof] : [])];
  return adaptFromSources({
    version,
    html: doc.text,
    bundle: bundle.text,
    account: account?.text ?? null,
    sources,
  });
}

/**
 * Write http-signing.json and http-signing.mjs into a snapshot directory.
 */
export function writeSigningArtifacts(directory, result) {
  let changed = false;
  for (const [name, text] of result.files) {
    const target = path.join(directory, name);
    if (fs.existsSync(target) && fs.readFileSync(target, 'utf8') === text) continue;
    const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, text, 'utf8');
    fs.renameSync(tmp, target);
    changed = true;
  }
  return changed;
}
