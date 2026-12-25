/*
 * PotatoEpicAutoAdapter — Isolated VM dynamic execution & cryptographic verifier.
 * Copyright (C) 2026 AlwayswinTeam
 * Licensed under LGPL-3.0-or-later.
 */

import vm from 'node:vm';
import { createHash, createHmac } from 'node:crypto';

const DEFAULT_TIMEOUT_MS = 2000;

function referenceLowBytes(value) {
  const text = String(value);
  const bytes = Buffer.alloc(text.length);
  for (let i = 0; i < text.length; i++) bytes[i] = text.charCodeAt(i) & 255;
  return bytes;
}

function referenceSha256Bytes(bytes) {
  return Array.from(createHash('sha256').update(Buffer.from(bytes)).digest());
}

function referenceHmacHex(key, message) {
  return createHmac('sha256', referenceLowBytes(key)).update(referenceLowBytes(message)).digest('hex');
}

const SHA256_TEST_VECTORS = [
  [],
  [0x61, 0x62, 0x63], // "abc"
  Array.from({ length: 55 }, (_, i) => i & 255),
  Array.from({ length: 56 }, (_, i) => (i * 3) & 255),
  Array.from({ length: 63 }, (_, i) => (i * 7) & 255),
  Array.from({ length: 64 }, (_, i) => (i * 11) & 255),
  Array.from({ length: 65 }, (_, i) => (i * 13) & 255),
  Array.from({ length: 120 }, (_, i) => (i * 17) & 255),
  Array.from({ length: 128 }, (_, i) => (i * 19) & 255),
  Array.from({ length: 256 }, (_, i) => i),
];

const BYTES_TEST_STRINGS = [
  '',
  'abc123',
  '中😀',
  String.fromCharCode(...Array.from({ length: 256 }, (_, i) => i)),
];

const SIGN_TEST_MESSAGES = [
  '',
  '/api/account/me|',
  '/api/account/me|1234abcd',
  '/api/中文|😀',
  'x'.repeat(55),
  'x'.repeat(56),
  'x'.repeat(64),
  'x'.repeat(128),
];

function arraysEqual(a, b) {
  if (!Array.isArray(a) && !(a instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  for (let i = 0; i < b.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function createIsolatedContext(buildVersion) {
  const sandboxSelf = { POTATO_VER: buildVersion };
  return vm.createContext(
    {
      self: sandboxSelf,
      window: sandboxSelf,
    },
    {
      name: 'potatoepic-auto-adapter-sandbox',
      codeGeneration: {
        strings: false,
        wasm: false,
      },
    },
  );
}

function validateExtractedIdentity(adapter, expectedBuildVersion) {
  if (!adapter || typeof adapter !== 'object') {
    throw new Error('Dynamic signing slice did not export adapter handle');
  }
  if (adapter.buildVersion !== expectedBuildVersion) {
    throw new Error(`Dynamic buildVersion mismatch: expected ${expectedBuildVersion}, got ${adapter.buildVersion}`);
  }
  if (typeof adapter.buildKey !== 'string') {
    throw new Error('Dynamic buildKey is not a string');
  }
  if (adapter.buildKey.startsWith('@')) {
    throw new Error('Signing key is an unresolved build placeholder');
  }
  if (!/^[\x20-\x7e]{32}$/.test(adapter.buildKey)) {
    throw new Error('Expected a 32-character ASCII build key');
  }
  if (typeof adapter.sha256 !== 'function') throw new Error('Dynamic sha256 kernel is not callable');
  if (typeof adapter.bytesOf !== 'function') throw new Error('Dynamic bytesOf kernel is not callable');
  if (typeof adapter.pmSign !== 'function') throw new Error('Dynamic pmSign kernel is not callable');
}

function verifySha256AndBytesOf(adapter) {
  for (const vector of SHA256_TEST_VECTORS) {
    const actual = adapter.sha256(vector.slice());
    const expected = referenceSha256Bytes(vector);
    if (!arraysEqual(actual, expected)) {
      throw new Error(`Dynamic SHA-256 verification failed on ${vector.length}-byte vector`);
    }
  }
  for (const text of BYTES_TEST_STRINGS) {
    const actual = adapter.bytesOf(text);
    const expected = Array.from(referenceLowBytes(text));
    if (!arraysEqual(actual, expected)) {
      throw new Error(`Dynamic low-byte encoding verification failed on ${text.length}-char string`);
    }
  }
}

/**
 * Execute the minimal signing JS slice asynchronously inside a locked-down VM
 * sandbox, dynamically invoking the game's own sha256, bytesOf, pmSign, and
 * self.__opsg.sign functions and verifying them against reference crypto.
 */
export async function executeSigningSlice(slice, buildVersion, { timeout = DEFAULT_TIMEOUT_MS } = {}) {
  const context = createIsolatedContext(buildVersion);
  vm.runInContext(slice.asyncCode, context, { timeout, filename: 'potatoepic-signing-slice.js' });
  const adapter = context.__POTATO_ADAPTER__;
  validateExtractedIdentity(adapter, buildVersion);
  verifySha256AndBytesOf(adapter);

  for (const msg of SIGN_TEST_MESSAGES) {
    const actual = await adapter.pmSign(msg);
    const expected = referenceHmacHex(adapter.buildKey, `${msg}|${buildVersion}`);
    if (actual !== expected) {
      throw new Error(`Dynamic HMAC-SHA-256 verification failed on message length ${msg.length}`);
    }
  }

  let opsgVerified = false;
  if (slice.exported) {
    if (!adapter.opsg || adapter.opsg.v !== buildVersion || typeof adapter.opsg.sign !== 'function') {
      throw new Error('Dynamic self.__opsg export is invalid');
    }
    const sample = await adapter.opsg.sign('/api/account/me', '1234abcd');
    const expected = referenceHmacHex(adapter.buildKey, `/api/account/me|1234abcd|${buildVersion}`);
    if (sample !== expected) {
      throw new Error('Dynamic self.__opsg.sign verification failed');
    }
    opsgVerified = true;
  }

  return {
    buildVersion: adapter.buildVersion,
    buildKey: adapter.buildKey,
    exported: slice.exported && opsgVerified,
    verified: {
      sha256Vectors: SHA256_TEST_VECTORS.length,
      bytesVectors: BYTES_TEST_STRINGS.length,
      hmacVectors: SIGN_TEST_MESSAGES.length,
      opsgVerified,
    },
    invoke: {
      sha256Bytes: (bytes) => Array.from(adapter.sha256(Array.from(bytes))),
      sha256Hex: (input) => {
        const bytes = typeof input === 'string' ? Array.from(Buffer.from(input, 'utf8')) : Array.from(input);
        return Buffer.from(adapter.sha256(bytes)).toString('hex');
      },
      bytesOf: (text) => Array.from(adapter.bytesOf(String(text))),
      pmSign: (message) => Promise.resolve(adapter.pmSign(String(message))),
      signHttp: async (pathname, tokenTail = '') => {
        if (typeof pathname !== 'string' || !pathname.startsWith('/')) {
          throw new Error('A pathname starting with / is required');
        }
        if (typeof tokenTail !== 'string' || (tokenTail !== '' && !/^[0-9a-f]{8}$/.test(tokenTail))) {
          throw new Error('pt must be empty or eight lowercase hexadecimal characters');
        }
        const ps = adapter.opsg?.sign
          ? await adapter.opsg.sign(pathname, tokenTail)
          : await adapter.pmSign(`${pathname}|${tokenTail}`);
        return { pv: adapter.buildVersion, pt: tokenTail, ps };
      },
    },
  };
}

/**
 * Synchronous variant for callers like auto-dumper that must return synchronously.
 * Requires the game's pmSign function to contain no `await` expressions.
 */
export function executeSigningSliceSync(slice, buildVersion, { timeout = DEFAULT_TIMEOUT_MS } = {}) {
  if (!slice.syncCode) {
    throw new Error('Signing function uses await and requires async execution');
  }
  const context = createIsolatedContext(buildVersion);
  vm.runInContext(slice.syncCode, context, { timeout, filename: 'potatoepic-signing-slice-sync.js' });
  const adapter = context.__POTATO_ADAPTER__;
  validateExtractedIdentity(adapter, buildVersion);
  verifySha256AndBytesOf(adapter);

  for (const msg of SIGN_TEST_MESSAGES) {
    const actual = adapter.pmSign(msg);
    const expected = referenceHmacHex(adapter.buildKey, `${msg}|${buildVersion}`);
    if (actual !== expected) {
      throw new Error(`Dynamic HMAC-SHA-256 verification failed on message length ${msg.length}`);
    }
  }

  let opsgVerified = false;
  if (slice.exported) {
    if (!adapter.opsg || adapter.opsg.v !== buildVersion || typeof adapter.opsg.sign !== 'function') {
      throw new Error('Dynamic self.__opsg export is invalid');
    }
    const sample = adapter.opsg.sign('/api/account/me', '1234abcd');
    const expected = referenceHmacHex(adapter.buildKey, `/api/account/me|1234abcd|${buildVersion}`);
    if (sample !== expected) {
      throw new Error('Dynamic self.__opsg.sign verification failed');
    }
    opsgVerified = true;
  }

  return {
    buildVersion: adapter.buildVersion,
    buildKey: adapter.buildKey,
    exported: slice.exported && opsgVerified,
    verified: {
      sha256Vectors: SHA256_TEST_VECTORS.length,
      bytesVectors: BYTES_TEST_STRINGS.length,
      hmacVectors: SIGN_TEST_MESSAGES.length,
      opsgVerified,
    },
  };
}
