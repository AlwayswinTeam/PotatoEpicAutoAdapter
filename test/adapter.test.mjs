import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import {
  adaptFromSources,
  adaptFromSourcesSync,
  extractBuildVersionFromHtml,
  sliceSigningCode,
  executeSigningSlice,
} from '../src/index.mjs';

const BUILD_VER = '20261225-test-0001';
const BUILD_KEY = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';

const HTML_DOC = `<!doctype html><html><head><script>self.POTATO=true;self.POTATO_VER=${JSON.stringify(BUILD_VER)};</script></head></html>`;
const ACCOUNT_JS = `async function opsgUrl(url){ return url; }`;

function makeObfuscatedBundle({
  mutateHmac = false,
  mutateSha = false,
  mutateBytes = false,
  mutateTable = false,
  escapeTable = false,
  reorderHelper = false,
  exportOpsg = true,
  placeholderKey = false,
  dynamicKey = false,
} = {}) {
  const keyExpr = dynamicKey
    ? 'makeSecretKey()'
    : placeholderKey
      ? JSON.stringify('@'.repeat(32))
      : `t.join(t.p1 + t.p2, t.p3 + "6d7e8f90")`;
  return `(() => {
    globalThis.__UNTRUSTED_TOPLEVEL__ = true;
    const t = {
      p1: "a1b2c3d4",
      p2: "e5f60718",
      p3: "293a4b5c",
      join: function(a, b) { return a + b; },
      eq: function(a, b) { return a === b; },
      neq: function(a, b) { return a !== b; },
      lt: function(a, b) { return a < b; },
      gt: function(a, b) { return a > b; },
      xor: function(a, b) { return a ^ b; },
      and: function(a, b) { return a & b; },
      or: function(a, b) { return a | b; },
      call1: function(f, x) { return f(x); },
      callLong: function(f, x) { return ${reorderHelper ? 'x(f)' : 'f(x)'}; },
      unusedSideEffectFree: "decoy"
    };
    (() => {
      const e = {
        add: function(a, b) { return t.join(a, b); },
        and: function(a, b) { return t.and(a, b); },
        xor: function(a, b) { return t.xor(a, b); },
        or: function(a, b) { return t.or(a, b); },
        lt: function(a, b) { return t.lt(a, b); },
        gt: function(a, b) { return t.gt(a, b); },
        call1: function(f, x) { return t.call1(f, x); }
      };
      ${mutateTable ? 'e.add = () => 0;' : ''}
      ${escapeTable ? 'leakTable(e);' : ''}
      const ver = t.eq(typeof self.POTATO_VER, "string") ? self.POTATO_VER : "";
      const key = ${keyExpr};
      function sha(arr) {
        const K = [], H = [${mutateSha ? 1779033704 : 1779033703}, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225];
        for (let p = 2, i = 0; e.lt(i, 64); p++) {
          let ok = true;
          for (let d = 2; d * d <= p; d++) if (p % d === 0) { ok = false; break; }
          if (ok) K[i++] = (Math.pow(p, 1 / 3) % 1) * 4294967296 | 0;
        }
        const len = arr.length, m = arr.concat([128]);
        while (m.length % 64 !== 56) m.push(0);
        for (let i = 7; i >= 0; i--) m.push(i > 3 ? 0 : ((len * 8) >>> (i * 8)) & 255);
        const w = new Array(64), rr = (x, n) => (x >>> n) | (x << (32 - n));
        for (let i = 0; e.lt(i, m.length); i += 64) {
          for (let j = 0; j < 16; j++) w[j] = (m[i + j * 4] << 24) | (m[i + j * 4 + 1] << 16) | (m[i + j * 4 + 2] << 8) | m[i + j * 4 + 3];
          for (let j = 16; j < 64; j++) {
            const s0 = rr(w[j - 15], 7) ^ rr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
            const s1 = rr(w[j - 2], 17) ^ rr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
            w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
          }
          let [a, b, c, d, f, g, h, k] = H;
          for (let j = 0; j < 64; j++) {
            const t1 = (k + (rr(f, 6) ^ rr(f, 11) ^ rr(f, 25)) + ((f & g) ^ (~f & h)) + K[j] + w[j]) | 0;
            const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
            k = h; h = g; g = f; f = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
          }
          H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
          H[4] = (H[4] + f) | 0; H[5] = (H[5] + g) | 0; H[6] = (H[6] + h) | 0; H[7] = (H[7] + k) | 0;
        }
        const out = [];
        for (const v of H) out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
        return out;
      }
      const toBytes = (str) => {
        const res = [];
        for (let i = 0; i < str.length; i++) res.push(e.and(str.charCodeAt(i), ${mutateBytes ? 254 : 255}));
        return res;
      };
      async function signer(msg) {
        if (!ver || t.eq(key.charAt(0), "@")) return "";
        let k = e.call1(toBytes, key);
        if (e.gt(k.length, 64)) k = t.callLong(sha, k);
        while (e.lt(k.length, 64)) k.push(0);
        const dig = sha(k.map(b => ${mutateHmac ? 91 : 92} ^ b).concat(sha(k.map(b => 54 ^ b).concat(toBytes(String(msg) + "|" + ver)))));
        let hex = "";
        for (const b of dig) hex += (b < 16 ? "0" : "") + b.toString(16);
        return hex;
      }
      ${exportOpsg ? 'ver && t.neq(key.charAt(0), "@") && !self.__opsg && (self.__opsg = { v: ver, sign: (a, b) => signer(a + "|" + b) });' : ''}
    })();
  })();`;
}

test('extracts POTATO_VER statically from index.html while ignoring comments and functions', () => {
  const html = `<script>// self.POTATO_VER="wrong"\nfunction f(){self.POTATO_VER="wrong2";} self.POTATO_VER=${JSON.stringify(BUILD_VER)};</script>`;
  assert.equal(extractBuildVersionFromHtml(html), BUILD_VER);
});

test('dynamically slices and invokes obfuscated signing JS without executing surrounding bundle code', async () => {
  const bundle = makeObfuscatedBundle();
  const result = await adaptFromSources({
    version: '12345-v999',
    html: HTML_DOC,
    bundle,
    account: ACCOUNT_JS,
  });
  assert.equal(globalThis.__UNTRUSTED_TOPLEVEL__, undefined);
  assert.equal(result.metadata.status, 'available');
  assert.equal(result.metadata.available, true);
  assert.equal(result.metadata.buildVersion, BUILD_VER);
  assert.equal(result.metadata.buildKey, BUILD_KEY);
  assert.equal(result.metadata.httpSigning.enabled, true);
  assert.equal(result.metadata.dynamicVerification.opsgVerified, true);

  // Live dynamic HTTP signature must match standard HMAC-SHA-256
  const sig = await result.dynamic.invoke.signHttp('/api/account/me', '1234abcd');
  const expectedPs = createHmac('sha256', BUILD_KEY)
    .update(`/api/account/me|1234abcd|${BUILD_VER}`)
    .digest('hex');
  assert.deepEqual(sig, { pv: BUILD_VER, pt: '1234abcd', ps: expectedPs });

  // Live dynamic SHA-256 must match Node crypto
  const text = 'hello potatoepic dynamic sha256';
  assert.equal(
    result.dynamic.invoke.sha256Hex(text),
    createHash('sha256').update(text).digest('hex'),
  );

  // Sync adapter must agree identically
  const syncResult = adaptFromSourcesSync({
    version: '12345-v999',
    html: HTML_DOC,
    bundle,
    account: ACCOUNT_JS,
  });
  assert.equal(syncResult.metadata.status, 'available');
  assert.equal(syncResult.metadata.buildKey, BUILD_KEY);
  assert.deepEqual(syncResult.helpers.signHttp('/api/account/me', '1234abcd'), sig);
});

test('supports pre-HTTP builds without self.__opsg while marking httpSigning disabled', async () => {
  const bundle = makeObfuscatedBundle({ exportOpsg: false });
  const result = await adaptFromSources({
    version: '12345-v100',
    html: HTML_DOC,
    bundle,
    account: ACCOUNT_JS,
  });
  assert.equal(result.metadata.available, true);
  assert.equal(result.metadata.buildKey, BUILD_KEY);
  assert.equal(result.metadata.httpSigning.signerExported, false);
  assert.equal(result.metadata.httpSigning.enabled, false);
});

test('rejects tampered SHA-256, HMAC, low-byte encoding, mutated/escaped helper tables, placeholder and dynamic keys', async () => {
  for (const [label, opts] of [
    ['tampered HMAC', { mutateHmac: true }],
    ['tampered SHA-256', { mutateSha: true }],
    ['tampered byte encoding', { mutateBytes: true }],
    ['mutated helper table', { mutateTable: true }],
    ['escaped helper table', { escapeTable: true }],
    ['reordered helper parameters', { reorderHelper: true }],
    ['placeholder key', { placeholderKey: true }],
    ['dynamic key call', { dynamicKey: true }],
  ]) {
    const res = await adaptFromSources({
      version: '12345-v999',
      html: HTML_DOC,
      bundle: makeObfuscatedBundle(opts),
      account: ACCOUNT_JS,
    });
    assert.equal(res.metadata.status, 'unsupported', `expected unsupported for ${label}`);
    assert.equal(res.metadata.available, false, `expected unavailable for ${label}`);
    assert.equal(res.metadata.buildKey, null, `expected null key for ${label}`);
  }
});

test('sliced snippet omits unrelated helper properties', async () => {
  const slice = sliceSigningCode(makeObfuscatedBundle());
  assert.ok(slice);
  assert.equal(slice.asyncCode.includes('unusedSideEffectFree'), false);
  const dynamic = await executeSigningSlice(slice, BUILD_VER);
  assert.equal(dynamic.buildKey, BUILD_KEY);
});
