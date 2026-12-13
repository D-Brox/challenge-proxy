// Direct /api/v1 client, replacing the obfuscated store/mapper oracle.
//
// The site re-obfuscates its view models on every deploy, which makes the reverse-mapper
// registry stale within hours and its re-extraction brittle. The API itself is stable: it
// takes a signed `_` token and can answer with an encrypted body. This module reproduces
// that client in Node - the key is read from the live page with Playwright (no UI), tokens
// are minted from it, and `x-enc: 3` bodies are XOR-deflated - so a redeploy only needs a
// fresh page, not a fresh registry.
import zlib from 'node:zlib';
import { chromium } from 'playwright';
import { log } from './log.js';
import { acquireJar } from './waf.js';

// The site moved from comix.to to comix.li in Dec 2026; the old host now serves a
// "moving to a new domain" page with no API bundle (and therefore no signing key).
const BASE = process.env.COMIX_BASE_URL || 'https://comix.li';
// The key tracks the served build, not the minute: an API refusal triggers a forced
// refresh. A periodic short TTL only made the first request after expiry pay a slow
// browser+jars refresh and risk the client's timeout.
const REKEY_TTL_MS = 6 * 60 * 60 * 1000;
const FIND_KEY = `
(() => {
  for (const name of Object.getOwnPropertyNames(globalThis)) {
    let holder;
    try { holder = globalThis[name]; } catch (e) { continue; }
    if (!holder || typeof holder !== 'object') continue;
    const proto = Object.getPrototypeOf(holder);
    if (proto !== null && proto !== Object.prototype) continue;
    for (const key of Object.getOwnPropertyNames(holder)) {
      let value;
      try { value = holder[key]; } catch (e) { continue; }
      if (!value || typeof value !== 'object' || typeof value.kid !== 'string' || typeof value.material !== 'function') continue;
      const material = value.material();
      if (material && material.length === 1088) return value.kid + ',' + Array.from(material).join(',');
    }
  }
  return null;
})()
`;

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
].map((v) => v >>> 0);

const rotr = (v, n) => ((v >>> n) | (v << (32 - n))) >>> 0;
const add = (a, b) => (a + b) >>> 0;

function compress(iv, message) {
  const blocks = Math.floor((message.length + 8) / 64) + 1;
  const padded = Buffer.alloc(blocks * 64);
  message.copy(padded);
  padded[message.length] = 0x80;
  const bits = BigInt(message.length + 64) * 8n;
  for (let i = 0; i < 8; i++) padded[padded.length - 1 - i] = Number((bits >> BigInt(8 * i)) & 255n);
  const h = Uint32Array.from(iv);
  const w = new Uint32Array(64);
  for (let block = 0; block < blocks; block++) {
    const off = block * 64;
    for (let i = 0; i < 16; i++) w[i] = padded.readUInt32BE(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = add(add(add(w[i - 16], s0), w[i - 7]), s1);
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const t1 = add(add(add(add(hh, s1), ((e & f) ^ (~e & g)) >>> 0), K[i]), w[i]);
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const t2 = add(s0, ((a & b) ^ (a & c) ^ (b & c)) >>> 0);
      hh = g; g = f; f = e; e = add(d, t1); d = c; c = b; b = a; a = add(t1, t2);
    }
    const values = [a, b, c, d, e, f, g, hh];
    for (let i = 0; i < 8; i++) h[i] = add(h[i], values[i]);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32BE(h[i], i * 4);
  return out;
}

// The proxy receives nested params from parseParams; the signer needs the same flat
// `name=value` form the site's serializer produces (arrays become name[i]=value).
function flatten(params, prefix = '', out = []) {
  for (const [name, value] of Object.entries(params || {})) {
    const key = prefix ? `${prefix}[${name}]` : name;
    if (Array.isArray(value)) value.forEach((v, i) => flatten({ [`${key}[${i}]`]: v }, '', out));
    else if (value && typeof value === 'object') flatten(value, key, out);
    else out.push([key, String(value)]);
  }
  return out;
}

function canonical(path, pairs) {
  const trimmed = path.replace(/^\/api\/v1/, '');
  const idx = {};
  const list = [];
  for (const [name, value] of pairs) {
    if (name === '_') continue;
    if (name.endsWith('[]')) {
      const base = name.slice(0, -2);
      const i = idx[base] || 0;
      idx[base] = i + 1;
      list.push({ base, nested: '', index: i, text: `${base}[${i}]=${value}` });
    } else {
      const base = name.split('[')[0];
      list.push({ base, nested: name.slice(base.length), index: 0, text: `${name}=${value}` });
    }
  }
  list.sort((a, b) => (a.base < b.base ? -1 : a.base > b.base ? 1 : 0) ||
    (a.nested < b.nested ? -1 : a.nested > b.nested ? 1 : 0) || a.index - b.index);
  return trimmed + (list.length ? '?' + list.map((p) => p.text).join('&') : '');
}

function sign(key, path, pairs) {
  const msg = Buffer.from('z|' + canonical(path, pairs), 'utf8');
  const inner = [], outer = [];
  for (let i = 0; i < 8; i++) {
    inner.push(key.material.readUInt32BE(i * 4));
    outer.push(key.material.readUInt32BE(32 + i * 4));
  }
  const digest = compress(outer, compress(inner, msg));
  return `${key.kid}~${digest.subarray(0, 12).toString('base64url')}`;
}

function decrypt(key, bytes) {
  const raw = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, 'base64');
  if (raw.length < 2) throw new Error('encrypted response too short');
  const rotation = (((raw[0] << 8) | raw[1]) & 0xffff) % 1024;
  const deflated = Buffer.alloc(raw.length - 2);
  for (let i = 0; i < deflated.length; i++) {
    deflated[i] = raw[i + 2] ^ key.material[64 + ((rotation + i) % 1024)];
  }
  return zlib.inflateRawSync(deflated).toString('utf8');
}

let cachedKey = null;

// The key lives in the page's runtime and is mutated after boot: loading the secure
// bundle on its own yields different bytes and a rejected token. Read it from a live
// /browse page instead, which is a page load (free) rather than an API call (charged).
async function refreshKey() {
  // A spent jar lands on /@waf/challenge and exposes no key, so every attempt gets its own
  // freshly solved jar. A retry covers a jar that dies between the solve and page load.
  for (let attempt = 0; attempt < 2; attempt++) {
    const cf = await acquireJar();
    const browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
      ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
    });
    try {
      const context = await browser.newContext({ userAgent: cf.userAgent });
      await context.addCookies(cf.cookies.map((c) => ({
        name: c.name, value: c.value, domain: c.domain, path: c.path || '/',
      })));
      const page = await context.newPage();
      await page.goto(`${BASE}/browse`, { waitUntil: 'domcontentloaded', timeout: 90000 });
      if (page.url().includes('/@waf/challenge')) {
        log.warn('key read hit the WAF check; retrying on a fresh jar', { attempt: attempt + 1 });
        continue;
      }
      let raw = null;
      for (let i = 0; i < 15 && !raw; i++) {
        raw = await page.evaluate(FIND_KEY);
        if (!raw) await page.waitForTimeout(1000);
      }
      if (!raw) throw new Error('the site key is not exposed on the live page');
      const parts = raw.split(',');
      cachedKey = { kid: parts[0], material: Buffer.from(parts.slice(1).map(Number)), at: Date.now() };
      log.info('site key read from the live page', { kid: cachedKey.kid });
      return cachedKey;
    } finally {
      await browser.close();
    }
  }
  throw new Error('the site key is not exposed on the live page');
}

async function currentKey(force = false) {
  if (!force && cachedKey && Date.now() - cachedKey.at < REKEY_TTL_MS) return cachedKey;
  try {
    return await refreshKey();
  } catch (e) {
    // A timed refresh must not take the source down while the old key can still sign.
    if (!force && cachedKey) {
      log.warn('key refresh failed; using the cached key', { error: String(e.message || e) });
      return cachedKey;
    }
    throw e;
  }
}

// A jar normally serves many calls; only a failed call (502 / captcha_required) means it is
// spent. Spending one per request drained the buffer and made chapter walks wait on solves.
let cachedJar = null;

async function currentJar(force = false) {
  if (!force && cachedJar && cachedJar.expiryMs - Date.now() > 60 * 1000) return cachedJar;
  cachedJar = await acquireJar();
  return cachedJar;
}

async function call(path, pairs, key, jar) {
  const url = new URL(BASE + path);
  for (const [name, value] of pairs) url.searchParams.set(name, value);
  url.searchParams.set('_', sign(key, path, pairs));
  const response = await fetch(url.toString(), {
    headers: {
      accept: 'application/json',
      'x-requested-with': 'XMLHttpRequest',
      'x-rt': '0',
      cookie: jar.jar,
      'user-agent': jar.userAgent,
    },
  });
  const bytes = Buffer.from(await response.arrayBuffer());
  if (response.headers.get('x-enc') === '3') {
    return { status: response.status, text: decrypt(key, bytes), retryAfter: response.headers.get('retry-after') };
  }
  return { status: response.status, text: bytes.toString('utf8'), retryAfter: response.headers.get('retry-after') };
}

// Keep the old /request contract: the extension parses top-level items/meta and a
// `pages` object with `node`, while the new API wraps everything in `{status, result}`.
function shape(result) {
  if (!result || typeof result !== 'object') return result;
  if (result.pages) {
    const pages = { ...result.pages };
    if (pages.alt_node && !pages.node) pages.node = pages.alt_node;
    return { pages };
  }
  if (result.items || result.meta) return { items: result.items || [], meta: result.meta || null };
  return result;
}

export async function apiRequest(path, params = {}, { signal } = {}) {
  const pairs = flatten(params);
  let key = await currentKey();
  let jar = await currentJar();
  for (let attempt = 0; attempt < 3; attempt++) {
    if (signal?.aborted) {
      const e = new Error('aborted');
      e.abandoned = true;
      throw e;
    }
    const out = await call(path, pairs, key, jar);
    let body;
    try { body = JSON.parse(out.text); } catch {
      if (out.status === 502 && attempt < 2) {
        jar = await currentJar(true);
        continue;
      }
      throw new Error(`${path}: non-JSON response (${out.status}) ${out.text.slice(0, 120)}`);
    }
    const code = body.code || body.error;
    if (code === 'invalid_token' || code === 'key_retired') {
      if (attempt === 2) throw new Error(`${path}: ${code}`);
      key = await currentKey(true);
      continue;
    }
    // The jar is only spent when the site says so, not on every call.
    if (code === 'captcha_required' || out.status === 502 || out.retryAfter) {
      if (attempt === 2) throw new Error(`${path}: ${out.status} ${code || out.retryAfter}`);
      await new Promise((r) => setTimeout(r, out.status === 502 ? 1500 : 0));
      jar = await currentJar(true);
      continue;
    }
    if (out.status !== 200 || (body.status && body.status !== 'ok')) {
      throw new Error(`${path}: HTTP ${out.status} ${out.text.slice(0, 160)}`);
    }
    return JSON.stringify(shape(body.result));
  }
  throw new Error(`${path}: no response`);
}

export function directStats() {
  return { hasKey: !!cachedKey, kid: cachedKey?.kid, keyAgeMs: cachedKey ? Date.now() - cachedKey.at : null };
}

export async function refresh() {
  await refreshKey();
  return directStats();
}
