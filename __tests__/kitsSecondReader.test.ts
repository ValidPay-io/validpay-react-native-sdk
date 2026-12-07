import * as nodeCrypto from 'crypto';
import { NodeCryptoProvider } from './testProvider';

/**
 * Second reader on the kits (2026-12-06), React Native:
 *  item 1: a document sealed on the ValidPay dashboard (iv || ciphertext || tag) opens;
 *  item 7: a seal needs only the provider's random bytes (no getRandomValues polyfill);
 *  item 7: verifySplitKeyIntent accepts a base64url key without Buffer.
 */

type Kit = {
  client: typeof import('../src/client');
  crypto: typeof import('../src/crypto');
};

/** Load the kit fresh; with `hideBuffer` the kit loads as on a phone with no Buffer. */
function loadKit(hideBuffer = false): Kit {
  const g = globalThis as { Buffer?: unknown };
  const saved = g.Buffer;
  let kit!: Kit;
  try {
    if (hideBuffer) g.Buffer = undefined;
    jest.isolateModules(() => {
      kit = { client: require('../src/client'), crypto: require('../src/crypto') };
    });
  } finally {
    g.Buffer = saved;
  }
  kit.crypto.setCryptoProvider(new NodeCryptoProvider());
  return kit;
}

let responses: Array<{ status: number; body: unknown }>;
let calls: Array<{ url: string; method: string; body: unknown }>;
beforeEach(() => {
  responses = [];
  calls = [];
  (globalThis as { fetch?: unknown }).fetch = async (url: string, init?: { method?: string; body?: string }) => {
    calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(init.body) : null });
    const next = responses.shift();
    if (!next) throw new Error(`Unexpected fetch: ${url}`);
    const text = JSON.stringify(next.body);
    return { ok: next.status < 300, status: next.status, text: async () => text } as unknown as Response;
  };
});

test('item 1: decryptBytes opens a dashboard seal (iv || ciphertext || tag); the kit keeps writing iv || tag || ciphertext', async () => {
  const { crypto } = loadKit();
  const key = await crypto.generateKey();
  const raw = Buffer.from(key, 'base64');
  const iv = nodeCrypto.randomBytes(12);
  const original = Buffer.from('%PDF-1.7 dashboard seal', 'latin1');
  const c = nodeCrypto.createCipheriv('aes-256-gcm', raw, iv);
  const ct = Buffer.concat([c.update(original), c.final()]);
  const dashboardBlob = Buffer.concat([iv, ct, c.getAuthTag()]).toString('base64');
  expect(Buffer.from(await crypto.decryptBytes(dashboardBlob, key)).equals(original)).toBe(true);

  const own = Buffer.from(await crypto.encrypt('x'.repeat(20), key), 'base64');
  const c2 = nodeCrypto.createCipheriv('aes-256-gcm', raw, own.subarray(0, 12));
  c2.update(Buffer.from('x'.repeat(20)));
  c2.final();
  expect(own.subarray(12, 28).equals(c2.getAuthTag())).toBe(true);
});

test('item 1: a wrong key still fails', async () => {
  const { crypto } = loadKit();
  const blob = await crypto.encrypt('secret', await crypto.generateKey());
  await expect(crypto.decrypt(blob, await crypto.generateKey())).rejects.toBeTruthy();
});

test('item 7: createIntent seals with the provider alone (no globalThis.crypto.getRandomValues)', async () => {
  const { client } = loadKit();
  const g = globalThis as { crypto?: unknown };
  const saved = g.crypto;
  g.crypto = undefined;
  try {
    responses.push({ status: 201, body: { retrieval_id: 'vp_rand', qr_mac: 'AbCd12-_' } });
    const c = new client.ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
    const result = await c.createIntent('invoice', { n: 1 });
    expect(result.retrievalId).toBe('vp_rand');
    const body = calls[0].body as { pieces: Array<{ holder: string }> };
    expect(body.pieces.map((p) => p.holder)).toEqual(['keyhalve', 'platform']);
  } finally {
    g.crypto = saved;
  }
});

test('item 7: verifySplitKeyIntent accepts the base64url key of a verify link, without Buffer', async () => {
  const { client, crypto } = loadKit(true);
  let fullKey = await crypto.generateKey();
  let [shareA, shareB] = crypto.splitKey(fullKey);
  // A share with "+" or "/" so its base64url form differs.
  while (!/[+/]/.test(shareA)) {
    fullKey = await crypto.generateKey();
    [shareA, shareB] = crypto.splitKey(fullKey);
  }
  const shareAUrl = shareA.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const encrypted_payload = await crypto.encrypt(JSON.stringify({ n: 7 }), fullKey);
  responses.push({ status: 200, body: { intent_id: 'vp_sp', encrypted_payload, status: 'active', split_key: true } });
  responses.push({ status: 200, body: { fragment_b: shareB } });
  const c = new client.ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
  const result = await c.verifySplitKeyIntent('vp_sp', shareAUrl);
  expect(result.payload).toEqual({ n: 7 });
});

test('an error never carries a key piece: details withhold key material at any depth', () => {
  const { ValidPayError } = require('../src/errors') as typeof import('../src/errors');
  const e = new ValidPayError('missing_fragment', 'An End-Cell piece was missing', {
    details: { intent_id: 'vp_1', pieces: { platform: 'QUFBQQ==' }, list: [{ fragment_b: 'F', ok: 1 }], holder: 'x', piece: 'P', sig: 'S' },
  });
  expect(e.details).toEqual({
    intent_id: 'vp_1',
    pieces: '[withheld]',
    list: [{ fragment_b: '[withheld]', ok: 1 }],
    holder: 'x',
    piece: '[withheld]',
    sig: '[withheld]',
  });
  expect(new ValidPayError('x', 'y', { details: 'text' }).details).toBe('text');
});

test.each([undefined, '', 'short', 'has spaces in it!'])('a seal whose 201 has no valid anti-fake code (%p) fails loudly: qr_mac_missing', async (bad) => {
  const { client } = loadKit();
  const body: Record<string, unknown> = { retrieval_id: 'vp_nomac' };
  if (bad !== undefined) body.qr_mac = bad;
  responses.push({ status: 201, body });
  const c = new client.ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
  const err = (await c.createIntent('invoice', { n: 1 }).catch((e: unknown) => e)) as { code: string; message: string; details: unknown };
  expect(err.code).toBe('qr_mac_missing');
  expect(err.message).toContain('vp_nomac');
  expect(err.details).toEqual({ retrievalId: 'vp_nomac' });
});
