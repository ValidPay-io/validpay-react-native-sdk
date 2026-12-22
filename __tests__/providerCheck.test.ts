// SDK-18: the SDK ships no encryption of its own, so configure() checks the
// provider it is given with known answers. A provider that is wrong seals and
// opens nothing.
import * as nodeCrypto from 'crypto';
import { splitKeyPiecesWithProvider } from '../src/crypto';
import { ValidPayClient, configure, decrypt, encrypt, generateKey, setCryptoProvider, splitKey } from '../src/index';
import type { CryptoProvider } from '../src/index';
import { NodeCryptoProvider } from './testProvider';

const right = new NodeCryptoProvider();
/** The right provider with one part changed. */
const but = (change: Partial<CryptoProvider>): CryptoProvider => ({
  getRandomBytes: (n) => right.getRandomBytes(n),
  encrypt: (p, k, a) => right.encrypt(p, k, a),
  decrypt: (c, k, a) => right.decrypt(c, k, a),
  sha256: (d) => right.sha256(d),
  ...change,
});

const bytes = (b64: string) => Buffer.from(b64, 'base64');
/** iv, tag, text (the SDKs' order) to iv, text, tag (WebCrypto's), and back. */
const tagLast = (b64: string) => {
  const b = bytes(b64);
  return Buffer.concat([b.subarray(0, 12), b.subarray(28), b.subarray(12, 28)]).toString('base64');
};
const tagFirst = (b64: string) => {
  const b = bytes(b64);
  return Buffer.concat([b.subarray(0, 12), b.subarray(b.length - 16), b.subarray(12, b.length - 16)]).toString('base64');
};
/** AES-GCM with the pieces a wrong adapter gets wrong. */
const seal = (alg: 'aes-256-gcm' | 'aes-128-gcm', iv: Buffer, p: Uint8Array, k: Uint8Array, a?: Uint8Array) => {
  const c = nodeCrypto.createCipheriv(alg, k, iv);
  if (a) c.setAAD(a);
  const ct = Buffer.concat([c.update(p), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
};

/** The 1.4.0 README's own sha256: of the base64 text, not of the bytes. */
const oldReadmeSha256 = async (d: Uint8Array) => right.sha256(Buffer.from(Buffer.from(d).toString('base64')));

const WRONG: Array<[string, CryptoProvider, RegExp]> = [
  // The two mistakes of the 1.4.0 README's own sample.
  ['hashes the base64 text of the bytes', but({ sha256: oldReadmeSha256 }), /sha256/],
  ['leaves the extra data out, both ways', but({ encrypt: (p, k) => right.encrypt(p, k), decrypt: (c, k) => right.decrypt(c, k) }), /decrypt.*aad/],

  ['leaves the extra data out when it encrypts', but({ encrypt: (p, k) => right.encrypt(p, k) }), /encrypt.*aad/],
  ['answers the hash in upper case', but({ sha256: async (d) => (await right.sha256(d)).toUpperCase() }), /sha256/],
  ['answers the hash as base64', but({ sha256: async (d) => Buffer.from(await right.sha256(d), 'hex').toString('base64') }), /sha256/],
  ['hashes the bytes as text (right for "abc", wrong for a file)', but({ sha256: async (d) => right.sha256(Buffer.from(Buffer.from(d).toString('utf8'))) }), /sha256/],
  ['answers a short text with a short hash', but({ sha256: async (d) => (await right.sha256(d)).slice(0, d.length < 8 ? 16 : 64) }), /sha256/],
  ['puts the tag after the text, both ways', but({ encrypt: async (p, k, a) => tagLast(await right.encrypt(p, k, a)), decrypt: (c, k, a) => right.decrypt(tagFirst(c), k, a) }), /decrypt/],
  ['puts the tag after the text when it encrypts', but({ encrypt: async (p, k, a) => tagLast(await right.encrypt(p, k, a)) }), /encrypt/],
  ['uses half of the key', but({
    encrypt: async (p, k, a) => seal('aes-128-gcm', nodeCrypto.randomBytes(12), p, k.subarray(0, 16), a),
    decrypt: async (c, k, a) => {
      const b = bytes(c);
      const d = nodeCrypto.createDecipheriv('aes-128-gcm', k.subarray(0, 16), b.subarray(0, 12));
      d.setAuthTag(b.subarray(12, 28));
      if (a) d.setAAD(a);
      return new Uint8Array(Buffer.concat([d.update(b.subarray(28)), d.final()]));
    },
  }), /decrypt/],
  ['cannot open what has no extra data', but({ decrypt: async (c, k, a) => right.decrypt(c, k, Buffer.from(a as Uint8Array)) }), /decrypt/],
  ['binds something else when there is no extra data', but({ encrypt: (p, k, a) => right.encrypt(p, k, a ?? new Uint8Array([0])) }), /encrypt/],
  ['encrypts with a key of its own', but({ encrypt: (p, _k, a) => right.encrypt(p, new Uint8Array(32), a) }), /encrypt/],
  ['never checks the tag', but({
    decrypt: async (c, k, a) => {
      const b = bytes(c);
      const d = nodeCrypto.createDecipheriv('aes-256-gcm', k, b.subarray(0, 12));
      if (a) d.setAAD(a);
      return new Uint8Array(d.update(b.subarray(28))); // no final(): a changed document opens
    },
  }), /tag/],
  ['opens without the extra data when it does not match', but({ decrypt: (c, k, a) => right.decrypt(c, k, a).catch(() => right.decrypt(c, k)) }), /tag/],
  ['answers nothing instead of refusing', but({ decrypt: (c, k, a) => right.decrypt(c, k, a).catch(() => new Uint8Array(0)) }), /tag/],
  ['uses the same IV every time', but({ encrypt: async (p, k, a) => seal('aes-256-gcm', Buffer.alloc(12, 7), p, k, a) }), /IV/],
  ['answers base64url', but({ encrypt: async (p, k, a) => {
    for (;;) { // until the answer has a character that differs from base64
      const b = bytes(await right.encrypt(p, k, a)).toString('base64url');
      if (/[-_]/.test(b)) return b;
    }
  } }), /encrypt/],
  ['breaks the base64 into lines', but({ encrypt: async (p, k, a) => (await right.encrypt(p, k, a)).replace(/(.{76})/, '$1\n') }), /encrypt/],
  ['gives the opened document as text', but({ decrypt: async (c, k, a) => Buffer.from(await right.decrypt(c, k, a)).toString('latin1') as unknown as Uint8Array }), /decrypt/],
  ['gives the opened document as an ArrayBuffer', but({ decrypt: async (c, k, a) => (await right.decrypt(c, k, a)).slice().buffer as unknown as Uint8Array }), /decrypt/],
  ['gives too few random bytes', but({ getRandomBytes: (n) => right.getRandomBytes(n - 1) }), /getRandomBytes/],
  ['gives the same random bytes every time', but({ getRandomBytes: async (n) => new Uint8Array(n).fill(9) }), /getRandomBytes/],
  ['gives random numbers in a plain list', but({ getRandomBytes: async (n) => Array.from(await right.getRandomBytes(n)) as unknown as Uint8Array }), /getRandomBytes/],
  ['has no sha256', but({ sha256: undefined }), /sha256/],
  ['throws', but({ encrypt: async () => { throw new Error('native module missing'); } }), /encrypt.*native module missing/],
];

const INVALID = { name: 'ValidPayError', code: 'crypto_provider_invalid' };

describe('configure() checks the crypto provider', () => {
  test('a right provider passes', async () => {
    await expect(configure({ crypto: right })).resolves.toBeUndefined();
  });

  test.each(WRONG)('refuses a provider that %s', async (_name, provider, says) => {
    const e = await Promise.resolve(configure({ crypto: provider })).then(() => 'accepted', (x: unknown) => x);
    expect(e).toMatchObject(INVALID);
    expect((e as Error).message).toMatch(says);
  });

  test('no provider at all is not_configured', async () => {
    const none = undefined as unknown as CryptoProvider;
    await expect(Promise.resolve().then(() => configure({ crypto: none }))).rejects.toMatchObject({ code: 'not_configured' });
  });
});

describe('a wrong provider seals and opens nothing, awaited or not', () => {
  const wrong = but({ encrypt: (p, k) => right.encrypt(p, k) });
  const savedFetch = globalThis.fetch;
  let sent: string[];
  beforeEach(() => {
    sent = [];
    globalThis.fetch = (async (url: string) => { sent.push(url); throw new Error('no network in this test'); }) as unknown as typeof fetch;
  });
  afterEach(() => { globalThis.fetch = savedFetch; });

  test('a seal throws before anything is sent', async () => {
    void configure({ crypto: wrong });
    const client = new ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
    await expect(client.createIntent('invoice', { total: 1 })).rejects.toMatchObject(INVALID);
    expect(sent).toEqual([]);
  });

  test('so does every helper, also after setCryptoProvider()', async () => {
    setCryptoProvider(wrong);
    const key = Buffer.alloc(32, 1).toString('base64');
    await expect(generateKey()).rejects.toMatchObject(INVALID);
    await expect(encrypt('a', key)).rejects.toMatchObject(INVALID);
    await expect(decrypt(await right.encrypt(Buffer.from('a'), Buffer.alloc(32, 1)), key)).rejects.toMatchObject(INVALID);
    await expect(splitKeyPiecesWithProvider(key, 2)).rejects.toMatchObject(INVALID);
  });

  // The audit's case: every genuine document was called changed.
  test("a genuine document is not called changed because of the old README's sha256", async () => {
    await configure({ crypto: right });
    const key = await generateKey();
    const [shareA, shareB] = splitKey(key);
    const blob = await encrypt('{"total":1500}', key, '{"document_type":"invoice","valid_from":null,"valid_until":null}');
    const intent = {
      intent_id: 'vp_1', document_type: 'invoice', status: 'active', split_key: true, encryption_version: 2,
      encrypted_payload: blob, commitment_version: 2, commitment_hash: await right.sha256(Buffer.from(blob)),
    };
    globalThis.fetch = (async (url: string) => {
      const body = JSON.stringify(url.endsWith('/fragment') ? { fragment_b: shareB } : intent);
      return { ok: true, status: 200, text: async () => body };
    }) as unknown as typeof fetch;
    const client = new ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
    await expect(client.verifySplitKeyIntent('vp_1', shareA)).resolves.toMatchObject({ payload: { total: 1500 }, integrityVerified: true });

    void configure({ crypto: but({ sha256: oldReadmeSha256 }) });
    await expect(client.verifySplitKeyIntent('vp_1', shareA)).rejects.toMatchObject(INVALID); // was integrity_failure
  });

  test('a verify asks nobody for a piece of the key', async () => {
    globalThis.fetch = (async (url: string) => {
      sent.push(url);
      const body = JSON.stringify({ intent_id: 'vp_1', status: 'active', end_cell: true, encrypted_payload: 'AAAA' });
      return { ok: true, status: 200, text: async () => body };
    }) as unknown as typeof fetch;
    void configure({ crypto: wrong });
    const client = new ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test', railBaseUrl: 'https://rail.test' });
    await expect(client.verifyIntent('vp_1', Buffer.alloc(32, 1).toString('base64'))).rejects.toMatchObject(INVALID);
    expect(sent).toEqual(['https://api.test/v1/intent/vp_1']);
  });

  // Jest itself fails a test that leaves an unhandled rejection behind.
  test('a configure() nobody waits for leaves no unhandled rejection', async () => {
    void configure({ crypto: wrong });
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  });
});

describe('the check runs once', () => {
  const counting = (ready = () => true) => {
    const seen = { abc: 0 };
    const provider = but({
      sha256: async (d) => {
        if (Buffer.from(d).toString('latin1') === 'abc') seen.abc++;
        if (!ready()) throw new Error('not ready');
        return right.sha256(d);
      },
    });
    return { provider, seen };
  };

  test('for all calls after it, also when they start together', async () => {
    const { provider, seen } = counting();
    void configure({ crypto: provider });
    await Promise.all([generateKey(), generateKey(), generateKey()]);
    await generateKey();
    expect(seen.abc).toBe(1);
  });

  test('again for a new provider', async () => {
    await configure({ crypto: right });
    void configure({ crypto: but({ sha256: async () => 'no' }) });
    await expect(generateKey()).rejects.toMatchObject(INVALID);
    void configure({ crypto: right });
    await expect(generateKey()).resolves.toHaveLength(44);
  });

  test('again after a failure: a native module that loads late heals by itself', async () => {
    let up = false;
    const { provider } = counting(() => up);
    await expect(Promise.resolve(configure({ crypto: provider }))).rejects.toMatchObject(INVALID);
    await expect(generateKey()).rejects.toMatchObject(INVALID);
    up = true;
    await expect(generateKey()).resolves.toHaveLength(44);
  });
});
