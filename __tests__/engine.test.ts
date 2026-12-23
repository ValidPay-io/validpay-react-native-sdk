// The engine of a phone: React Native had no TextDecoder for years, and Buffer
// is there only if the app brings it.
import { webcrypto } from 'node:crypto';
import documents from './documents_of_every_kit.json';
import type * as Client from '../src/client';
import type * as Crypto from '../src/crypto';
import type { CryptoProvider } from '../src/types';

const Native = { Buffer, TextDecoder };
const utf8 = (s: string) => new TextEncoder().encode(s);
const base64 = (b: Uint8Array) => Native.Buffer.from(b).toString('base64');
const bytesOf = (b64: string) => new Uint8Array(Native.Buffer.from(b64, 'base64'));

/** WebCrypto, as an app may wire it: a wrong key brings out its own OperationError. */
const { subtle } = webcrypto;
const random = (n: number) => webcrypto.getRandomValues(new Uint8Array(n));
const open = (key: Uint8Array) => subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']);
const provider: CryptoProvider = {
  getRandomBytes: async (n) => random(n),
  sha256: async (d) => Native.Buffer.from(await subtle.digest('SHA-256', d)).toString('hex'),
  async encrypt(text, key, additionalData = new Uint8Array()) {
    const iv = random(12);
    const out = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, await open(key), text));
    return base64(Uint8Array.from([...iv, ...out.slice(-16), ...out.slice(0, -16)]));
  },
  async decrypt(blob, key, additionalData = new Uint8Array()) {
    const b = bytesOf(blob);
    const sealed = Uint8Array.from([...b.slice(28), ...b.slice(12, 28)]);
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12), additionalData }, await open(key), sealed));
  },
};

describe.each([
  ['with TextDecoder and Buffer', []],
  ['without them', ['TextDecoder', 'Buffer']],
])('an engine %s', (_, missing) => {
  let kit: typeof Crypto;
  let ValidPayClient: typeof Client.ValidPayClient;

  beforeAll(async () => {
    for (const name of missing) delete (globalThis as Record<string, unknown>)[name];
    jest.isolateModules(() => {
      kit = require('../src/crypto');
      ({ ValidPayClient } = require('../src/client'));
    });
    await kit.setCryptoProvider(provider);
  });
  afterAll(() => Object.assign(globalThis, Native));

  test('opens the 39 documents of the three kits', async () => {
    expect(documents).toHaveLength(39);
    for (const d of documents) {
      const aad = kit.buildAad(d.document_type, d.valid_from, d.valid_until);
      expect([d, JSON.parse(await kit.decrypt(d.encrypted_payload, d.key, aad))]).toEqual([d, { n: 1 }]);
    }
  });

  test('reads UTF-8 as TextDecoder does, also what is none', () => {
    const edges = [0, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xe1, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xff];
    const samples = [new Uint8Array(), Uint8Array.of(0xef, 0xbb, 0xbf, 0x7b, 0xef, 0xbb, 0xbf), random(60_000), utf8('é — Разрешение 証明書 😀\u0000')];
    // It is put together in pieces of 1,024 characters.
    samples.push(utf8('é'.repeat(1024)), utf8('😀'.repeat(2048)), utf8(`${'a'.repeat(1023)}😀é`));
    for (const a of edges) {
      samples.push(Uint8Array.of(a));
      for (const b of edges) {
        samples.push(Uint8Array.of(a, b));
        for (const c of edges) samples.push(Uint8Array.of(a, b, c), Uint8Array.of(a, b, c, 0x80, 0x41));
      }
    }
    expect(samples.filter((s) => kit.utf8Decode(s) !== new Native.TextDecoder().decode(s))).toEqual([]);
    for (const n of [0, 1, 2, 3, 1023, 1024, 1025, 5000]) {
      const b = random(n);
      expect(kit.bytesToBase64(b)).toBe(base64(b));
    }
  });

  // The API would keep U+FFFD in its place, and no kit could open the document.
  test('refuses half of a character in the type, or in whom a platform seals for, and sends nothing', async () => {
    const fetch = jest.fn();
    Object.assign(globalThis, { fetch });
    const client = new ValidPayClient({ apiKey: 'k', baseUrl: 'https://api.test' });
    const refused = (name: string) => ({
      code: 'invalid_argument',
      message: `${name} holds half of a character (a lone surrogate): it must be whole text`,
    });
    for (const half of ['permit \ud83d', '\ude00 permit', '\ude00\ud83d']) {
      await expect(client.createIntent(half, { n: 1 })).rejects.toMatchObject(refused('documentType'));
      for (const field of ['ref', 'name']) {
        const onBehalfOf = { ref: 'cust_42', name: 'Smith', [field]: half };
        await expect(client.createIntent('permit', { n: 1 }, { onBehalfOf })).rejects.toMatchObject(refused(`onBehalfOf.${field}`));
      }
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  test('a sign that is made of two halves is whole text: it seals', async () => {
    const sealed = JSON.stringify({ retrieval_id: 'vp_1', qr_mac: 'Abc123_-' });
    for (const text of ['permit \u{1f600}', '\u{20bb7} permit']) {
      const fetch = jest.fn(async (_url: string, _init: { body: string }) => ({ status: 201, ok: true, text: async () => sealed }));
      Object.assign(globalThis, { fetch });
      const onBehalfOf = { ref: text, name: text };
      await new ValidPayClient({ apiKey: 'k', baseUrl: 'https://api.test' }).createIntent(text, { n: 1 }, { onBehalfOf });
      expect(JSON.parse(fetch.mock.calls[0][1].body)).toMatchObject({ document_type: text, on_behalf_of: onBehalfOf });
    }
  });

  test('tells a sealed file from fields, and a wrong key', async () => {
    const key = await kit.generateKey();
    const verify = async (text: Uint8Array, withKey = key, file: object = { file_content_type: 'application/pdf' }) => {
      const answer = {
        intent_id: 'vp_1',
        status: 'active',
        encryption_version: 2,
        document_type: 'Façade permit',
        ...file,
        encrypted_payload: await provider.encrypt(text, bytesOf(key), utf8(kit.buildAad('Façade permit'))),
      };
      (globalThis as { fetch?: unknown }).fetch = async () => ({ status: 200, ok: true, text: async () => JSON.stringify(answer) });
      return new ValidPayClient({ apiKey: 'k', baseUrl: 'https://api.test' }).verifyIntent('vp_1', withKey);
    };

    const fields = utf8(' {"name":"François 😀"}');
    expect(await verify(fields)).toMatchObject({ payloadKind: 'json', payload: { name: 'François 😀' } });
    expect(await verify(Uint8Array.of(0xef, 0xbb, 0xbf, ...fields))).toMatchObject({ payloadKind: 'json' });
    for (const text of ['[1]', '"a"', '-1', '7', 'true', 'false', 'null']) {
      expect(await verify(utf8(text))).toMatchObject({ payloadKind: 'json', payload: JSON.parse(text) });
    }

    const decoded = [jest.spyOn(String, 'fromCodePoint'), jest.spyOn(Native.TextDecoder.prototype, 'decode')];
    for (const spy of decoded) spy.mockClear();
    const pdf = Uint8Array.of(0x25, 0x50, 0x44, 0x46, 0xff, 0xfe);
    const text = 'é'.repeat(200_000);
    const big = utf8(JSON.stringify({ text }));
    for (const file of [pdf, Uint8Array.of(0x20), big]) {
      const r = await verify(file);
      expect([r.payloadKind, base64(r.document!.bytes)]).toEqual(['document', base64(file)]);
    }
    for (const spy of decoded) expect(spy).not.toHaveBeenCalled(); // it can be many megabytes
    expect((await verify(Uint8Array.of(0x7b, 0xff, 0x7d))).payloadKind).toBe('document');
    expect(await verify(big, key, {})).toMatchObject({ payloadKind: 'json', payload: { text } });

    // Whichever of the two the API sends makes it a file. Up to 256 KB it can still be fields.
    const most = utf8(JSON.stringify({ text: 'a'.repeat(256 * 1024 - '{"text":""}'.length) }));
    expect(most).toHaveLength(256 * 1024);
    for (const file of [{ file_content_type: 'application/pdf' }, { file_size_bytes: 1 }]) {
      expect((await verify(most, key, file)).payloadKind).toBe('json');
      expect((await verify(Uint8Array.from([0x20, ...most]), key, file)).payloadKind).toBe('document');
      expect((await verify(pdf, key, file)).payloadKind).toBe('document');
    }
    await expect(verify(pdf, key, {})).rejects.toMatchObject({ code: 'invalid_payload' });

    await expect(verify(fields, await kit.generateKey())).rejects.toMatchObject({
      name: 'ValidPayError',
      code: 'decryption_failed',
      message: expect.stringContaining('OperationError'),
    });
  });
});
