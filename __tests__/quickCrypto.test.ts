// SDK-18: the provider the SDK ships for `react-native-quick-crypto`. The
// library itself needs a phone, so it is stood in for by its own JavaScript
// layer's rules, read in its source (1.1.11 and 0.7.17), over Node's crypto.
import * as nodeCrypto from 'crypto';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import * as ts from 'typescript';
import { createQuickCryptoProvider } from '../src/index';
import type { CryptoProvider, QuickCryptoModule } from '../src/index';
import { checkCryptoProvider } from '../src/providerCheck';
import { NodeCryptoProvider } from './testProvider';

/** Exactly the bytes a view shows (1.1.11 src/utils/conversion.ts, 0.7.17 src/Utils.ts: toArrayBuffer). */
const exact = (v: Uint8Array): ArrayBuffer => v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength) as ArrayBuffer;

function quickCrypto(version: '1.1.11' | '0.7.17'): QuickCryptoModule {
  const old = version === '0.7.17';
  // update() and final(): a Buffer in 1.x (src/cipher.ts), the native ArrayBuffer in 0.7 (src/Cipher.ts).
  const out = (b: Buffer): unknown => (old ? exact(b) : Buffer.from(exact(b)));
  const gcm = (c: nodeCrypto.CipherGCM | nodeCrypto.DecipherGCM) => {
    let updated = false;
    return {
      setAAD(aad: Uint8Array) {
        if (updated) throw new Error('setAAD must be called before update'); // cpp/cipher/HybridCipher.cpp
        // 0.7 sends `buffer.buffer`: the whole memory behind the view, not the bytes it shows.
        c.setAAD(Buffer.from(old ? (aad.buffer as ArrayBuffer) : exact(aad)));
      },
      update(data: Uint8Array) {
        if (!ArrayBuffer.isView(data)) throw new Error('Invalid data argument');
        updated = true;
        return out(c.update(Buffer.from(exact(data))));
      },
      final: () => out(c.final()),
      getAuthTag: () => Buffer.from((c as nodeCrypto.CipherGCM).getAuthTag()),
      setAuthTag(tag: Uint8Array) {
        (c as nodeCrypto.DecipherGCM).setAuthTag(Buffer.from(exact(tag)));
      },
    };
  };
  const buf = (v: Uint8Array) => Buffer.from(exact(v));
  return {
    randomBytes: (size) => nodeCrypto.randomBytes(size),
    createCipheriv: (alg, key, iv) => gcm(nodeCrypto.createCipheriv(alg, buf(key), buf(iv))),
    createDecipheriv: (alg, key, iv) => gcm(nodeCrypto.createDecipheriv(alg, buf(key), buf(iv))),
    createHash(alg) {
      const h = nodeCrypto.createHash(alg);
      return { update: (data) => h.update(Buffer.from(data)), digest: (enc) => h.digest(enc) };
    },
  };
}

const MODULES: Array<[string, QuickCryptoModule]> = [
  ['react-native-quick-crypto 1.1.11', quickCrypto('1.1.11')],
  ['react-native-quick-crypto 0.7.17', quickCrypto('0.7.17')],
  ["Node's own crypto", nodeCrypto],
];

/** The same bytes as a view into the middle of a larger memory. */
const inside = (b: Uint8Array): Uint8Array => {
  const big = new Uint8Array(b.length + 40).fill(0xee);
  big.set(b, 17);
  return big.subarray(17, 17 + b.length);
};

describe.each(MODULES)('createQuickCryptoProvider over %s', (_name, quick) => {
  const provider = createQuickCryptoProvider(quick);
  const other: CryptoProvider = new NodeCryptoProvider();
  const key = nodeCrypto.randomBytes(32);
  const aad = Buffer.from('{"document_type":"invoice","valid_from":null,"valid_until":null}');

  test('passes the check configure() makes', async () => {
    await expect(checkCryptoProvider(provider)).resolves.toBeUndefined();
  });

  test.each([1, 15, 16, 17, 300_000])('a document of %i bytes opens in both directions', async (n) => {
    const doc = new Uint8Array(nodeCrypto.randomBytes(n));
    const mine = await provider.encrypt(doc, key, aad);
    expect(Buffer.from(mine, 'base64')).toHaveLength(12 + 16 + n);
    expect(Buffer.from(await other.decrypt(mine, key, aad)).equals(doc)).toBe(true);
    expect(Buffer.from(await provider.decrypt(await other.encrypt(doc, key, aad), key, aad)).equals(doc)).toBe(true);
  });

  test('reads only the bytes it is given when they are part of a larger memory', async () => {
    const doc = new Uint8Array(nodeCrypto.randomBytes(100));
    const mine = await provider.encrypt(inside(doc), inside(key), inside(aad));
    expect(Buffer.from(await other.decrypt(mine, key, aad)).equals(doc)).toBe(true);
    expect(Buffer.from(await provider.decrypt(mine, inside(key), inside(aad))).equals(doc)).toBe(true);
    expect(await provider.sha256(inside(doc))).toBe(await other.sha256(doc));
  });

  test('gives plain Uint8Arrays, not the Buffer of the module', async () => {
    const random = await provider.getRandomBytes(32);
    const opened = await provider.decrypt(await provider.encrypt(new Uint8Array([1, 2]), key), key);
    expect([random.constructor.name, opened.constructor.name]).toEqual(['Uint8Array', 'Uint8Array']);
  });

  test('refuses a wrong key, a changed document, other extra data and a cut copy, as decryption_failed', async () => {
    const blob = await provider.encrypt(new Uint8Array([1, 2, 3]), key, aad);
    const changed = Buffer.from(blob, 'base64');
    changed[changed.length - 1] ^= 1;
    const failed = { name: 'ValidPayError', code: 'decryption_failed' };
    await expect(provider.decrypt(blob, new Uint8Array(32), aad)).rejects.toMatchObject(failed);
    await expect(provider.decrypt(changed.toString('base64'), key, aad)).rejects.toMatchObject(failed);
    await expect(provider.decrypt(blob, key, Buffer.from('other'))).rejects.toMatchObject(failed);
    await expect(provider.decrypt(blob, key)).rejects.toMatchObject(failed);
    // A tag cut to 15 bytes still matches its own part: the cipher alone would open this.
    const cut = Buffer.from(await provider.encrypt(new Uint8Array(0), key, aad), 'base64').subarray(0, 27);
    await expect(provider.decrypt(cut.toString('base64'), key, aad)).rejects.toMatchObject(failed);
  });
});

test("the README's own example runs as written, and a document seals with it", async () => {
  const readme = readFileSync(resolve(__dirname, '..', 'README.md'), 'utf8');
  const example = readme.split('## Setup')[1].match(/```ts\r?\n([\s\S]*?)```/)![1];
  expect(example).toContain('react-native-quick-crypto');
  const js = ts.transpileModule(example, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020, esModuleInterop: true },
  }).outputText;
  let kit!: typeof import('../src/index');
  jest.isolateModules(() => { kit = require('../src/index'); });
  await expect(kit.generateKey()).rejects.toMatchObject({ code: 'not_configured' });
  const modules: Record<string, unknown> = {
    'react-native-quick-crypto': { __esModule: true, default: quickCrypto('1.1.11') },
    '@validpay/react-native-sdk': kit,
  };
  const AsyncFunction = (async () => undefined).constructor as new (...a: string[]) => (...a: unknown[]) => Promise<void>;
  await new AsyncFunction('require', 'exports', js)((id: string) => modules[id], {});
  const key = await kit.generateKey();
  expect(await kit.decrypt(await kit.encrypt('Zoë, 1 500 €', key), key)).toBe('Zoë, 1 500 €');
});
