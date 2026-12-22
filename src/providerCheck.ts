import { ValidPayError } from './errors';
import type { CryptoProvider } from './types';

// The known answers (SDK-18). Node's crypto and Python's `cryptography` both
// give them: AES-256-GCM with the key 00..1f, the IV a0..ab and the text
// f0..ff 00..0f (bytes that are no valid text, as in a PDF), in the SDKs'
// order, base64(iv || authTag || ciphertext).
const key = () => Uint8Array.from({ length: 32 }, (_, i) => i);
const text = () => Uint8Array.from({ length: 32 }, (_, i) => 0xf0 + i);
const aad = () => ascii('{"document_type":"check","valid_from":null,"valid_until":null}');
const SEALED = 'oKGio6SlpqeoqaqrId9EJ9y+HU10NqWYvSDwOBbpjt6xPvRImpx9KPuHPiFwrVsTlrJEa5QHLI1zpnsO';
const SEALED_WITH_AAD = 'oKGio6Slpqeoqaqrd7bKfzuhIwkqjePKKVyxmhbpjt6xPvRImpx9KPuHPiFwrVsTlrJEa5QHLI1zpnsO';
const SHA256_ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const SHA256_00_TO_FF = '40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880';

const FORMAT = 'base64(iv[12] || authTag[16] || ciphertext)';

function ascii(s: string): Uint8Array {
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

function same(a: unknown, b: Uint8Array): boolean {
  return a instanceof Uint8Array && a.length === b.length && a.every((v, i) => v === b[i]);
}

function wrong(rule: string, threw?: unknown): ValidPayError {
  const why = threw === undefined ? '' : ` (it threw: ${threw instanceof Error ? threw.message : String(threw)})`;
  return new ValidPayError(
    'crypto_provider_invalid',
    `The crypto provider given to configure() is wrong: ${rule}${why}.`,
  );
}

/** `run` must answer, and `right` must accept the answer. */
async function answers<T>(rule: string, run: () => Promise<T>, right: (value: T) => boolean): Promise<T> {
  let value: T;
  try {
    value = await run();
  } catch (e) {
    throw wrong(rule, e);
  }
  if (!right(value)) throw wrong(rule);
  return value;
}

/** `run` must throw. */
async function refuses(rule: string, run: () => Promise<unknown>): Promise<void> {
  try {
    await run();
  } catch {
    return;
  }
  throw wrong(rule);
}

/**
 * Try a crypto provider on known answers. Throws
 * `ValidPayError('crypto_provider_invalid')`, naming the call and what it must
 * do, when one is wrong: a wrong provider would seal documents nobody can open,
 * or call a genuine one changed. Only fixed test values are used, never a
 * document or a key of yours.
 */
export async function checkCryptoProvider(provider: CryptoProvider): Promise<void> {
  await answers(
    'getRandomBytes(length) must give a Uint8Array of that many fresh random bytes',
    async () => [await provider.getRandomBytes(32), await provider.getRandomBytes(32)],
    ([a, b]) => a instanceof Uint8Array && a.length === 32 && !same(b, a),
  );

  // "abc" is the standard's own example; the bytes 00..ff show a provider that takes them for text.
  await answers(
    'sha256(data) must give the SHA-256 of the bytes themselves (not of their base64 or text form) in lower-case hex',
    async () => [await provider.sha256(ascii('abc')), await provider.sha256(Uint8Array.from({ length: 256 }, (_, i) => i))],
    ([abc, all]) => abc === SHA256_ABC && all === SHA256_00_TO_FF,
  );

  // decrypt() before encrypt(): once it is known to be right, it shows whether encrypt() is.
  await answers(
    `decrypt(blob, key) must open AES-256-GCM in the form ${FORMAT} and give the bytes as a Uint8Array`,
    () => provider.decrypt(SEALED, key()),
    (v) => same(v, text()),
  );
  await answers('decrypt(blob, key, aad) must pass aad to the cipher', () => provider.decrypt(SEALED_WITH_AAD, key(), aad()), (v) => same(v, text()));
  await refuses('decrypt() must throw when the authentication tag does not match, and it did not', () => provider.decrypt(SEALED, key(), aad()));

  const seal = `encrypt(plaintext, key, aad) must use AES-256-GCM with that key, pass aad to the cipher and give ${FORMAT}`;
  // 12 + 16 + 32 bytes are 80 base64 characters without padding; the IV is the first 16.
  const inForm = (v: string) => typeof v === 'string' && /^[A-Za-z0-9+/]{80}$/.test(v);
  const withAad = await answers(seal, () => provider.encrypt(text(), key(), aad()), inForm);
  const without = await answers(seal, () => provider.encrypt(text(), key()), inForm);
  await answers(seal, () => provider.decrypt(withAad, key(), aad()), (v) => same(v, text()));
  await answers(seal, () => provider.decrypt(without, key()), (v) => same(v, text()));
  if (withAad.slice(0, 16) === without.slice(0, 16)) {
    throw wrong('encrypt() must use a fresh random 12-byte IV for every call');
  }
}
