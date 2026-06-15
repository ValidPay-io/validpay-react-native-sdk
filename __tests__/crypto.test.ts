import {
  buildAad,
  buildKeyMap,
  combineKeyShares,
  computeCommitmentHash,
  decrypt,
  decryptFields,
  encrypt,
  encryptFields,
  generateKey,
  splitKey,
} from '../src/crypto';
import { configure } from '../src/index';
import { ValidPayError } from '../src/errors';
import { NodeCryptoProvider } from './testProvider';

beforeAll(() => {
  configure({ crypto: new NodeCryptoProvider() });
});

describe('AAD binding (M-5)', () => {
  test('round-trips with matching AAD', async () => {
    const key = await generateKey();
    const aad = buildAad('check', null, '2026-08-01T00:00:00Z');
    expect(await decrypt(await encrypt('{"amount":100}', key, aad), key, aad)).toBe(
      '{"amount":100}',
    );
  });

  test('fails when the AAD is altered', async () => {
    const key = await generateKey();
    const blob = await encrypt('{"amount":100}', key, buildAad('check'));
    // The configured provider's GCM tag check rejects the altered AAD.
    await expect(decrypt(blob, key, buildAad('other'))).rejects.toThrow();
  });

  test('produces the canonical compact, epoch-ms form (cross-SDK interop)', () => {
    expect(buildAad('check', null, '2026-08-01T00:00:00Z')).toBe(
      '{"document_type":"check","valid_from":null,"valid_until":1785542400000}',
    );
  });
});

describe('generateKey', () => {
  test('returns a base64 string that decodes to 32 bytes', async () => {
    const k = await generateKey();
    expect(typeof k).toBe('string');
    expect(Buffer.from(k, 'base64').length).toBe(32);
  });

  test('returns a unique key each call', async () => {
    const a = await generateKey();
    const b = await generateKey();
    expect(a).not.toBe(b);
  });
});

describe('encrypt / decrypt', () => {
  test('round-trips a plain string', async () => {
    const k = await generateKey();
    const ct = await encrypt('hello', k);
    expect(await decrypt(ct, k)).toBe('hello');
  });

  test('round-trips JSON', async () => {
    const k = await generateKey();
    const obj = { payee: 'Alice', amount: 1500.0 };
    const ct = await encrypt(JSON.stringify(obj), k);
    expect(JSON.parse(await decrypt(ct, k))).toEqual(obj);
  });

  test('round-trips unicode and large payloads', async () => {
    const k = await generateKey();
    const big = '🌍 héllo '.repeat(5000);
    expect(await decrypt(await encrypt(big, k), k)).toBe(big);
  });

  test('produces different ciphertext for the same plaintext (random IV)', async () => {
    const k = await generateKey();
    const a = await encrypt('hello', k);
    const b = await encrypt('hello', k);
    expect(a).not.toBe(b);
  });

  test('decrypt with the wrong key throws', async () => {
    const k1 = await generateKey();
    const k2 = await generateKey();
    const ct = await encrypt('hello', k1);
    await expect(decrypt(ct, k2)).rejects.toThrow();
  });

  test('decrypt of an invalid base64 blob throws ValidPayError', async () => {
    const k = await generateKey();
    await expect(decrypt('!!!not-base64!!!', k)).rejects.toThrow();
  });

  test('encrypt rejects malformed key', async () => {
    await expect(encrypt('hello', 'not-base64-32')).rejects.toThrow(ValidPayError);
  });

  test('wire format: base64 length matches iv(12)+tag(16)+ciphertext', async () => {
    const k = await generateKey();
    const ct = await encrypt('hi', k);
    const raw = Buffer.from(ct, 'base64');
    expect(raw.length).toBe(12 + 16 + 'hi'.length);
  });
});

describe('computeCommitmentHash', () => {
  test('returns a 64-char lowercase hex string', async () => {
    const h = await computeCommitmentHash('hello');
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });

  test('is deterministic', async () => {
    expect(await computeCommitmentHash('abc')).toBe(await computeCommitmentHash('abc'));
  });

  test('changes with input', async () => {
    expect(await computeCommitmentHash('abc')).not.toBe(await computeCommitmentHash('abd'));
  });

  test('matches the published SHA-256 of "abc"', async () => {
    expect(await computeCommitmentHash('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});

describe('splitKey / combineKeyShares', () => {
  test('produces two distinct 32-byte shares that XOR back to the key', () => {
    const key = Buffer.alloc(32, 7).toString('base64');
    const [a, b] = splitKey(key);
    expect(Buffer.from(a, 'base64').length).toBe(32);
    expect(Buffer.from(b, 'base64').length).toBe(32);
    expect(a).not.toBe(b);
    expect(combineKeyShares(a, b)).toBe(key);
  });

  test('combineKeyShares is order-independent', () => {
    const key = Buffer.alloc(32, 5).toString('base64');
    const [a, b] = splitKey(key);
    expect(combineKeyShares(b, a)).toBe(key);
  });

  test('combineKeyShares rejects wrong-length input', () => {
    expect(() => combineKeyShares('aaaa', 'bbbb')).toThrow(ValidPayError);
  });

  test('combineKeyShares rejects invalid base64', () => {
    expect(() => combineKeyShares('!!!', '!!!')).toThrow(ValidPayError);
  });

  test('splitKey produces randomized shares each call', () => {
    const key = Buffer.alloc(32, 9).toString('base64');
    const [a1] = splitKey(key);
    const [a2] = splitKey(key);
    expect(a1).not.toBe(a2);
  });
});

describe('encryptFields / decryptFields / buildKeyMap', () => {
  test('encryptFields produces unique keys per field', async () => {
    const { fieldKeys } = await encryptFields({ a: 1, b: 2 });
    expect(fieldKeys.a).not.toBe(fieldKeys.b);
  });

  test('round-trips with full keys', async () => {
    const payload = { name: 'Alice', amount: 1500 };
    const { encryptedFields, fieldKeys } = await encryptFields(payload);
    const out = await decryptFields(encryptedFields, fieldKeys);
    expect(out).toEqual(payload);
  });

  test('buildKeyMap restricts roles and adds a full role', () => {
    const fieldKeys = { name: 'kn', amount: 'ka', memo: 'km' };
    const keyMap = buildKeyMap(fieldKeys, {
      bank: ['amount'],
      auditor: ['amount', 'name'],
    });
    expect(keyMap.bank).toEqual({ amount: 'ka' });
    expect(keyMap.auditor).toEqual({ amount: 'ka', name: 'kn' });
    expect(keyMap.full).toEqual(fieldKeys);
  });

  test('decryptFields returns [REDACTED] for fields without a key', async () => {
    const payload = { name: 'Alice', amount: 1500 };
    const { encryptedFields, fieldKeys } = await encryptFields(payload);
    const partial = { amount: fieldKeys.amount };
    const out = await decryptFields(encryptedFields, partial);
    expect(out.amount).toBe(1500);
    expect(out.name).toBe('[REDACTED]');
  });
});

describe('cross-SDK wire format', () => {
  // The Python SDK encrypts with iv(12) || tag(16) || ciphertext, base64.
  // Mirror that layout in a hand-crafted blob with Node's AES-GCM and verify
  // this SDK can decrypt it.
  test('decrypts a blob produced with the Python wire layout', async () => {
    const nodeCrypto = await import('crypto');
    const keyBytes = nodeCrypto.randomBytes(32);
    const iv = nodeCrypto.randomBytes(12);
    const cipher = nodeCrypto.createCipheriv('aes-256-gcm', keyBytes, iv);
    const ct = Buffer.concat([cipher.update(Buffer.from('cross-sdk', 'utf8')), cipher.final()]);
    const tag = cipher.getAuthTag();
    const blob = Buffer.concat([iv, tag, ct]).toString('base64');

    const keyB64 = keyBytes.toString('base64');
    expect(await decrypt(blob, keyB64)).toBe('cross-sdk');
  });
});
