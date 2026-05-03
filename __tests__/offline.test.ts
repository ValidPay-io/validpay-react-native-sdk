import { OfflineCache } from '../src/offline';
import { configure } from '../src/index';
import {
  computeCommitmentHash,
  encrypt,
  generateKey,
  splitKey,
} from '../src/crypto';
import { ValidPayError } from '../src/errors';
import { NodeCryptoProvider } from './testProvider';
import AsyncStorageMock from './__mocks__/asyncStorage';

beforeAll(() => {
  configure({ crypto: new NodeCryptoProvider() });
});

beforeEach(() => {
  AsyncStorageMock.__reset();
});

describe('OfflineCache: cache + verify round-trip', () => {
  test('verifies a plain intent stored online', async () => {
    const cache = new OfflineCache();
    const key = await generateKey();
    const plaintext = JSON.stringify({ payee: 'Alice', amount: 1500 });
    const encrypted = await encrypt(plaintext, key);
    const hash = await computeCommitmentHash(plaintext);

    await cache.cache(
      'vp_a',
      {
        encryptedPayload: encrypted,
        issuer: 'Acme',
        commitmentHash: hash,
        status: 'active',
      },
      key,
    );
    const result = await cache.verify('vp_a', key);
    expect(result.payload).toEqual({ payee: 'Alice', amount: 1500 });
    expect(result.issuer).toBe('Acme');
    expect(result.status).toBe('active');
    expect(result.integrityVerified).toBe(true);
    expect(result.offline).toBe(true);
  });

  test('throws not_cached for an unknown id', async () => {
    const cache = new OfflineCache();
    await expect(cache.verify('vp_missing', 'whatever')).rejects.toMatchObject({
      code: 'not_cached',
    });
  });

  test('throws on cached entry tampering (commitment mismatch)', async () => {
    const cache = new OfflineCache();
    const key = await generateKey();
    const encrypted = await encrypt(JSON.stringify({ x: 1 }), key);
    await cache.cache(
      'vp_b',
      {
        encryptedPayload: encrypted,
        commitmentHash: 'a'.repeat(64), // wrong on purpose
        status: 'active',
      },
      key,
    );
    await expect(cache.verify('vp_b', key)).rejects.toMatchObject({
      code: 'integrity_failure',
    });
  });

  test('marks an entry as revoked', async () => {
    const cache = new OfflineCache();
    const key = await generateKey();
    const encrypted = await encrypt(JSON.stringify({ x: 1 }), key);
    await cache.cache('vp_c', { encryptedPayload: encrypted, status: 'active' }, key);
    await cache.markRevoked('vp_c');
    const result = await cache.verify('vp_c', key);
    expect(result.status).toBe('revoked');
    expect(result.payload).toEqual({});
  });

  test('split-key entry uses fragmentB at verify time', async () => {
    const cache = new OfflineCache();
    const fullKey = await generateKey();
    const [shareA, shareB] = splitKey(fullKey);
    const encrypted = await encrypt(JSON.stringify({ secret: 42 }), fullKey);
    await cache.cache(
      'vp_d',
      {
        encryptedPayload: encrypted,
        splitKey: true,
        fragmentB: shareB,
        status: 'active',
      },
      shareA,
    );
    const result = await cache.verify('vp_d', shareA);
    expect(result.payload).toEqual({ secret: 42 });
  });
});

describe('OfflineCache: list / size / remove', () => {
  test('listEntries excludes decryption keys', async () => {
    const cache = new OfflineCache();
    const key = await generateKey();
    const encrypted = await encrypt('{}', key);
    await cache.cache('vp_e', { encryptedPayload: encrypted, issuer: 'I' }, key);
    const list = await cache.listEntries();
    expect(list).toHaveLength(1);
    const entry = list[0] as Record<string, unknown>;
    expect(entry.retrievalId).toBe('vp_e');
    expect(entry.issuer).toBe('I');
    expect('decryptionKey' in entry).toBe(false);
    expect('key' in entry).toBe(false);
  });

  test('size reflects insertion and removal', async () => {
    const cache = new OfflineCache();
    expect(await cache.size()).toBe(0);
    const k = await generateKey();
    const ct = await encrypt('{}', k);
    await cache.cache('id-1', { encryptedPayload: ct }, k);
    await cache.cache('id-2', { encryptedPayload: ct }, k);
    expect(await cache.size()).toBe(2);
    await cache.remove('id-1');
    expect(await cache.size()).toBe(1);
  });
});

describe('OfflineCache: staleness + time-lock', () => {
  test('getStaleEntries returns entries past the cutoff', async () => {
    const cache = new OfflineCache();
    const k = await generateKey();
    const ct = await encrypt('{}', k);
    await cache.cache('fresh', { encryptedPayload: ct }, k);
    expect(await cache.getStaleEntries(24)).toEqual([]);
    // 0 hours = anything older than now is stale; force the comparison to pass
    // by using a very small window.
    const stale = await cache.getStaleEntries(-1);
    expect(stale).toContain('fresh');
  });

  test('updateOnlineCheck refreshes lastOnlineCheck', async () => {
    const cache = new OfflineCache();
    const k = await generateKey();
    const ct = await encrypt('{}', k);
    await cache.cache('id', { encryptedPayload: ct }, k);
    // Make it stale by hand using -1 hour cutoff first.
    expect((await cache.getStaleEntries(-1))).toContain('id');
    await cache.updateOnlineCheck('id');
    expect(await cache.getStaleEntries(24)).toEqual([]);
  });

  test('exposes time-lock status from cached metadata', async () => {
    const cache = new OfflineCache();
    const k = await generateKey();
    const plaintext = JSON.stringify({ x: 1 });
    const ct = await encrypt(plaintext, k);
    const hash = await computeCommitmentHash(plaintext);
    const past = new Date(Date.now() - 60_000).toISOString();
    const future = new Date(Date.now() + 60_000).toISOString();
    await cache.cache(
      'tl',
      {
        encryptedPayload: ct,
        commitmentHash: hash,
        validFrom: past,
        validUntil: future,
        status: 'active',
      },
      k,
    );
    const result = await cache.verify('tl', k);
    expect(result.timeLockStatus).toBe('valid');
    expect(result.validFrom).toBe(past);
    expect(result.validUntil).toBe(future);
  });
});

describe('OfflineCache: argument validation', () => {
  test('rejects empty retrievalId on cache', async () => {
    const cache = new OfflineCache();
    await expect(
      cache.cache('', { encryptedPayload: 'x' }, 'k'),
    ).rejects.toThrow(ValidPayError);
  });

  test('rejects missing encryptedPayload', async () => {
    const cache = new OfflineCache();
    await expect(
      // @ts-expect-error testing runtime guard
      cache.cache('id', {}, 'k'),
    ).rejects.toThrow(ValidPayError);
  });
});
