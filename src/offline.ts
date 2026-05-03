import { ValidPayError } from './errors';
import {
  combineKeyShares,
  computeCommitmentHash,
  decrypt,
  decryptFields,
} from './crypto';
import { computeTimeLockStatus } from './timelock';
import type { OfflineVerifyResult } from './types';

const DEFAULT_STORAGE_KEY = '@validpay/offline-cache';
const STALE_HOURS_DEFAULT = 24;
const MS_PER_HOUR = 3600 * 1000;

interface AsyncStorageLike {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
}

interface CacheEntry {
  encryptedPayload: string;
  issuer: string | null;
  commitmentHash: string | null;
  splitKey: boolean;
  fragmentB: string | null;
  selectiveDisclosure: boolean;
  encryptedKeyMap: string | null;
  status: string;
  validFrom: string | null;
  validUntil: string | null;
  cachedAt: number;
  lastOnlineCheck: number;
}

type CacheMap = Record<string, CacheEntry>;

export interface CacheOptions {
  issuer?: string | null;
  commitmentHash?: string | null;
  splitKey?: boolean;
  fragmentB?: string | null;
  selectiveDisclosure?: boolean;
  encryptedKeyMap?: string | null;
  status?: string;
  validFrom?: string | null;
  validUntil?: string | null;
}

/**
 * Resolve the AsyncStorage peer dependency at runtime so the SDK doesn't
 * fail to load when AsyncStorage isn't installed (it's an optional peer).
 */
function loadAsyncStorage(): AsyncStorageLike {
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const mod = require('@react-native-async-storage/async-storage');
    return (mod && (mod.default ?? mod)) as AsyncStorageLike;
  } catch {
    throw new ValidPayError(
      'missing_dependency',
      'OfflineCache requires @react-native-async-storage/async-storage. ' +
        'Install it with: npm install @react-native-async-storage/async-storage',
    );
  }
}

/**
 * Encrypted local cache for offline verification, backed by AsyncStorage.
 *
 * Stores the encrypted payload (still ciphertext from the server's POV —
 * we never decrypt to disk) alongside the metadata needed to reconstruct
 * a verification result without network access. Decryption keys are NEVER
 * persisted — they live only in memory during a single verify() call.
 *
 * AsyncStorage is an optional peer dependency. The constructor throws a
 * clear ValidPayError if it isn't installed.
 */
export class OfflineCache {
  private readonly storageKey: string;
  private readonly storage: AsyncStorageLike;

  constructor(storageKey?: string) {
    this.storageKey = storageKey ?? DEFAULT_STORAGE_KEY;
    this.storage = loadAsyncStorage();
  }

  private async load(): Promise<CacheMap> {
    const raw = await this.storage.getItem(this.storageKey);
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw);
      return typeof parsed === 'object' && parsed !== null ? (parsed as CacheMap) : {};
    } catch {
      return {};
    }
  }

  private async save(entries: CacheMap): Promise<void> {
    await this.storage.setItem(this.storageKey, JSON.stringify(entries));
  }

  /**
   * Store an intent for offline verification. Call after a successful online
   * verification to make the intent available without network access.
   */
  async cache(
    retrievalId: string,
    intentData: { encryptedPayload: string } & CacheOptions,
    decryptionKey: string,
  ): Promise<void> {
    if (!retrievalId) {
      throw new ValidPayError('invalid_argument', 'retrievalId is required');
    }
    if (!intentData?.encryptedPayload) {
      throw new ValidPayError('invalid_argument', 'intentData.encryptedPayload is required');
    }
    if (!decryptionKey) {
      throw new ValidPayError('invalid_argument', 'decryptionKey is required');
    }
    // The decryptionKey is intentionally NOT persisted — the design is that
    // the QR code (or equivalent) provides the key at verify-time. Reading
    // it as an argument here is just for parity with the consumer's flow.
    const entries = await this.load();
    const now = Date.now();
    entries[retrievalId] = {
      encryptedPayload: intentData.encryptedPayload,
      issuer: intentData.issuer ?? null,
      commitmentHash: intentData.commitmentHash ?? null,
      splitKey: !!intentData.splitKey,
      fragmentB: intentData.fragmentB ?? null,
      selectiveDisclosure: !!intentData.selectiveDisclosure,
      encryptedKeyMap: intentData.encryptedKeyMap ?? null,
      status: intentData.status ?? 'active',
      validFrom: intentData.validFrom ?? null,
      validUntil: intentData.validUntil ?? null,
      cachedAt: now,
      lastOnlineCheck: now,
    };
    await this.save(entries);
  }

  /** Verify an intent using only the local cache. Throws if not cached. */
  async verify(retrievalId: string, decryptionKey: string): Promise<OfflineVerifyResult> {
    if (!retrievalId) {
      throw new ValidPayError('invalid_argument', 'retrievalId is required');
    }
    const entries = await this.load();
    const entry = entries[retrievalId];
    if (!entry) {
      throw new ValidPayError(
        'not_cached',
        `Intent ${retrievalId} is not in the offline cache. ` +
          'It must be verified online at least once before offline verification is available.',
      );
    }

    const timeLockStatus = computeTimeLockStatus(entry.validFrom, entry.validUntil);
    const stale = isStale(entry, STALE_HOURS_DEFAULT);

    if (entry.status === 'revoked') {
      return {
        retrievalId,
        payload: {},
        issuer: entry.issuer,
        status: 'revoked',
        integrityVerified: false,
        offline: true,
        cachedAt: entry.cachedAt,
        lastOnlineCheck: entry.lastOnlineCheck,
        stale,
        validFrom: entry.validFrom,
        validUntil: entry.validUntil,
        timeLockStatus,
      };
    }

    let workingKey = decryptionKey;
    if (entry.splitKey && entry.fragmentB) {
      workingKey = combineKeyShares(decryptionKey, entry.fragmentB);
    }

    if (!entry.encryptedPayload) {
      throw new ValidPayError('cache_corrupted', 'Cached entry has no encrypted payload.');
    }

    let payload: unknown;
    let integrityVerified = false;

    if (entry.selectiveDisclosure && entry.encryptedKeyMap) {
      const keyMapJson = await decrypt(entry.encryptedKeyMap, workingKey);
      const keyMap = JSON.parse(keyMapJson) as Record<string, Record<string, string>>;
      const fields = JSON.parse(entry.encryptedPayload) as Record<string, string>;
      const fieldKeys = keyMap['full'] ?? {};
      payload = await decryptFields(fields, fieldKeys);
    } else {
      const plaintext = await decrypt(entry.encryptedPayload, workingKey);
      try {
        payload = JSON.parse(plaintext);
      } catch {
        payload = plaintext;
      }
      if (entry.commitmentHash) {
        const actual = await computeCommitmentHash(plaintext);
        if (actual !== entry.commitmentHash) {
          throw new ValidPayError(
            'integrity_failure',
            'OFFLINE INTEGRITY CHECK FAILED — the cached payload does not match ' +
              'the commitment hash. Cache may be corrupted.',
          );
        }
        integrityVerified = true;
      }
    }

    return {
      retrievalId,
      payload,
      issuer: entry.issuer,
      status: 'active',
      integrityVerified,
      offline: true,
      cachedAt: entry.cachedAt,
      lastOnlineCheck: entry.lastOnlineCheck,
      stale,
      validFrom: entry.validFrom,
      validUntil: entry.validUntil,
      timeLockStatus,
    };
  }

  /** Mark a cached intent as revoked (typically after an online sync discovers it). */
  async markRevoked(retrievalId: string): Promise<void> {
    const entries = await this.load();
    if (entries[retrievalId]) {
      entries[retrievalId].status = 'revoked';
      await this.save(entries);
    }
  }

  /** Update the lastOnlineCheck timestamp after a successful online sync. */
  async updateOnlineCheck(retrievalId: string): Promise<void> {
    const entries = await this.load();
    if (entries[retrievalId]) {
      entries[retrievalId].lastOnlineCheck = Date.now();
      await this.save(entries);
    }
  }

  /** Retrieve IDs of entries not freshly checked in `maxAgeHours` (default 24). */
  async getStaleEntries(maxAgeHours: number = STALE_HOURS_DEFAULT): Promise<string[]> {
    const entries = await this.load();
    const cutoff = Date.now() - maxAgeHours * MS_PER_HOUR;
    return Object.entries(entries)
      .filter(([, entry]) => entry.lastOnlineCheck < cutoff)
      .map(([id]) => id);
  }

  /** Remove an entry from the cache. */
  async remove(retrievalId: string): Promise<void> {
    const entries = await this.load();
    if (retrievalId in entries) {
      delete entries[retrievalId];
      await this.save(entries);
    }
  }

  /**
   * List cached entries with metadata. Decryption keys are NEVER returned
   * (they're not stored in the first place).
   */
  async listEntries(): Promise<Array<{
    retrievalId: string;
    issuer: string | null;
    status: string;
    cachedAt: number;
    stale: boolean;
  }>> {
    const entries = await this.load();
    return Object.entries(entries).map(([id, entry]) => ({
      retrievalId: id,
      issuer: entry.issuer,
      status: entry.status,
      cachedAt: entry.cachedAt,
      stale: isStale(entry, STALE_HOURS_DEFAULT),
    }));
  }

  /** Number of cached entries. */
  async size(): Promise<number> {
    const entries = await this.load();
    return Object.keys(entries).length;
  }
}

function isStale(entry: CacheEntry, maxAgeHours: number): boolean {
  return Date.now() - entry.lastOnlineCheck > maxAgeHours * MS_PER_HOUR;
}
