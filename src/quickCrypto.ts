import { base64ToBytes, bytesToBase64 } from './crypto';
import { ValidPayError } from './errors';
import type { CryptoProvider } from './types';

const IV_BYTES = 12;
const TAG_BYTES = 16;

/** What `createQuickCryptoProvider` calls: names and order of Node's `crypto`. */
export interface QuickCryptoModule {
  randomBytes(size: number): unknown;
  createHash(algorithm: 'sha256'): {
    /** Given a Uint8Array. 0.7 takes one but declares `string | ArrayBuffer`, 1.x and Node declare others. */
    update(data: any): unknown;
    digest(encoding: 'hex'): string;
  };
  createCipheriv(algorithm: 'aes-256-gcm', key: Uint8Array, iv: Uint8Array): {
    setAAD(aad: Uint8Array): unknown;
    update(data: Uint8Array): unknown;
    final(): unknown;
    getAuthTag(): unknown;
  };
  createDecipheriv(algorithm: 'aes-256-gcm', key: Uint8Array, iv: Uint8Array): {
    setAuthTag(tag: Uint8Array): unknown;
    setAAD(aad: Uint8Array): unknown;
    update(data: Uint8Array): unknown;
    final(): unknown;
  };
}

/** What the module gives, as a plain Uint8Array: 1.x gives its Buffer, 0.7 also a bare ArrayBuffer. */
function bytes(data: unknown): Uint8Array {
  return ArrayBuffer.isView(data)
    ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    : new Uint8Array(data as ArrayBuffer);
}

/** 0.7 hands ALL of the memory behind setAAD's argument to the cipher, so aad gets memory of its own. */
function own(aad: Uint8Array): Uint8Array {
  return new Uint8Array(aad);
}

function join(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/**
 * The crypto provider for `react-native-quick-crypto` (0.7 and 1.x). The
 * module is passed in, so the SDK itself depends on no native module.
 *
 * @example
 *   import QuickCrypto from 'react-native-quick-crypto';
 *   configure({ crypto: createQuickCryptoProvider(QuickCrypto) }).catch(console.error);
 */
export function createQuickCryptoProvider(quickCrypto: QuickCryptoModule): CryptoProvider {
  return {
    async getRandomBytes(length) {
      return bytes(quickCrypto.randomBytes(length));
    },

    async encrypt(plaintext, key, aad) {
      const iv = bytes(quickCrypto.randomBytes(IV_BYTES));
      const cipher = quickCrypto.createCipheriv('aes-256-gcm', key, iv);
      if (aad) cipher.setAAD(own(aad));
      const head = bytes(cipher.update(plaintext));
      const tail = bytes(cipher.final());
      return bytesToBase64(join(iv, bytes(cipher.getAuthTag()), head, tail));
    },

    async decrypt(ciphertext, key, aad) {
      const blob = base64ToBytes(ciphertext);
      // A cut copy would leave a shorter tag, which the cipher accepts.
      if (blob.length < IV_BYTES + TAG_BYTES) {
        throw new ValidPayError('decryption_failed', 'The encrypted copy is too short');
      }
      try {
        const decipher = quickCrypto.createDecipheriv('aes-256-gcm', key, blob.subarray(0, IV_BYTES));
        decipher.setAuthTag(blob.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));
        if (aad) decipher.setAAD(own(aad));
        const head = bytes(decipher.update(blob.subarray(IV_BYTES + TAG_BYTES)));
        return join(head, bytes(decipher.final())); // final() throws when the tag does not match
      } catch (e) {
        throw new ValidPayError(
          'decryption_failed',
          `The encrypted copy does not open with this key: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    },

    async sha256(data) {
      const hash = quickCrypto.createHash('sha256');
      hash.update(data);
      return hash.digest('hex');
    },
  };
}
