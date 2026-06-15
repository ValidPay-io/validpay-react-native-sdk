// Node-backed CryptoProvider for Jest. Implements the exact ValidPay wire
// format: base64(iv[12] || authTag[16] || ciphertext). Cross-SDK compat
// hinges on this byte ordering — the Python SDK uses the same layout.
import * as nodeCrypto from 'crypto';
import type { CryptoProvider } from '../src/types';

const IV_BYTES = 12;
const TAG_BYTES = 16;

export class NodeCryptoProvider implements CryptoProvider {
  async getRandomBytes(length: number): Promise<Uint8Array> {
    return new Uint8Array(nodeCrypto.randomBytes(length));
  }

  async encrypt(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): Promise<string> {
    const iv = nodeCrypto.randomBytes(IV_BYTES);
    const cipher = nodeCrypto.createCipheriv(
      'aes-256-gcm',
      Buffer.from(key),
      iv,
    );
    if (aad) cipher.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, ct]).toString('base64');
  }

  async decrypt(blob: string, key: Uint8Array, aad?: Uint8Array): Promise<Uint8Array> {
    const buf = Buffer.from(blob, 'base64');
    if (buf.length < IV_BYTES + TAG_BYTES + 1) {
      throw new Error('Blob too short');
    }
    const iv = buf.subarray(0, IV_BYTES);
    const tag = buf.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
    const ct = buf.subarray(IV_BYTES + TAG_BYTES);
    const decipher = nodeCrypto.createDecipheriv(
      'aes-256-gcm',
      Buffer.from(key),
      iv,
    );
    decipher.setAuthTag(tag);
    if (aad) decipher.setAAD(Buffer.from(aad));
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    return new Uint8Array(pt);
  }

  async sha256(data: Uint8Array): Promise<string> {
    return nodeCrypto.createHash('sha256').update(Buffer.from(data)).digest('hex');
  }
}
