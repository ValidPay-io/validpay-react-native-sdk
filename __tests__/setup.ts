// Jest setup: install a synchronous Web-Crypto polyfill on globalThis so
// splitKey() works in Node 18+. Node 19+ has globalThis.crypto natively;
// Node 18 exposes the same API via crypto.webcrypto.
import { webcrypto } from 'crypto';

if (!(globalThis as unknown as { crypto?: unknown }).crypto) {
  (globalThis as unknown as { crypto: typeof webcrypto }).crypto = webcrypto;
}
