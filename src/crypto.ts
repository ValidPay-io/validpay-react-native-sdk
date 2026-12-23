import { ValidPayError } from './errors';
import { checkCryptoProvider } from './providerCheck';
import type { CryptoProvider } from './types';

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

let _provider: CryptoProvider | null = null;
/** The provider's check, running or passed; null before it and after a failure. */
let _check: Promise<void> | null = null;

/**
 * Install the AES-256-GCM + SHA-256 backend. Call once at startup. It is
 * checked at its first use; `configure()` does the same and checks at once.
 */
export function setCryptoProvider(provider: CryptoProvider): void {
  _provider = provider;
  _check = null;
}

/**
 * The configured provider, once it has passed `checkCryptoProvider` (run once
 * for each provider). A failure is not kept: the next call checks again, so a
 * native module that loads late works as soon as it is there, and a wrong
 * provider fails every time.
 */
export async function checkedCryptoProvider(): Promise<CryptoProvider> {
  const provider = getCryptoProvider();
  if (!_check) {
    const check = checkCryptoProvider(provider);
    _check = check;
    check.catch(() => {
      if (_check === check) _check = null;
    });
  }
  await _check;
  return provider;
}

/** Retrieve the configured provider. Throws if `setCryptoProvider` was never called. */
function getCryptoProvider(): CryptoProvider {
  if (!_provider) {
    throw new ValidPayError(
      'not_configured',
      "ValidPay SDK has no crypto provider. Call configure({ crypto }) " +
        'with an AES-256-GCM + SHA-256 implementation before using the SDK.',
    );
  }
  return _provider;
}

// ---------------------------------------------------------------------------
// Base64 helpers — use a runtime-detected encoder/decoder so the SDK works
// in React Native (Buffer present in some setups, atob/btoa in others) and
// in plain Node (Buffer always available). An engine that has neither is told
// so (`encoding_unavailable`).
// ---------------------------------------------------------------------------

const _hasBuffer =
  typeof globalThis !== 'undefined' &&
  typeof (globalThis as { Buffer?: unknown }).Buffer !== 'undefined';

/** So many characters are made at once. One by one is slow for a file of megabytes, and
 *  an engine takes only so many arguments. */
const PIECE = 1024;

export function bytesToBase64(bytes: Uint8Array): string {
  if (_hasBuffer) {
    return (globalThis as { Buffer: { from(b: Uint8Array): { toString(enc: string): string } } })
      .Buffer.from(bytes)
      .toString('base64');
  }
  // atob/btoa path. btoa requires a binary string.
  const pieces: string[] = [];
  for (let i = 0; i < bytes.length; i += PIECE) pieces.push(String.fromCharCode(...bytes.subarray(i, i + PIECE)));
  if (typeof btoa === 'function') return btoa(pieces.join(''));
  throw new ValidPayError('encoding_unavailable', 'No base64 encoder available');
}

export function base64ToBytes(base64: string): Uint8Array {
  if (_hasBuffer) {
    const buf = (
      globalThis as {
        Buffer: { from(s: string, enc: string): Uint8Array };
      }
    ).Buffer.from(base64, 'base64');
    return new Uint8Array(buf);
  }
  if (typeof atob === 'function') {
    const bin = atob(base64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  throw new ValidPayError('encoding_unavailable', 'No base64 decoder available');
}

function utf8Encode(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

/** UTF-8 to text as TextDecoder gives it: bytes that are none become U+FFFD. */
export function utf8Decode(b: Uint8Array): string {
  if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8', { fatal: false }).decode(b);
  // React Native's engine has TextEncoder since 0.74, but got TextDecoder only years later.
  const pieces: string[] = [];
  let codes: number[] = [];
  let i = b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf ? 3 : 0; // a byte order mark
  while (i < b.length) {
    const first = b[i++];
    let more = first < 0xc2 || first > 0xf4 ? 0 : first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
    let code = first < 0x80 ? first : more ? first & (0x3f >> more) : 0xfffd;
    // Every further byte is 80 to bf; after these four, the second one has less room.
    let low = first === 0xe0 ? 0xa0 : first === 0xf0 ? 0x90 : 0x80;
    let high = first === 0xed ? 0x9f : first === 0xf4 ? 0x8f : 0xbf;
    for (; more; more--) {
      if (!(b[i] >= low && b[i] <= high)) {
        code = 0xfffd;
        break;
      }
      code = (code << 6) | (b[i++] & 0x3f);
      low = 0x80;
      high = 0xbf;
    }
    codes.push(code);
    if (codes.length === PIECE) {
      pieces.push(String.fromCodePoint(...codes));
      codes = [];
    }
  }
  return pieces.join('') + String.fromCodePoint(...codes);
}

function decodeKey(keyBase64: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = base64ToBytes(keyBase64);
  } catch {
    throw new ValidPayError('invalid_key', 'Key is not valid base64');
  }
  if (bytes.length !== KEY_BYTES) {
    throw new ValidPayError(
      'invalid_key',
      `Key must decode to ${KEY_BYTES} bytes (got ${bytes.length})`,
    );
  }
  return bytes;
}

// ---------------------------------------------------------------------------
// Public crypto helpers
// ---------------------------------------------------------------------------

/** Generate a fresh AES-256 key as a base64 string (32 random bytes). */
export async function generateKey(): Promise<string> {
  const provider = await checkedCryptoProvider();
  const bytes = await provider.getRandomBytes(KEY_BYTES);
  return bytesToBase64(bytes);
}

/**
 * Encrypt `plaintext` (UTF-8) with the given base64 AES-256 key.
 * Returns a base64 string in the ValidPay wire format:
 *
 *     base64(iv[12] || authTag[16] || ciphertext)
 */
export async function encrypt(
  plaintext: string,
  keyBase64: string,
  aad?: string,
): Promise<string> {
  const provider = await checkedCryptoProvider();
  const key = decodeKey(keyBase64);
  return provider.encrypt(utf8Encode(plaintext), key, aad ? utf8Encode(aad) : undefined);
}

/** Decrypt a ValidPay-format base64 blob and return the plaintext (UTF-8). */
export async function decrypt(
  ciphertext: string,
  keyBase64: string,
  aad?: string,
): Promise<string> {
  return utf8Decode(await decryptBytes(ciphertext, keyBase64, aad));
}

/** Decrypt a ValidPay-format base64 blob to raw bytes (a sealed file:
 *  PDF, image, ...). {@link decrypt} is the UTF-8 text form.
 *
 *  Second reader on the kits (item 1): a document sealed on the ValidPay
 *  dashboard is stored as iv || ciphertext || authTag (WebCrypto's order),
 *  not the kit's iv || authTag || ciphertext. When the provider cannot open
 *  the blob as given, the kit re-packs it into the kit's order and tries
 *  once more, as the website's verifier does. The kit keeps WRITING its own
 *  order, and the provider contract is unchanged. */
export async function decryptBytes(
  ciphertext: string,
  keyBase64: string,
  aad?: string,
): Promise<Uint8Array> {
  const provider = await checkedCryptoProvider();
  const key = decodeKey(keyBase64);
  const aadBytes = aad ? utf8Encode(aad) : undefined;
  try {
    return await provider.decrypt(ciphertext, key, aadBytes);
  } catch (err) {
    const first =
      err instanceof ValidPayError
        ? err
        : new ValidPayError('decryption_failed', `The encrypted copy does not open with this key: ${err}`);
    let buf: Uint8Array;
    try {
      buf = base64ToBytes(ciphertext);
    } catch {
      throw first;
    }
    if (buf.length < IV_BYTES + TAG_BYTES + 1) throw first;
    const repacked = new Uint8Array(buf.length);
    repacked.set(buf.subarray(0, IV_BYTES), 0);
    repacked.set(buf.subarray(buf.length - TAG_BYTES), IV_BYTES);
    repacked.set(buf.subarray(IV_BYTES, buf.length - TAG_BYTES), IV_BYTES + TAG_BYTES);
    try {
      return await provider.decrypt(bytesToBase64(repacked), key, aadBytes);
    } catch {
      throw first;
    }
  }
}

/** Half of a character (a lone surrogate) is no text: the API would keep another sign
 *  in its place. */
export function requireWholeText(name: string, text: string): void {
  if (/[\ud800-\udfff]/u.test(text)) {
    throw new ValidPayError(
      'invalid_argument',
      `${name} holds half of a character (a lone surrogate): it must be whole text`,
    );
  }
}

/**
 * Canonical AAD for AES-GCM metadata binding (Prompt 097 M-5). MUST be
 * byte-identical to the other SDKs and the website verifier: fixed key order,
 * compact JSON, timestamps normalized to epoch milliseconds (the server
 * reformats raw ISO strings, which would break time-locked verification).
 */
export function buildAad(
  documentType: string,
  validFrom?: string | null,
  validUntil?: string | null,
): string {
  // (With half of a character in it no kit could open the document any more.)
  requireWholeText('documentType', documentType);
  return JSON.stringify({
    document_type: documentType,
    valid_from: epochMs(validFrom),
    valid_until: epochMs(validUntil),
  });
}

function epochMs(iso?: string | null): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
}

/**
 * SHA-256 hex over the *ciphertext* blob (commitment v2).
 *
 * Pass the base64 ValidPay wire blob from {@link encrypt} — NOT the
 * plaintext. Hashing the ciphertext keeps the commitment safe to publish on
 * the public verify endpoint: SHA-256(plaintext) over a low-entropy
 * structured document can be brute-forced offline to recover contents
 * without the key (Prompt 097 C-1). It still proves the server hasn't
 * swapped the blob — the verifier recomputes SHA-256(ciphertext) and compares.
 */
export async function computeCommitmentHash(ciphertextB64: string): Promise<string> {
  const provider = await checkedCryptoProvider();
  return provider.sha256(utf8Encode(ciphertextB64));
}

// ---------------------------------------------------------------------------
// Two-share keys (XOR 2-of-2): kept to open documents sealed before 2026-07-22.
// Synchronous: combineKeyShares needs no entropy at all; splitKey relies on
// globalThis.crypto.getRandomValues, which is available on every modern JS
// runtime (Node 19+, browsers, RN with `react-native-get-random-values`).
// ---------------------------------------------------------------------------

function getRandomValuesSync(buf: Uint8Array): Uint8Array {
  const c = (globalThis as { crypto?: { getRandomValues?: (b: Uint8Array) => Uint8Array } })
    .crypto;
  if (c?.getRandomValues) return c.getRandomValues(buf);
  throw new ValidPayError(
    'missing_crypto',
    "splitKey() needs synchronous random bytes via globalThis.crypto.getRandomValues. " +
      "On React Native install 'react-native-get-random-values' and import it once at app entry.",
  );
}

/**
 * Split an AES-256 key into two XOR shares. `shareA XOR shareB === key`.
 * Each share alone is information-theoretically equivalent to a one-time pad.
 */
export function splitKey(keyBase64: string): [string, string] {
  const keyBytes = decodeKey(keyBase64);
  const shareA = getRandomValuesSync(new Uint8Array(KEY_BYTES));
  const shareB = new Uint8Array(KEY_BYTES);
  for (let i = 0; i < KEY_BYTES; i++) shareB[i] = keyBytes[i] ^ shareA[i];
  return [bytesToBase64(shareA), bytesToBase64(shareB)];
}

/** Reconstruct an AES-256 key from two XOR shares. Pure XOR; no crypto needed. */
export function combineKeyShares(shareA: string, shareB: string): string {
  let aBytes: Uint8Array;
  let bBytes: Uint8Array;
  try {
    aBytes = base64ToBytes(shareA);
    bBytes = base64ToBytes(shareB);
  } catch {
    throw new ValidPayError('invalid_key', 'Key shares are not valid base64');
  }
  if (aBytes.length !== KEY_BYTES || bBytes.length !== KEY_BYTES) {
    throw new ValidPayError(
      'invalid_key',
      `Key shares must each be ${KEY_BYTES} bytes`,
    );
  }
  const out = new Uint8Array(KEY_BYTES);
  for (let i = 0; i < KEY_BYTES; i++) out[i] = aBytes[i] ^ bBytes[i];
  return bytesToBase64(out);
}

/**
 * Split an AES-256 key for End-Cell (n-of-n XOR): `[shareA, piece_1, …]`. ShareA is
 * the QR key; the pieces go to the server-side holders. The key is recovered as
 * `shareA XOR piece_1 XOR … XOR piece_n`. Byte-identical to the other ValidPay SDKs
 * and the verifier.
 */
export function splitKeyPieces(keyBase64: string, pieceCount: number): string[] {
  if (!Number.isInteger(pieceCount) || pieceCount < 1) {
    throw new ValidPayError('invalid_argument', 'pieceCount must be >= 1');
  }
  const keyBytes = decodeKey(keyBase64);
  const shareA = getRandomValuesSync(new Uint8Array(KEY_BYTES));
  const remainder = new Uint8Array(KEY_BYTES);
  for (let i = 0; i < KEY_BYTES; i++) remainder[i] = keyBytes[i] ^ shareA[i];
  const pieces: Uint8Array[] = [];
  for (let p = 0; p < pieceCount - 1; p++) {
    const piece = getRandomValuesSync(new Uint8Array(KEY_BYTES));
    for (let i = 0; i < KEY_BYTES; i++) remainder[i] ^= piece[i];
    pieces.push(piece);
  }
  pieces.push(remainder); // last piece absorbs the remainder
  return [bytesToBase64(shareA), ...pieces.map((b) => bytesToBase64(b))];
}

/**
 * {@link splitKeyPieces} with the random bytes from the configured crypto
 * provider (`getRandomBytes`), so a seal needs nothing beyond the provider
 * (second reader on the kits, item 7: the synchronous form needs
 * `globalThis.crypto.getRandomValues`, which bare React Native lacks).
 */
export async function splitKeyPiecesWithProvider(keyBase64: string, pieceCount: number): Promise<string[]> {
  if (!Number.isInteger(pieceCount) || pieceCount < 1) {
    throw new ValidPayError('invalid_argument', 'pieceCount must be >= 1');
  }
  const keyBytes = decodeKey(keyBase64);
  const provider = await checkedCryptoProvider();
  const random = await provider.getRandomBytes(KEY_BYTES * pieceCount);
  if (!(random instanceof Uint8Array) || random.length !== KEY_BYTES * pieceCount) {
    throw new ValidPayError('missing_crypto', 'The crypto provider returned the wrong number of random bytes');
  }
  const shareA = random.slice(0, KEY_BYTES);
  const remainder = new Uint8Array(KEY_BYTES);
  for (let i = 0; i < KEY_BYTES; i++) remainder[i] = keyBytes[i] ^ shareA[i];
  const pieces: Uint8Array[] = [];
  for (let p = 1; p < pieceCount; p++) {
    const piece = random.slice(KEY_BYTES * p, KEY_BYTES * (p + 1));
    for (let i = 0; i < KEY_BYTES; i++) remainder[i] ^= piece[i];
    pieces.push(piece);
  }
  pieces.push(remainder); // last piece absorbs the remainder
  return [bytesToBase64(shareA), ...pieces.map((b) => bytesToBase64(b))];
}

/** Reconstruct an AES-256 key from ShareA + every server-side piece (XOR). */
export function combineKeyPieces(shareA: string, pieces: string[]): string {
  if (pieces.length < 1) {
    throw new ValidPayError('invalid_argument', 'need at least one piece');
  }
  const out = base64ToBytes(shareA);
  if (out.length !== KEY_BYTES) {
    throw new ValidPayError('invalid_key', `ShareA must be ${KEY_BYTES} bytes`);
  }
  for (const pieceB64 of pieces) {
    const piece = base64ToBytes(pieceB64);
    if (piece.length !== KEY_BYTES) {
      throw new ValidPayError('invalid_key', `Each piece must be ${KEY_BYTES} bytes`);
    }
    for (let i = 0; i < KEY_BYTES; i++) out[i] ^= piece[i];
  }
  return bytesToBase64(out);
}

// ---------------------------------------------------------------------------
// Per-field encryption (documents sealed before 2026-07-22)
// ---------------------------------------------------------------------------

/**
 * Encrypt each field independently. Returns the per-field ciphertexts and
 * the per-field keys used. Values are JSON-stringified before encryption.
 */
export async function encryptFields(
  payload: Record<string, unknown>,
): Promise<{
  encryptedFields: Record<string, string>;
  fieldKeys: Record<string, string>;
}> {
  const encryptedFields: Record<string, string> = {};
  const fieldKeys: Record<string, string> = {};
  for (const [name, value] of Object.entries(payload)) {
    const k = await generateKey();
    const plaintext = typeof value === 'string' ? value : JSON.stringify(value);
    encryptedFields[name] = await encrypt(plaintext, k);
    fieldKeys[name] = k;
  }
  return { encryptedFields, fieldKeys };
}

/**
 * Build the role-keyed map: { role: { fieldName: key } }. A `full` role
 * with every key is added automatically — that's the issuer view.
 */
export function buildKeyMap(
  fieldKeys: Record<string, string>,
  disclosurePolicy: Record<string, string[]>,
): Record<string, Record<string, string>> {
  const keyMap: Record<string, Record<string, string>> = {};
  for (const [role, fields] of Object.entries(disclosurePolicy)) {
    const roleKeys: Record<string, string> = {};
    for (const f of fields) {
      if (f in fieldKeys) roleKeys[f] = fieldKeys[f];
    }
    keyMap[role] = roleKeys;
  }
  keyMap['full'] = { ...fieldKeys };
  return keyMap;
}

/**
 * Decrypt only fields the caller has keys for. Fields without a key become
 * the literal string "[REDACTED]". JSON-decodes each field if possible,
 * otherwise leaves it as a string.
 */
export async function decryptFields(
  encryptedFields: Record<string, string>,
  fieldKeys: Record<string, string>,
): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  for (const [name, ciphertext] of Object.entries(encryptedFields)) {
    if (name in fieldKeys) {
      const plaintext = await decrypt(ciphertext, fieldKeys[name]);
      try {
        out[name] = JSON.parse(plaintext);
      } catch {
        out[name] = plaintext;
      }
    } else {
      out[name] = '[REDACTED]';
    }
  }
  return out;
}
