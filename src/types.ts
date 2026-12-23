/**
 * Result of creating an intent.
 *
 * The `key` is ShareA, the piece of the AES-256 key that goes in the QR.
 * It is never sent to the ValidPay API — deliver it out-of-band to whoever
 * needs to verify the intent (e.g. by printing it onto the document).
 */
export interface CreateIntentResult {
  retrievalId: string;
  key: string;
  /** The one-time anti-fake code the KeyHalve rail issues at sealing. The
   *  verify URL must carry it (`?m=`) or the document does not open. */
  qrMac?: string;
}

/**
 * Result of a successful online verification.
 *
 * `integrityVerified` is true when a commitment hash was stored at issuance
 * and matched the recomputed hash of the decrypted plaintext. Legacy intents
 * (no commitment hash) decrypt successfully but report `integrityVerified: false`.
 *
 * `timeLockStatus` is informational only: 'valid' / 'not_yet_valid' / 'expired'
 * if a validity window is set, otherwise null. The SDK never withholds the
 * payload based on time-lock status — the caller decides what to do.
 */
export interface VerifyIntentResult {
  intentId: string;
  payload: any;
  /** 'json' for a JSON payload; 'document' for a sealed FILE (then `document`
   *  carries its bytes and description). */
  payloadKind?: 'json' | 'document';
  document?: {
    contentType: string | null;
    byteSize: number;
    declaredByteSize: number | null;
    sha256: string;
    bytes: Uint8Array;
  };
  issuer: string;
  issuerVerified: boolean;
  registeredAt: string;
  status: string;
  integrityVerified: boolean;
  validFrom: string | null;
  validUntil: string | null;
  timeLockStatus: 'valid' | 'not_yet_valid' | 'expired' | null;
  /** Graded trust rung: 'none' < 'delegated' < 'domain' < 'business'. */
  verificationLevel?: 'none' | 'delegated' | 'domain' | 'business';
  /** Set when sealed on behalf of, via a platform (delegation); else null. */
  delegatedBy?: { platform: string; platformLevel: 'domain' | 'business' } | null;
}

/**
 * Result of comparing two binding-zone perceptual hashes.
 */
export interface BindingComparisonResult {
  match: boolean;
  distance: number;
  threshold: number;
}

/**
 * Pluggable AES-256-GCM + SHA-256 backend.
 *
 * React Native does not include Web Crypto by default, and different apps
 * pick different crypto libraries (expo-crypto, react-native-quick-crypto,
 * etc.). Rather than forcing a particular dependency, the SDK requires the
 * consumer to inject an implementation via `configure({ crypto })`, which
 * tries it on known values. `createQuickCryptoProvider` makes one from
 * `react-native-quick-crypto`.
 *
 * Wire-format contract — `encrypt` MUST return a base64 string of:
 *
 *     iv (12 bytes) || authTag (16 bytes) || ciphertext
 *
 * concatenated, then base64-encoded. This matches the Python and Node
 * SDKs so payloads are interoperable across all three.
 */
export interface CryptoProvider {
  /** Cryptographically random bytes. */
  getRandomBytes(length: number): Promise<Uint8Array>;

  /**
   * AES-256-GCM encrypt. Generate a random 12-byte IV, encrypt `plaintext`
   * with `key` (32 bytes), and return base64(iv || authTag || ciphertext).
   *
   * `aad` (Prompt 097 M-5) is optional Associated Authenticated Data. When
   * provided, pass it to the cipher (e.g. `cipher.setAAD(...)`) so the GCM
   * tag covers it; the same bytes must be supplied to `decrypt`.
   */
  encrypt(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): Promise<string>;

  /**
   * AES-256-GCM decrypt. Input is the base64 string produced by `encrypt`.
   * Returns the raw plaintext bytes. `aad` must match what `encrypt` bound.
   */
  decrypt(ciphertext: string, key: Uint8Array, aad?: Uint8Array): Promise<Uint8Array>;

  /** SHA-256, hex-encoded (lowercase, 64 chars). */
  sha256(data: Uint8Array): Promise<string>;
}

/**
 * Options accepted by `configure()`.
 */
export interface ConfigureOptions {
  crypto: CryptoProvider;
}
