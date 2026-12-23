import { ValidPayError } from './errors';
import {
  buildAad,
  buildKeyMap,
  combineKeyShares,
  computeCommitmentHash,
  decrypt,
  decryptBytes,
  decryptFields,
  checkedCryptoProvider,
  requireWholeText,
  utf8Decode,
  encrypt,
  encryptFields,
  generateKey,
  splitKey,
  splitKeyPieces,
  splitKeyPiecesWithProvider,
  combineKeyPieces,
} from './crypto';
import {
  fetchRailPiece,
  QR_MAC_RE,
  KEYHALVE_RAIL_BASE_URL,
  KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64,
} from './rail';
import { computeTimeLockStatus, validateTimeLock } from './timelock';
import { compareBindingHashes, computeBindingHash } from './binding';
import type {
  BindingComparisonResult,
  CreateIntentResult,
  VerifyIntentResult,
} from './types';

const DEFAULT_BASE_URL = 'https://api.validpay.com';
const DEFAULT_TIMEOUT_MS = 10_000;

export interface ValidPayClientOptions {
  apiKey: string;
  baseUrl?: string;
  timeoutMs?: number;
  /** KeyHalve rail base URL (End-Cell verify). Defaults to https://rail.keyhalve.com. */
  railBaseUrl?: string;
  /** Pinned rail Ed25519 public key (SPKI DER, base64). Defaults to the live rail key. */
  railPublicKeySpki?: string;
}

/**
 * Platform delegation (Fork B). Seal on behalf of one of the businesses your
 * platform serves: `ref` is your own id for that business (the dedupe key —
 * same ref rolls up), `name` is who the verifier sees. The verifier sees that
 * business as the issuer, through your platform, at the `delegated` rung.
 */
export interface OnBehalfOf {
  ref: string;
  name: string;
}

export interface TimeLockOptions {
  validFrom?: string | null;
  validUntil?: string | null;
  /** Seal on behalf of one of your businesses (platform delegation). */
  onBehalfOf?: OnBehalfOf;
}

export interface CreateBoundIntentOptions {
  threshold?: number;
  splitKey?: boolean;
  selective?: boolean;
  policy?: Record<string, string[]>;
  validFrom?: string | null;
  validUntil?: string | null;
}

export interface BatchIntentInput {
  documentType: string;
  payload: unknown;
  validFrom?: string | null;
  validUntil?: string | null;
  /** Seal on behalf of one of your businesses (platform delegation). */
  onBehalfOf?: OnBehalfOf;
}

interface IntentApiResponse {
  intent_id?: string;
  retrieval_id?: string;
  encrypted_payload?: string | null;
  issuer?: string;
  issuer_verified?: boolean;
  registered_at?: string;
  status?: string;
  document_type?: string;
  commitment_hash?: string | null;
  /** 1 = legacy SHA-256(plaintext), skipped on verify; 2 = SHA-256(ciphertext),
   *  enforced. Absent is treated as 1 (Prompt 097 C-1). */
  commitment_version?: number;
  /** 1 = no AAD (legacy); 2 = {document_type, valid_from, valid_until} bound
   *  as AES-GCM AAD. Absent is treated as 1 (Prompt 097 M-5). */
  encryption_version?: number;
  split_key?: boolean;
  end_cell?: boolean;
  /** The rail piece was deposited content-bound: verify requires sig_v 2. */
  rail_binding?: boolean;
  selective_disclosure?: boolean;
  encrypted_key_map?: string | null;
  disclosure_policy?: string | null;
  valid_from?: string | null;
  valid_until?: string | null;
  revoked_at?: string | null;
  revocation_reason?: string | null;
  /** Present on a sealed FILE (dashboard / sealDocument seals). */
  file_content_type?: string | null;
  file_size_bytes?: number | null;
  verification_level?: 'none' | 'delegated' | 'domain' | 'business';
  delegated_by?: { platform: string; platform_level: 'domain' | 'business' } | null;
}

/**
 * Client for the ValidPay API. Encrypts payloads on the device before they
 * leave the process — only the encrypted blob is sent over the wire. The
 * decryption key is returned in CreateIntentResult.key and must be delivered
 * out-of-band to whoever will verify the intent (typically by printing it on
 * the document).
 */
export class ValidPayClient {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly railBaseUrl: string;
  private readonly railPublicKeySpki: string;

  constructor(options: ValidPayClientOptions) {
    if (!options || !options.apiKey) {
      throw new ValidPayError('invalid_config', 'apiKey is required');
    }
    this.apiKey = options.apiKey;
    this.baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.railBaseUrl = options.railBaseUrl ?? KEYHALVE_RAIL_BASE_URL;
    this.railPublicKeySpki = options.railPublicKeySpki ?? KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64;
  }

  // ---------------------------------------------------------------------------
  // Core: create / verify
  // ---------------------------------------------------------------------------

  /**
   * Encrypt `payload` locally and seal it. Since 2.0.0 this seals with
   * **End-Cell** (the key is split three ways: the QR's piece, returned as
   * `key`, one piece for the platform and one for the KeyHalve rail; no
   * single party can unseal it alone). `qrMac` is the document's one-time
   * anti-fake code: the verify URL must carry it (`buildVerifyUrl(..., { qrMac })`).
   */
  async createIntent(
    documentType: string,
    payload: unknown,
    opts: TimeLockOptions = {},
  ): Promise<CreateIntentResult> {
    return this.createEndCellIntent(documentType, payload, opts);
  }

  /**
   * Seal with End-Cell: ShareA (returned as `key`, for the QR) + one mandatory
   * piece per holder (default: the KeyHalve rail + the platform). Returns the
   * rail's one-time anti-fake code as `qrMac`.
   */
  async createEndCellIntent(
    documentType: string,
    payload: unknown,
    opts: TimeLockOptions & { holders?: string[] } = {},
  ): Promise<CreateIntentResult> {
    if (!documentType) {
      throw new ValidPayError('invalid_argument', 'documentType is required');
    }
    // (Two of a platform's customers could become one.)
    for (const field of ['ref', 'name'] as const) requireWholeText(`onBehalfOf.${field}`, opts.onBehalfOf?.[field] ?? '');
    validateTimeLock(opts.validFrom, opts.validUntil);

    const holders = opts.holders ?? ['keyhalve', 'platform'];
    if (new Set(holders).size !== holders.length) {
      throw new ValidPayError('invalid_argument', 'holders must be unique');
    }
    if (holders.filter((h) => h === 'keyhalve').length !== 1 || !holders.some((h) => h !== 'keyhalve')) {
      throw new ValidPayError(
        'invalid_argument',
        'end_cell requires exactly one "keyhalve" rail share and >= 1 platform share',
      );
    }

    const fullKey = await generateKey();
    // The provider's random bytes (second reader on the kits, item 7).
    const parts = await splitKeyPiecesWithProvider(fullKey, holders.length); // [shareA, piece_1, …]
    const shareA = parts[0];
    const pieces = holders.map((holder, i) => ({ holder, piece: parts[i + 1] }));

    const aad = buildAad(documentType, opts.validFrom, opts.validUntil);
    const encryptedPayload = await encrypt(JSON.stringify(payload), fullKey, aad);
    const body: Record<string, unknown> = {
      document_type: documentType,
      encrypted_payload: encryptedPayload,
      commitment_hash: await computeCommitmentHash(encryptedPayload),
      encryption_version: 2,
      end_cell: true,
      pieces,
    };
    if (opts.validFrom != null) body.valid_from = opts.validFrom;
    if (opts.validUntil != null) body.valid_until = opts.validUntil;
    if (opts.onBehalfOf != null) body.on_behalf_of = opts.onBehalfOf;

    const data = await this.request<{ retrieval_id?: string; qr_mac?: string }>(
      'POST',
      '/v1/intent',
      body,
      true,
    );
    if (!data?.retrieval_id) {
      throw new ValidPayError('invalid_response', 'API response missing retrieval_id', { details: data });
    }
    // The anti-fake code is issued ONCE, here; the document does not open without it.
    // Second reader on the kits: a 201 without it fails loudly, never a URL with no ?m=.
    if (typeof data.qr_mac !== 'string' || !QR_MAC_RE.test(data.qr_mac)) {
      throw new ValidPayError(
        'qr_mac_missing',
        `The API sealed ${data.retrieval_id} but returned no anti-fake code (qr_mac), so no verify URL ` +
          'can be built for it. Revoke it (revokeIntent) and seal again; if this repeats, contact ValidPay support.',
        { details: { retrievalId: data.retrieval_id } },
      );
    }
    return { retrievalId: data.retrieval_id, key: shareA, qrMac: data.qr_mac };
  }

  /** Fetch the End-Cell PLATFORM share(s) from the API /fragment (rail share is separate). */
  private async fetchPieces(retrievalId: string): Promise<string[]> {
    const data = await this.request<{ pieces?: Record<string, string>; holders?: string[]; error?: string }>(
      'GET',
      `/v1/intent/${encodeURIComponent(retrievalId)}/fragment`,
      null,
      false,
    );
    if (data?.error) {
      throw new ValidPayError(data.error, `Fragment retrieval failed: ${data.error}`, { details: data });
    }
    const pieces = data?.pieces;
    if (!pieces || Object.keys(pieces).length === 0) {
      throw new ValidPayError('missing_fragment', 'Server did not return End-Cell pieces', { details: data });
    }
    const order = data?.holders?.length ? data.holders : Object.keys(pieces);
    const result = order.map((h) => pieces[h]);
    if (result.some((p) => !p)) {
      throw new ValidPayError('missing_fragment', 'An End-Cell piece was missing', { details: data });
    }
    return result;
  }

  /** Retired: the batch route answers 410 since 2026-07-22. Call
   *  createIntent() once per document. */
  async createIntentBatch(_intents: BatchIntentInput[]): Promise<CreateIntentResult[]> {
    throw new ValidPayError(
      'retired',
      'createIntentBatch() is retired: the API closed its batch route on 2026-07-22 ' +
        '(it could not seal with End-Cell). Call createIntent() once per document.',
    );
  }

  /**
   * Fetch a sealed document and decrypt it locally (no API key needed).
   * `key` may be standard base64 or the base64url form a verify link carries.
   * Pass the verify URL's `?m=` anti-fake code as `opts.qrMac`; documents
   * sealed with one do not open without it.
   */
  async verifyIntent(
    retrievalId: string,
    key: string,
    opts: { qrMac?: string } = {},
  ): Promise<VerifyIntentResult> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    if (!key) throw new ValidPayError('invalid_argument', 'key is required');
    if (opts.qrMac !== undefined && !QR_MAC_RE.test(opts.qrMac)) {
      throw new ValidPayError(
        'invalid_argument',
        "qrMac must be the verify URL's `?m=` value (8-16 characters of A-Z a-z 0-9 _ -)",
      );
    }
    key = fromBase64Url(key);

    const data = await this.request<IntentApiResponse>(
      'GET',
      `/v1/intent/${encodeURIComponent(retrievalId)}`,
      null,
      false,
    );
    if (!data) {
      throw new ValidPayError('invalid_response', 'API response missing intent body');
    }

    if (data.status === 'revoked' || !data.encrypted_payload) {
      const reason = data.revocation_reason;
      const msg =
        data.status === 'revoked'
          ? reason
            ? `Intent ${retrievalId} has been revoked: ${reason}`
            : `Intent ${retrievalId} has been revoked`
          : `Intent ${retrievalId} has been revoked — no payload available`;
      throw new ValidPayError('intent_revoked', msg, {
        details: {
          intent_id: data.intent_id,
          status: data.status,
          revoked_at: data.revoked_at,
          revocation_reason: data.revocation_reason,
        },
      });
    }

    if (data.selective_disclosure) {
      throw new ValidPayError(
        'selective_disclosure_required',
        'This intent uses selective field disclosure. ' +
          'Use verifySelectiveIntent(retrievalId, key, role) instead of verifyIntent().',
      );
    }
    // End-Cell (custody separation): platform share(s) from the API + the rail share
    // from the independent KeyHalve rail (signature-verified vs the pinned key),
    // XOR-combined with ShareA (`key`). Fails closed if either is missing.
    let decryptionKey = key;
    if (data.end_cell) {
      // The anti-fake code goes to the rail, and the rail's content binding is
      // checked against the commitment of the ciphertext received. Hashed
      // before either is asked: a crypto provider that did not pass stops here.
      const expectedCommitmentHex = await computeCommitmentHash(data.encrypted_payload);
      const [platformPieces, railPiece] = await Promise.all([
        this.fetchPieces(retrievalId),
        fetchRailPiece(fetch, this.railBaseUrl, this.railPublicKeySpki, retrievalId, {
          expectedCommitmentHex,
          qrMac: opts.qrMac,
          timeoutMs: this.timeoutMs,
          // The API's own answer decides whether the rail must answer sig_v 2.
          requireBinding: data.rail_binding === true,
        }),
      ]);
      decryptionKey = combineKeyPieces(key, [...platformPieces, railPiece]);
    } else if (data.split_key) {
      throw new ValidPayError(
        'split_key_required',
        `Intent ${retrievalId} is an older two-share document. ` +
          'Use verifySplitKeyIntent(retrievalId, shareA) instead of verifyIntent().',
      );
    }

    // Commitment check over the ciphertext (C-1); legacy v1 skips.
    const integrityVerified = await this.checkCommitmentHash(data);
    // M-5: reconstruct the AAD for v2 intents. Decrypt to BYTES: a document
    // sealed from the dashboard or sealDocument is the raw file (a PDF), not
    // JSON (VP-196: this kit could not open one).
    const bytes = await decryptBytes(data.encrypted_payload, decryptionKey, this.aadFor(data));
    const { payload, payloadKind, document } = await payloadFromBytes(data, bytes);

    return {
      intentId: data.intent_id ?? '',
      payload,
      payloadKind,
      ...(document ? { document } : {}),
      issuer: data.issuer ?? '',
      issuerVerified: !!data.issuer_verified,
      registeredAt: data.registered_at ?? '',
      status: data.status ?? '',
      integrityVerified,
      validFrom: data.valid_from ?? null,
      validUntil: data.valid_until ?? null,
      timeLockStatus: computeTimeLockStatus(data.valid_from, data.valid_until),
      verificationLevel: data.verification_level,
      delegatedBy: data.delegated_by
        ? {
            platform: data.delegated_by.platform,
            platformLevel: data.delegated_by.platform_level,
          }
        : null,
    };
  }

  // ---------------------------------------------------------------------------
  // Two-share documents (sealed before 2026-07-22)
  // ---------------------------------------------------------------------------

  /** Retired: the API refuses two-share seals since 2026-07-22. Old ones
   *  still verify with verifySplitKeyIntent(). */
  async createSplitKeyIntent(..._args: unknown[]): Promise<CreateIntentResult> {
    throw new ValidPayError(
      'retired',
      'createSplitKeyIntent() is retired: the API refuses two-share seals since 2026-07-22. ' +
        'Call createIntent(), which seals with End-Cell.',
    );
  }

  async verifySplitKeyIntent(retrievalId: string, shareA: string): Promise<VerifyIntentResult> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    if (!shareA) throw new ValidPayError('invalid_argument', 'shareA is required');
    // A verify link carries the key as base64url; accept it as given, with or
    // without Buffer (second reader on the kits, item 7).
    shareA = fromBase64Url(shareA);

    const data = await this.request<IntentApiResponse>(
      'GET',
      `/v1/intent/${encodeURIComponent(retrievalId)}`,
      null,
      false,
    );
    if (!data) throw new ValidPayError('invalid_response', 'API response missing intent body');

    if (data.status === 'revoked' || !data.encrypted_payload) {
      const reason = data.revocation_reason;
      throw new ValidPayError(
        'intent_revoked',
        reason
          ? `Intent ${retrievalId} has been revoked: ${reason}`
          : `Intent ${retrievalId} has been revoked`,
        {
          details: {
            intent_id: data.intent_id,
            status: data.status,
            revoked_at: data.revoked_at,
            revocation_reason: data.revocation_reason,
          },
        },
      );
    }

    const fragment = await this.request<{ fragment_b?: string; error?: string }>(
      'GET',
      `/v1/intent/${encodeURIComponent(retrievalId)}/fragment`,
      null,
      false,
    );
    if (fragment?.error) {
      throw new ValidPayError(fragment.error, `Fragment retrieval failed: ${fragment.error}`, {
        details: fragment,
      });
    }
    const shareB = fragment?.fragment_b;
    if (!shareB) {
      throw new ValidPayError('missing_fragment', 'Server did not return key fragment', {
        details: fragment,
      });
    }

    // Commitment check over the ciphertext (C-1); legacy v1 skips.
    const integrityVerified = await this.checkCommitmentHash(data);
    const fullKey = combineKeyShares(shareA, shareB);
    // M-5: reconstruct the AAD for v2 intents.
    const decrypted = await decrypt(data.encrypted_payload, fullKey, this.aadFor(data));
    const payload = parseJsonOrThrow(decrypted);

    return {
      intentId: data.intent_id ?? '',
      payload,
      issuer: data.issuer ?? '',
      issuerVerified: !!data.issuer_verified,
      registeredAt: data.registered_at ?? '',
      status: data.status ?? '',
      integrityVerified,
      validFrom: data.valid_from ?? null,
      validUntil: data.valid_until ?? null,
      timeLockStatus: computeTimeLockStatus(data.valid_from, data.valid_until),
      verificationLevel: data.verification_level,
      delegatedBy: data.delegated_by
        ? {
            platform: data.delegated_by.platform,
            platformLevel: data.delegated_by.platform_level,
          }
        : null,
    };
  }

  // ---------------------------------------------------------------------------
  // Per-field documents (sealed before 2026-07-22)
  // ---------------------------------------------------------------------------

  /** Retired: per-field seals are not End-Cell seals, the only kind the API
   *  accepts since 2026-07-22. Old ones still verify with verifySelectiveIntent(). */
  async createSelectiveIntent(..._args: unknown[]): Promise<CreateIntentResult> {
    throw new ValidPayError(
      'retired',
      'createSelectiveIntent() is retired: the API accepts only End-Cell seals since ' +
        '2026-07-22. Seal the document with createIntent().',
    );
  }

  async verifySelectiveIntent(
    retrievalId: string,
    key: string,
    role = 'full',
  ): Promise<VerifyIntentResult> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    if (!key) throw new ValidPayError('invalid_argument', 'key is required');

    const data = await this.request<IntentApiResponse>(
      'GET',
      `/v1/intent/${encodeURIComponent(retrievalId)}`,
      null,
      false,
    );
    if (!data) throw new ValidPayError('invalid_response', 'API response missing intent body');

    if (data.status === 'revoked' || !data.encrypted_payload) {
      const reason = data.revocation_reason;
      throw new ValidPayError(
        'intent_revoked',
        reason
          ? `Intent ${retrievalId} has been revoked: ${reason}`
          : `Intent ${retrievalId} has been revoked`,
        {
          details: {
            intent_id: data.intent_id,
            status: data.status,
            revoked_at: data.revoked_at,
            revocation_reason: data.revocation_reason,
          },
        },
      );
    }

    let masterKey = key;
    if (data.split_key) {
      const fragment = await this.request<{ fragment_b?: string; error?: string }>(
        'GET',
        `/v1/intent/${encodeURIComponent(retrievalId)}/fragment`,
        null,
        false,
      );
      if (fragment?.error) {
        throw new ValidPayError(fragment.error, `Fragment retrieval failed: ${fragment.error}`, {
          details: fragment,
        });
      }
      const shareB = fragment?.fragment_b;
      if (!shareB) {
        throw new ValidPayError('missing_fragment', 'Server did not return key fragment', {
          details: fragment,
        });
      }
      masterKey = combineKeyShares(key, shareB);
    }

    if (!data.encrypted_key_map) {
      throw new ValidPayError(
        'invalid_response',
        'Selective disclosure intent missing encrypted_key_map',
      );
    }

    const keyMapJson = await decrypt(data.encrypted_key_map, masterKey);
    const keyMap = parseJsonOrThrow(keyMapJson) as Record<string, Record<string, string>>;

    if (!(role in keyMap)) {
      const available = Object.keys(keyMap).sort().join(', ');
      throw new ValidPayError(
        'invalid_role',
        `Role '${role}' is not defined in this document's disclosure policy. ` +
          `Available roles: ${available}`,
      );
    }
    const fieldKeys = keyMap[role];

    const encryptedFields = parseJsonOrThrow(data.encrypted_payload) as Record<string, string>;
    const payload = await decryptFields(encryptedFields, fieldKeys);

    // Commitment over the ciphertext envelope (C-1) — role-independent now,
    // so any role gets integrity verification. Legacy v1 intents skip it.
    const integrityVerified = await this.checkCommitmentHash(data);

    return {
      intentId: data.intent_id ?? '',
      payload,
      issuer: data.issuer ?? '',
      issuerVerified: !!data.issuer_verified,
      registeredAt: data.registered_at ?? '',
      status: data.status ?? '',
      integrityVerified,
      validFrom: data.valid_from ?? null,
      validUntil: data.valid_until ?? null,
      timeLockStatus: computeTimeLockStatus(data.valid_from, data.valid_until),
      verificationLevel: data.verification_level,
      delegatedBy: data.delegated_by
        ? {
            platform: data.delegated_by.platform,
            platformLevel: data.delegated_by.platform_level,
          }
        : null,
    };
  }

  // ---------------------------------------------------------------------------
  // Picture hash of a zone of the paper
  // ---------------------------------------------------------------------------

  async createBoundIntent(
    documentType: string,
    payload: Record<string, unknown>,
    bindingZoneImage: Uint8Array,
    opts: CreateBoundIntentOptions = {},
  ): Promise<CreateIntentResult> {
    if (!documentType) {
      throw new ValidPayError('invalid_argument', 'documentType is required');
    }
    if (!payload || typeof payload !== 'object') {
      throw new ValidPayError('invalid_argument', 'payload must be an object');
    }
    if (!bindingZoneImage || bindingZoneImage.length === 0) {
      throw new ValidPayError('invalid_argument', 'bindingZoneImage is required');
    }

    const bindingHash = await computeBindingHash(bindingZoneImage);
    const threshold = opts.threshold ?? 10;

    const boundPayload: Record<string, unknown> = {
      ...payload,
      _binding_hash: bindingHash,
      _binding_threshold: threshold,
    };

    if (opts.selective || opts.splitKey || opts.policy) {
      throw new ValidPayError(
        'retired',
        'createBoundIntent({ selective, splitKey }) is retired: the API seals only with ' +
          'End-Cell since 2026-07-22. Call it without those options.',
      );
    }
    return this.createIntent(documentType, boundPayload, {
      validFrom: opts.validFrom,
      validUntil: opts.validUntil,
    });
  }

  /**
   * Compare a freshly captured binding-zone image against the stored hash.
   * Call after one of the `verify*Intent` methods has returned the payload.
   */
  static async verifyBinding(
    payload: Record<string, unknown>,
    bindingZoneImage: Uint8Array,
  ): Promise<BindingComparisonResult> {
    const stored = payload['_binding_hash'];
    if (typeof stored !== 'string' || !stored) {
      throw new ValidPayError(
        'no_binding',
        'This intent does not contain physical medium binding data. ' +
          'The _binding_hash field is missing from the payload.',
      );
    }
    const thresholdRaw = payload['_binding_threshold'];
    const threshold =
      typeof thresholdRaw === 'number'
        ? thresholdRaw
        : typeof thresholdRaw === 'string'
          ? parseInt(thresholdRaw, 10) || 10
          : 10;
    const current = await computeBindingHash(bindingZoneImage);
    return compareBindingHashes(stored, current, threshold);
  }

  // ---------------------------------------------------------------------------
  // Revocation
  // ---------------------------------------------------------------------------

  async revokeIntent(
    retrievalId: string,
    reason?: string,
  ): Promise<Record<string, unknown>> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    const body = reason ? { reason } : {};
    const data = await this.request<Record<string, unknown>>(
      'PATCH',
      `/v1/intent/${encodeURIComponent(retrievalId)}/revoke`,
      body,
      true,
    );
    return data ?? {};
  }

  async reinstateIntent(
    retrievalId: string,
    reason?: string,
  ): Promise<Record<string, unknown>> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    const body = reason ? { reason } : {};
    const data = await this.request<Record<string, unknown>>(
      'PATCH',
      `/v1/intent/${encodeURIComponent(retrievalId)}/reinstate`,
      body,
      true,
    );
    return data ?? {};
  }

  async getRevocationHistory(retrievalId: string): Promise<Array<Record<string, unknown>>> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    const data = await this.request<{ events?: Array<Record<string, unknown>> }>(
      'GET',
      `/v1/intent/${encodeURIComponent(retrievalId)}/revocations`,
      null,
      true,
    );
    return Array.isArray(data?.events) ? data!.events! : [];
  }

  // ---------------------------------------------------------------------------
  // Internal helpers
  // ---------------------------------------------------------------------------

  /**
   * AAD to pass to decrypt (Prompt 097 M-5). v2 intents reconstruct it from
   * the server-returned metadata so an altered document_type or validity
   * window fails the GCM tag check. undefined for legacy v1.
   */
  private aadFor(data: IntentApiResponse): string | undefined {
    if ((data.encryption_version ?? 1) < 2) return undefined;
    return buildAad(data.document_type ?? '', data.valid_from, data.valid_until);
  }

  /**
   * Version-aware commitment check (Prompt 097 C-1). v2 commitments are
   * SHA-256(ciphertext): recompute over the received blob and compare. v1
   * (legacy SHA-256(plaintext)) is a confirmation-oracle risk and is
   * skipped — those documents expire naturally. Throws on a v2 mismatch.
   */
  private async checkCommitmentHash(data: IntentApiResponse): Promise<boolean> {
    if (!data.commitment_hash || !data.encrypted_payload) return false;
    if ((data.commitment_version ?? 1) < 2) return false;
    const actual = await computeCommitmentHash(data.encrypted_payload);
    if (actual !== data.commitment_hash) {
      throw new ValidPayError(
        'integrity_failure',
        'INTEGRITY VERIFICATION FAILED — the ciphertext does not match the ' +
          'commitment hash recorded at issuance. This document may have been ' +
          'tampered with.',
      );
    }
    return true;
  }

  private async request<T>(
    method: string,
    path: string,
    body: unknown,
    auth: boolean,
  ): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (auth) headers.Authorization = `Bearer ${this.apiKey}`;
    if (body !== null && body !== undefined) headers['Content-Type'] = 'application/json';

    const controller =
      typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timeoutId =
      controller && this.timeoutMs > 0
        ? setTimeout(() => controller.abort(), this.timeoutMs)
        : null;

    let response: Response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body: body !== null && body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller?.signal,
      });
    } catch (err) {
      throw new ValidPayError('network_error', `Request to ${url} failed`, {
        details: (err as Error)?.message,
      });
    } finally {
      if (timeoutId !== null) clearTimeout(timeoutId);
    }

    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      let code = 'http_error';
      let apiMessage = '';
      if (parsed && typeof parsed === 'object' && parsed !== null) {
        const errCode = (parsed as { error?: unknown }).error;
        if (typeof errCode === 'string') code = errCode;
        // The API's own sentence says what to do (get verified, confirm the
        // e-mail, update the payment method, wait).
        const msg = (parsed as { message?: unknown }).message;
        if (typeof msg === 'string') apiMessage = msg.trim();
      }
      const retryAfter =
        response.status === 429 ? retryAfterSeconds(response, parsed) : undefined;
      let message = `ValidPay API ${method} ${path} failed: ${response.status}`;
      if (code !== 'http_error') message += ` ${code}`;
      if (apiMessage) message += ` - ${apiMessage}`;
      else if (retryAfter !== undefined) message += ` - try again in ${retryAfter}s`;
      throw new ValidPayError(code, message, {
        status: response.status,
        details: parsed ?? text,
        ...(retryAfter !== undefined ? { retryAfter } : {}),
      });
    }

    return parsed as T;
  }
}

/**
 * Seconds to wait from a 429: the `Retry-After` header (seconds or an HTTP
 * date), else the body's `retry_after_seconds`; undefined when neither is
 * readable.
 */
function retryAfterSeconds(response: Response, body: unknown): number | undefined {
  let raw: string | null | undefined;
  try {
    raw = response.headers?.get?.('retry-after');
  } catch {
    raw = undefined;
  }
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (value) {
    if (/^\d+$/.test(value)) return parseInt(value, 10);
    const at = Date.parse(value);
    if (!isNaN(at)) return Math.max(0, Math.ceil((at - Date.now()) / 1000));
  }
  if (body && typeof body === 'object') {
    const s = (body as { retry_after_seconds?: unknown }).retry_after_seconds;
    if (typeof s === 'number' && isFinite(s) && s >= 0) return Math.ceil(s);
  }
  return undefined;
}

/** base64url (as a verify link carries the key) -> standard padded base64. */
function fromBase64Url(key: string): string {
  const std = key.replace(/-/g, '+').replace(/_/g, '/');
  return std + '='.repeat((4 - (std.length % 4)) % 4);
}

/** What the API calls a file is not tried as JSON past this size. */
const FIELDS_AT_MOST = 256 * 1024;

/** JSON payload, or a sealed FILE (its bytes and a description), told apart
 *  the way the Node kit does: valid JSON is JSON; otherwise the API's file
 *  metadata must be present, or the payload is refused. */
async function payloadFromBytes(
  data: IntentApiResponse,
  bytes: Uint8Array,
): Promise<{
  payload: unknown;
  payloadKind: 'json' | 'document';
  document?: NonNullable<VerifyIntentResult['document']>;
}> {
  const hasFileMetadata =
    typeof data.file_content_type === 'string' || typeof data.file_size_bytes === 'number';
  try {
    // A file is not decoded only to find that it is no JSON: that can take a phone seconds.
    const first = String.fromCharCode(bytes.find((b) => b > 0x20) ?? 0);
    const isTooBig = hasFileMetadata && bytes.length > FIELDS_AT_MOST;
    if (isTooBig || !/[[{"\-\dtfn\xef]/.test(first)) throw new SyntaxError('This is no JSON');
    return { payload: JSON.parse(utf8Decode(bytes)), payloadKind: 'json' };
  } catch {
    if (!hasFileMetadata) {
      throw new ValidPayError('invalid_payload', 'Decrypted payload is not valid JSON');
    }
    const sha256 = await (await checkedCryptoProvider()).sha256(bytes);
    const document = {
      contentType: data.file_content_type ?? null,
      byteSize: bytes.length,
      declaredByteSize: data.file_size_bytes ?? null,
      sha256,
      bytes,
    };
    return {
      payload: {
        payload_kind: 'document',
        content_type: document.contentType,
        byte_size: document.byteSize,
        sha256,
      },
      payloadKind: 'document',
      document,
    };
  }
}

function parseJsonOrThrow(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    throw new ValidPayError('invalid_payload', 'Decrypted payload is not valid JSON');
  }
}
