import { ValidPayError } from './errors';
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
  splitKeyPieces,
  combineKeyPieces,
} from './crypto';
import {
  fetchRailPiece,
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
  selective_disclosure?: boolean;
  encrypted_key_map?: string | null;
  disclosure_policy?: string | null;
  valid_from?: string | null;
  valid_until?: string | null;
  revoked_at?: string | null;
  revocation_reason?: string | null;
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

  async createIntent(
    documentType: string,
    payload: unknown,
    opts: TimeLockOptions = {},
  ): Promise<CreateIntentResult> {
    if (!documentType) {
      throw new ValidPayError('invalid_argument', 'documentType is required');
    }
    validateTimeLock(opts.validFrom, opts.validUntil);

    const key = await generateKey();
    const plaintext = JSON.stringify(payload);
    // M-5: bind document_type + validity window as AAD.
    const aad = buildAad(documentType, opts.validFrom, opts.validUntil);
    const encryptedPayload = await encrypt(plaintext, key, aad);
    // Commitment v2: hash the ciphertext, not the plaintext (C-1).
    const commitmentHash = await computeCommitmentHash(encryptedPayload);

    const body: Record<string, unknown> = {
      document_type: documentType,
      encrypted_payload: encryptedPayload,
      commitment_hash: commitmentHash,
      encryption_version: 2,
    };
    if (opts.validFrom != null) body.valid_from = opts.validFrom;
    if (opts.validUntil != null) body.valid_until = opts.validUntil;
    if (opts.onBehalfOf != null) body.on_behalf_of = opts.onBehalfOf;

    const data = await this.request<{ retrieval_id?: string }>(
      'POST',
      '/v1/intent',
      body,
      true,
    );
    if (!data?.retrieval_id) {
      throw new ValidPayError(
        'invalid_response',
        'API response missing retrieval_id',
        { details: data },
      );
    }
    return { retrievalId: data.retrieval_id, key };
  }

  /**
   * Seal with End-Cell (CVCP Layer 6B): an n-of-n XOR split across ShareA (returned as
   * `key`, embed in the QR) + one mandatory piece per holder (default: the KeyHalve rail
   * + the platform). No single party can read or assemble the key. Requires API End-Cell
   * issuance to be enabled.
   */
  async createEndCellIntent(
    documentType: string,
    payload: unknown,
    opts: TimeLockOptions & { holders?: string[] } = {},
  ): Promise<CreateIntentResult> {
    if (!documentType) {
      throw new ValidPayError('invalid_argument', 'documentType is required');
    }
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
    const parts = splitKeyPieces(fullKey, holders.length); // [shareA, piece_1, …]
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

    const data = await this.request<{ retrieval_id?: string }>('POST', '/v1/intent', body, true);
    if (!data?.retrieval_id) {
      throw new ValidPayError('invalid_response', 'API response missing retrieval_id', { details: data });
    }
    return { retrievalId: data.retrieval_id, key: shareA };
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

  async createIntentBatch(intents: BatchIntentInput[]): Promise<CreateIntentResult[]> {
    if (!Array.isArray(intents) || intents.length === 0) {
      throw new ValidPayError('invalid_argument', 'intents must contain at least 1 item');
    }
    if (intents.length > 100) {
      throw new ValidPayError(
        'invalid_argument',
        `intents must contain at most 100 items (got ${intents.length})`,
      );
    }

    const keys: string[] = [];
    const requestItems: Record<string, unknown>[] = [];

    for (let i = 0; i < intents.length; i++) {
      const item = intents[i];
      if (!item.documentType) {
        throw new ValidPayError('invalid_argument', `intents[${i}].documentType is required`);
      }
      if (!('payload' in item)) {
        throw new ValidPayError('invalid_argument', `intents[${i}].payload is required`);
      }
      try {
        validateTimeLock(item.validFrom, item.validUntil);
      } catch (e) {
        const err = e as ValidPayError;
        throw new ValidPayError('invalid_argument', `intents[${i}]: ${err.message}`);
      }

      const k = await generateKey();
      keys.push(k);
      const plaintext = JSON.stringify(item.payload);
      // M-5: bind document_type + validity window as AAD per item.
      const itemAad = buildAad(item.documentType, item.validFrom, item.validUntil);
      const itemEncryptedPayload = await encrypt(plaintext, k, itemAad);
      const reqItem: Record<string, unknown> = {
        document_type: item.documentType,
        encrypted_payload: itemEncryptedPayload,
        // Commitment v2: hash the ciphertext, not the plaintext (C-1).
        commitment_hash: await computeCommitmentHash(itemEncryptedPayload),
        encryption_version: 2,
      };
      if (item.validFrom != null) reqItem.valid_from = item.validFrom;
      if (item.validUntil != null) reqItem.valid_until = item.validUntil;
      if (item.onBehalfOf != null) reqItem.on_behalf_of = item.onBehalfOf;
      requestItems.push(reqItem);
    }

    const data = await this.request<{
      results?: Array<{ retrieval_id?: string }>;
    }>('POST', '/v1/intent/batch', { intents: requestItems }, true);

    const results = data?.results;
    if (!Array.isArray(results) || results.length !== keys.length) {
      throw new ValidPayError(
        'invalid_response',
        'API response missing results array of expected length',
        { details: data },
      );
    }

    return results.map((row, i) => {
      if (!row?.retrieval_id) {
        throw new ValidPayError(
          'invalid_response',
          `results[${i}] missing retrieval_id`,
          { details: data },
        );
      }
      return { retrievalId: row.retrieval_id, key: keys[i] };
    });
  }

  async verifyIntent(retrievalId: string, key: string): Promise<VerifyIntentResult> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    if (!key) throw new ValidPayError('invalid_argument', 'key is required');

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
      const [platformPieces, railPiece] = await Promise.all([
        this.fetchPieces(retrievalId),
        fetchRailPiece(fetch, this.railBaseUrl, this.railPublicKeySpki, retrievalId),
      ]);
      decryptionKey = combineKeyPieces(key, [...platformPieces, railPiece]);
    } else if (data.split_key) {
      throw new ValidPayError(
        'split_key_required',
        `Intent ${retrievalId} uses split-key protection. ` +
          'Use verifySplitKeyIntent(retrievalId, shareA) instead of verifyIntent().',
      );
    }

    // Commitment check over the ciphertext (C-1); legacy v1 skips.
    const integrityVerified = await this.checkCommitmentHash(data);
    // M-5: reconstruct the AAD for v2 intents.
    const decrypted = await decrypt(data.encrypted_payload, decryptionKey, this.aadFor(data));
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
  // Split-key (Patent C)
  // ---------------------------------------------------------------------------

  async createSplitKeyIntent(
    documentType: string,
    payload: unknown,
    opts: TimeLockOptions = {},
  ): Promise<CreateIntentResult> {
    if (!documentType) {
      throw new ValidPayError('invalid_argument', 'documentType is required');
    }
    validateTimeLock(opts.validFrom, opts.validUntil);

    const fullKey = await generateKey();
    const [shareA, shareB] = splitKey(fullKey);
    const plaintext = JSON.stringify(payload);
    // M-5: bind document_type + validity window as AAD.
    const aad = buildAad(documentType, opts.validFrom, opts.validUntil);
    const encryptedPayload = await encrypt(plaintext, fullKey, aad);
    // Commitment v2: hash the ciphertext, not the plaintext (C-1).
    const commitmentHash = await computeCommitmentHash(encryptedPayload);

    const body: Record<string, unknown> = {
      document_type: documentType,
      encrypted_payload: encryptedPayload,
      commitment_hash: commitmentHash,
      encryption_version: 2,
      split_key: true,
      key_fragment_b: shareB,
    };
    if (opts.validFrom != null) body.valid_from = opts.validFrom;
    if (opts.validUntil != null) body.valid_until = opts.validUntil;
    if (opts.onBehalfOf != null) body.on_behalf_of = opts.onBehalfOf;

    const data = await this.request<{ retrieval_id?: string }>(
      'POST',
      '/v1/intent',
      body,
      true,
    );
    if (!data?.retrieval_id) {
      throw new ValidPayError('invalid_response', 'API response missing retrieval_id', {
        details: data,
      });
    }
    return { retrievalId: data.retrieval_id, key: shareA };
  }

  async verifySplitKeyIntent(retrievalId: string, shareA: string): Promise<VerifyIntentResult> {
    if (!retrievalId) throw new ValidPayError('invalid_argument', 'retrievalId is required');
    if (!shareA) throw new ValidPayError('invalid_argument', 'shareA is required');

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
  // Selective disclosure (Patent E)
  // ---------------------------------------------------------------------------

  async createSelectiveIntent(
    documentType: string,
    payload: Record<string, unknown>,
    disclosurePolicy: Record<string, string[]>,
    opts: { splitKey?: boolean; validFrom?: string | null; validUntil?: string | null; onBehalfOf?: OnBehalfOf } = {},
  ): Promise<CreateIntentResult> {
    if (!documentType) {
      throw new ValidPayError('invalid_argument', 'documentType is required');
    }
    if (!payload || typeof payload !== 'object' || Object.keys(payload).length === 0) {
      throw new ValidPayError('invalid_argument', 'payload must be a non-empty object');
    }
    if (
      !disclosurePolicy ||
      typeof disclosurePolicy !== 'object' ||
      Object.keys(disclosurePolicy).length === 0
    ) {
      throw new ValidPayError('invalid_argument', 'disclosurePolicy must be a non-empty object');
    }
    validateTimeLock(opts.validFrom, opts.validUntil);

    for (const [role, fields] of Object.entries(disclosurePolicy)) {
      if (!Array.isArray(fields)) {
        throw new ValidPayError(
          'invalid_argument',
          `disclosurePolicy['${role}'] must be an array`,
        );
      }
      for (const f of fields) {
        if (!(f in payload)) {
          throw new ValidPayError(
            'invalid_argument',
            `Field '${f}' in role '${role}' not found in payload`,
          );
        }
      }
    }

    const masterKey = await generateKey();
    const { encryptedFields, fieldKeys } = await encryptFields(payload);
    const keyMap = buildKeyMap(fieldKeys, disclosurePolicy);
    const encryptedKeyMap = await encrypt(JSON.stringify(keyMap), masterKey);
    const envelope = JSON.stringify(encryptedFields);
    // Commitment v2: hash the transported ciphertext envelope, not the
    // plaintext (C-1). Role-independent at verify time.
    const commitmentHash = await computeCommitmentHash(envelope);

    let qrKey = masterKey;
    let keyFragmentB: string | null = null;
    if (opts.splitKey) {
      const [shareA, shareB] = splitKey(masterKey);
      qrKey = shareA;
      keyFragmentB = shareB;
    }

    const body: Record<string, unknown> = {
      document_type: documentType,
      encrypted_payload: envelope,
      commitment_hash: commitmentHash,
      selective_disclosure: true,
      disclosure_policy: JSON.stringify(disclosurePolicy),
      encrypted_key_map: encryptedKeyMap,
      split_key: !!opts.splitKey,
    };
    if (keyFragmentB != null) body.key_fragment_b = keyFragmentB;
    if (opts.validFrom != null) body.valid_from = opts.validFrom;
    if (opts.validUntil != null) body.valid_until = opts.validUntil;
    if (opts.onBehalfOf != null) body.on_behalf_of = opts.onBehalfOf;

    const data = await this.request<{ retrieval_id?: string }>(
      'POST',
      '/v1/intent',
      body,
      true,
    );
    if (!data?.retrieval_id) {
      throw new ValidPayError('invalid_response', 'API response missing retrieval_id', {
        details: data,
      });
    }
    return { retrievalId: data.retrieval_id, key: qrKey };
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
  // Physical medium binding (Patent G)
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

    if (opts.selective) {
      if (!opts.policy) {
        throw new ValidPayError(
          'invalid_argument',
          'policy is required when selective is true',
        );
      }
      return this.createSelectiveIntent(documentType, boundPayload, opts.policy, {
        splitKey: opts.splitKey,
        validFrom: opts.validFrom,
        validUntil: opts.validUntil,
      });
    }
    if (opts.splitKey) {
      return this.createSplitKeyIntent(documentType, boundPayload, {
        validFrom: opts.validFrom,
        validUntil: opts.validUntil,
      });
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
  // Revocation (Patent H)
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
      if (parsed && typeof parsed === 'object' && parsed !== null) {
        const errCode = (parsed as { error?: unknown }).error;
        if (typeof errCode === 'string') code = errCode;
      }
      throw new ValidPayError(
        code,
        `ValidPay API ${method} ${path} failed: ${response.status}`,
        { status: response.status, details: parsed ?? text },
      );
    }

    return parsed as T;
  }
}

function parseJsonOrThrow(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    throw new ValidPayError('invalid_payload', 'Decrypted payload is not valid JSON');
  }
}
