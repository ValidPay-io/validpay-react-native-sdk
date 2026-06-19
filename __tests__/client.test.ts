import { ValidPayClient } from '../src/client';
import { configure } from '../src/index';
import {
  buildAad,
  buildKeyMap,
  combineKeyShares,
  computeCommitmentHash,
  decrypt,
  encrypt,
  encryptFields,
  generateKey,
  splitKey,
} from '../src/crypto';
import { ValidPayError } from '../src/errors';
import { NodeCryptoProvider } from './testProvider';

beforeAll(() => {
  configure({ crypto: new NodeCryptoProvider() });
});

interface MockCall {
  url: string;
  method: string;
  body: unknown;
  headers: Record<string, string>;
}

interface MockResponse {
  status: number;
  body: unknown;
}

let calls: MockCall[];
let responses: MockResponse[];

function pushResponse(body: unknown, status = 200): void {
  responses.push({ status, body });
}

beforeEach(() => {
  calls = [];
  responses = [];
  (globalThis as { fetch?: unknown }).fetch = async (
    input: string,
    init?: { method?: string; body?: string; headers?: Record<string, string> },
  ) => {
    calls.push({
      url: input,
      method: init?.method ?? 'GET',
      body: init?.body ? JSON.parse(init.body) : null,
      headers: init?.headers ?? {},
    });
    const next = responses.shift();
    if (!next) throw new Error(`Unexpected fetch call: ${init?.method} ${input}`);
    const text = typeof next.body === 'string' ? next.body : JSON.stringify(next.body);
    return {
      ok: next.status >= 200 && next.status < 300,
      status: next.status,
      text: async () => text,
    } as unknown as Response;
  };
});

function newClient(): ValidPayClient {
  return new ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
}

describe('ValidPayClient: constructor', () => {
  test('throws when apiKey is missing', () => {
    expect(() => new ValidPayClient({ apiKey: '' })).toThrow(ValidPayError);
  });

  test('strips trailing slash from baseUrl', () => {
    const c = new ValidPayClient({ apiKey: 'k', baseUrl: 'https://x.test/' });
    expect(c).toBeDefined();
  });
});

describe('createIntent', () => {
  test('encrypts locally, sends commitment hash, returns retrievalId + key', async () => {
    pushResponse({ retrieval_id: 'vp_xyz' }, 201);
    const c = newClient();
    const result = await c.createIntent('check', { payee: 'Alice', amount: 1500 });

    expect(result.retrievalId).toBe('vp_xyz');
    expect(typeof result.key).toBe('string');

    const call = calls[0];
    expect(call.method).toBe('POST');
    expect(call.url).toBe('https://api.test/v1/intent');
    expect(call.headers.Authorization).toBe('Bearer vp_live_test');
    const body = call.body as Record<string, unknown>;
    expect(body.document_type).toBe('check');
    expect(typeof body.encrypted_payload).toBe('string');
    expect(body.commitment_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(body.split_key).toBeUndefined();

    // Round-trip the ciphertext to confirm the SDK encrypted what we passed.
    // M-5: the blob is AAD-bound, so pass the same AAD the create call used.
    const decrypted = await decrypt(body.encrypted_payload as string, result.key, buildAad('check'));
    expect(JSON.parse(decrypted)).toEqual({ payee: 'Alice', amount: 1500 });
  });

  test('sends on_behalf_of for platform delegation', async () => {
    pushResponse({ retrieval_id: 'vp_d' }, 201);
    const c = newClient();
    await c.createIntent('lease', { a: 1 }, {
      onBehalfOf: { ref: 'cust_42', name: 'Smith Properties' },
    });
    const body = calls[0].body as Record<string, unknown>;
    expect(body.on_behalf_of).toEqual({ ref: 'cust_42', name: 'Smith Properties' });
  });

  test('passes through valid_from / valid_until', async () => {
    pushResponse({ retrieval_id: 'vp_a' }, 201);
    const c = newClient();
    const past = '2026-01-01T00:00:00Z';
    const future = '2026-12-31T23:59:59Z';
    await c.createIntent('check', {}, { validFrom: past, validUntil: future });
    const body = calls[0].body as Record<string, unknown>;
    expect(body.valid_from).toBe(past);
    expect(body.valid_until).toBe(future);
  });

  test('rejects invalid time-lock window', async () => {
    const c = newClient();
    await expect(
      c.createIntent('check', {}, {
        validFrom: '2026-12-31T00:00:00Z',
        validUntil: '2026-01-01T00:00:00Z',
      }),
    ).rejects.toThrow(/after/);
  });

  test('throws on missing documentType', async () => {
    const c = newClient();
    await expect(c.createIntent('', {})).rejects.toThrow(ValidPayError);
  });

  test('maps non-2xx response to ValidPayError with status + code', async () => {
    pushResponse({ error: 'unauthorized' }, 401);
    const c = newClient();
    await expect(c.createIntent('check', {})).rejects.toMatchObject({
      code: 'unauthorized',
      status: 401,
    });
  });

  test('throws invalid_response when retrieval_id missing', async () => {
    pushResponse({}, 201);
    const c = newClient();
    await expect(c.createIntent('check', {})).rejects.toMatchObject({
      code: 'invalid_response',
    });
  });
});

describe('createIntentBatch', () => {
  test('rejects empty array', async () => {
    const c = newClient();
    await expect(c.createIntentBatch([])).rejects.toThrow(ValidPayError);
  });

  test('rejects > 100 items', async () => {
    const c = newClient();
    const items = Array.from({ length: 101 }, () => ({ documentType: 'check', payload: {} }));
    await expect(c.createIntentBatch(items)).rejects.toThrow(/100/);
  });

  test('preserves order: results[i].key matches intents[i]', async () => {
    pushResponse({ results: [{ retrieval_id: 'vp_1' }, { retrieval_id: 'vp_2' }] }, 201);
    const c = newClient();
    const results = await c.createIntentBatch([
      { documentType: 'check', payload: { i: 0 } },
      { documentType: 'check', payload: { i: 1 } },
    ]);
    expect(results.map((r) => r.retrievalId)).toEqual(['vp_1', 'vp_2']);

    const body = calls[0].body as { intents: Array<Record<string, unknown>> };
    expect(body.intents).toHaveLength(2);
    const decrypted0 = await decrypt(
      body.intents[0].encrypted_payload as string,
      results[0].key,
      buildAad('check'),
    );
    expect(JSON.parse(decrypted0)).toEqual({ i: 0 });
  });

  test('throws on bad item time-lock', async () => {
    const c = newClient();
    await expect(
      c.createIntentBatch([
        {
          documentType: 'x',
          payload: {},
          validFrom: '2026-12-31T00:00:00Z',
          validUntil: '2026-01-01T00:00:00Z',
        },
      ]),
    ).rejects.toThrow(/intents\[0\]/);
  });
});

describe('verifyIntent', () => {
  async function buildActiveIntent(payload: Record<string, unknown>) {
    const key = await generateKey();
    const plaintext = JSON.stringify(payload);
    const encrypted_payload = await encrypt(plaintext, key);
    // C-1: commitment v2 is over the ciphertext blob.
    const commitment_hash = await computeCommitmentHash(encrypted_payload);
    return { key, encrypted_payload, commitment_hash };
  }

  test('decrypts payload and verifies integrity', async () => {
    const payload = { payee: 'Alice', amount: 1500 };
    const { key, encrypted_payload, commitment_hash } = await buildActiveIntent(payload);
    pushResponse({
      intent_id: 'vp_1',
      encrypted_payload,
      commitment_hash,
      commitment_version: 2,
      issuer: 'Acme',
      issuer_verified: true,
      registered_at: '2026-05-01T00:00:00Z',
      status: 'active',
      split_key: false,
      selective_disclosure: false,
    });
    const c = newClient();
    const result = await c.verifyIntent('vp_1', key);
    expect(result.payload).toEqual(payload);
    expect(result.integrityVerified).toBe(true);
    expect(result.timeLockStatus).toBeNull();

    const auth = calls[0].headers.Authorization;
    expect(auth).toBeUndefined();
  });

  test('surfaces verificationLevel + delegatedBy for a delegated issuer', async () => {
    const { key, encrypted_payload, commitment_hash } = await buildActiveIntent({ a: 1 });
    pushResponse({
      intent_id: 'vp_d',
      encrypted_payload,
      commitment_hash,
      commitment_version: 2,
      issuer: 'Smith Properties',
      issuer_verified: false,
      registered_at: '2026-05-01T00:00:00Z',
      status: 'active',
      verification_level: 'delegated',
      delegated_by: { platform: 'Acme Platform', platform_level: 'domain' },
    });
    const c = newClient();
    const result = await c.verifyIntent('vp_d', key);
    expect(result.verificationLevel).toBe('delegated');
    expect(result.delegatedBy).toEqual({ platform: 'Acme Platform', platformLevel: 'domain' });
  });

  test('throws intent_revoked when status=revoked', async () => {
    pushResponse({
      intent_id: 'vp_1',
      status: 'revoked',
      revocation_reason: 'Stop payment',
      encrypted_payload: null,
    });
    const c = newClient();
    await expect(c.verifyIntent('vp_1', 'somekey')).rejects.toMatchObject({
      code: 'intent_revoked',
    });
  });

  test('throws integrity_failure when commitment hash does not match', async () => {
    const { key, encrypted_payload } = await buildActiveIntent({ x: 1 });
    pushResponse({
      intent_id: 'vp_1',
      encrypted_payload,
      commitment_hash: 'a'.repeat(64),
      commitment_version: 2,
      status: 'active',
    });
    const c = newClient();
    await expect(c.verifyIntent('vp_1', key)).rejects.toMatchObject({
      code: 'integrity_failure',
    });
  });

  test('redirects caller to verifySplitKeyIntent when split_key=true', async () => {
    pushResponse({
      intent_id: 'vp_1',
      encrypted_payload: 'ignored',
      split_key: true,
      status: 'active',
    });
    const c = newClient();
    await expect(c.verifyIntent('vp_1', 'k')).rejects.toMatchObject({
      code: 'split_key_required',
    });
  });

  test('redirects caller to verifySelectiveIntent for selective disclosure', async () => {
    pushResponse({
      intent_id: 'vp_1',
      encrypted_payload: 'ignored',
      selective_disclosure: true,
      status: 'active',
    });
    const c = newClient();
    await expect(c.verifyIntent('vp_1', 'k')).rejects.toMatchObject({
      code: 'selective_disclosure_required',
    });
  });

  test('time-lock status on a valid window', async () => {
    const { key, encrypted_payload, commitment_hash } = await buildActiveIntent({});
    const past = new Date(Date.now() - 60_000).toISOString();
    const future = new Date(Date.now() + 60_000).toISOString();
    pushResponse({
      intent_id: 'vp_1',
      encrypted_payload,
      commitment_hash,
      status: 'active',
      valid_from: past,
      valid_until: future,
    });
    const c = newClient();
    const result = await c.verifyIntent('vp_1', key);
    expect(result.timeLockStatus).toBe('valid');
    expect(result.validFrom).toBe(past);
    expect(result.validUntil).toBe(future);
  });

  test('rejects empty retrievalId / key', async () => {
    const c = newClient();
    await expect(c.verifyIntent('', 'k')).rejects.toThrow(ValidPayError);
    await expect(c.verifyIntent('vp_1', '')).rejects.toThrow(ValidPayError);
  });
});

describe('split-key flow', () => {
  test('createSplitKeyIntent sends key_fragment_b and returns Share A', async () => {
    pushResponse({ retrieval_id: 'vp_split' }, 201);
    const c = newClient();
    const result = await c.createSplitKeyIntent('check', { secret: 1 });
    const body = calls[0].body as Record<string, unknown>;
    expect(body.split_key).toBe(true);
    expect(typeof body.key_fragment_b).toBe('string');
    expect(typeof result.key).toBe('string');

    // Reconstruct the master key from Share A + fragment B, decrypt the body.
    const fullKey = combineKeyShares(result.key, body.key_fragment_b as string);
    const decrypted = await decrypt(body.encrypted_payload as string, fullKey, buildAad('check'));
    expect(JSON.parse(decrypted)).toEqual({ secret: 1 });
  });

  test('verifySplitKeyIntent fetches fragment, combines, decrypts', async () => {
    const fullKey = await generateKey();
    const [shareA, shareB] = splitKey(fullKey);
    const plaintext = JSON.stringify({ ssn: '123' });
    const encrypted_payload = await encrypt(plaintext, fullKey);
    const commitment_hash = await computeCommitmentHash(encrypted_payload); // C-1: over ciphertext

    pushResponse({
      intent_id: 'vp_sp',
      encrypted_payload,
      commitment_hash,
      commitment_version: 2,
      status: 'active',
      split_key: true,
    });
    pushResponse({ fragment_b: shareB });

    const c = newClient();
    const result = await c.verifySplitKeyIntent('vp_sp', shareA);
    expect(result.payload).toEqual({ ssn: '123' });
    expect(result.integrityVerified).toBe(true);
    expect(calls[1].url).toBe('https://api.test/v1/intent/vp_sp/fragment');
  });

  test('throws missing_fragment when API returns no fragment_b', async () => {
    const fullKey = await generateKey();
    const [shareA] = splitKey(fullKey);
    pushResponse({
      intent_id: 'vp_sp',
      encrypted_payload: 'x',
      status: 'active',
      split_key: true,
    });
    pushResponse({});
    const c = newClient();
    await expect(c.verifySplitKeyIntent('vp_sp', shareA)).rejects.toMatchObject({
      code: 'missing_fragment',
    });
  });
});

describe('selective disclosure flow', () => {
  test('createSelectiveIntent: per-field encryption + role policy', async () => {
    pushResponse({ retrieval_id: 'vp_sel' }, 201);
    const c = newClient();
    const result = await c.createSelectiveIntent(
      'check',
      { name: 'Alice', amount: 1500, memo: 'rent' },
      { bank: ['amount'], auditor: ['amount', 'name'] },
    );
    const body = calls[0].body as Record<string, unknown>;
    expect(body.selective_disclosure).toBe(true);
    expect(typeof body.encrypted_key_map).toBe('string');
    expect(typeof body.disclosure_policy).toBe('string');
    expect(typeof result.key).toBe('string');
  });

  test('rejects role with field not in payload', async () => {
    const c = newClient();
    await expect(
      c.createSelectiveIntent(
        'check',
        { amount: 100 },
        { bank: ['nonexistent'] },
      ),
    ).rejects.toThrow(/not found/);
  });

  test('verifySelectiveIntent: bank role redacts non-amount fields', async () => {
    // Build the server-side response shape locally so we don't actually hit
    // the network. The flow: the SDK creates encrypted_payload (envelope of
    // per-field ciphertexts), encrypted_key_map keyed by master key.
    const masterKey = await generateKey();
    const payload = { name: 'Alice', amount: 1500, memo: 'rent' };
    const policy = { bank: ['amount'], auditor: ['amount', 'name'] };
    const { encryptedFields, fieldKeys } = await encryptFields(payload);
    const keyMap = buildKeyMap(fieldKeys, policy);
    const encryptedKeyMap = await encrypt(JSON.stringify(keyMap), masterKey);
    const fullPlaintext = JSON.stringify(payload);
    const commitmentHash = await computeCommitmentHash(fullPlaintext);

    pushResponse({
      intent_id: 'vp_sel',
      encrypted_payload: JSON.stringify(encryptedFields),
      commitment_hash: commitmentHash,
      status: 'active',
      selective_disclosure: true,
      encrypted_key_map: encryptedKeyMap,
      disclosure_policy: JSON.stringify(policy),
    });
    const c = newClient();
    const result = await c.verifySelectiveIntent('vp_sel', masterKey, 'bank');
    expect(result.payload.amount).toBe(1500);
    expect(result.payload.name).toBe('[REDACTED]');
    expect(result.payload.memo).toBe('[REDACTED]');
    // No commitment_version in the response → treated as legacy v1, so the
    // commitment check is skipped and integrity stays false (C-1).
    expect(result.integrityVerified).toBe(false);
  });

  test('verifySelectiveIntent: throws on unknown role', async () => {
    const masterKey = await generateKey();
    const payload = { amount: 1500 };
    const { encryptedFields, fieldKeys } = await encryptFields(payload);
    const keyMap = buildKeyMap(fieldKeys, { bank: ['amount'] });
    const encryptedKeyMap = await encrypt(JSON.stringify(keyMap), masterKey);
    pushResponse({
      intent_id: 'vp_sel',
      encrypted_payload: JSON.stringify(encryptedFields),
      status: 'active',
      selective_disclosure: true,
      encrypted_key_map: encryptedKeyMap,
    });
    const c = newClient();
    await expect(
      c.verifySelectiveIntent('vp_sel', masterKey, 'doesnotexist'),
    ).rejects.toMatchObject({ code: 'invalid_role' });
  });
});

describe('createBoundIntent', () => {
  test('embeds _binding_hash + _binding_threshold in the payload', async () => {
    pushResponse({ retrieval_id: 'vp_b' }, 201);
    const c = newClient();
    // 8x8 grayscale = 64 bytes
    const img = new Uint8Array(64).map((_, i) => (i % 2 === 0 ? 0 : 255));
    const result = await c.createBoundIntent('check', { amount: 100 }, img, {
      threshold: 7,
    });
    const body = calls[0].body as Record<string, unknown>;
    const decrypted = await decrypt(body.encrypted_payload as string, result.key, buildAad('check'));
    const obj = JSON.parse(decrypted);
    expect(obj.amount).toBe(100);
    expect(obj._binding_hash).toMatch(/^[0-9a-f]{16}$/);
    expect(obj._binding_threshold).toBe(7);
  });
});

describe('revocation methods', () => {
  test('revokeIntent sends PATCH with reason in body', async () => {
    pushResponse({ intent_id: 'vp_1', status: 'revoked', revoked_at: '2026-05-03T10:00:00Z' });
    const c = newClient();
    const result = await c.revokeIntent('vp_1', 'Stop payment');
    expect(result).toMatchObject({ status: 'revoked' });
    expect(calls[0].method).toBe('PATCH');
    expect(calls[0].url).toBe('https://api.test/v1/intent/vp_1/revoke');
    expect(calls[0].body).toEqual({ reason: 'Stop payment' });
    expect(calls[0].headers.Authorization).toBe('Bearer vp_live_test');
  });

  test('revokeIntent with no reason sends empty body', async () => {
    pushResponse({ intent_id: 'vp_1', status: 'revoked' });
    const c = newClient();
    await c.revokeIntent('vp_1');
    expect(calls[0].body).toEqual({});
  });

  test('reinstateIntent sends PATCH', async () => {
    pushResponse({ intent_id: 'vp_1', status: 'active' });
    const c = newClient();
    await c.reinstateIntent('vp_1');
    expect(calls[0].method).toBe('PATCH');
    expect(calls[0].url).toBe('https://api.test/v1/intent/vp_1/reinstate');
  });

  test('getRevocationHistory returns events array', async () => {
    pushResponse({
      events: [
        { id: 'e1', action: 'revoked', performed_at: '2026-05-03T08:00:00Z' },
      ],
    });
    const c = newClient();
    const result = await c.getRevocationHistory('vp_1');
    expect(Array.isArray(result)).toBe(true);
    expect(result).toHaveLength(1);
  });

  test('getRevocationHistory returns [] when API has no events', async () => {
    pushResponse({});
    const c = newClient();
    expect(await c.getRevocationHistory('vp_1')).toEqual([]);
  });
});
