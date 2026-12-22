import { ValidPayClient } from '../src/client';
import { configure, IntentExpiredError as Exported } from '../src/index';
import { computeCommitmentHash, encrypt, generateKey, splitKey } from '../src/crypto';
import { IntentExpiredError, ValidPayError } from '../src/errors';
import { NodeCryptoProvider } from './testProvider';

/**
 * W7, VP-176's road: with the API's EXPIRED_KEY_REFUSAL_ENABLED on (off by
 * default), the public fragment endpoint answers 200
 * { error: 'intent_expired', expired_at, message } instead of the key piece.
 * The kit raises a typed IntentExpiredError: still a ValidPayError with code
 * 'intent_expired', its message the API's own sentence, its date in
 * expiredAt. While the switch is off, an expired document opens and its
 * result carries timeLockStatus 'expired' (the kit's status, pinned here).
 */
const UNTIL = '2026-01-31T00:00:00.000Z';
const SENTENCE = 'This document expired on 2026-01-31. Ask the issuer for a current one.';

let responses: unknown[];
beforeAll(() => {
  configure({ crypto: new NodeCryptoProvider() });
});
beforeEach(() => {
  responses = [];
  (globalThis as { fetch?: unknown }).fetch = async () => {
    const body = responses.shift();
    if (body === undefined) throw new Error('Unexpected fetch call');
    return { ok: true, status: 200, text: async () => JSON.stringify(body) } as unknown as Response;
  };
});
const newClient = () => new ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });

async function expiredSplitKeyDocument() {
  const fullKey = await generateKey();
  const [shareA, shareB] = splitKey(fullKey);
  const encrypted_payload = await encrypt(JSON.stringify({ ok: 1 }), fullKey);
  const record = {
    intent_id: 'vp_expired01',
    encrypted_payload,
    commitment_hash: await computeCommitmentHash(encrypted_payload),
    commitment_version: 2,
    status: 'active',
    split_key: true,
    valid_until: UNTIL,
  };
  return { shareA, shareB, record };
}

describe('an expired document the API no longer opens', () => {
  test("raises IntentExpiredError with the API's sentence and the end date", async () => {
    const { shareA, record } = await expiredSplitKeyDocument();
    responses.push(record, { error: 'intent_expired', expired_at: UNTIL, message: SENTENCE });
    const e = (await newClient().verifySplitKeyIntent('vp_expired01', shareA).catch((x: unknown) => x)) as IntentExpiredError;
    expect(e).toBeInstanceOf(IntentExpiredError);
    expect(e).toBeInstanceOf(ValidPayError);
    expect(e.code).toBe('intent_expired');
    expect(e.name).toBe('IntentExpiredError');
    expect(e.message).toBe(SENTENCE);
    expect(e.expiredAt).toBe(UNTIL);
  });

  test('an answer with no sentence keeps the old text, still typed', async () => {
    const { shareA, record } = await expiredSplitKeyDocument();
    responses.push(record, { error: 'intent_expired' });
    const e = (await newClient().verifySplitKeyIntent('vp_expired01', shareA).catch((x: unknown) => x)) as IntentExpiredError;
    expect(e).toBeInstanceOf(IntentExpiredError);
    expect(e.message).toBe('Fragment retrieval failed: intent_expired');
    expect(e.expiredAt).toBeNull();
  });

  test('every other refusal is unchanged', async () => {
    const { shareA, record } = await expiredSplitKeyDocument();
    responses.push(record, { error: 'intent_revoked' });
    const e = (await newClient().verifySplitKeyIntent('vp_expired01', shareA).catch((x: unknown) => x)) as ValidPayError;
    expect(e).toBeInstanceOf(ValidPayError);
    expect(e).not.toBeInstanceOf(IntentExpiredError);
    expect(e.code).toBe('intent_revoked');
  });

  test("switch OFF (today): it opens, and the result's status is 'expired'", async () => {
    const { shareA, shareB, record } = await expiredSplitKeyDocument();
    responses.push(record, { fragment_b: shareB });
    const result = await newClient().verifySplitKeyIntent('vp_expired01', shareA);
    expect(result.payload).toEqual({ ok: 1 });
    expect(result.timeLockStatus).toBe('expired');
    expect(result.validUntil).toBe(UNTIL);
  });

  test('is exported from the package', () => {
    expect(Exported).toBe(IntentExpiredError);
  });
});
