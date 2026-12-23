/**
 * Kits re-check 2026-12-21: the API's refusals since Dec 7 (the one
 * document-type policy, a confirmed e-mail, an overdue payment, narrow keys)
 * and its 429s reach the app as a ValidPayError with the API's own code,
 * status and sentence; a 429 carries retryAfter. Bodies are the API's,
 * copied from land-b-api (origin/main 2c8d168 and the payments release
 * 017b892).
 */
import { ValidPayClient } from '../src/client';
import { configure } from '../src/index';
import { ValidPayError } from '../src/errors';
import { NodeCryptoProvider } from './testProvider';

const VERIFIED = {
  error: 'verified_account_required',
  code: 'VERIFIED_ACCOUNT_REQUIRED',
  message:
    'Document type "wire_instructions" can only be sealed by a verified account. ' +
    'Get verified at validpay.com/app/get-verified to unlock it.',
  verify_url: 'https://validpay.com/app/get-verified',
};
const EMAIL = {
  error: 'email_not_confirmed',
  code: 'EMAIL_NOT_CONFIRMED',
  message:
    'Please confirm your email address first. We sent you a link when you signed up; you can send a new one from Settings.',
};
const OVERDUE = {
  error: 'payment_overdue',
  code: 'PAYMENT_OVERDUE',
  message:
    "Sealing is paused because your last payment didn't go through. Update your payment method in Billing to continue. Documents you already sealed still verify.",
  plan: 'starter',
};
const LIMIT = {
  error: 'document_limit_reached',
  code: 'DOCUMENT_LIMIT_REACHED',
  message: 'Free tier limit reached (50 documents / month). Upgrade to Starter for 200 documents / month.',
  limit: 50,
  plan: 'free',
  upgrade_url: 'https://validpay.com/pricing',
};

interface Scripted {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}
let next: Scripted;

beforeAll(() => {
  configure({ crypto: new NodeCryptoProvider() });
});

beforeEach(() => {
  (globalThis as { fetch?: unknown }).fetch = async () => {
    const h = next.headers ?? {};
    return {
      ok: next.status >= 200 && next.status < 300,
      status: next.status,
      headers: { get: (name: string) => h[Object.keys(h).find((k) => k.toLowerCase() === name.toLowerCase()) ?? ''] ?? null },
      text: async () => JSON.stringify(next.body),
    } as unknown as Response;
  };
});

function answer(status: number, body: unknown, headers?: Record<string, string>): ValidPayClient {
  next = { status, body, headers };
  return new ValidPayClient({ apiKey: 'vp_live_test', baseUrl: 'https://api.test' });
}

async function caught(p: Promise<unknown>): Promise<ValidPayError> {
  const e = await p.then(
    () => undefined,
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(ValidPayError);
  return e as ValidPayError;
}

describe('the API seal refusals on createIntent (POST /v1/intent)', () => {
  const cases: Array<[number, Record<string, unknown>]> = [
    [403, VERIFIED],
    [403, EMAIL],
    [402, OVERDUE],
    [402, LIMIT],
  ];
  test.each(cases)('%i %p: typed, with the API sentence in the message', async (status, body) => {
    const err = await caught(answer(status, body).createIntent('wire_instructions', { a: 1 }));
    expect(err.code).toBe(body.error);
    expect(err.status).toBe(status);
    expect(err.message).toContain(`failed: ${status} ${body.error as string}`);
    expect(err.message).toContain(body.message as string);
    expect(err.details).toMatchObject(body);
    expect(err.retryAfter).toBeUndefined();
  });
});

describe('API key refusals', () => {
  test.each(['missing_api_key', 'invalid_api_key'])('401 %s keeps the API code', async (code) => {
    const err = await caught(answer(401, { error: code, code: code.toUpperCase() }).createIntent('invoice', {}));
    expect(err.code).toBe(code);
    expect(err.status).toBe(401);
  });

  test('403 insufficient_scope carries the sentence and the scope', async () => {
    const err = await caught(
      answer(403, {
        error: 'insufficient_scope',
        message: "This API key does not have the 'intent:revoke' scope.",
        required_scope: 'intent:revoke',
      }).revokeIntent('vp_abc'),
    );
    expect(err.code).toBe('insufficient_scope');
    expect(err.message).toContain("'intent:revoke' scope");
  });
});

describe('429 rate_limited carries retryAfter', () => {
  test('from the Retry-After header', async () => {
    const err = await caught(
      answer(
        429,
        {
          error: 'rate_limited',
          message: 'API key has exceeded 600 requests in the past minute. Try again in 17s.',
          retry_after_seconds: 17,
        },
        { 'Retry-After': '17' },
      ).createIntent('invoice', {}),
    );
    expect(err.code).toBe('rate_limited');
    expect(err.status).toBe(429);
    expect(err.retryAfter).toBe(17);
    expect(err.message).toContain('Try again in 17s.');
  });

  test('from the header alone on a public GET', async () => {
    const err = await caught(answer(429, { error: 'rate_limited' }, { 'Retry-After': '42' }).verifyIntent('vp_abc', 'a2V5'));
    expect(err.retryAfter).toBe(42);
    expect(err.message).toContain('try again in 42s');
  });

  test('from the body, or an HTTP date', async () => {
    const fromBody = await caught(answer(429, { error: 'rate_limited', retry_after_seconds: 5 }).createIntent('invoice', {}));
    expect(fromBody.retryAfter).toBe(5);
    const at = new Date(Date.now() + 30000).toUTCString();
    const fromDate = await caught(answer(429, { error: 'rate_limited' }, { 'Retry-After': at }).createIntent('invoice', {}));
    expect(fromDate.retryAfter).toBeGreaterThanOrEqual(28);
    expect(fromDate.retryAfter).toBeLessThanOrEqual(31);
  });

  test('only on a 429', async () => {
    const err = await caught(answer(503, { error: 'rail_not_configured' }, { 'Retry-After': '9' }).createIntent('invoice', {}));
    expect(err.retryAfter).toBeUndefined();
  });

  test('a response with no headers object still raises cleanly', async () => {
    next = { status: 429, body: { error: 'rate_limited' } };
    (globalThis as { fetch?: unknown }).fetch = async () =>
      ({ ok: false, status: 429, text: async () => JSON.stringify(next.body) }) as unknown as Response;
    const err = await caught(new ValidPayClient({ apiKey: 'k', baseUrl: 'https://api.test' }).createIntent('invoice', {}));
    expect(err.code).toBe('rate_limited');
    expect(err.retryAfter).toBeUndefined();
  });
});
