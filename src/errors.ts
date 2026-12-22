/**
 * Response fields that hold key material. An error never carries them
 * (second reader on the kits): `details` keeps every other field of the
 * response and shows these as "[withheld]".
 */
export const KEY_MATERIAL_FIELDS: ReadonlyArray<string> = [
  'piece',
  'pieces',
  'fragment_b',
  'key_fragment_b',
  'sig',
  'commitment_sig',
  'key',
  'share_a',
  'shareA',
];

function withholdKeyMaterial(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[withheld]';
  if (Array.isArray(value)) return value.map((v) => withholdKeyMaterial(v, depth + 1));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>)) {
      const v = (value as Record<string, unknown>)[k];
      out[k] = KEY_MATERIAL_FIELDS.indexOf(k) >= 0 ? '[withheld]' : withholdKeyMaterial(v, depth + 1);
    }
    return out;
  }
  return value;
}

/**
 * Raised for all errors originating from the ValidPay SDK or API.
 *
 * `code` is a machine-readable identifier (e.g. `"invalid_key"`,
 * `"decryption_failed"`, `"invalid_api_key"`); for an API refusal it is the
 * API's own `error` string and the message ends with the API's sentence. `status` is the HTTP status
 * when the error came from the API. `details` is the error body or extra
 * context when available; key material in it is always "[withheld]".
 */
export class ValidPayError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly details?: unknown;
  /**
   * On a 429: the seconds the API asks you to wait (its `Retry-After`
   * header, else the body's `retry_after_seconds`). The SDK does not retry
   * by itself.
   */
  readonly retryAfter?: number;

  constructor(
    code: string,
    message: string,
    options?: { status?: number; details?: unknown; retryAfter?: number },
  ) {
    super(message);
    this.name = 'ValidPayError';
    this.code = code;
    this.status = options?.status;
    this.details = withholdKeyMaterial(options?.details);
    if (options?.retryAfter !== undefined) this.retryAfter = options.retryAfter;
    // Preserve prototype chain when transpiled to ES5.
    Object.setPrototypeOf(this, ValidPayError.prototype);
  }
}

/**
 * The document is past its end date and the API no longer hands out its key
 * piece (the API's EXPIRED_KEY_REFUSAL_ENABLED, off by default; while it is
 * off an expired document still opens, with `timeLockStatus: 'expired'`).
 * Still a ValidPayError with `code: 'intent_expired'`; `message` is the API's
 * own sentence ("This document expired on <date>. Ask the issuer for a
 * current one.") and `expiredAt` the end date (ISO 8601) when the API gives it.
 */
export class IntentExpiredError extends ValidPayError {
  readonly expiredAt: string | null;

  constructor(message: string, options?: { details?: unknown; expiredAt?: string | null }) {
    super('intent_expired', message, { details: options?.details });
    this.name = 'IntentExpiredError';
    this.expiredAt = options?.expiredAt ?? null;
    // ValidPayError sets its own prototype (ES5); set this class's again.
    Object.setPrototypeOf(this, IntentExpiredError.prototype);
  }
}

/** The public fragment endpoint said no (`error` set): the error to raise.
 *  intent_expired becomes IntentExpiredError, with the API's own sentence and
 *  end date; every other refusal is unchanged. */
export function fragmentRefusal(body: { error?: string; message?: unknown; expired_at?: unknown }): ValidPayError {
  const code = body.error ?? 'fragment_refused';
  if (code === 'intent_expired') {
    return new IntentExpiredError(
      typeof body.message === 'string' && body.message.length > 0 ? body.message : `Fragment retrieval failed: ${code}`,
      { details: body, expiredAt: typeof body.expired_at === 'string' ? body.expired_at : null },
    );
  }
  return new ValidPayError(code, `Fragment retrieval failed: ${code}`, { details: body });
}
