import { ValidPayError } from './errors';

/**
 * Parse an ISO-8601 timestamp. Trailing `Z` is treated as UTC.
 *
 * Throws ValidPayError("invalid_argument", ...) on parse failure.
 */
function parseIso(ts: string): number {
  const ms = Date.parse(ts);
  if (Number.isNaN(ms)) {
    throw new ValidPayError(
      'invalid_argument',
      'valid_from / valid_until must be ISO-8601',
    );
  }
  return ms;
}

/**
 * Validate a (validFrom, validUntil) pair. If both are provided, validUntil
 * must be strictly after validFrom. Either being null/undefined is accepted.
 */
export function validateTimeLock(
  validFrom?: string | null,
  validUntil?: string | null,
): void {
  if (!validFrom || !validUntil) return;
  const fromMs = parseIso(validFrom);
  const untilMs = parseIso(validUntil);
  if (untilMs <= fromMs) {
    throw new ValidPayError(
      'invalid_argument',
      'valid_until must be after valid_from',
    );
  }
}

/**
 * Compute the client-side time-lock status.
 *
 * Returns:
 * - `null` if no window is set.
 * - `"not_yet_valid"` if `now < validFrom`.
 * - `"expired"` if `now > validUntil`.
 * - `"valid"` otherwise.
 *
 * Never throws — bad timestamps yield `null`. Status is informational only;
 * the SDK always returns the decrypted payload regardless of status.
 */
export function computeTimeLockStatus(
  validFrom?: string | null,
  validUntil?: string | null,
): 'valid' | 'not_yet_valid' | 'expired' | null {
  if (!validFrom && !validUntil) return null;
  const now = Date.now();
  if (validFrom) {
    const fromMs = Date.parse(validFrom);
    if (Number.isNaN(fromMs)) return null;
    if (now < fromMs) return 'not_yet_valid';
  }
  if (validUntil) {
    const untilMs = Date.parse(validUntil);
    if (Number.isNaN(untilMs)) return null;
    if (now > untilMs) return 'expired';
  }
  return 'valid';
}
