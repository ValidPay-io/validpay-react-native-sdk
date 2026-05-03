/**
 * Raised for all errors originating from the ValidPay SDK or API.
 *
 * `code` is a machine-readable identifier (e.g. `"invalid_key"`,
 * `"decryption_failed"`, `"unauthorized"`). `status` is the HTTP status
 * when the error came from the API. `details` is the raw error body or
 * extra context when available.
 */
export class ValidPayError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly details?: unknown;

  constructor(
    code: string,
    message: string,
    options?: { status?: number; details?: unknown },
  ) {
    super(message);
    this.name = 'ValidPayError';
    this.code = code;
    this.status = options?.status;
    this.details = options?.details;
    // Preserve prototype chain when transpiled to ES5.
    Object.setPrototypeOf(this, ValidPayError.prototype);
  }
}
