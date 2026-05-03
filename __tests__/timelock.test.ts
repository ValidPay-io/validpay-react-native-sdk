import { computeTimeLockStatus, validateTimeLock } from '../src/timelock';
import { ValidPayError } from '../src/errors';

describe('computeTimeLockStatus', () => {
  test('returns null when both are missing', () => {
    expect(computeTimeLockStatus(null, null)).toBeNull();
    expect(computeTimeLockStatus(undefined, undefined)).toBeNull();
  });

  test('returns valid when now is inside the window', () => {
    const past = new Date(Date.now() - 60_000).toISOString();
    const future = new Date(Date.now() + 60_000).toISOString();
    expect(computeTimeLockStatus(past, future)).toBe('valid');
  });

  test('returns not_yet_valid when now < validFrom', () => {
    const future = new Date(Date.now() + 60_000).toISOString();
    expect(computeTimeLockStatus(future, null)).toBe('not_yet_valid');
  });

  test('returns expired when now > validUntil', () => {
    const past = new Date(Date.now() - 60_000).toISOString();
    expect(computeTimeLockStatus(null, past)).toBe('expired');
  });

  test('handles trailing Z (UTC)', () => {
    const past = '2020-01-01T00:00:00Z';
    const future = '2099-01-01T00:00:00Z';
    expect(computeTimeLockStatus(past, future)).toBe('valid');
  });

  test('returns null on malformed input', () => {
    expect(computeTimeLockStatus('garbage', null)).toBeNull();
    expect(computeTimeLockStatus(null, 'also-garbage')).toBeNull();
  });
});

describe('validateTimeLock', () => {
  test('passes when both null', () => {
    expect(() => validateTimeLock(null, null)).not.toThrow();
  });

  test('passes when only one is set', () => {
    expect(() => validateTimeLock('2026-01-01T00:00:00Z', null)).not.toThrow();
    expect(() => validateTimeLock(null, '2026-01-01T00:00:00Z')).not.toThrow();
  });

  test('passes when validUntil is strictly after validFrom', () => {
    expect(() =>
      validateTimeLock('2026-01-01T00:00:00Z', '2026-12-31T00:00:00Z'),
    ).not.toThrow();
  });

  test('throws when validUntil <= validFrom', () => {
    expect(() =>
      validateTimeLock('2026-12-31T00:00:00Z', '2026-01-01T00:00:00Z'),
    ).toThrow(ValidPayError);
    expect(() =>
      validateTimeLock('2026-06-01T00:00:00Z', '2026-06-01T00:00:00Z'),
    ).toThrow(/after/);
  });

  test('throws on bad ISO-8601', () => {
    expect(() => validateTimeLock('not-a-date', '2026-01-01T00:00:00Z')).toThrow(ValidPayError);
  });
});
