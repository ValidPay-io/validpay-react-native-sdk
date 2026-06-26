import {
  buildVerifyUrl,
  resolveQrRect,
  MIN_RECOMMENDED_QR_PT,
  ValidPayError,
} from '../src/index';

const W = 612;
const H = 792; // US Letter, points

describe('buildVerifyUrl', () => {
  it('builds the canonical /verify URL with the key in the fragment', () => {
    expect(buildVerifyUrl('abc123', 'deadbeef')).toBe(
      'https://verify.keyhalve.com/verify/abc123#key=deadbeef',
    );
  });

  it('base64url-encodes the key and percent-encodes the id', () => {
    expect(buildVerifyUrl('a/b c', 'K+K/m==')).toBe(
      'https://verify.keyhalve.com/verify/a%2Fb%20c#key=K-K_m',
    );
  });

  it('honors a custom base and strips trailing slashes', () => {
    expect(buildVerifyUrl('id', 'k', { baseUrl: 'https://staging.validpay.com/' })).toBe(
      'https://staging.validpay.com/verify/id#key=k',
    );
  });

  it('rejects missing args', () => {
    expect(() => buildVerifyUrl('', 'k')).toThrow(ValidPayError);
    expect(() => buildVerifyUrl('id', '')).toThrow(ValidPayError);
  });
});

describe('resolveQrRect', () => {
  it('top-left anchor maps inset-from-top into pdf bottom-left y', () => {
    expect(resolveQrRect({ anchor: 'top-left', x: 400, y: 50, width: 90 }, W, H)).toEqual({
      x: 400,
      y: 652,
      size: 90,
    });
  });

  it('defaults to top-left + pt', () => {
    expect(resolveQrRect({ x: 10, y: 20, width: 100 }, W, H)).toEqual({
      x: 10,
      y: H - 20 - 100,
      size: 100,
    });
  });

  it('bottom-right insets from the bottom and right edges', () => {
    expect(resolveQrRect({ anchor: 'bottom-right', x: 36, y: 36, width: 90 }, W, H)).toEqual({
      x: 486,
      y: 36,
      size: 90,
    });
  });

  it('top-right and bottom-left', () => {
    expect(resolveQrRect({ anchor: 'top-right', x: 40, y: 40, width: 80 }, W, H)).toEqual({
      x: 612 - 40 - 80,
      y: 792 - 40 - 80,
      size: 80,
    });
    expect(resolveQrRect({ anchor: 'bottom-left', x: 40, y: 40, width: 80 }, W, H)).toEqual({
      x: 40,
      y: 40,
      size: 80,
    });
  });

  it('converts mm and in to points', () => {
    const mm = resolveQrRect({ anchor: 'top-left', x: 25.4, y: 0, width: 25.4, units: 'mm' }, W, H);
    expect(mm.size).toBeCloseTo(72, 5);
    expect(mm.x).toBeCloseTo(72, 5);
    expect(resolveQrRect({ anchor: 'bottom-left', x: 1, y: 1, width: 1, units: 'in' }, W, H)).toEqual({
      x: 72,
      y: 72,
      size: 72,
    });
  });
});

describe('MIN_RECOMMENDED_QR_PT', () => {
  it('is one inch', () => {
    expect(MIN_RECOMMENDED_QR_PT).toBe(72);
  });
});
