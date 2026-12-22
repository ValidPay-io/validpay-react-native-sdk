// W8 (Dec 22): `requireQrMac`, off by default (today's behaviour). On, a link
// without the anti-fake code is refused with the typed error qr_mac_required
// (the kit's existing sentence for a bad code), never built.
import { buildVerifyUrl } from '../src/pdf';

const MAC = 'AbCd12-_';

describe('requireQrMac (W8)', () => {
  test('by default a link without the code is still built, as today', () => {
    expect(buildVerifyUrl('vp_x', 'ab+/cd==')).toBe('https://verify.keyhalve.com/verify/vp_x#key=ab-_cd');
  });

  test('on, a link without the code is refused with qr_mac_required', () => {
    let caught: unknown;
    try {
      buildVerifyUrl('vp_x', 'ab+/cd==', { requireQrMac: true });
    } catch (e) {
      caught = e;
    }
    expect(caught).toMatchObject({
      code: 'qr_mac_required',
      message: "qrMac must be the seal result's qrMac (8-16 characters of A-Z a-z 0-9 _ -)",
    });
  });

  test('on, with the code, the link is unchanged (either form)', () => {
    expect(buildVerifyUrl('vp_x', 'ab+/cd==', { qrMac: MAC, requireQrMac: true })).toBe(
      'https://verify.keyhalve.com/verify/vp_x?m=AbCd12-_#key=ab-_cd',
    );
    expect(buildVerifyUrl('vp_x', 'ab+/cd==', { qrMac: MAC, tenant: 'validpay', requireQrMac: true })).toBe(
      'https://verify.keyhalve.com/verify/vp_x?t=validpay&m=AbCd12-_#key=ab-_cd',
    );
  });
});
