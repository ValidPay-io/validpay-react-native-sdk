// W8 (Dec 22): ONE link form in every kit, behind the option `tenant` (the
// Node kit's name for it).
//  - Default (no tenant): today's link, byte for byte:
//      https://verify.keyhalve.com/verify/<id>?m=<code>#key=<key>
//  - tenant 'validpay': the API's own form (ValidPay-API src/services/endCell.ts):
//      https://verify.keyhalve.com/verify/<id>?t=validpay&m=<code>#key=<key>
// Both carry the same id, code and key, so both verify with this kit's verifier.
import { ed25519 } from '@noble/curves/ed25519';
import { ValidPayClient } from '../src/client';
import { configure } from '../src/index';
import { buildVerifyUrl } from '../src/pdf';
import { buildAad, computeCommitmentHash, encrypt, generateKey, splitKeyPieces } from '../src/crypto';
import { NodeCryptoProvider } from './testProvider';

const MAC = 'AbCd12-_';

beforeAll(() => configure({ crypto: new NodeCryptoProvider() }));

function spkiFromRaw(rawPub: Uint8Array): string {
  const prefix = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
  const der = new Uint8Array(44);
  der.set(prefix);
  der.set(rawPub, 12);
  return Buffer.from(der).toString('base64');
}
const ascii = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);

async function world() {
  const priv = ed25519.utils.randomPrivateKey();
  const spki = spkiFromRaw(ed25519.getPublicKey(priv));
  const full = await generateKey();
  const [shareA, platform, railPiece] = splitKeyPieces(full, 2);
  const blob = await encrypt(JSON.stringify({ total: 42 }), full, buildAad('invoice'));
  const api: Record<string, unknown> = {
    '/v1/intent/vp_v': {
      intent_id: 'vp_v',
      encrypted_payload: blob,
      issuer: 'Acme',
      issuer_verified: true,
      registered_at: '2026-12-06T00:00:00Z',
      status: 'active',
      end_cell: true,
      commitment_hash: await computeCommitmentHash(blob),
      commitment_version: 2,
      encryption_version: 2,
      document_type: 'invoice',
    },
    '/v1/intent/vp_v/fragment': { holders: ['platform'], pieces: { platform } },
  };
  const railBody = {
    holder: 'keyhalve',
    piece: railPiece,
    sig: Buffer.from(ed25519.sign(ascii(`keyhalve-rail.v1\nvp_v\nkeyhalve\n${railPiece}`), priv)).toString('base64'),
  };
  // The rail answers only for the issued code, as the real rail does.
  (globalThis as { fetch?: unknown }).fetch = async (url: string) => {
    if (url.includes('rail.test')) {
      const ok = url.endsWith(`/v1/piece/vp_v?m=${MAC}`);
      const body = ok ? railBody : { error: url.includes('?m=') ? 'mac_invalid' : 'mac_required' };
      return { status: ok ? 200 : 403, ok, json: async () => body } as unknown as Response;
    }
    const key = Object.keys(api).find((k) => url.endsWith(k));
    if (!key) throw new Error(`unexpected ${url}`);
    const text = JSON.stringify(api[key]);
    return { status: 200, ok: true, text: async () => text } as unknown as Response;
  };
  const client = new ValidPayClient({
    apiKey: 'k',
    baseUrl: 'https://api.test',
    railBaseUrl: 'https://rail.test',
    railPublicKeySpki: spki,
  });
  return { shareA, client };
}

/** What a scanner gets out of a verify link: the id, the `m` code wherever it sits, the key. */
function readLink(link: string) {
  const u = new URL(link);
  return {
    id: decodeURIComponent(u.pathname.split('/').pop()!),
    qrMac: u.searchParams.get('m') ?? undefined,
    key: new URLSearchParams(u.hash.slice(1)).get('key')!,
  };
}

describe('one link form behind `tenant` (W8)', () => {
  test("the default output is today's link, byte for byte", () => {
    expect(buildVerifyUrl('vp_x', 'ab+/cd==', { qrMac: MAC })).toBe(
      'https://verify.keyhalve.com/verify/vp_x?m=AbCd12-_#key=ab-_cd',
    );
    expect(buildVerifyUrl('vp_x', 'ab+/cd==')).toBe('https://verify.keyhalve.com/verify/vp_x#key=ab-_cd');
  });

  test("tenant 'validpay' writes the API's own form", () => {
    expect(buildVerifyUrl('vp_x', 'ab+/cd==', { qrMac: MAC, tenant: 'validpay' })).toBe(
      'https://verify.keyhalve.com/verify/vp_x?t=validpay&m=AbCd12-_#key=ab-_cd',
    );
  });

  test('an empty tenant is refused', () => {
    expect(() => buildVerifyUrl('vp_x', 'a', { tenant: '' })).toThrow('tenant must be non-empty when given');
  });

  test.each([
    ['default form', { qrMac: MAC }],
    ['API form', { qrMac: MAC, tenant: 'validpay' }],
  ])("a %s link verifies with this kit's verifier", async (_name, opts) => {
    const { shareA, client } = await world();
    const read = readLink(buildVerifyUrl('vp_v', shareA, opts));
    expect(read.id).toBe('vp_v');
    expect(read.qrMac).toBe(MAC);
    const r = await client.verifyIntent(read.id, read.key, { qrMac: read.qrMac });
    expect(r.payload).toEqual({ total: 42 });
  });

  test('a link that lost its code does not verify (the rail checks it)', async () => {
    const { shareA, client } = await world();
    const read = readLink(buildVerifyUrl('vp_v', shareA, { tenant: 'validpay' }));
    await expect(client.verifyIntent(read.id, read.key, { qrMac: read.qrMac })).rejects.toMatchObject({
      code: 'qr_mac_required',
    });
  });
});
