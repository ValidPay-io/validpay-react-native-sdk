// 1.5.0: the one-rail kit (VP-052, VP-196 React Native).
import { ed25519 } from '@noble/curves/ed25519';
import { ValidPayClient } from '../src/client';
import { configure } from '../src/index';
import { buildVerifyUrl } from '../src/pdf';
import { fetchRailPiece } from '../src/rail';
import {
  buildAad,
  computeCommitmentHash,
  encrypt,
  generateKey,
  splitKeyPieces,
} from '../src/crypto';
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
function railKey() {
  const priv = ed25519.utils.randomPrivateKey();
  return { priv, spki: spkiFromRaw(ed25519.getPublicKey(priv)) };
}
function signedRail(priv: Uint8Array, intent: string, piece: string, commitment?: string) {
  const body: Record<string, unknown> = {
    holder: 'keyhalve',
    piece,
    sig: Buffer.from(ed25519.sign(ascii(`keyhalve-rail.v1\n${intent}\nkeyhalve\n${piece}`), priv)).toString('base64'),
  };
  if (commitment) {
    body.sig_v = 2;
    body.commitment = commitment;
    body.commitment_sig = Buffer.from(
      ed25519.sign(ascii(`keyhalve-rail.v2\n${intent}\nkeyhalve\n${piece}\n${commitment}`), priv),
    ).toString('base64');
  }
  return body;
}

/** API answers by URL; the rail answers with `rail`. Records rail URLs. */
function installFetch(api: Record<string, unknown>, rail: { status: number; body: unknown }) {
  const railUrls: string[] = [];
  (globalThis as { fetch?: unknown }).fetch = async (url: string) => {
    if (url.includes('rail.test')) {
      railUrls.push(url);
      return { status: rail.status, ok: rail.status < 300, json: async () => rail.body } as unknown as Response;
    }
    const key = Object.keys(api).find((k) => url.endsWith(k));
    if (!key) throw new Error(`unexpected ${url}`);
    const text = JSON.stringify(api[key]);
    return { status: 200, ok: true, text: async () => text } as unknown as Response;
  };
  return railUrls;
}

async function endCellDocument(plaintext: Uint8Array | string, extra: Record<string, unknown> = {}) {
  const full = await generateKey();
  const [shareA, platform, railPiece] = splitKeyPieces(full, 2);
  const text = typeof plaintext === 'string' ? plaintext : null;
  const provider = new NodeCryptoProvider();
  const keyBytes = Uint8Array.from(Buffer.from(full, 'base64'));
  const blob = text !== null
    ? await encrypt(text, full, buildAad('invoice'))
    : await provider.encrypt(plaintext as Uint8Array, keyBytes, ascii(buildAad('invoice')));
  const api = {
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
      ...extra,
    },
    '/v1/intent/vp_v/fragment': { holders: ['platform'], pieces: { platform } },
  };
  return { shareA, railPiece, blob, api };
}

const client = (spki: string) =>
  new ValidPayClient({ apiKey: 'k', baseUrl: 'https://api.test', railBaseUrl: 'https://rail.test', railPublicKeySpki: spki });

describe('verify with the anti-fake code', () => {
  test('sends the code to the rail, accepts a base64url key, checks the binding', async () => {
    const { priv, spki } = railKey();
    const doc = await endCellDocument(JSON.stringify({ total: 42 }));
    const railUrls = installFetch(doc.api, {
      status: 200,
      body: signedRail(priv, 'vp_v', doc.railPiece, await computeCommitmentHash(doc.blob)),
    });
    const keyFromLink = doc.shareA.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const r = await client(spki).verifyIntent('vp_v', keyFromLink, { qrMac: MAC });
    expect(r.payload).toEqual({ total: 42 });
    expect(r.payloadKind).toBe('json');
    expect(railUrls[0]).toMatch(/\/v1\/piece\/vp_v\?m=AbCd12-_$/);
  });

  test('a sealed FILE opens: its bytes come back as a document (VP-196)', async () => {
    const { priv, spki } = railKey();
    const pdf = ascii('%PDF-1.7 binary \u0000ÿ payload');
    const doc = await endCellDocument(pdf, { file_content_type: 'application/pdf', file_size_bytes: pdf.length });
    installFetch(doc.api, { status: 200, body: signedRail(priv, 'vp_v', doc.railPiece) });
    const r = await client(spki).verifyIntent('vp_v', doc.shareA, { qrMac: MAC });
    expect(r.payloadKind).toBe('document');
    expect(r.document?.contentType).toBe('application/pdf');
    expect(Buffer.from(r.document!.bytes).equals(Buffer.from(pdf))).toBe(true);
  });

  test('a rail bound to other content fails closed', async () => {
    const { priv, spki } = railKey();
    const doc = await endCellDocument(JSON.stringify({ a: 1 }));
    installFetch(doc.api, { status: 200, body: signedRail(priv, 'vp_v', doc.railPiece, '0'.repeat(64)) });
    await expect(client(spki).verifyIntent('vp_v', doc.shareA, { qrMac: MAC })).rejects.toMatchObject({
      code: 'rail_commitment_mismatch',
    });
  });

  test.each([
    ['mac_required', 'qr_mac_required'],
    ['mac_invalid', 'qr_mac_invalid'],
  ])('the rail verdict %s surfaces as %s, not "rail down"', async (railError, code) => {
    const { spki } = railKey();
    const f = (async () => ({ status: 403, ok: false, json: async () => ({ error: railError }) })) as unknown as typeof fetch;
    await expect(fetchRailPiece(f, 'https://rail.test', spki, 'vp_v')).rejects.toMatchObject({ code });
  });

  test('the rail call has a time limit', async () => {
    const { spki } = railKey();
    const hang = ((_u: string, init: { signal?: AbortSignal }) =>
      new Promise((_r, reject) => init.signal?.addEventListener('abort', () => reject(new Error('aborted'))))) as unknown as typeof fetch;
    await expect(fetchRailPiece(hang, 'https://rail.test', spki, 'vp_v', { timeoutMs: 20 })).rejects.toMatchObject({
      code: 'rail_unreachable',
    });
  });
});

describe('the verify URL carries the code', () => {
  test('?m= before #key=, and a bad code is refused', () => {
    expect(buildVerifyUrl('vp_x', 'ab+/cd==', { qrMac: MAC })).toBe(
      'https://verify.keyhalve.com/verify/vp_x?m=AbCd12-_#key=ab-_cd',
    );
    expect(() => buildVerifyUrl('vp_x', 'a', { qrMac: 'bad code!' })).toThrow();
  });
});
