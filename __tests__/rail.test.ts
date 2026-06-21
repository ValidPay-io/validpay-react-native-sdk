import { ed25519 } from '@noble/curves/ed25519';
import { fetchRailPiece } from '../src/rail';
import { splitKeyPieces, combineKeyPieces } from '../src/crypto';
import './setup';

const INTENT = 'vp_railtest';
const PIECE = Buffer.from(new Uint8Array(32).fill(7)).toString('base64');
const KEY = Buffer.from(new Uint8Array(32).fill(3)).toString('base64');

// Build an Ed25519 SubjectPublicKeyInfo DER (12-byte prefix + 32-byte raw key).
function spkiFromRaw(rawPub: Uint8Array): string {
  const prefix = Uint8Array.from([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
  ]);
  const der = new Uint8Array(prefix.length + 32);
  der.set(prefix);
  der.set(rawPub, prefix.length);
  return Buffer.from(der).toString('base64');
}
function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}
function makeKey() {
  const priv = ed25519.utils.randomPrivateKey();
  return { priv, spki: spkiFromRaw(ed25519.getPublicKey(priv)) };
}
function sign(priv: Uint8Array, intentId = INTENT, piece = PIECE): string {
  const msg = asciiBytes(`keyhalve-rail.v1\n${intentId}\nkeyhalve\n${piece}`);
  return Buffer.from(ed25519.sign(msg, priv)).toString('base64');
}
function resp(body: unknown, status = 200): Response {
  return { status, ok: status >= 200 && status < 300, json: async () => body } as unknown as Response;
}
const fetchOf = (r: Response | Error) =>
  (jest.fn(async () => {
    if (r instanceof Error) throw r;
    return r;
  }) as unknown) as typeof fetch;

describe('splitKeyPieces / combineKeyPieces', () => {
  it('round-trips for 1..3 holders', () => {
    for (const n of [1, 2, 3]) {
      const parts = splitKeyPieces(KEY, n);
      expect(parts).toHaveLength(n + 1);
      expect(combineKeyPieces(parts[0], parts.slice(1))).toBe(KEY);
    }
  });
});

describe('fetchRailPiece', () => {
  it('returns the share when the signature verifies against the pinned key', async () => {
    const { priv, spki } = makeKey();
    const f = fetchOf(resp({ holder: 'keyhalve', piece: PIECE, sig: sign(priv), alg: 'ed25519' }));
    await expect(fetchRailPiece(f, 'https://rail.test', spki, INTENT)).resolves.toBe(PIECE);
  });

  it('fails closed on a tampered signature', async () => {
    const { priv, spki } = makeKey();
    const bad = Buffer.from(sign(priv), 'base64');
    bad[0] ^= 0xff;
    const f = fetchOf(resp({ holder: 'keyhalve', piece: PIECE, sig: bad.toString('base64') }));
    await expect(fetchRailPiece(f, 'https://rail.test', spki, INTENT)).rejects.toThrow(/signature/i);
  });

  it('fails closed when signed by a non-pinned key', async () => {
    const attacker = makeKey();
    const pinned = makeKey();
    const f = fetchOf(resp({ holder: 'keyhalve', piece: PIECE, sig: sign(attacker.priv) }));
    await expect(fetchRailPiece(f, 'https://rail.test', pinned.spki, INTENT)).rejects.toThrow(/signature/i);
  });

  it('rejects a wrong holder', async () => {
    const { priv, spki } = makeKey();
    const f = fetchOf(resp({ holder: 'platform', piece: PIECE, sig: sign(priv) }));
    await expect(fetchRailPiece(f, 'https://rail.test', spki, INTENT)).rejects.toThrow(/malformed/i);
  });

  it('fails closed on 404 / 409 / unreachable', async () => {
    const { spki } = makeKey();
    await expect(fetchRailPiece(fetchOf(resp({}, 404)), 'https://rail.test', spki, INTENT)).rejects.toThrow(/not found/i);
    await expect(fetchRailPiece(fetchOf(resp({}, 409)), 'https://rail.test', spki, INTENT)).rejects.toThrow(/revoked/i);
    await expect(fetchRailPiece(fetchOf(new Error('net')), 'https://rail.test', spki, INTENT)).rejects.toThrow(/reach/i);
  });
});
