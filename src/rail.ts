/**
 * KeyHalve rail client (verify side) for React Native.
 *
 * Fetches the blind rail share `B_keyhalve` from the independent KeyHalve rail and
 * verifies the rail's Ed25519 signature against a PINNED public key (via @noble/curves,
 * pure JS — works in RN). Fails closed on any doubt. The caller XOR-combines the
 * verified rail share with the platform share(s) (from the ValidPay API) and ShareA.
 *
 * The pinned key ships with the SDK, not fetched at runtime.
 */

import { ed25519 } from '@noble/curves/ed25519';
import { base64ToBytes } from './crypto';
import { ValidPayError } from './errors';

export const KEYHALVE_RAIL_BASE_URL = 'https://rail.keyhalve.com';
export const KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64 =
  'MCowBQYDK2VwAyEAngOcqC4hL467C9RyWUh4bAQD3Fohi9zqhY+l65bul6w=';

const HOLDER = 'keyhalve';

function canonicalMessage(intentId: string, piece: string): string {
  return `keyhalve-rail.v1\n${intentId}\n${HOLDER}\n${piece}`;
}

// The canonical message is ASCII (literal + base64 + [A-Za-z0-9_-] id + newlines),
// so a charCode copy is a correct UTF-8 encoding without needing TextEncoder.
function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

interface RailPieceResponse {
  holder?: string;
  piece?: string;
  sig?: string;
  alg?: string;
  error?: string;
}

export async function fetchRailPiece(
  fetchImpl: typeof fetch,
  railBaseUrl: string,
  pinnedSpkiB64: string,
  intentId: string,
): Promise<string> {
  const base = railBaseUrl.replace(/\/+$/, '');
  let res: Response;
  try {
    res = await fetchImpl(`${base}/v1/piece/${encodeURIComponent(intentId)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
  } catch {
    throw new ValidPayError('rail_unreachable', 'Could not reach the KeyHalve rail');
  }

  if (res.status === 404) throw new ValidPayError('rail_not_found', 'Rail share not found');
  if (res.status === 409) throw new ValidPayError('rail_revoked', 'Rail share revoked');
  if (!res.ok) throw new ValidPayError('rail_error', `Rail returned ${res.status}`);

  const json = (await res.json()) as RailPieceResponse;
  if (json?.error) throw new ValidPayError('rail_error', `Rail error: ${json.error}`);
  if (!json?.piece || !json?.sig || json?.holder !== HOLDER) {
    throw new ValidPayError('rail_malformed', 'Malformed rail response');
  }

  // The Ed25519 SPKI DER ends with the 32-byte raw public key, which is what @noble wants.
  const rawPub = base64ToBytes(pinnedSpkiB64).slice(-32);
  let ok = false;
  try {
    ok = ed25519.verify(
      base64ToBytes(json.sig),
      asciiBytes(canonicalMessage(intentId, json.piece)),
      rawPub,
    );
  } catch {
    ok = false;
  }
  if (!ok) {
    throw new ValidPayError('rail_bad_signature', 'Rail response failed signature verification');
  }
  return json.piece;
}
