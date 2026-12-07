/**
 * KeyHalve rail client (verify side) for React Native.
 *
 * Fetches the rail share `B_keyhalve` from the independent KeyHalve rail and
 * verifies the rail's Ed25519 signature against a PINNED public key (via
 * @noble/curves, pure JS: works in RN). Fails closed on any doubt. The caller
 * XOR-combines the verified rail share with the platform share(s) (from the
 * ValidPay API) and ShareA.
 *
 * Since 2.0.0 (a port of the Node kit's rail client):
 * - the document's anti-fake code (`qrMac`, the verify URL's `?m=`) is sent;
 *   the rail's two refusals surface as `qr_mac_required` / `qr_mac_invalid`,
 *   never as "rail down";
 * - a content binding (`sig_v` 2: `commitment` + `commitment_sig`) has its
 *   second signature checked, and must match the ciphertext received;
 * - the call has a time limit (it had none).
 *
 * The pinned key ships with the SDK, not fetched at runtime.
 */

import { ed25519 } from '@noble/curves/ed25519';
import { base64ToBytes } from './crypto';
import { ValidPayError } from './errors';

export const KEYHALVE_RAIL_BASE_URL = 'https://rail.keyhalve.com';
export const KEYHALVE_RAIL_PUBLIC_KEY_SPKI_B64 =
  'MCowBQYDK2VwAyEAngOcqC4hL467C9RyWUh4bAQD3Fohi9zqhY+l65bul6w=';

/** The anti-fake code's shape (the verify URL's `?m=`). */
export const QR_MAC_RE = /^[A-Za-z0-9_-]{8,16}$/;
const COMMITMENT_HEX_RE = /^[0-9a-f]{64}$/;
const DEFAULT_RAIL_TIMEOUT_MS = 15_000;

const HOLDER = 'keyhalve';

function canonicalMessage(intentId: string, piece: string): string {
  return `keyhalve-rail.v1\n${intentId}\n${HOLDER}\n${piece}`;
}

function canonicalMessageV2(intentId: string, piece: string, commitment: string): string {
  return `keyhalve-rail.v2\n${intentId}\n${HOLDER}\n${piece}\n${commitment}`;
}

// The canonical messages are ASCII (literal + base64 + [A-Za-z0-9_-] id + hex +
// newlines), so a charCode copy is a correct UTF-8 encoding without TextEncoder.
function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

function verifySig(sigB64: string, message: string, rawPub: Uint8Array): boolean {
  try {
    return ed25519.verify(base64ToBytes(sigB64), asciiBytes(message), rawPub);
  } catch {
    return false;
  }
}

interface RailPieceResponse {
  holder?: string;
  piece?: string;
  sig?: string;
  alg?: string;
  error?: string;
  commitment?: string;
  commitment_sig?: string;
  sig_v?: number;
}

export interface RailFetchOptions {
  /** The commitment computed locally over the ciphertext received. */
  expectedCommitmentHex?: string;
  /** The verify URL's `?m=` anti-fake code. */
  qrMac?: string;
  /** Time limit for the rail call (ms). Default 15 000. */
  timeoutMs?: number;
  /** The API says the document's rail piece was deposited content-bound
   *  (`rail_binding: true`): the rail's answer MUST carry sig_v 2 +
   *  commitment + commitment_sig, or it is refused (`rail_binding_missing`). */
  requireBinding?: boolean;
}

export async function fetchRailPiece(
  fetchImpl: typeof fetch,
  railBaseUrl: string,
  pinnedSpkiB64: string,
  intentId: string,
  opts: RailFetchOptions = {},
): Promise<string> {
  const base = railBaseUrl.replace(/\/+$/, '');
  const macQuery = opts.qrMac !== undefined ? `?m=${encodeURIComponent(opts.qrMac)}` : '';
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
  const timer = controller
    ? setTimeout(() => controller.abort(), opts.timeoutMs ?? DEFAULT_RAIL_TIMEOUT_MS)
    : undefined;
  let res: Response;
  try {
    res = await fetchImpl(`${base}/v1/piece/${encodeURIComponent(intentId)}${macQuery}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      ...(controller ? { signal: controller.signal } : {}),
    });
  } catch {
    throw new ValidPayError('rail_unreachable', 'Could not reach the KeyHalve rail');
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }

  if (res.status === 404) throw new ValidPayError('rail_not_found', 'Rail share not found');
  if (res.status === 409) throw new ValidPayError('rail_revoked', 'Rail share revoked');
  if (res.status === 403) {
    // Verdicts about the presented QR/URL's anti-fake code: never "rail down".
    let errCode: string | undefined;
    try {
      errCode = ((await res.json()) as RailPieceResponse).error;
    } catch {
      errCode = undefined;
    }
    if (errCode === 'mac_invalid') {
      throw new ValidPayError(
        'qr_mac_invalid',
        "Anti-fake code rejected: the URL's `m` code is not the one issued for this document. " +
          'Treat this document as not genuine.',
      );
    }
    if (errCode === 'mac_required') {
      throw new ValidPayError(
        'qr_mac_required',
        "This document needs its anti-fake code: pass the verify URL's `?m=` value as qrMac.",
      );
    }
    throw new ValidPayError('rail_error', `Rail returned 403${errCode ? ` (${errCode})` : ''}`);
  }
  if (!res.ok) throw new ValidPayError('rail_error', `Rail returned ${res.status}`);

  const json = (await res.json()) as RailPieceResponse;
  if (json?.error) throw new ValidPayError('rail_error', `Rail error: ${json.error}`);
  if (!json?.piece || !json?.sig || json?.holder !== HOLDER) {
    throw new ValidPayError('rail_malformed', 'Malformed rail response');
  }
  const sigV = json.sig_v ?? 1;
  if (sigV !== 1 && sigV !== 2) {
    throw new ValidPayError('rail_malformed', `Unsupported rail signature version: ${String(json.sig_v)}`);
  }

  // The Ed25519 SPKI DER ends with the 32-byte raw public key, which is what @noble wants.
  const rawPub = base64ToBytes(pinnedSpkiB64).slice(-32);

  // `sig` ALWAYS covers the v1 (custody) payload.
  if (!verifySig(json.sig, canonicalMessage(intentId, json.piece), rawPub)) {
    throw new ValidPayError('rail_bad_signature', 'Rail response failed signature verification');
  }

  // Content binding (additive): if claimed in ANY way, enforce all of it.
  const claimsBinding =
    sigV === 2 || json.commitment !== undefined || json.commitment_sig !== undefined;
  if (opts.requireBinding && (sigV !== 2 || json.commitment === undefined || json.commitment_sig === undefined)) {
    throw new ValidPayError(
      'rail_binding_missing',
      "This document was sealed with a content-bound rail piece, but the rail's answer carries no content binding. Treat this document as not genuine.",
    );
  }
  if (claimsBinding) {
    if (typeof json.commitment !== 'string' || !COMMITMENT_HEX_RE.test(json.commitment)) {
      throw new ValidPayError('rail_malformed', 'Malformed rail response: content binding without a valid commitment');
    }
    if (typeof json.commitment_sig !== 'string' || json.commitment_sig.length === 0) {
      throw new ValidPayError('rail_malformed', 'Malformed rail response: content binding without a commitment_sig');
    }
    if (!verifySig(json.commitment_sig, canonicalMessageV2(intentId, json.piece, json.commitment), rawPub)) {
      throw new ValidPayError(
        'rail_commitment_mismatch',
        'Rail commitment signature failed verification: the content binding cannot be trusted',
      );
    }
    if (opts.expectedCommitmentHex !== undefined && json.commitment !== opts.expectedCommitmentHex) {
      throw new ValidPayError(
        'rail_commitment_mismatch',
        "Rail commitment does not match the ciphertext: the rail's attestation is bound to different content",
        { details: { rail_commitment: json.commitment, computed_commitment: opts.expectedCommitmentHex } },
      );
    }
  }
  return json.piece;
}
