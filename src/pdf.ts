/**
 * QR placement contract (file mode add-on).
 *
 * Sealing a document returns `{ retrievalId, key }`. To verify it, a scannable
 * QR encoding the verify URL must appear ON the document. This module gives you
 * the canonical placement contract — identical to the Node and Python SDKs and
 * the developer console's "Try it" tool — so a position picked once maps to the
 * exact same spot everywhere.
 *
 * Unlike the Node SDK, there is no `embedQr` here: stamping an image onto a PDF
 * on-device isn't practical in React Native. Instead:
 *
 *   - To DISPLAY the QR in your app, pass `buildVerifyUrl(...)` to a QR
 *     component such as `react-native-qrcode-svg`.
 *   - To STAMP the QR onto a generated PDF, do it where you build the PDF —
 *     server-side with `@validpay/node-sdk`'s `embedQr`, or with your own PDF
 *     library using the points from `resolveQrRect`.
 *
 * Both helpers below are pure and dependency-free.
 */
import { ValidPayError } from './errors';

/** Which page corner the (x, y) inset is measured from. */
export type QrAnchor = 'top-left' | 'top-right' | 'bottom-left' | 'bottom-right';

/** Units for placement values. 1pt = 1/72 inch (PDF's native unit). */
export type QrUnit = 'pt' | 'mm' | 'in';

/**
 * Where to place the QR, the way people think about a page. `anchor` names a
 * page CORNER; `x` / `y` are insets from that corner's edges; the QR's matching
 * corner is pinned there. `{ anchor: 'bottom-right', x: 36, y: 36, width: 90 }`
 * sits 36pt in from the bottom and right edges on any page size. The default
 * `top-left` anchor reads like screen coordinates.
 */
export interface QrPlacement {
  /** 1-based page number. Default `1`. */
  page?: number;
  /** Page corner the insets are measured from. Default `'top-left'`. */
  anchor?: QrAnchor;
  /** Horizontal inset from the anchor's vertical edge, in `units`. */
  x: number;
  /** Vertical inset from the anchor's horizontal edge, in `units`. */
  y: number;
  /** QR side length (it is square), in `units`. */
  width: number;
  /** Units for `x` / `y` / `width`. Default `'pt'`. */
  units?: QrUnit;
}

/** A QR rectangle in PDF's bottom-left-origin point space. */
export interface ResolvedQrRect {
  /** Distance from the page's LEFT edge to the QR's left edge, in points. */
  x: number;
  /** Distance from the page's BOTTOM edge to the QR's bottom edge, in points. */
  y: number;
  /** QR side length, in points. */
  size: number;
}

const UNIT_TO_PT: Record<QrUnit, number> = { pt: 1, mm: 72 / 25.4, in: 72 };

/**
 * Smallest QR side that scans reliably from a printed page at arm's length
 * (~72pt ≈ 1in ≈ 2.54cm). Keep `width` at or above this.
 */
export const MIN_RECOMMENDED_QR_PT = 72;

export interface VerifyUrlOptions {
  /** Web origin that serves `/verify`. Default `'https://verify.keyhalve.com'`. */
  baseUrl?: string;
  /** Tenant slug for the branded verify page — emitted as `?t=` (e.g. `'validpay'`). */
  tenant?: string;
  /** The seal result's one-time anti-fake code (`qrMac`). The document does
   *  not open without it. */
  qrMac?: string;
  // W8 (Dec 22), off by default (today's behaviour): `requireQrMac: true`
  // refuses a link without `qrMac` (qr_mac_required) instead of building it.
  requireQrMac?: boolean;
}

/** base64 → base64url. Phone scanners + share-sheets mangle `+`, `/`, and `=`
 *  in URL fragments, so QR keys must be base64url. Idempotent; `/verify`
 *  accepts both. */
function toBase64Url(b64: string): string {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Build the canonical verify URL the QR encodes:
 *
 *     <baseUrl>/verify/<retrievalId>[?t=<tenant>][&m=<qrMac>]#key=<base64url(key)>
 *
 * (with no tenant the code comes first, as ?m=; with neither the bare shape
 * is emitted byte-identically)
 *
 * The key rides in the URL FRAGMENT (`#key=`), which browsers never send to
 * any server. Feed the result to a QR component to display it.
 */
export function buildVerifyUrl(
  retrievalId: string,
  key: string,
  opts: VerifyUrlOptions = {},
): string {
  if (!retrievalId) {
    throw new ValidPayError('invalid_argument', 'retrievalId is required');
  }
  if (!key) {
    throw new ValidPayError('invalid_argument', 'key is required');
  }
  if (opts.qrMac !== undefined && !/^[A-Za-z0-9_-]{8,16}$/.test(opts.qrMac)) {
    throw new ValidPayError(
      'invalid_argument',
      "qrMac must be the seal result's qrMac (8-16 characters of A-Z a-z 0-9 _ -)",
    );
  }
  if (opts.requireQrMac === true && opts.qrMac === undefined) {
    throw new ValidPayError(
      'qr_mac_required',
      "qrMac must be the seal result's qrMac (8-16 characters of A-Z a-z 0-9 _ -)",
    );
  }
  if (opts.tenant !== undefined && opts.tenant === '') {
    throw new ValidPayError('invalid_argument', 'tenant must be non-empty when given');
  }
  const base = (opts.baseUrl ?? 'https://verify.keyhalve.com').replace(/\/+$/, '');
  const params: string[] = [];
  if (opts.tenant !== undefined) params.push(`t=${encodeURIComponent(opts.tenant)}`);
  if (opts.qrMac) params.push(`m=${encodeURIComponent(opts.qrMac)}`);
  const query = params.length > 0 ? `?${params.join('&')}` : '';
  return `${base}/verify/${encodeURIComponent(retrievalId)}${query}#key=${toBase64Url(key)}`;
}

/**
 * Convert a {@link QrPlacement} into PDF's bottom-left-origin point rectangle
 * for a page of the given size. The EXACT conversion the website "Try it" tool
 * and the other SDKs use, so copied coordinates land in the same place. Pure.
 */
export function resolveQrRect(
  placement: QrPlacement,
  pageWidthPt: number,
  pageHeightPt: number,
): ResolvedQrRect {
  const unit = UNIT_TO_PT[placement.units ?? 'pt'];
  const size = placement.width * unit;
  const insetX = placement.x * unit;
  const insetY = placement.y * unit;
  const anchor = placement.anchor ?? 'top-left';

  const leftAnchored = anchor === 'top-left' || anchor === 'bottom-left';
  const topAnchored = anchor === 'top-left' || anchor === 'top-right';

  const x = leftAnchored ? insetX : pageWidthPt - insetX - size;
  const y = topAnchored ? pageHeightPt - insetY - size : insetY;

  return { x, y, size };
}
