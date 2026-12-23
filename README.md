# @validpay/react-native-sdk

ValidPay SDK for React Native: seal documents and verify them on a phone.
Documents are encrypted on the device (AES-256-GCM) and sealed with
**End-Cell**: the key is split three ways, between the QR on the document, the
ValidPay platform and the independent KeyHalve rail. No single party can
unseal it alone. A seal is **tamper-evident**: any change to the sealed
document is detectable when it is verified.

Scanning a document's QR shows the receiver exactly what the issuer sealed, so
a person can compare it with the paper in hand. It does not prove that a piece
of paper is genuine.

The wire format matches the [Python SDK][python-sdk] and the
[Node SDK][node-sdk]: a document sealed with one can be verified with the
others.

[python-sdk]: https://github.com/ValidPay-io/validpay-python-sdk
[node-sdk]: https://github.com/ValidPay-io/validpay-node-sdk

## Installation

```bash
npm install @validpay/react-native-sdk
```

It runs on React Native 0.74 and later, with Hermes, the engine React Native
comes with. Versions before 0.74 have no `TextEncoder`: there your app must
load one before it loads the SDK.

## Setup: a crypto backend

React Native has no Web Crypto and the SDK bundles no native module: your app
hands the SDK its AES-256-GCM and SHA-256 once, at startup. With
[`react-native-quick-crypto`][quick-crypto] (0.7 or 1.x, installed as its own
README says), put this in your app's entry file:

```ts
import QuickCrypto from 'react-native-quick-crypto';
import { configure, createQuickCryptoProvider } from '@validpay/react-native-sdk';

configure({ crypto: createQuickCryptoProvider(QuickCrypto) }).catch(console.error);
```

`configure` tries the provider on known values. When one comes out wrong, its
promise rejects with a `ValidPayError`, code `crypto_provider_invalid`, whose
message names the call and what it must do. Every later seal and verify throws
the same error: nothing is sealed or opened with a provider that did not pass.

With another library, pass an object with these four methods (the
`CryptoProvider` type). Sealing takes its random bytes from it too, so nothing
else needs installing.

| Method | What it must do |
|---|---|
| `getRandomBytes(length)` | Give a `Uint8Array` of that many fresh random bytes. |
| `encrypt(plaintext, key, aad?)` | AES-256-GCM with a fresh random 12-byte IV. Pass `aad` to the cipher when it is given. Give `base64(iv[12] \|\| authTag[16] \|\| ciphertext)`. |
| `decrypt(ciphertext, key, aad?)` | Open that same form and give the bytes as a `Uint8Array`. Throw when the tag does not match. |
| `sha256(data)` | Hash the bytes themselves, not their base64 text. Give lower-case hex. |

[quick-crypto]: https://github.com/margelo/react-native-quick-crypto

## Quick start

```ts
import { ValidPayClient, buildVerifyUrl } from '@validpay/react-native-sdk';

const client = new ValidPayClient({ apiKey: 'vp_live_...' });

// Seal. `key` is the QR's piece of the key; one piece goes to the platform and
// one to the KeyHalve rail. `qrMac` is the document's one-time anti-fake code.
const sealed = await client.createIntent('invoice', {
  invoiceNumber: 'INV-1042',
  total: 1500,
});

// The URL the QR encodes: the code as ?m=, the key piece in the #key= fragment
// (fragments are never sent to a server).
const url = buildVerifyUrl(sealed.retrievalId, sealed.key, { qrMac: sealed.qrMac });

// Verify (no API key needed).
const verified = await client.verifyIntent(sealed.retrievalId, sealed.key, {
  qrMac: sealed.qrMac,
});
console.log(verified.payload);           // { invoiceNumber: 'INV-1042', total: 1500 }
console.log(verified.integrityVerified); // true
console.log(verified.issuerVerified);    // true once the issuer's business is verified
```

### The anti-fake code (`qrMac`)

When a document is sealed, the KeyHalve rail issues a short code for it,
**once**. The verify URL must carry it (`?m=`), or the document does not open.
Keep it with the document; it cannot be issued again. A verifier passes the
scanned URL's `m` value as `qrMac`; if it is missing or wrong, `verifyIntent`
throws `ValidPayError` with code `qr_mac_required` or `qr_mac_invalid`.

### Verifying a sealed file

Documents sealed from the ValidPay dashboard (or the Node SDK's
`sealDocument`) are whole files, usually a PDF. `verifyIntent` returns them as
`payloadKind: 'document'`, with the file in `document.bytes` (and
`document.contentType`, `document.sha256`), ready to show or save.

## API reference

### `new ValidPayClient(options)`

| Option               | Default                       | Notes                                   |
| -------------------- | ----------------------------- | --------------------------------------- |
| `apiKey`             | (required)                    | Your ValidPay API key (needed to seal). |
| `baseUrl`            | `https://api.validpay.com`    |                                         |
| `timeoutMs`          | `10000`                       | Per request, the rail call included.    |

### `client.createIntent(documentType, payload, { validFrom?, validUntil?, onBehalfOf? }) → { retrievalId, key, qrMac? }`

Encrypts `payload` on the device and seals it with End-Cell. The full key is
never sent anywhere. (`createEndCellIntent` is the same call with an explicit
`holders` list.)

### `client.verifyIntent(retrievalId, key, { qrMac? }) → VerifyIntentResult`

Fetches the sealed copy and the platform's key piece, fetches the rail's piece
(its signature checked against a key pinned in the SDK, and its content binding
against the encrypted copy received), rebuilds the key in memory and decrypts.
`key` may be standard base64 or the base64url form a verify link carries.
Documents sealed before 2026-07-22 still verify (`verifySplitKeyIntent`,
`verifySelectiveIntent` for those kinds).

### Validity window

```ts
const sealed = await client.createIntent(
  'certificate_of_insurance',
  { policy: 'GL-1001' },
  { validFrom: '2027-01-01T00:00:00Z', validUntil: '2027-12-31T23:59:59Z' },
);
// later: verified.timeLockStatus → 'valid' | 'not_yet_valid' | 'expired'
```

The window is bound to the encrypted document, so it cannot be changed after
sealing. The SDK returns the document whatever the status; your app decides.

### Sealing for the businesses you serve (`onBehalfOf`)

```ts
await client.createIntent('lease', { unit: '4B' }, {
  onBehalfOf: { ref: 'landlord_8675309', name: 'Smith Properties LLC' },
});
```

The verifier sees that business as the issuer, sealed through your platform.

### Revocation

```ts
await client.revokeIntent('vp_abc123', 'Replaced by INV-1043');
await client.reinstateIntent('vp_abc123', 'Revoked by mistake');
const history = await client.getRevocationHistory('vp_abc123');
```

Verifying a revoked document throws `ValidPayError` with code `intent_revoked`;
no document is returned.

### Picture hash of a zone of the paper

```ts
import { computeBindingHash, compareBindingHashes } from '@validpay/react-native-sdk';

// Pre-process the zone to 8x8 grayscale with your image library and pass the bytes.
const hash = await computeBindingHash(zoneBytes);
const result = compareBindingHashes(storedHash, hash, 10); // { match, distance }

// Or seal a payload together with the zone's hash in one call:
await client.createBoundIntent('invoice', { total: 1500 }, zoneBytes, { threshold: 10 });
```

It helps a person compare a paper with the sealed record; it does not prove
the paper itself is genuine.

### QR placement (`buildVerifyUrl` + `resolveQrRect`)

```ts
import { buildVerifyUrl, resolveQrRect, type QrPlacement } from '@validpay/react-native-sdk';
import QRCode from 'react-native-qrcode-svg'; // your QR component of choice

const url = buildVerifyUrl(retrievalId, key, { qrMac });
<QRCode value={url} size={160} />;

const placement: QrPlacement = { anchor: 'bottom-right', x: 36, y: 36, width: 90 };
const { x, y, size } = resolveQrRect(placement, pageWidthPt, pageHeightPt); // bottom-left points
```

The placement contract is shared with the Node and Python SDKs and the
developer console's "Try it" tool. Keep the QR at least 72pt (1in) wide
(`MIN_RECOMMENDED_QR_PT`). To stamp a PDF, do it where you build the PDF, or
server-side with the Node SDK's `sealDocument`.

### Errors

Every SDK and API failure is a `ValidPayError` with `code` (for example
`not_found`, `invalid_api_key`, `integrity_failure`, `qr_mac_required`,
`qr_mac_invalid`, `retired`), `status` (when the API answered) and `details`.
When the API refused the call, `message` ends with the API's own sentence,
which says what to do next.

| `code` | HTTP | Meaning |
|---|---|---|
| `missing_api_key` / `invalid_api_key` | 401 | No API key was sent, or it is not a live key. |
| `api_key_expired` | 401 | The key has ended; create a new key in the developer console. |
| `insufficient_scope` | 403 | The key lacks the permission named in `details.required_scope`. |
| `verified_account_required` | 403 | This document type can only be sealed by a verified account (`details.verify_url`). |
| `email_not_confirmed` | 403 | Confirm the account's e-mail address before sealing. |
| `document_limit_reached` | 402 | The month's document limit is used (`details.upgrade_url`). |
| `payment_overdue` | 402 | Sealing is paused until the last payment goes through; sealed documents still verify. |
| `rate_limited` | 429 | Too many requests; `retryAfter` is the number of seconds to wait. The SDK does not retry by itself. |

`details` never carries key material: pieces, fragments and signatures are
shown as `"[withheld]"`.

`crypto_provider_invalid` means the crypto provider your app gave to
`configure` answers wrongly: see [Setup](#setup-a-crypto-backend).

`rail_binding_missing` means the API says this document's rail piece is
content-bound but the rail's answer carries no content binding: treat the
document as not genuine.

`qr_mac_missing` means the API sealed the document but returned no anti-fake
code, so no working verify URL can be built: revoke `details.retrievalId` and
seal again.

## Upgrading from 1.4

- `createIntent()` now seals with End-Cell (1.4 sent a single-key seal the API
  refuses) and returns `qrMac`; put it in the verify URL.
- `verifyIntent(id, key, { qrMac })` takes the code, and returns sealed files
  as `payloadKind: 'document'`.
- Retired (they throw `ValidPayError` code `retired`): `createIntentBatch`,
  `createSplitKeyIntent`, `createSelectiveIntent`, and `createBoundIntent`'s
  `splitKey` / `selective` options.
- `OfflineCache` is removed (and with it the optional AsyncStorage peer
  dependency).
- A seal uses the crypto provider's random bytes; no polyfill is needed.
- A crypto provider copied from the 1.4 README does not pass `configure()`: it
  hashed the wrong bytes and left out `aad`. See
  [Setup](#setup-a-crypto-backend).

## License

MIT, see [LICENSE](LICENSE).
