# Changelog

All notable changes to the ValidPay React Native SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - unreleased

**Upgrading from 1.4.0 (breaking): what to change.**
- Every seal now splits the key three ways (End-Cell). Put the one-time
  anti-fake code in the verify URL: `buildVerifyUrl(retrievalId, key, { qrMac })`,
  and pass it when verifying: `verifyIntent(id, key, { qrMac })`. A link
  without it does not open.
- Stop calling `createIntentBatch`, `createSplitKeyIntent` and
  `createSelectiveIntent`, and stop passing `splitKey` / `selective` to
  `createBoundIntent`: they now throw `ValidPayError('retired')`. Call
  `createIntent()` instead.
- Replace a crypto provider copied from the 1.4.0 README: its `sha256` hashed
  the base64 text instead of the bytes, and its `encrypt` / `decrypt` left out
  `aad`. `configure()` now refuses it. For `react-native-quick-crypto`, use
  `createQuickCryptoProvider(QuickCrypto)`.
- Remove `OfflineCache` from your app (and, if nothing else uses it, the
  `@react-native-async-storage/async-storage` package you installed for it).
- `verifyIntent` can now return a sealed file (`payloadKind: 'document'`):
  handle that case beside the data case.
- Handle `qr_mac_missing` on a seal (revoke that document and seal again)
  and `rail_binding_missing` on a verify (treat the document as not
  genuine).
- Documents sealed before keep verifying; nothing to change for them.

### Added

- **`createQuickCryptoProvider(QuickCrypto)`**: the crypto provider for
  `react-native-quick-crypto` (0.7 and 1.x), ready to use. The module is
  passed in; the SDK still depends on no native module.

### Changed

- **`configure()` tries the crypto provider on known values** and returns a
  promise. A wrong provider rejects with
  `ValidPayError('crypto_provider_invalid')`, which names the call and what it
  must do, and every seal and verify throws the same error.
- An API refusal now says what to do: `ValidPayError.message` ends with the
  API's own sentence, and `code` / `status` / `details` are the API's. The
  README lists the codes: `verified_account_required`,
  `email_not_confirmed`, `payment_overdue`, `document_limit_reached`,
  `api_key_expired`, `insufficient_scope`, `missing_api_key`,
  `invalid_api_key`, `rate_limited`. A 429 carries
  `ValidPayError.retryAfter`, the seconds the API asks you to wait.
- **`createIntent()` seals with End-Cell** (the three-way key split). 1.4.0's
  `createIntent()` sent a single-key seal, which the API has refused since
  2026-07-22.
- **The anti-fake code is kept and used.** Seal results carry `qrMac`;
  `buildVerifyUrl(..., { qrMac })` puts it in the URL; `verifyIntent(id, key,
  { qrMac })` sends it to the rail. The rail's verdicts surface as
  `qr_mac_required` / `qr_mac_invalid`.
- `verifyIntent` checks the rail's content binding, accepts the base64url key a
  verify link carries, and returns a sealed file (for example a PDF from the
  dashboard) as `payloadKind: 'document'` with its bytes; 1.4.0 failed on it.
  A sealed file over 256 KB always comes back that way, also when it holds JSON.
- `decryptBytes` (and so `verifyIntent`) opens a document sealed on the
  ValidPay dashboard (stored as iv, ciphertext, tag) as well as the kit's own
  order.
- A seal takes its random bytes from the configured crypto provider; nothing
  else needs installing.
- `verifySplitKeyIntent` accepts the base64url key a verify link carries.
- **A seal whose answer carries no anti-fake code now throws**
  `ValidPayError('qr_mac_missing')`, naming the sealed `retrievalId` (revoke
  it and seal again), instead of returning a result whose verify URL would
  stop opening.
- When the API marks a document `rail_binding: true` (its rail piece was
  deposited content-bound), `verifyIntent` requires the rail's content-bound
  signature (`sig_v` 2) and refuses a v1-only or stripped rail answer with
  `rail_binding_missing`. Documents without the flag keep the older rule.
- `ValidPayError.details` never carries key material: pieces, fragments and
  signatures are shown as `"[withheld]"`.
- The rail call has a time limit.

### Removed

- `OfflineCache` (it kept the server's key piece in plain app storage and
  reported revoked documents as active), and with it the optional
  `@react-native-async-storage/async-storage` peer dependency.
- Retired, throwing `ValidPayError('retired')`: `createIntentBatch`,
  `createSplitKeyIntent`, `createSelectiveIntent`, and `createBoundIntent`'s
  `splitKey` / `selective` options. Documents sealed with them still verify.
- The entries below are reworded in today's terms; what each release did is
  unchanged.

### Fixed

- Documents open on a React Native version whose engine has no `TextDecoder`;
  1.4.0 opened none there.
- A wrong key or a changed document is `ValidPayError('decryption_failed')` with
  every crypto provider. Before, the error of an app's own provider came
  through.
- A `documentType` that holds half of a character (a lone surrogate) is refused
  with `invalid_argument` before anything is sent, and so is such an
  `onBehalfOf.ref` or `onBehalfOf.name`. The API could not keep it as it is, and
  a document whose type is bound into its encryption could not be opened again.

## [1.4.0] - 2026-07-02

### Added

- **End-Cell issuance — `createEndCellIntent()`** (recommended). Encrypts the
  payload locally and splits the AES key three ways: **ShareA** (returned as
  `key`, rides the QR) plus one share per holder (`holders` defaults to
  `['keyhalve', 'platform']`). No single party can unseal the document alone.
  Requires the API deployment to have End-Cell issuance enabled.
- **Rail verify.** `verifyIntent` now detects End-Cell intents and fetches the
  independent KeyHalve rail share alongside the platform share(s), verifying
  the rail's Ed25519 signature against a **pinned** key (fail-closed) before
  recombining in memory and decrypting. New client options `railBaseUrl` /
  `railPublicKeySpki` override the rail endpoint and pinned key for staging.

### Changed

- **Canonical verify origin is now `https://verify.keyhalve.com`.**
  `buildVerifyUrl` emits verify links on the canonical KeyHalve verifier
  origin by default (base64url key in the `#` fragment).
- README leads with End-Cell (recommended): End-Cell-first quick start, an
  "End-Cell (recommended)" API section, and an explicit warning that this
  SDK's `createIntent` was then the single-key flow (no key split at all;
  the Node and Python kits then defaulted to a two-share seal).

## [1.3.0] - 2026-06-19

### Added

- **Platform delegation — `onBehalfOf`** (Fork B). Platforms that seal on behalf
  of the businesses they serve can name the business per seal: pass
  `onBehalfOf: { ref, name }` in the options to `createIntent`,
  `createFileIntent`, `createSelectiveIntent`, or per-item in
  `createIntentBatch`. `ref` is your own id for the business (the dedupe key —
  same `ref` rolls up); `name` is who the verifier sees. The verifier sees that
  business as the issuer, attributed *through* your platform, at the `delegated`
  trust rung. The declaration is about identity only; the document stays
  encrypted.
- `verifyIntent` now surfaces `verificationLevel` (`none` < `delegated` <
  `domain` < `business`) and `delegatedBy` (`{ platform, platformLevel }` or
  `null`).

> Requires the ValidPay API with platform-delegation support (live 2026-06-19).

## [1.0.1] - 2026-06-08

### Changed

- `DEFAULT_BASE_URL` is now `https://api.validpay.com` (Prompt 086B —
  primary domain migrated from validpay.io). The legacy `.io` host
  still works via Cloudflare 301 redirects, so 1.0.0 callers are
  unaffected; new installs default to `.com`. The `baseUrl` constructor
  option continues to override.
- README + `package.json` `homepage` updated to `validpay.com`.

## [1.0.0] - 2026-05-03

### Added

- **`ValidPayClient`** — 11 async methods covering create, verify, revoke, and
  reinstate intents via the ValidPay API.
- **AES-256-GCM encryption** through a pluggable `CryptoProvider` interface —
  apps inject their own backend (`expo-crypto`, `react-native-quick-crypto`,
  Web Crypto, etc.) so the SDK has zero runtime dependencies.
- **Wire-format compatibility** with the Python and Node SDKs:
  `base64(iv[12] || authTag[16] || ciphertext)`. Intents created with any
  ValidPay SDK can be verified with any other.
- **Commitment check** — SHA-256 commitment hash recomputed at verification
  time.
- **Encrypted storage** — the API stores the encrypted copy.
- **Two-share verification** — synchronous XOR `splitKey()` /
  `combineKeyShares()` helpers using `globalThis.crypto.getRandomValues`.
- **Time-locked verification** — `validFrom` / `validUntil` accepted on every
  create method; `timeLockStatus` returned by every verify method. Always
  informational — the SDK never withholds the payload.
- **Selective field disclosure** — per-field encryption with role-based
  decryption via `createSelectiveIntent` / `verifySelectiveIntent`.
- **Chain-of-custody tracking** — `getRevocationHistory` exposes the API's
  audit trail.
- **Physical medium binding** — perceptual-hash helpers `computeBindingHash` /
  `compareBindingHashes` accepting raw grayscale pixel data (consumer
  pre-processes JPEG/PNG with their image library).
- **Revocation** — `revokeIntent` / `reinstateIntent`.
- **`OfflineCache`** — a local cache backed by AsyncStorage (optional peer
  dependency) with staleness tracking (removed in 2.0.0).
- **79 automated tests** across `crypto`, `client`, `timelock`, and `offline`.

### Notes

- AES-GCM and SHA-256 are pluggable; install once at startup with
  `configure({ crypto })`.
- AsyncStorage was an optional peer dependency (for `OfflineCache`, removed
  in 2.0.0).
- Decryption keys are not persisted, neither in the cache nor on the wire.
  They live only on the QR code (or equivalent) and in transient memory
  during a single verify call.

[1.0.0]: https://github.com/ValidPay-io/validpay-react-native-sdk/releases/tag/v1.0.0
