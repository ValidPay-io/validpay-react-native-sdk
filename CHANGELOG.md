# Changelog

All notable changes to the ValidPay React Native SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.5.0] - unreleased (prepared; publishing is on Mike's word)

### Changed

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
- The rail call has a time limit.
- `react-native-get-random-values` is needed for every seal.

### Removed

- `OfflineCache` (it kept the server's key piece in plain app storage and
  reported revoked documents as active).
- Retired, throwing `ValidPayError('retired')`: `createIntentBatch`,
  `createSplitKeyIntent`, `createSelectiveIntent`, and `createBoundIntent`'s
  `splitKey` / `selective` options. Documents sealed with them still verify.
- Earlier entries below use words ValidPay no longer uses for the product;
  they are kept as history.

## [1.4.0] - 2026-07-02

### Added

- **End-Cell issuance — `createEndCellIntent()`** (recommended). KeyHalve's
  blind-rail flow: encrypts the payload locally and XOR-splits the AES key into
  **ShareA** (returned as `key`, rides the QR) plus one share per holder
  (`holders` defaults to `['keyhalve', 'platform']` → a 3-of-3 split). No
  single party — not the platform, not KeyHalve — can read or reassemble the
  key. Requires the API deployment to have End-Cell issuance enabled.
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
  SDK's `createIntent` is the legacy FULL-single-key flow (no key split at
  all — unlike Node/Python, where `createIntent` defaults to 2-share
  split-key).

## [1.3.0] - 2026-06-19

### Added

- **Platform delegation — `onBehalfOf`** (Fork B). Platforms that seal on behalf
  of the businesses they serve can name the business per seal: pass
  `onBehalfOf: { ref, name }` in the options to `createIntent`,
  `createFileIntent`, `createSelectiveIntent`, or per-item in
  `createIntentBatch`. `ref` is your own id for the business (the dedupe key —
  same `ref` rolls up); `name` is who the verifier sees. The verifier sees that
  business as the issuer, attributed *through* your platform, at the `delegated`
  trust rung. ValidPay stays blind to the document contents — identity only.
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
- **Multi-Hash Verification** (Patent A) — SHA-256 commitment hash recomputed
  at verification time.
- **Blind Content Escrow** (Patent B) — server only ever sees ciphertext.
- **Split-Key Verification** (Patent C) — synchronous XOR `splitKey()` /
  `combineKeyShares()` helpers using `globalThis.crypto.getRandomValues`.
- **Time-Locked Verification** (Patent D) — `validFrom` / `validUntil` accepted
  on every create method; `timeLockStatus` returned by every verify method.
  Always informational — the SDK never withholds the payload.
- **Selective Field Disclosure** (Patent E) — per-field encryption with
  role-based decryption via `createSelectiveIntent` / `verifySelectiveIntent`.
- **Chain-of-Custody Tracking** (Patent F) — `getRevocationHistory` exposes
  the API's audit trail.
- **Physical Medium Binding** (Patent G) — perceptual-hash helpers
  `computeBindingHash` / `compareBindingHashes` accepting raw grayscale
  pixel data (consumer pre-processes JPEG/PNG with their image library).
- **Blind Revocation** (Patent H) — `revokeIntent` / `reinstateIntent`.
- **`OfflineCache`** — encrypted local cache backed by AsyncStorage (optional
  peer dependency) for offline verification with staleness tracking.
- **79 automated tests** across `crypto`, `client`, `timelock`, and `offline`.

### Notes

- AES-GCM and SHA-256 are pluggable; install once at startup with
  `configure({ crypto })`.
- AsyncStorage is an optional peer dependency. The SDK throws a clear error
  on `new OfflineCache()` if it isn't installed.
- Decryption keys are never persisted — neither in the offline cache nor on
  the wire. They live only on the QR code (or equivalent) and in transient
  memory during a single verify call.

[1.0.0]: https://github.com/ValidPay-io/validpay-react-native-sdk/releases/tag/v1.0.0
