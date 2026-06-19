# Changelog

All notable changes to the ValidPay React Native SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
