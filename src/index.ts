export { ValidPayClient } from './client';
export type {
  ValidPayClientOptions,
  TimeLockOptions,
  CreateBoundIntentOptions,
  BatchIntentInput,
} from './client';
export { ValidPayError } from './errors';
export { OfflineCache } from './offline';
export type { CacheOptions } from './offline';
export { computeBindingHash, compareBindingHashes } from './binding';
export {
  generateKey,
  encrypt,
  decrypt,
  computeCommitmentHash,
  splitKey,
  combineKeyShares,
  encryptFields,
  buildKeyMap,
  decryptFields,
  setCryptoProvider,
} from './crypto';
export { computeTimeLockStatus, validateTimeLock } from './timelock';
export {
  buildVerifyUrl,
  resolveQrRect,
  MIN_RECOMMENDED_QR_PT,
} from './pdf';
export type {
  QrAnchor,
  QrUnit,
  QrPlacement,
  ResolvedQrRect,
  VerifyUrlOptions,
} from './pdf';
export type {
  CreateIntentResult,
  VerifyIntentResult,
  OfflineVerifyResult,
  BindingComparisonResult,
  CryptoProvider,
  ConfigureOptions,
} from './types';

import type { ConfigureOptions } from './types';
import { setCryptoProvider } from './crypto';

/**
 * Install the AES-256-GCM + SHA-256 backend used by the SDK. Call once at
 * application startup, before any other SDK API. See the `CryptoProvider`
 * interface for the wire-format contract that the implementation must obey.
 *
 * @example
 *   import { configure } from '@validpay/react-native-sdk';
 *   import { ExpoCryptoProvider } from './my-expo-crypto-adapter';
 *   configure({ crypto: new ExpoCryptoProvider() });
 */
export function configure(options: ConfigureOptions): void {
  setCryptoProvider(options.crypto);
}
