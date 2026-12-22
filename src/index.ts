export { ValidPayClient } from './client';
export type {
  ValidPayClientOptions,
  TimeLockOptions,
  CreateBoundIntentOptions,
  BatchIntentInput,
} from './client';
export { ValidPayError, IntentExpiredError } from './errors';
export { computeBindingHash, compareBindingHashes } from './binding';
export {
  generateKey,
  encrypt,
  decrypt,
  decryptBytes,
  computeCommitmentHash,
  splitKey,
  combineKeyShares,
  encryptFields,
  buildKeyMap,
  decryptFields,
  setCryptoProvider,
} from './crypto';
export { createQuickCryptoProvider } from './quickCrypto';
export type { QuickCryptoModule } from './quickCrypto';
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
  BindingComparisonResult,
  CryptoProvider,
  ConfigureOptions,
} from './types';

import type { ConfigureOptions } from './types';
import { checkedCryptoProvider, setCryptoProvider } from './crypto';

/**
 * Install the AES-256-GCM + SHA-256 backend used by the SDK, and check it with
 * known values. Call once at application startup, before any other SDK API.
 *
 * Rejects with `ValidPayError('crypto_provider_invalid')`, which names the
 * call that is wrong and what it must do. Every seal and verify waits for the
 * check and throws the same error: nothing is sealed or opened with a provider
 * that did not pass.
 *
 * @example
 *   import QuickCrypto from 'react-native-quick-crypto';
 *   import { configure, createQuickCryptoProvider } from '@validpay/react-native-sdk';
 *   configure({ crypto: createQuickCryptoProvider(QuickCrypto) }).catch(console.error);
 */
export function configure(options: ConfigureOptions): Promise<void> {
  setCryptoProvider(options.crypto);
  const checked = checkedCryptoProvider().then(() => undefined);
  checked.catch(() => undefined); // nobody waits for it: no unhandled rejection, the first use throws it
  return checked;
}
