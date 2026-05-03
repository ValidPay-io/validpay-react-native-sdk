import { ValidPayError } from './errors';
import type { BindingComparisonResult } from './types';

const HASH_SIZE = 8;
const PIXELS = HASH_SIZE * HASH_SIZE; // 64

/**
 * Compute a perceptual hash of a binding-zone image (Patent G).
 *
 * Input is a Uint8Array of grayscale pixel values in row-major order. The
 * SDK supports two shapes:
 *
 * 1. **Pre-processed (8×8 = 64 bytes)** — fastest path. The caller has
 *    already used their preferred image library (expo-image-manipulator,
 *    react-native-image-resizer, etc.) to convert the binding zone to an
 *    8×8 grayscale image. Each byte is one pixel (0–255).
 *
 * 2. **Generic NxN grayscale** — bytes.length must be a perfect square.
 *    The SDK does a simple block-average downsample to 8×8.
 *
 * For PNG/JPEG decoding, do that pre-processing in your app — there is no
 * pure-JS image decoder in this SDK to keep the bundle small and the
 * dependency surface zero.
 *
 * Returns a 16-character hex string (64-bit average hash).
 */
export async function computeBindingHash(imageBytes: Uint8Array): Promise<string> {
  if (!imageBytes || imageBytes.length === 0) {
    throw new ValidPayError('invalid_image', 'imageBytes is required');
  }

  const grayscale = imageBytes.length === PIXELS
    ? imageBytes
    : downsampleToGrayscale8x8(imageBytes);

  let sum = 0;
  for (let i = 0; i < PIXELS; i++) sum += grayscale[i];
  const avg = sum / PIXELS;

  // Build 64-bit hash, MSB first.
  let hashInt = 0n;
  for (let i = 0; i < PIXELS; i++) {
    hashInt = (hashInt << 1n) | (grayscale[i] > avg ? 1n : 0n);
  }

  return hashInt.toString(16).padStart(16, '0');
}

/**
 * Compare two perceptual hashes. Returns a `BindingComparisonResult` with the
 * Hamming distance between the two hex strings. `match` is true when the
 * distance is at or below `threshold` (default 10 ≈ 15% of 64 bits).
 */
export function compareBindingHashes(
  hashA: string,
  hashB: string,
  threshold = 10,
): BindingComparisonResult {
  if (hashA.length !== hashB.length) {
    throw new ValidPayError(
      'invalid_argument',
      `Hash lengths differ: ${hashA.length} vs ${hashB.length}`,
    );
  }

  // Hamming distance over hex strings: XOR each nibble, count set bits.
  let distance = 0;
  for (let i = 0; i < hashA.length; i++) {
    const a = parseInt(hashA[i], 16);
    const b = parseInt(hashB[i], 16);
    if (Number.isNaN(a) || Number.isNaN(b)) {
      throw new ValidPayError('invalid_argument', 'Hash must be hex-encoded');
    }
    distance += popcount4(a ^ b);
  }

  return {
    match: distance <= threshold,
    distance,
    threshold,
  };
}

// 4-bit population count.
function popcount4(n: number): number {
  let count = 0;
  while (n) {
    count += n & 1;
    n >>= 1;
  }
  return count;
}

/**
 * Downsample an NxN grayscale image to 8x8 by averaging non-overlapping
 * blocks. `bytes.length` must be a perfect square.
 */
function downsampleToGrayscale8x8(bytes: Uint8Array): Uint8Array {
  const total = bytes.length;
  const dim = Math.round(Math.sqrt(total));
  if (dim * dim !== total) {
    throw new ValidPayError(
      'invalid_image',
      'imageBytes must be 64 bytes (8×8 grayscale) or an N×N grayscale array. ' +
        'Pre-process JPEG/PNG with expo-image-manipulator or react-native-image-resizer.',
    );
  }
  if (dim < HASH_SIZE) {
    throw new ValidPayError(
      'invalid_image',
      `Image too small: ${dim}×${dim} (need at least ${HASH_SIZE}×${HASH_SIZE})`,
    );
  }
  const blockH = dim / HASH_SIZE;
  const blockW = dim / HASH_SIZE;
  const out = new Uint8Array(PIXELS);
  for (let by = 0; by < HASH_SIZE; by++) {
    for (let bx = 0; bx < HASH_SIZE; bx++) {
      let sum = 0;
      let count = 0;
      const y0 = Math.floor(by * blockH);
      const y1 = Math.floor((by + 1) * blockH);
      const x0 = Math.floor(bx * blockW);
      const x1 = Math.floor((bx + 1) * blockW);
      for (let y = y0; y < y1; y++) {
        for (let x = x0; x < x1; x++) {
          sum += bytes[y * dim + x];
          count++;
        }
      }
      out[by * HASH_SIZE + bx] = Math.round(sum / count);
    }
  }
  return out;
}
