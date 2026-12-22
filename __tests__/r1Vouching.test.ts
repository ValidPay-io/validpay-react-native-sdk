// R1 (2026-12-22): platform vouching (on_behalf_of) on every React Native seal.
//
// The React Native kit has no reserve→commit seal: every seal it makes is the
// one POST /v1/intent body built in createEndCellIntent. That body has carried
// on_behalf_of since June 19 for createIntent and createEndCellIntent;
// createBoundIntent (the seal with a picture-hash of a zone of the paper)
// could not vouch. R1 gives it the same onBehalfOf.
//
// What must hold, on each seal:
//   - with onBehalfOf the body carries exactly it;
//   - without it the body is byte for byte the body the launch head
//     (fix/b3-kit-launch-2026-12-06, 03e99f8) sends: the randomness is fixed
//     and the raw body's sha256 is compared with the one read on 03e99f8.
import * as nodeCrypto from 'crypto';
import { ValidPayClient } from '../src/client';
import { configure } from '../src/index';
import type { CryptoProvider } from '../src/types';

const IV_BYTES = 12;
const TAG_BYTES = 16;
const SMITH = { ref: 'cust-0042', name: 'Smith Properties' };

/** The test provider's wire format, with known "random" bytes: each call takes
 *  the next counter value, so a seal's body is the same on every run. */
class FixedRandomProvider implements CryptoProvider {
  private n = 0;

  reset(): void {
    this.n = 0;
  }

  private next(length: number): Uint8Array {
    const i = this.n++;
    return Uint8Array.from({ length }, (_, j) => (i * 31 + j * 7 + 1) % 256);
  }

  async getRandomBytes(length: number): Promise<Uint8Array> {
    return this.next(length);
  }

  async encrypt(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): Promise<string> {
    const iv = Buffer.from(this.next(IV_BYTES));
    const cipher = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(key), iv);
    if (aad) cipher.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
  }

  async decrypt(blob: string, key: Uint8Array, aad?: Uint8Array): Promise<Uint8Array> {
    const buf = Buffer.from(blob, 'base64');
    const decipher = nodeCrypto.createDecipheriv('aes-256-gcm', Buffer.from(key), buf.subarray(0, IV_BYTES));
    decipher.setAuthTag(buf.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));
    if (aad) decipher.setAAD(Buffer.from(aad));
    return new Uint8Array(Buffer.concat([decipher.update(buf.subarray(IV_BYTES + TAG_BYTES)), decipher.final()]));
  }

  async sha256(data: Uint8Array): Promise<string> {
    return nodeCrypto.createHash('sha256').update(Buffer.from(data)).digest('hex');
  }
}

const provider = new FixedRandomProvider();
let rawBodies: string[];

beforeAll(async () => {
  await configure({ crypto: provider });
});

beforeEach(() => {
  provider.reset();
  rawBodies = [];
  (globalThis as { fetch?: unknown }).fetch = async (_input: string, init?: { method?: string; body?: string }) => {
    if (init?.body) rawBodies.push(init.body);
    const text = JSON.stringify({ retrieval_id: 'vp_r1vouch', status: 'active', qr_mac: 'AbCd12-_' });
    return { ok: true, status: 201, text: async () => text, json: async () => JSON.parse(text) };
  };
});

/** 64 known grayscale pixels for the picture hash. */
const IMAGE = Uint8Array.from({ length: 64 }, (_, i) => (i * 37) % 256);

type Seal = (c: ValidPayClient, onBehalfOf?: typeof SMITH) => Promise<unknown>;
const SEALS: Record<string, Seal> = {
  createIntent: (c, o) => c.createIntent('lease', { a: 1 }, o ? { onBehalfOf: o } : {}),
  createEndCellIntent: (c, o) => c.createEndCellIntent('lease', { a: 1 }, o ? { onBehalfOf: o } : {}),
  createBoundIntent: (c, o) => c.createBoundIntent('check', { amount: 100 }, IMAGE, o ? { onBehalfOf: o } : {}),
};

// sha256 of the exact body each seal sent on the launch head 03e99f8, with the
// fixed randomness above and no onBehalfOf (read 2026-12-22 before R1's change).
const LAUNCH_HEAD_BODY_SHA256: Record<string, string> = {
  createIntent: 'f56585d0d87b87a98904e729c6bf96f33a91f389da8e92f28c7c3cd6ffe199e1',
  createEndCellIntent: 'f56585d0d87b87a98904e729c6bf96f33a91f389da8e92f28c7c3cd6ffe199e1',
  createBoundIntent: 'c8caae9c05dd42e3000e6bd2a27a9476ae63bd7d9e20dc95711e8dab906175d5',
};

async function sealOnce(name: string, onBehalfOf?: typeof SMITH): Promise<string> {
  const c = new ValidPayClient({ apiKey: 'test_key', baseUrl: 'https://api.example.test' });
  await SEALS[name](c, onBehalfOf);
  expect(rawBodies).toHaveLength(1);
  return rawBodies[0];
}

describe.each(Object.keys(SEALS))('R1 vouching on %s', (name) => {
  test('with onBehalfOf the body carries exactly it', async () => {
    expect(JSON.parse(await sealOnce(name, SMITH)).on_behalf_of).toEqual(SMITH);
  });

  test("without onBehalfOf the body is the launch head's, byte for byte", async () => {
    const raw = await sealOnce(name);
    expect('on_behalf_of' in JSON.parse(raw)).toBe(false);
    expect(nodeCrypto.createHash('sha256').update(raw, 'utf8').digest('hex')).toBe(LAUNCH_HEAD_BODY_SHA256[name]);
  });
});
