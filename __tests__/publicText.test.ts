// VP-053: README, package.json and the shipped source (package "files"
// includes src/) are the npm page and package; they use approved words.
import { readdirSync, readFileSync } from 'fs';
import { join, resolve } from 'path';

const root = resolve(__dirname, '..');
const BANNED = [
  /\bblind/i,
  /\bpatent/i,
  /zero[- ]knowledge/i,
  /tamper[- ]proof/i,
  /unfakeable/i,
  /works offline/i,
  /bank[- ]grade/i,
  /military/i,
  /MiLu|MILU-PAT/,
  // Second reader on the kits (item 2): error messages and comments too.
  /split[- ]key\b(?!_)/i, // the wire code `split_key_required` is a name, not a claim
  /only ever sees/i,
  /never sees/i,
  /\bMike\b/,
  /publishing is on/i,
];

const files = [
  'README.md',
  'package.json',
  // Second reader on the kits (item 2): the CHANGELOG is public too.
  'CHANGELOG.md',
  ...readdirSync(join(root, 'src')).map((f) => join('src', f)),
];

test.each(files)('%s uses approved words', (f) => {
  const text = readFileSync(join(root, f), 'utf8');
  for (const pat of BANNED) expect({ f, hit: text.match(pat)?.[0] ?? null }).toEqual({ f, hit: null });
});

test('the README quick start carries the anti-fake code', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  expect(readme).toContain('{ qrMac: sealed.qrMac }');
});

// verifyIntent throws intent_revoked for a revoked document
// (__tests__/client.test.ts "throws intent_revoked when status=revoked").
test('the README says a revoked document throws intent_revoked', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  expect(readme).toContain('intent_revoked');
  expect(readme).not.toMatch(/answer says `revoked`/);
});
