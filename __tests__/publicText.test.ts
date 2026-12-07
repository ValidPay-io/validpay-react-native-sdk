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

// Second reader on the kits: nothing of the removed offline cache is left
// (its AsyncStorage peer dependency, a test mock or a mapping to it).
test('no AsyncStorage is left in the package or its test setup', () => {
  const pkg = readFileSync(join(root, 'package.json'), 'utf8');
  const jestConfig = readFileSync(join(root, 'jest.config.js'), 'utf8');
  expect(pkg).not.toMatch(/async-storage/i);
  expect(jestConfig).not.toMatch(/async-storage|asyncStorage/i);
  expect(readdirSync(join(root, '__tests__')).join(' ')).not.toMatch(/__mocks__/);
});

describe('the release (2026-12-07, Command\'s approved versions)', () => {
  const read = (f: string) => readFileSync(join(root, f), 'utf8');
  it('package.json and the CHANGELOG say 2.0.0, undated until it is published, with what to change', () => {
    const version = JSON.parse(read('package.json')).version;
    expect(version).toBe('2.0.0');
    const top = read('CHANGELOG.md').match(/^## \[([^\]]+)\] - (.+)$/m);
    expect(top?.[1]).toBe(version);
    expect(top?.[2]?.trim()).toBe('unreleased');
    expect(read('CHANGELOG.md')).toContain('**Upgrading from 1.4.0 (breaking): what to change.**');
    const lock = JSON.parse(read('package-lock.json'));
    expect([lock.version, lock.packages[''].version]).toEqual([version, version]);
  });
});
