// W8 (Dec 22): the API builds a verify link as
// <verify>/<id>?t=validpay&m=<code>#key=… (ValidPay-API src/services/endCell.ts);
// this kit writes `?m=` only when it is given no tenant. So a public text that
// speaks of THE verify URL's anti-fake code calls it `m=`. `?m=` stays only
// where it is true: the rail's piece request, the builder's own no-tenant
// branch, and the README example that calls it without a tenant.
import { readdirSync, readFileSync } from 'fs';
import { join } from 'path';

const root = join(__dirname, '..');
const read = (p: string) => readFileSync(join(root, p), 'utf8');

const ALLOWED: Record<string, string[]> = {
  'README.md': [
    '// The URL the QR encodes: the code as ?m=, the key piece in the #key= fragment',
    // His approved words (W-88: a, Dec 22): the no-tenant link, as it is written.
    'Pass `tenant: "validpay"` to get the API\'s own form, `…/verify/<id>?t=validpay&m=<code>#key=…`; without it the link is `…/verify/<id>?m=<code>#key=…`. Both open.',
  ],
  'src/pdf.ts': ['(with no tenant the code comes first, as ?m=; with neither the bare shape'],
  'src/rail.ts': ["const macQuery = opts.qrMac !== undefined ? `?m=${encodeURIComponent(opts.qrMac)}` : '';"],
};

const files = ['README.md', ...readdirSync(join(root, 'src')).filter((f) => f.endsWith('.ts')).map((f) => `src/${f}`)];

describe("texts that name the verify URL's anti-fake code (W8)", () => {
  test('every `?m=` in the README and src is the rail request or a no-tenant output', () => {
    const stray: string[] = [];
    for (const f of files) {
      read(f)
        .split(/\r?\n/)
        .forEach((line, i) => {
          if (line.includes('?m=') && !(ALLOWED[f] ?? []).some((a) => line.includes(a))) {
            stray.push(`${f}:${i + 1}: ${line.trim()}`);
          }
        });
    }
    expect(stray).toEqual([]);
  });

  test('each allowed `?m=` line is still there (the list does not rot)', () => {
    for (const [f, lines] of Object.entries(ALLOWED)) for (const l of lines) expect(read(f)).toContain(l);
  });

  test('the two error messages a developer reads name the code m=', () => {
    expect(read('src/client.ts')).toContain("qrMac must be the verify URL's `m=` value");
    expect(read('src/rail.ts')).toContain("pass the verify URL's `m=` value as qrMac.");
  });
});
