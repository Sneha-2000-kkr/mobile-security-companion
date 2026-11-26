// Pure-JS tests for pwa/js/password.js (run by tests/test_password_js.py with Node >= 22).
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { estimate, hibpCheck, sha1Hex, formatCrackTime } from '../../pwa/js/password.js';

const sha1 = (s) => createHash('sha1').update(s).digest('hex').toUpperCase();
const results = [];
const test = async (name, fn) => { await fn(); results.push(name); };

await test('sha1Hex matches the well-known SHA-1 of "password"', async () => {
  assert.equal(await sha1Hex('password'), '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
});

await test('strength: common/weak passwords score badly', () => {
  for (const p of ['password', '123456', 'qwerty123', 'P@ssw0rd', 'Password1']) {
    assert.ok(estimate(p).level <= 1, `${p} => ${JSON.stringify(estimate(p))}`);
  }
  assert.equal(estimate('aaaaaaaaaaaa').level, 0);
  assert.ok(estimate('abcdefgh1234').bits < 40);
});

await test('strength: long random passwords score well', () => {
  assert.equal(estimate('Qm7#vL2$xP9!kD4z').level, 4);
  assert.equal(estimate('').bits, 0);
});

await test('strength: passphrases of dictionary words are NOT over-credited', () => {
  const four = estimate('correct horse battery staple');
  assert.ok(four.bits <= 52 && four.level === 2, JSON.stringify(four));          // ~11 bits per word, not 26^28
  assert.ok(four.notes.some((n) => /dictionary words/i.test(n)));
  assert.ok(estimate('sunshine-river-tiger-lamp').bits <= 52);
  assert.ok(estimate('blue table').bits <= 30);
  assert.ok(estimate('Tiger-Lamp-River-Cloud-Piano-Stone-Wolf').bits > estimate('tiger lamp river cloud').bits);  // more words, more bits
  assert.ok(estimate('p1ano-R1ver-L@mp-Cloud6').bits <= 60);                       // leetspeak does not hide words
});

await test('strength: non-dictionary text is untouched by the word model', () => {
  assert.equal(estimate('Qm7#vL2$xP9!kD4z').level, 4);
  assert.ok(estimate('xqzvkmwp-jrtbnlhd-fgcsy').bits > 90);
  assert.ok(!estimate('Qm7#vL2$xP9!kD4z').notes.some((n) => /dictionary/i.test(n)));
});

await test('crack-time formatting', () => {
  assert.equal(formatCrackTime(0.1), 'instantly');
  assert.equal(formatCrackTime(90), 'about 1 minute');
  assert.match(formatCrackTime(86400 * 3), /3 days/);
  assert.match(formatCrackTime(1e20), /civilisation/);
});

// ---------- k-anonymity with a MOCKED HIBP API ----------
const secret = 'Tr0ub4dor&3-my-unique-test-pw';
const full = sha1(secret);
const prefix = full.slice(0, 5), suffix = full.slice(5);

function mockFetch({ body, ok = true, failFirstWithHeaders = false }) {
  const calls = [];
  const fn = async (url, opts = {}) => {
    calls.push({ url, opts });
    if (failFirstWithHeaders && opts.headers) throw new TypeError('CORS preflight failed');
    return { ok, status: ok ? 200 : 503, text: async () => body };
  };
  fn.calls = calls;
  return fn;
}

await test('hibp: only the 5-char prefix is sent; password and full hash never leave', async () => {
  const f = mockFetch({ body: `0018A45C4D1DEF81644B54AB7F969B88D65:3\n${suffix}:12345\n01330C689E5D64F660D6947A93AD634EF8F:1` });
  const n = await hibpCheck(secret, f);
  assert.equal(n, 12345);
  assert.equal(f.calls.length, 1);
  const { url, opts } = f.calls[0];
  assert.equal(url, `https://api.pwnedpasswords.com/range/${prefix}`);
  const wire = JSON.stringify([url, opts]);
  assert.ok(!wire.includes(secret), 'password leaked');
  assert.ok(!wire.toUpperCase().includes(suffix), 'hash suffix leaked');
  assert.ok(!wire.toUpperCase().includes(full), 'full hash leaked');
  assert.equal(opts.headers['Add-Padding'], 'true');
  assert.equal(opts.referrerPolicy, 'no-referrer');
  assert.equal(opts.credentials, 'omit');
});

await test('hibp: not found -> 0, padded decoy rows (count 0) are ignored', async () => {
  assert.equal(await hibpCheck(secret, mockFetch({ body: 'ABCDEF0123456789ABCDEF0123456789ABC:7' })), 0);
  assert.equal(await hibpCheck(secret, mockFetch({ body: `${suffix}:0` })), 0);
});

await test('hibp: falls back without the padding header if the CORS preflight fails', async () => {
  const f = mockFetch({ body: `${suffix}:9`, failFirstWithHeaders: true });
  assert.equal(await hibpCheck(secret, f), 9);
  assert.equal(f.calls.length, 2);
  assert.equal(f.calls[1].url, `https://api.pwnedpasswords.com/range/${prefix}`);
});

await test('hibp: service errors surface as exceptions (never as "not found")', async () => {
  await assert.rejects(() => hibpCheck(secret, mockFetch({ body: '', ok: false })), /HTTP 503/);
});

console.log('JS_OK ' + results.length);
