// Unit tests of the explorer helpers. Run from the repository root:
//   node --test explorer/test/lib.test.cjs
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const L = require('../lib.js');

const vectors = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../sdk/test/vectors.json'), 'utf8'),
);

test('parses every Rust-generated envelope', () => {
  for (const v of vectors.transactions) {
    if (!v.envelope) continue;
    const info = L.parseEnvelope(v.envelope);
    assert.equal(info.type, 0x50, v.name);
    assert.equal(info.size, v.envelopeLength, v.name);
    assert.equal(info.from, v.from, v.name);
    assert.equal(info.publicKeyAttached, v.attachPublicKey, v.name);
    assert.equal(info.publicKeyLength, v.attachPublicKey ? L.PUBLIC_KEY_LENGTH : 0, v.name);
    assert.equal(info.signatureLength, L.SIGNATURE_LENGTH, v.name);
    assert.equal(info.toIsCreate, v.tx.to === null, v.name);
  }
});

test('rejects garbage envelopes without crashing', () => {
  for (const bad of ['0x', '0x02c0', '0x50', '0x50c0', '0x50f9ffff', '0xzz']) {
    assert.throws(() => L.parseEnvelope(bad), bad);
  }
});

test('classifies search queries', () => {
  assert.deepEqual(L.classifyQuery(' 42 '), { kind: 'block', value: '42' });
  assert.deepEqual(L.classifyQuery('0x2a'), { kind: 'block', value: '42' });
  const hash = `0x${'Ab'.repeat(32)}`;
  assert.deepEqual(L.classifyQuery(hash), { kind: 'hash', value: hash.toLowerCase() });
  const addr = `0x${'cD'.repeat(20)}`;
  assert.deepEqual(L.classifyQuery(addr), { kind: 'address', value: addr.toLowerCase() });
  assert.equal(L.classifyQuery('hello'), null);
  assert.deepEqual(L.classifyQuery('0x123'), { kind: 'block', value: '291' });
  assert.equal(L.classifyQuery(`0x${'a'.repeat(41)}`), null);
});

test('formats amounts and quantities', () => {
  assert.equal(L.qty('0x10'), 16n);
  assert.equal(L.qty('10'), null);
  assert.equal(L.qty(null), null);
  assert.equal(L.fmtInt(1234567n), '1 234 567');
  assert.equal(L.fmtCoin(1500000000000000000n), '1,5');
  assert.equal(L.fmtCoin(0n), '0');
  assert.equal(L.fmtGwei(1234567891n), '1,2345');
  assert.equal(L.short(`0x${'a'.repeat(64)}`), '0xaaaaaa…aaaaaa');
  assert.equal(L.hexByteLength('0xabcd'), 2);
});

test('block time accepts seconds, milliseconds and timestampMs', () => {
  assert.equal(L.blockTimeMs({ timestamp: '0x5' }), 5000);
  assert.equal(L.blockTimeMs({ timestamp: '0x18c7a5e1f00' }), 0x18c7a5e1f00);
  assert.equal(L.blockTimeMs({ timestamp: '0x5', timestampMs: '0x1389' }), 5001);
  assert.equal(L.fmtAgo(0, 30_000), '30 с назад');
  assert.equal(L.fmtAgo(0, 7_200_000), '2 ч назад');
});

test('escapes HTML', () => {
  assert.equal(L.esc('<img src=x onerror="a">&\''), '&lt;img src=x onerror=&quot;a&quot;&gt;&amp;&#39;');
  assert.equal(L.esc(undefined), '');
});
