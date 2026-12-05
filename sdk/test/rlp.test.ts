import { test } from 'node:test';
import assert from 'node:assert/strict';

import { RlpError, type RlpItem, bytesToHex, decodeRlp, decodeUint, encodeRlp, encodeUint, hexToBytes } from '../src/index.ts';

const h = (s: string) => hexToBytes(s);

test('encodes the classic examples', () => {
  const dog = new TextEncoder().encode('dog');
  assert.equal(bytesToHex(encodeRlp(dog)), '0x83646f67');
  assert.equal(bytesToHex(encodeRlp(new Uint8Array(0))), '0x80');
  assert.equal(bytesToHex(encodeRlp([])), '0xc0');
  assert.equal(bytesToHex(encodeRlp(Uint8Array.of(0x00))), '0x00');
  assert.equal(bytesToHex(encodeRlp(Uint8Array.of(0x80))), '0x8180');
  assert.equal(bytesToHex(encodeRlp(encodeUint(1024n))), '0x820400');
  assert.equal(bytesToHex(encodeRlp(encodeUint(0n))), '0x80');
});

test('roundtrips long strings with 1-, 2- and 3-byte lengths', () => {
  for (const len of [55, 56, 255, 256, 65_535, 65_536, 70_000]) {
    const value = new Uint8Array(len).fill(0xab);
    const enc = encodeRlp(value);
    assert.deepEqual(decodeRlp(enc), value);
    assert.deepEqual(encodeRlp(decodeRlp(enc)), enc);
  }
});

test('rejects non-canonical and malformed input', () => {
  const bad: [string, string][] = [
    ['', 'input too short'],
    ['81', 'input too short'],
    ['8105', 'non-canonical single byte'],
    ['b80548656c6c6f', 'non-canonical size'],
    ['b9000548656c6c6f', 'leading zero'],
    ['83646f', 'input too short'],
    ['c3646f', 'input too short'],
    ['83646f6700', 'trailing bytes'],
    ['c2836f', 'input too short'],
    // A list item running past the end of its list.
    ['c18264', 'input too short'],
    ['bb', 'input too short'],
    ['bbffffffff', 'input too short'],
  ];
  for (const [hex, msg] of bad) {
    assert.throws(() => decodeRlp(h(hex)), (e: unknown) => e instanceof RlpError && e.message === msg, hex);
  }
});

test('limits nesting depth', () => {
  let item: RlpItem = [];
  for (let i = 0; i < 40; i++) item = [item];
  const nested = encodeRlp(item);
  assert.throws(() => decodeRlp(nested), /nesting too deep/);
  assert.doesNotThrow(() => decodeRlp(nested, { maxDepth: 64 }));
});

test('decodeUint enforces canonical integers', () => {
  assert.equal(decodeUint(decodeRlp(h('80')), 64), 0n);
  assert.equal(decodeUint(decodeRlp(h('7f')), 64), 127n);
  assert.equal(decodeUint(decodeRlp(h('8180')), 64), 128n);
  assert.throws(() => decodeUint(decodeRlp(h('00')), 64), /leading zero/);
  assert.throws(() => decodeUint(decodeRlp(h('820001')), 64), /leading zero/);
  assert.throws(() => decodeUint(decodeRlp(h('89010000000000000000')), 64), /overflow/);
  assert.equal(decodeUint(decodeRlp(h('88ffffffffffffffff')), 64), 2n ** 64n - 1n);
  assert.throws(() => decodeUint(decodeRlp(h('c0')), 64), /unexpected list/);
});
