import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  GWEI,
  KeyPair,
  PUBLIC_KEY_LENGTH,
  SIGNATURE_LENGTH,
  TransactionDecodeError,
  buildTransaction,
  bytesToHex,
  contractAddress,
  decodeSignedTransaction,
  encodeSignedTransaction,
  formatUnits,
  hexToBytes,
  normalizeAddress,
  parseUnits,
  signTransaction,
  transactionHash,
  verifySignature,
  verifyTransaction,
} from '../src/index.ts';

const alice = KeyPair.fromSeed(new Uint8Array(32).fill(1));
const bob = KeyPair.fromSeed(new Uint8Array(32).fill(2));

const fields = {
  chainId: 7777,
  nonce: 0,
  maxPriorityFeePerGas: GWEI,
  maxFeePerGas: 50n * GWEI,
  gasLimit: 21_000,
  to: '0x0909090909090909090909090909090909090909',
  value: parseUnits('1'),
};

test('key pair basics', () => {
  assert.equal(alice.publicKey.length, PUBLIC_KEY_LENGTH);
  assert.match(alice.address, /^0x[0-9a-f]{40}$/);
  assert.equal(KeyPair.fromSeed(alice.exportSeed()).address, alice.address);
  assert.notEqual(KeyPair.generate().address, KeyPair.generate().address);
  assert.throws(() => KeyPair.fromSeed(new Uint8Array(31)), /seed must be 32 bytes/);
});

test('secrets do not leak through JSON or toString', () => {
  const seedHex = bytesToHex(alice.exportSeed()).slice(2);
  assert.ok(!JSON.stringify(alice).includes(seedHex));
  assert.ok(!String(alice).includes(seedHex));
});

test('wiped keys refuse to sign', () => {
  const k = KeyPair.fromSeed(new Uint8Array(32).fill(9));
  k.wipe();
  assert.throws(() => k.sign('TX', new Uint8Array(1)), /wiped/);
});

test('signatures are deterministic and domain-separated', () => {
  const msg = new TextEncoder().encode('hi');
  const a = alice.sign('MESSAGE', msg);
  assert.equal(a.length, SIGNATURE_LENGTH);
  assert.deepEqual(alice.sign('MESSAGE', msg), a);
  assert.ok(alice.verify('MESSAGE', msg, a));
  assert.ok(!alice.verify('TX', msg, a));
  assert.ok(!verifySignature(bob.publicKey, 'MESSAGE', msg, a));
  assert.ok(!verifySignature(new Uint8Array(10), 'MESSAGE', msg, a), 'garbage key → false');
  assert.ok(!verifySignature(alice.publicKey, 'MESSAGE', msg, a.subarray(1)), 'short sig → false');
});

test('buildTransaction validates its input', () => {
  const tx = buildTransaction(fields);
  assert.equal(tx.chainId, 7777n);
  assert.equal(tx.value, 10n ** 18n);
  assert.equal(tx.input.length, 0);
  assert.equal(buildTransaction({ ...fields, to: null }).to, null);
  assert.equal(buildTransaction({ ...fields, nonce: '0x10' }).nonce, 16n);

  assert.throws(() => buildTransaction({ ...fields, nonce: -1 }), RangeError);
  assert.throws(() => buildTransaction({ ...fields, nonce: 2n ** 64n }), RangeError);
  assert.throws(() => buildTransaction({ ...fields, gasLimit: 1.5 }), RangeError);
  assert.throws(() => buildTransaction({ ...fields, value: 2n ** 256n }), RangeError);
  assert.throws(() => buildTransaction({ ...fields, maxFeePerGas: 2n ** 128n }), RangeError);
  assert.throws(() => buildTransaction({ ...fields, maxPriorityFeePerGas: 51n * GWEI }), /must not exceed/);
  assert.throws(() => buildTransaction({ ...fields, to: '0x1234' }), /invalid address/);
  assert.throws(() => buildTransaction({ ...fields, input: '0x00', data: '0x00' }), /either input or data/);
  assert.throws(
    () => buildTransaction({ ...fields, to: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD' }),
    /checksum/,
  );
});

test('sign → encode → decode → verify', () => {
  for (const attach of [true, false]) {
    for (const to of [fields.to, null]) {
      const tx = buildTransaction({ ...fields, to, data: '0x6000' });
      const stx = signTransaction(tx, alice, { attachPublicKey: attach });
      const raw = encodeSignedTransaction(stx);
      assert.equal(raw[0], 0x50);
      const back = decodeSignedTransaction(raw);
      assert.deepEqual(back, stx);
      assert.equal(transactionHash(back), transactionHash(raw));
      assert.ok(verifyTransaction(back, alice.publicKey));
      assert.equal(verifyTransaction(back), attach, 'attached key alone verifies');
      assert.ok(!verifyTransaction(back, bob.publicKey), 'key of another account');
    }
  }
});

test('an attached key costs its size', () => {
  const tx = buildTransaction(fields);
  const withKey = encodeSignedTransaction(signTransaction(tx, alice, { attachPublicKey: true }));
  const without = encodeSignedTransaction(signTransaction(tx, alice, { attachPublicKey: false }));
  assert.ok(withKey.length - without.length >= PUBLIC_KEY_LENGTH);
});

test('every field is covered by the signature', () => {
  const stx = signTransaction(buildTransaction(fields), alice, { attachPublicKey: false });
  const mutations = [
    { chainId: 1n },
    { nonce: 1n },
    { maxPriorityFeePerGas: 0n },
    { maxFeePerGas: 1n },
    { gasLimit: 1n },
    { to: null },
    { value: 1n },
    { input: Uint8Array.of(1) },
  ];
  for (const m of mutations) {
    const bad = { ...stx, tx: { ...stx.tx, ...m } };
    assert.ok(!verifyTransaction(bad, alice.publicKey), JSON.stringify(Object.keys(m)));
  }
});

test('forged sender is rejected', () => {
  const stx = signTransaction(buildTransaction(fields), bob, { attachPublicKey: true });
  const forged = { ...stx, from: alice.address };
  assert.ok(!verifyTransaction(forged));
  assert.ok(!verifyTransaction(forged, alice.publicKey));
});

test('signTransaction requires an explicit attachPublicKey', () => {
  const tx = buildTransaction(fields);
  // @ts-expect-error: options are mandatory
  assert.throws(() => signTransaction(tx, alice), /attachPublicKey/);
});

test('decode errors are typed', () => {
  assert.throws(() => decodeSignedTransaction('0x'), TransactionDecodeError);
  assert.throws(() => decodeSignedTransaction('0x02c0'), /unknown transaction type 0x02/);
  assert.throws(() => decodeSignedTransaction('0xzz'), TransactionDecodeError);
});

test('contract address follows the EVM CREATE rule', () => {
  // Well-known Ethereum example: sender 0x6ac7…a82a, nonce 0.
  assert.equal(
    contractAddress('0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0', 0),
    '0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d',
  );
  assert.equal(
    contractAddress('0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0', 1),
    '0x343c43a37d37dff08ae8c4a11544c718abb4fcf8',
  );
});

test('address normalisation and units', () => {
  const checksummed = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  assert.equal(normalizeAddress(checksummed), checksummed.toLowerCase());
  assert.throws(() => normalizeAddress('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD'), /checksum/);
  assert.equal(parseUnits('1.5'), 1_500_000_000_000_000_000n);
  assert.equal(formatUnits(1_500_000_000_000_000_000n), '1.5');
  assert.equal(formatUnits(0n), '0');
  assert.throws(() => parseUnits('1.0000000000000000001'), /too many decimals/);
  assert.equal(bytesToHex(hexToBytes('0xABcd')), '0xabcd');
});
