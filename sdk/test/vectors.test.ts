// Cross-implementation test vectors: every byte produced by the Rust
// reference code (sdk/vectors) must be reproduced exactly by the SDK.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  DOMAIN_CONTEXTS,
  type Domain,
  KEY_REGISTRY_ADDRESS,
  KeyPair,
  ML_DSA_VERIFY_PRECOMPILE,
  PQ_TX_TYPE,
  PUBLIC_KEY_LENGTH,
  type RlpItem,
  SEED_LENGTH,
  SIGNATURE_LENGTH,
  addressOf,
  buildTransaction,
  bytesToHex,
  decodeRlp,
  decodeSignedTransaction,
  decodeUint,
  encodeRlp,
  encodeSignedTransaction,
  encodeTransaction,
  encodeUint,
  hexToBytes,
  keccak256,
  keyCommitment,
  keyRegistrySlot,
  signTransaction,
  signingHash,
  signingPayload,
  toChecksumAddress,
  transactionHash,
  verifySignature,
  verifyTransaction,
} from '../src/index.ts';

interface Pattern {
  length: number;
  mul: number;
  add: number;
}

interface TxVector {
  name: string;
  seed: string;
  from: string;
  attachPublicKey: boolean;
  tx: {
    chainId: string;
    nonce: string;
    maxPriorityFeePerGas: string;
    maxFeePerGas: string;
    gasLimit: string;
    to: string | null;
    value: string;
    input?: string;
    inputPattern?: Pattern;
  };
  signingHash: string;
  signature: string;
  envelopeLength: number;
  hash: string;
  rlpTx?: string;
  signingPayload?: string;
  envelope?: string;
  rlpTxKeccak?: string;
  signingPayloadLength?: number;
  envelopePrefix?: string;
}

interface Vectors {
  constants: {
    txType: string;
    publicKeyLength: number;
    signatureLength: number;
    seedLength: number;
    keyRegistryAddress: string;
    mlDsaVerifyPrecompile: string;
    contexts: Record<string, string>;
  };
  rlp: {
    uints: { bits: number; value: string; encoded: string }[];
    strings: (
      | { value: string; encoded: string }
      | { pattern: Pattern; encodedLength: number; encodedPrefix: string; encodedKeccak: string }
    )[];
    lists: { value: JsonItem; encoded: string }[];
  };
  keys: {
    name: string;
    seed: string;
    publicKey: string;
    address: string;
    addressChecksum: string;
    keyRegistrySlot: string;
    keyCommitment: string;
  }[];
  messages: { seed: string; domain: string; message: string; signature: string }[];
  transactions: TxVector[];
  malformedEnvelopes: { name: string; envelope: string; rustDecodes: boolean; rustError?: string }[];
  forgeries: { name: string; envelope: string; verifyWithKey: string; rustVerifies: boolean }[];
}

type JsonItem = string | JsonItem[];

const vectors = JSON.parse(
  readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'),
) as Vectors;

const hex = (b: Uint8Array) => bytesToHex(b);

function pattern({ length, mul, add }: Pattern): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = (i * mul + add) % 256;
  return out;
}

function toItem(v: JsonItem): RlpItem {
  return typeof v === 'string' ? hexToBytes(v) : v.map(toItem);
}

function fromItem(v: RlpItem): JsonItem {
  return v instanceof Uint8Array ? hex(v) : v.map(fromItem);
}

// Key derivation is the slow part; derive each seed once.
const keyCache = new Map<string, KeyPair>();
function key(seed: string): KeyPair {
  let k = keyCache.get(seed);
  if (!k) {
    k = KeyPair.fromSeed(seed);
    keyCache.set(seed, k);
  }
  return k;
}

describe('constants', () => {
  test('match the Rust crates', () => {
    const c = vectors.constants;
    assert.equal(c.txType, `0x${PQ_TX_TYPE.toString(16)}`);
    assert.equal(c.publicKeyLength, PUBLIC_KEY_LENGTH);
    assert.equal(c.signatureLength, SIGNATURE_LENGTH);
    assert.equal(c.seedLength, SEED_LENGTH);
    assert.equal(c.keyRegistryAddress, KEY_REGISTRY_ADDRESS);
    assert.equal(c.mlDsaVerifyPrecompile, ML_DSA_VERIFY_PRECOMPILE);
    assert.deepEqual(c.contexts, { ...DOMAIN_CONTEXTS });
  });
});

describe('rlp vectors', () => {
  test('unsigned integers', () => {
    for (const v of vectors.rlp.uints) {
      const enc = encodeRlp(encodeUint(BigInt(v.value)));
      assert.equal(hex(enc), v.encoded, `uint ${v.value}`);
      const back = decodeRlp(hexToBytes(v.encoded));
      assert.equal(decodeUint(back, v.bits), BigInt(v.value));
    }
  });

  test('byte strings', () => {
    for (const v of vectors.rlp.strings) {
      if ('pattern' in v) {
        const value = pattern(v.pattern);
        const enc = encodeRlp(value);
        assert.equal(enc.length, v.encodedLength);
        assert.equal(hex(enc.subarray(0, 8)), v.encodedPrefix);
        assert.equal(hex(keccak256(enc)), v.encodedKeccak);
        assert.deepEqual(decodeRlp(enc), value);
      } else {
        const enc = encodeRlp(hexToBytes(v.value));
        assert.equal(hex(enc), v.encoded, `string ${v.value.slice(0, 20)}`);
        assert.equal(fromItem(decodeRlp(enc)), v.value);
      }
    }
  });

  test('lists', () => {
    for (const v of vectors.rlp.lists) {
      const enc = encodeRlp(toItem(v.value));
      assert.equal(hex(enc), v.encoded);
      assert.deepEqual(fromItem(decodeRlp(enc)), v.value);
    }
  });
});

describe('key vectors', () => {
  for (const v of vectors.keys) {
    test(`seed "${v.name}" → public key, address`, () => {
      const k = key(v.seed);
      assert.equal(hex(k.publicKey), v.publicKey, 'public key');
      assert.equal(k.address, v.address, 'address');
      assert.equal(addressOf(v.publicKey), v.address);
      assert.equal(toChecksumAddress(v.address), v.addressChecksum);
      assert.equal(keyRegistrySlot(v.address), v.keyRegistrySlot);
      assert.equal(keyCommitment(v.publicKey), v.keyCommitment);
    });
  }
});

describe('message signature vectors', () => {
  test('signatures are byte-identical and domain-bound', () => {
    for (const v of vectors.messages) {
      const k = key(v.seed);
      const domain = v.domain as Domain;
      const sig = k.sign(domain, v.message);
      assert.equal(hex(sig), v.signature, `${v.domain} / ${v.message.length}`);
      // The Rust signature verifies in its domain only.
      for (const other of Object.keys(DOMAIN_CONTEXTS) as Domain[]) {
        assert.equal(
          verifySignature(k.publicKey, other, v.message, v.signature),
          other === domain,
          `${v.domain} signature checked as ${other}`,
        );
      }
    }
  });
});

describe('transaction vectors', () => {
  for (const v of vectors.transactions) {
    test(v.name, () => {
      const k = key(v.seed);
      assert.equal(k.address, v.from);
      const input = v.tx.inputPattern ? pattern(v.tx.inputPattern) : hexToBytes(v.tx.input ?? '0x');
      const tx = buildTransaction({ ...v.tx, input });

      const rlpTx = encodeTransaction(tx);
      const attached = v.attachPublicKey ? k.publicKey : null;
      const payload = signingPayload(tx, k.address, attached);
      if (v.rlpTx !== undefined) assert.equal(hex(rlpTx), v.rlpTx, 'rlp(tx)');
      if (v.rlpTxKeccak !== undefined) assert.equal(hex(keccak256(rlpTx)), v.rlpTxKeccak);
      if (v.signingPayload !== undefined) assert.equal(hex(payload), v.signingPayload, 'payload');
      if (v.signingPayloadLength !== undefined) assert.equal(payload.length, v.signingPayloadLength);
      assert.equal(signingHash(tx, k.address, attached), v.signingHash, 'signing hash');

      const stx = signTransaction(tx, k, { attachPublicKey: v.attachPublicKey });
      assert.equal(hex(stx.signature), v.signature, 'signature');
      assert.equal(stx.publicKey !== null, v.attachPublicKey);

      const envelope = encodeSignedTransaction(stx);
      assert.equal(envelope.length, v.envelopeLength, 'envelope length');
      if (v.envelope !== undefined) assert.equal(hex(envelope), v.envelope, 'envelope');
      if (v.envelopePrefix !== undefined) assert.equal(hex(envelope.subarray(0, 8)), v.envelopePrefix);
      assert.equal(transactionHash(stx), v.hash, 'hash');
      assert.equal(transactionHash(envelope), v.hash);

      // Decoding the Rust envelope gives back the same transaction.
      const back = decodeSignedTransaction(envelope);
      assert.deepEqual(back.tx, tx);
      assert.equal(back.from, v.from);
      assert.equal(back.publicKey === null, !v.attachPublicKey);
      assert.ok(verifyTransaction(back, k.publicKey));
      if (v.attachPublicKey) assert.ok(verifyTransaction(back));
      assert.equal(hex(encodeSignedTransaction(back)), hex(envelope), 're-encoding is canonical');
    });
  }
});

describe('malformed envelopes', () => {
  for (const v of vectors.malformedEnvelopes) {
    test(`${v.name}: ${v.rustDecodes ? 'accepted' : 'rejected'} like Rust`, () => {
      const bytes = hexToBytes(v.envelope);
      if (v.rustDecodes) {
        const stx = decodeSignedTransaction(bytes);
        assert.equal(hex(encodeSignedTransaction(stx)), v.envelope);
      } else {
        assert.throws(() => decodeSignedTransaction(bytes), `Rust: ${v.rustError}`);
      }
    });
  }
});

describe('forgeries', () => {
  for (const v of vectors.forgeries) {
    test(`${v.name} does not verify`, () => {
      const stx = decodeSignedTransaction(v.envelope);
      assert.equal(verifyTransaction(stx, v.verifyWithKey), v.rustVerifies);
      assert.equal(verifyTransaction(stx), false);
    });
  }
});
