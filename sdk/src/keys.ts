/**
 * ML-DSA-65 (FIPS 204) keys, domain-separated signatures and addresses.
 *
 * Mirrors `crates/crypto/src/sig.rs` and `hash.rs`:
 * - keys are derived from a 32-byte seed with ML-DSA.KeyGen_internal (FIPS 204, Alg. 6),
 *   the same as RustCrypto `ml-dsa` `from_seed`;
 * - signing is the deterministic variant (rnd = 32 zero bytes) of ML-DSA.Sign with the
 *   domain's FIPS 204 context string;
 * - `address = keccak256("ARTEX-ADDRESS-v1" || public_key)[12..32]`.
 *
 * All cryptography comes from `@noble/post-quantum` and `@noble/hashes`.
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import {
  type BytesLike,
  type Hex,
  bytesToHex,
  concatBytes,
  toBytes,
  utf8ToBytes,
} from './bytes.ts';

/** Length of an encoded ML-DSA-65 public key. */
export const PUBLIC_KEY_LENGTH = 1952;
/** Length of an encoded ML-DSA-65 signature. */
export const SIGNATURE_LENGTH = 3309;
/** Length of a private key seed. */
export const SEED_LENGTH = 32;

/** A 20-byte account address as lowercase `0x` hex. */
export type Address = Hex;

/** What a signature is for; bound into the signature as the FIPS 204 context string. */
export type Domain = 'TX' | 'BLOCK' | 'VOTE' | 'P2P' | 'MESSAGE';

/** Context string of every domain (`artex_crypto::Domain::context`). */
export const DOMAIN_CONTEXTS: Readonly<Record<Domain, string>> = Object.freeze({
  TX: 'ARTEX-TX-v1',
  BLOCK: 'ARTEX-BLOCK-v1',
  VOTE: 'ARTEX-VOTE-v1',
  P2P: 'ARTEX-P2P-v1',
  MESSAGE: 'ARTEX-MSG-v1',
});

/** The context string bytes of `domain`. */
export function domainContext(domain: Domain): Uint8Array {
  const ctx = DOMAIN_CONTEXTS[domain];
  if (ctx === undefined) throw new Error(`unknown signature domain: ${String(domain)}`);
  return utf8ToBytes(ctx);
}

const ADDRESS_DOMAIN = utf8ToBytes('ARTEX-ADDRESS-v1');

/** Keccak-256, the protocol hash function. */
export function keccak256(data: BytesLike): Uint8Array {
  return keccak_256(toBytes(data));
}

/** Address of an ML-DSA-65 public key. */
export function addressOf(publicKey: BytesLike): Address {
  const pk = toBytes(publicKey);
  if (pk.length !== PUBLIC_KEY_LENGTH) {
    throw new Error(`public key must be ${PUBLIC_KEY_LENGTH} bytes, got ${pk.length}`);
  }
  return bytesToHex(keccak256(concatBytes(ADDRESS_DOMAIN, pk)).subarray(12));
}

/** True for a `0x`-prefixed 20-byte hex address (any letter case). */
export function isAddress(value: unknown): value is string {
  return typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value);
}

/**
 * Validate an address and return it in lowercase. Mixed-case input must carry a
 * valid EIP-55 checksum.
 */
export function normalizeAddress(value: string): Address {
  if (!isAddress(value)) throw new Error(`invalid address: ${String(value)}`);
  const lower = value.toLowerCase() as Address;
  const body = value.slice(2);
  const mixed = body !== body.toLowerCase() && body !== body.toUpperCase();
  if (mixed && toChecksumAddress(lower) !== value) {
    throw new Error(`bad address checksum: ${value}`);
  }
  return lower;
}

/** EIP-55 mixed-case checksum encoding. */
export function toChecksumAddress(address: string): string {
  if (!isAddress(address)) throw new Error(`invalid address: ${String(address)}`);
  const lower = address.slice(2).toLowerCase();
  const hash = bytesToHex(keccak256(utf8ToBytes(lower))).slice(2);
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const c = lower[i] as string;
    out += Number.parseInt(hash[i] as string, 16) >= 8 ? c.toUpperCase() : c;
  }
  return out;
}

/**
 * Verify an ML-DSA-65 signature in `domain`. Returns `false` (never throws) for
 * malformed keys or signatures.
 */
export function verifySignature(
  publicKey: BytesLike,
  domain: Domain,
  message: BytesLike,
  signature: BytesLike,
): boolean {
  try {
    const pk = toBytes(publicKey);
    const sig = toBytes(signature);
    if (pk.length !== PUBLIC_KEY_LENGTH || sig.length !== SIGNATURE_LENGTH) return false;
    return ml_dsa65.verify(sig, toBytes(message), pk, { context: domainContext(domain) });
  } catch {
    return false;
  }
}

/** An ML-DSA-65 key pair. The seed is the only secret that needs storing. */
export class KeyPair {
  /** Encoded public key (1952 bytes). */
  readonly publicKey: Uint8Array;
  /** Account address controlled by this key. */
  readonly address: Address;
  #seed: Uint8Array;
  #secretKey: Uint8Array;

  private constructor(seed: Uint8Array) {
    if (seed.length !== SEED_LENGTH) {
      throw new Error(`seed must be ${SEED_LENGTH} bytes, got ${seed.length}`);
    }
    this.#seed = seed.slice();
    const { publicKey, secretKey } = ml_dsa65.keygen(seed.slice());
    this.#secretKey = secretKey;
    this.publicKey = publicKey;
    this.address = addressOf(publicKey);
  }

  /** Derive a key pair deterministically from a 32-byte seed (bytes or hex). */
  static fromSeed(seed: BytesLike): KeyPair {
    return new KeyPair(toBytes(seed));
  }

  /** Generate a key pair from a fresh random seed (`crypto.getRandomValues`). */
  static generate(): KeyPair {
    const seed = randomBytes(SEED_LENGTH);
    try {
      return new KeyPair(seed);
    } finally {
      seed.fill(0);
    }
  }

  /** A copy of the secret seed. This is key material: store it encrypted. */
  exportSeed(): Uint8Array {
    this.#assertAlive();
    return this.#seed.slice();
  }

  /** Public key as hex. */
  get publicKeyHex(): Hex {
    return bytesToHex(this.publicKey);
  }

  /** Sign `message` in `domain` (deterministic: same input → same signature). */
  sign(domain: Domain, message: BytesLike): Uint8Array {
    this.#assertAlive();
    return ml_dsa65.sign(toBytes(message), this.#secretKey, {
      context: domainContext(domain),
      extraEntropy: false,
    });
  }

  /** Verify a signature against this key's public key. */
  verify(domain: Domain, message: BytesLike, signature: BytesLike): boolean {
    return verifySignature(this.publicKey, domain, message, signature);
  }

  /** Overwrite the secret material in memory. The key pair is unusable afterwards. */
  wipe(): void {
    this.#seed.fill(0);
    this.#secretKey.fill(0);
    this.#seed = new Uint8Array(0);
    this.#secretKey = new Uint8Array(0);
  }

  /** Never serialise secrets. */
  toJSON(): { address: Address } {
    return { address: this.address };
  }

  toString(): string {
    return `KeyPair(${this.address})`;
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.toString();
  }

  #assertAlive(): void {
    if (this.#seed.length !== SEED_LENGTH) throw new Error('key pair has been wiped');
  }
}
