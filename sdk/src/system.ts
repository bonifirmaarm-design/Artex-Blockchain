/**
 * System accounts with protocol-defined meaning (`crates/primitives/src/system.rs`).
 */

import { type BytesLike, type Hex, bytesToHex, concatBytes, hexToBytes, toBytes } from './bytes.ts';
import {
  type Address,
  PUBLIC_KEY_LENGTH,
  SIGNATURE_LENGTH,
  keccak256,
  normalizeAddress,
} from './keys.ts';

/**
 * Key registry: a code-less system account whose storage commits to every
 * registered ML-DSA public key: `storage[keccak256(account)] = keccak256(public_key)`.
 */
export const KEY_REGISTRY_ADDRESS: Address = '0x0000000000000000000000000000000000005051';

/**
 * Precompile verifying an ML-DSA-65 signature made in the `MESSAGE` domain.
 * Input: `public_key || signature || message`; output: 32-byte word, 1 = valid.
 */
export const ML_DSA_VERIFY_PRECOMPILE: Address = '0x0000000000000000000000000000000000005052';

/** Storage slot of `address` in the key registry: `keccak256(address)`. */
export function keyRegistrySlot(address: string): Hex {
  return bytesToHex(keccak256(hexToBytes(normalizeAddress(address))));
}

/** Value the key registry stores for a registered key: `keccak256(public_key)`. */
export function keyCommitment(publicKey: BytesLike): Hex {
  const pk = toBytes(publicKey);
  if (pk.length !== PUBLIC_KEY_LENGTH) throw new Error('invalid public key length');
  return bytesToHex(keccak256(pk));
}

/** Call data for {@link ML_DSA_VERIFY_PRECOMPILE}. */
export function mlDsaVerifyInput(
  publicKey: BytesLike,
  signature: BytesLike,
  message: BytesLike,
): Uint8Array {
  const pk = toBytes(publicKey);
  const sig = toBytes(signature);
  if (pk.length !== PUBLIC_KEY_LENGTH) throw new Error('invalid public key length');
  if (sig.length !== SIGNATURE_LENGTH) throw new Error('invalid signature length');
  return concatBytes(pk, sig, toBytes(message));
}
