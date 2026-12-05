/**
 * Post-quantum signed transactions, EIP-2718 type `0x50`
 * (`crates/primitives/src/transaction.rs`).
 *
 * ```text
 * tx        = [chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, input]
 * payload   = 0x50 || rlp(tx)                      ← signed in domain TX ("ARTEX-TX-v1")
 * envelope  = 0x50 || rlp([tx, from, public_key | "", signature])
 * tx hash   = keccak256(envelope)
 * ```
 */

import {
  type BytesLike,
  type Hex,
  type Numberish,
  assertUint,
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  toBigInt,
  toBytes,
} from './bytes.ts';
import {
  type Address,
  type KeyPair,
  PUBLIC_KEY_LENGTH,
  SIGNATURE_LENGTH,
  addressOf,
  keccak256,
  normalizeAddress,
  verifySignature,
} from './keys.ts';
import {
  type RlpItem,
  RlpError,
  decodeRlp,
  decodeUint,
  encodeRlp,
  encodeRlpList,
  encodeUint,
  expectBytes,
  expectList,
} from './rlp.ts';

/** Transaction type byte of the EIP-2718 envelope (`'P'`, post-quantum). */
export const PQ_TX_TYPE = 0x50;

/** Largest encoded transaction the node accepts (`MAX_TX_SIZE_BYTES`). */
export const MAX_TX_SIZE_BYTES = 128 * 1024;

/** The unsigned body of a transaction. Integers are bigints, `to: null` deploys a contract. */
export interface Transaction {
  readonly chainId: bigint;
  readonly nonce: bigint;
  readonly maxPriorityFeePerGas: bigint;
  readonly maxFeePerGas: bigint;
  readonly gasLimit: bigint;
  readonly to: Address | null;
  readonly value: bigint;
  readonly input: Uint8Array;
}

/** A transaction with its post-quantum authorization. */
export interface SignedTransaction {
  readonly tx: Transaction;
  /** Explicit sender: ML-DSA has no public-key recovery. */
  readonly from: Address;
  /** Attached public key, or `null` when the sender's key is already registered on-chain. */
  readonly publicKey: Uint8Array | null;
  /** ML-DSA-65 signature over {@link signingPayload}. */
  readonly signature: Uint8Array;
}

/** Loosely typed input for {@link buildTransaction}. */
export interface TransactionFields {
  chainId: Numberish;
  nonce: Numberish;
  maxPriorityFeePerGas: Numberish;
  maxFeePerGas: Numberish;
  gasLimit: Numberish;
  /** Recipient; omit or `null` to deploy a contract. */
  to?: string | null | undefined;
  value?: Numberish | undefined;
  /** Call data / init code. `data` is accepted as an alias. */
  input?: BytesLike | undefined;
  data?: BytesLike | undefined;
}

/** Validate and normalise transaction fields. */
export function buildTransaction(fields: TransactionFields): Transaction {
  if (fields.input !== undefined && fields.data !== undefined) {
    throw new Error('pass either input or data, not both');
  }
  const maxPriorityFeePerGas = assertUint(
    toBigInt(fields.maxPriorityFeePerGas, 'maxPriorityFeePerGas'),
    128,
    'maxPriorityFeePerGas',
  );
  const maxFeePerGas = assertUint(toBigInt(fields.maxFeePerGas, 'maxFeePerGas'), 128, 'maxFeePerGas');
  if (maxPriorityFeePerGas > maxFeePerGas) {
    throw new RangeError('maxPriorityFeePerGas must not exceed maxFeePerGas');
  }
  const data = fields.input ?? fields.data;
  return Object.freeze({
    chainId: assertUint(toBigInt(fields.chainId, 'chainId'), 64, 'chainId'),
    nonce: assertUint(toBigInt(fields.nonce, 'nonce'), 64, 'nonce'),
    maxPriorityFeePerGas,
    maxFeePerGas,
    gasLimit: assertUint(toBigInt(fields.gasLimit, 'gasLimit'), 64, 'gasLimit'),
    to: fields.to === undefined || fields.to === null ? null : normalizeAddress(fields.to),
    value: assertUint(toBigInt(fields.value ?? 0n, 'value'), 256, 'value'),
    input: data === undefined ? new Uint8Array(0) : toBytes(data).slice(),
  });
}

function txItems(tx: Transaction): Uint8Array[] {
  return [
    encodeUint(tx.chainId),
    encodeUint(tx.nonce),
    encodeUint(tx.maxPriorityFeePerGas),
    encodeUint(tx.maxFeePerGas),
    encodeUint(tx.gasLimit),
    tx.to === null ? new Uint8Array(0) : hexToBytes(tx.to),
    encodeUint(tx.value),
    tx.input,
  ];
}

/** `rlp(tx)`. */
export function encodeTransaction(tx: Transaction): Uint8Array {
  return encodeRlp(txItems(tx));
}

/**
 * The signed message: `0x50 || rlp([tx, from, public_key | ""])`, the envelope minus
 * the signature. Binding the key attachment means nobody can attach or strip the public
 * key of a signed transaction (which would change its hash and its gas cost).
 */
export function signingPayload(
  tx: Transaction,
  from: Address,
  publicKey: Uint8Array | null,
): Uint8Array {
  if (publicKey !== null && publicKey.length !== PUBLIC_KEY_LENGTH) {
    throw new Error('invalid public key length');
  }
  const body = encodeRlpList([
    encodeTransaction(tx),
    encodeRlp(hexToBytes(normalizeAddress(from))),
    encodeRlp(publicKey ?? new Uint8Array(0)),
  ]);
  return concatBytes(Uint8Array.of(PQ_TX_TYPE), body);
}

/** Keccak-256 of the {@link signingPayload}. */
export function signingHash(tx: Transaction, from: Address, publicKey: Uint8Array | null): Hex {
  return bytesToHex(keccak256(signingPayload(tx, from, publicKey)));
}

/** Options of {@link signTransaction}. */
export interface SignOptions {
  /**
   * Attach the 1952-byte public key. Required for an account's first transaction
   * (no key registered on-chain yet); later transactions omit it.
   */
  attachPublicKey: boolean;
}

/** Sign a transaction in the `TX` domain. */
export function signTransaction(
  tx: Transaction,
  key: KeyPair,
  options: SignOptions,
): SignedTransaction {
  if (typeof options?.attachPublicKey !== 'boolean') {
    throw new TypeError('signTransaction: options.attachPublicKey (boolean) is required');
  }
  const publicKey = options.attachPublicKey ? key.publicKey.slice() : null;
  const signature = key.sign('TX', signingPayload(tx, key.address, publicKey));
  return Object.freeze({ tx, from: key.address, publicKey, signature });
}

/** Canonical encoding: `0x50 || rlp([tx, from, public_key | "", signature])`. */
export function encodeSignedTransaction(stx: SignedTransaction): Uint8Array {
  if (stx.publicKey !== null && stx.publicKey.length !== PUBLIC_KEY_LENGTH) {
    throw new Error('invalid public key length');
  }
  if (stx.signature.length !== SIGNATURE_LENGTH) throw new Error('invalid signature length');
  const body = encodeRlpList([
    encodeTransaction(stx.tx),
    encodeRlp(hexToBytes(normalizeAddress(stx.from))),
    encodeRlp(stx.publicKey ?? new Uint8Array(0)),
    encodeRlp(stx.signature),
  ]);
  return concatBytes(Uint8Array.of(PQ_TX_TYPE), body);
}

/** Malformed transaction encoding. */
export class TransactionDecodeError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'TransactionDecodeError';
  }
}

function decodeTxBody(item: RlpItem | undefined): Transaction {
  if (item === undefined) throw new RlpError('transaction: missing');
  const f = expectList(item, 8, 'transaction');
  const to = expectBytes(f[5], 'to');
  if (to.length !== 0 && to.length !== 20) throw new RlpError('to: unexpected length');
  return Object.freeze({
    chainId: decodeUint(expectBytes(f[0], 'chainId'), 64, 'chainId'),
    nonce: decodeUint(expectBytes(f[1], 'nonce'), 64, 'nonce'),
    maxPriorityFeePerGas: decodeUint(expectBytes(f[2], 'maxPriorityFeePerGas'), 128, 'maxPriorityFeePerGas'),
    maxFeePerGas: decodeUint(expectBytes(f[3], 'maxFeePerGas'), 128, 'maxFeePerGas'),
    gasLimit: decodeUint(expectBytes(f[4], 'gasLimit'), 64, 'gasLimit'),
    to: to.length === 0 ? null : bytesToHex(to),
    value: decodeUint(expectBytes(f[6], 'value'), 256, 'value'),
    input: expectBytes(f[7], 'input'),
  });
}

/**
 * Decode an envelope produced by {@link encodeSignedTransaction}. Strict: rejects
 * every non-canonical or malformed encoding the Rust node rejects.
 */
export function decodeSignedTransaction(bytes: BytesLike): SignedTransaction {
  let raw: Uint8Array;
  try {
    raw = toBytes(bytes);
  } catch (e) {
    throw new TransactionDecodeError('invalid hex', { cause: e });
  }
  if (raw.length === 0) throw new TransactionDecodeError('empty');
  if (raw[0] !== PQ_TX_TYPE) {
    throw new TransactionDecodeError(
      `unknown transaction type 0x${(raw[0] as number).toString(16).padStart(2, '0')}`,
    );
  }
  try {
    const env = expectList(decodeRlp(raw.subarray(1)), 4, 'envelope');
    const tx = decodeTxBody(env[0]);
    const from = bytesToHex(expectBytes(env[1], 'from', 20));
    const pk = expectBytes(env[2], 'publicKey');
    if (pk.length !== 0 && pk.length !== PUBLIC_KEY_LENGTH) {
      throw new RlpError('invalid public key length');
    }
    const signature = expectBytes(env[3], 'signature', SIGNATURE_LENGTH);
    return Object.freeze({ tx, from, publicKey: pk.length === 0 ? null : pk, signature });
  } catch (e) {
    if (e instanceof RlpError) throw new TransactionDecodeError(e.message, { cause: e });
    throw e;
  }
}

/** Transaction hash: Keccak-256 of the canonical envelope. */
export function transactionHash(stx: SignedTransaction | BytesLike): Hex {
  const bytes =
    stx instanceof Uint8Array || typeof stx === 'string'
      ? toBytes(stx)
      : encodeSignedTransaction(stx);
  return bytesToHex(keccak256(bytes));
}

/**
 * Verify the signature with `publicKey` (default: the attached key). The key must
 * hash to `stx.from`. Returns `false` on any mismatch.
 */
export function verifyTransaction(stx: SignedTransaction, publicKey?: BytesLike): boolean {
  const pkSource = publicKey ?? stx.publicKey;
  if (pkSource === null) return false;
  try {
    const pk = toBytes(pkSource);
    if (pk.length !== PUBLIC_KEY_LENGTH) return false;
    if (!equalBytes(hexToBytes(addressOf(pk)), hexToBytes(normalizeAddress(stx.from)))) return false;
    return verifySignature(pk, 'TX', signingPayload(stx.tx, stx.from, stx.publicKey), stx.signature);
  } catch {
    return false;
  }
}

/**
 * Address of a contract deployed with CREATE by `from` at `nonce`:
 * `keccak256(rlp([from, nonce]))[12..]` (standard EVM rule).
 */
export function contractAddress(from: string, nonce: Numberish): Address {
  const n = assertUint(toBigInt(nonce, 'nonce'), 64, 'nonce');
  const enc = encodeRlp([hexToBytes(normalizeAddress(from)), encodeUint(n)]);
  return bytesToHex(keccak256(enc).subarray(12));
}
