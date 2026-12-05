/**
 * Byte, hex and integer helpers shared by the whole SDK.
 */

/** A `0x`-prefixed hex string. */
export type Hex = `0x${string}`;

/** Raw bytes or a hex string (with or without `0x`). */
export type BytesLike = Uint8Array | string;

/** An integer given as a bigint, a safe JS number, or a decimal / `0x` hex string. */
export type Numberish = bigint | number | string;

const HEX_RE = /^[0-9a-fA-F]*$/;

/** Parse a hex string (with or without `0x`) into bytes. */
export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string') throw new TypeError('hex string expected');
  const body = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (body.length % 2 !== 0) throw new Error(`hex string has odd length: ${shorten(hex)}`);
  if (!HEX_RE.test(body)) throw new Error(`invalid hex string: ${shorten(hex)}`);
  const out = new Uint8Array(body.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(body.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const HEX_TABLE = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** Encode bytes as a lowercase `0x`-prefixed hex string. */
export function bytesToHex(bytes: Uint8Array): Hex {
  let out = '0x';
  for (const b of bytes) out += HEX_TABLE[b];
  return out as Hex;
}

/** Bytes as-is, or parsed from hex. A given `Uint8Array` is returned without copying. */
export function toBytes(value: BytesLike): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') return hexToBytes(value);
  throw new TypeError('expected Uint8Array or hex string');
}

/** Concatenate byte arrays. */
export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

/** Byte-wise equality. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}

/** UTF-8 encode a string. */
export function utf8ToBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** Minimal big-endian encoding of a non-negative integer (`0` → empty). */
export function bigintToBytes(value: bigint): Uint8Array {
  if (value < 0n) throw new RangeError('negative integer');
  if (value === 0n) return new Uint8Array(0);
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  return hexToBytes(hex);
}

/** Big-endian bytes to a non-negative integer. */
export function bytesToBigint(bytes: Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  return BigInt(bytesToHex(bytes));
}

/** Fixed-width big-endian encoding. */
export function bigintToFixedBytes(value: bigint, length: number): Uint8Array {
  const raw = bigintToBytes(value);
  if (raw.length > length) throw new RangeError(`integer does not fit in ${length} bytes`);
  const out = new Uint8Array(length);
  out.set(raw, length - raw.length);
  return out;
}

/** Parse an integer from a bigint, safe number, decimal string or `0x` hex string. */
export function toBigInt(value: Numberish, what = 'value'): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new RangeError(`${what}: ${value} is not a safe integer`);
    return BigInt(value);
  }
  if (typeof value === 'string') {
    const s = value.trim();
    if (/^0[xX][0-9a-fA-F]+$/.test(s) || /^[0-9]+$/.test(s)) return BigInt(s);
    throw new Error(`${what}: invalid integer string ${shorten(value)}`);
  }
  throw new TypeError(`${what}: expected bigint, number or string`);
}

/** Check `0 <= value < 2^bits`. */
export function assertUint(value: bigint, bits: number, what: string): bigint {
  if (value < 0n || value >= 1n << BigInt(bits)) {
    throw new RangeError(`${what} must fit in uint${bits}, got ${value}`);
  }
  return value;
}

/** Ethereum JSON-RPC quantity: `0x`-prefixed hex without leading zeros (`0x0` for zero). */
export function toQuantity(value: Numberish): Hex {
  const v = toBigInt(value);
  if (v < 0n) throw new RangeError('quantity must be non-negative');
  return `0x${v.toString(16)}`;
}

/** Parse an Ethereum JSON-RPC quantity. */
export function parseQuantity(value: unknown, what = 'quantity'): bigint {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]+$/.test(value)) {
    throw new Error(`${what}: expected hex quantity, got ${JSON.stringify(value)}`);
  }
  return BigInt(value);
}

function shorten(s: string): string {
  return s.length > 20 ? `${s.slice(0, 20)}…` : s;
}
