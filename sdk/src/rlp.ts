/**
 * Minimal canonical RLP (Ethereum Recursive Length Prefix) encoder and decoder.
 *
 * The decoder is strict and accepts exactly what the Rust node (`alloy-rlp`)
 * accepts: a single byte below 0x80 must encode itself, long-form lengths
 * must be >= 56 and have no leading zero, nothing may be truncated, and
 * integers must have no leading zero bytes.
 */

import { bigintToBytes, bytesToBigint, concatBytes } from './bytes.ts';

/** A decoded RLP value: a byte string or a list of values. */
export type RlpItem = Uint8Array | readonly RlpItem[];

/** Malformed or non-canonical RLP. */
export class RlpError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RlpError';
  }
}

const SHORT_STRING = 0x80;
const LONG_STRING = 0xb7;
const SHORT_LIST = 0xc0;
const LONG_LIST = 0xf7;

/** Default nesting limit for {@link decodeRlp}. */
export const DEFAULT_MAX_DEPTH = 16;

function encodeHeader(length: number, offset: number): Uint8Array {
  if (length < 56) return Uint8Array.of(offset + length);
  const len = bigintToBytes(BigInt(length));
  return concatBytes(Uint8Array.of(offset + 55 + len.length), len);
}

/** RLP-encode a byte string or a (nested) list of byte strings. */
export function encodeRlp(item: RlpItem): Uint8Array {
  if (item instanceof Uint8Array) {
    if (item.length === 1 && (item[0] as number) < SHORT_STRING) return item.slice();
    return concatBytes(encodeHeader(item.length, SHORT_STRING), item);
  }
  if (!Array.isArray(item)) throw new TypeError('RLP item must be Uint8Array or array');
  const payload = concatBytes(...item.map(encodeRlp));
  return concatBytes(encodeHeader(payload.length, SHORT_LIST), payload);
}

/** RLP-encode a list whose items are already encoded. */
export function encodeRlpList(encodedItems: readonly Uint8Array[]): Uint8Array {
  const payload = concatBytes(...encodedItems);
  return concatBytes(encodeHeader(payload.length, SHORT_LIST), payload);
}

/** Canonical integer encoding (big-endian, no leading zeros, `0` → empty string). */
export function encodeUint(value: bigint): Uint8Array {
  return bigintToBytes(value);
}

/**
 * Interpret an RLP byte string as an unsigned integer of at most `bits` bits,
 * rejecting leading zeros (like `alloy-rlp`).
 */
export function decodeUint(item: RlpItem, bits: number, what = 'integer'): bigint {
  if (!(item instanceof Uint8Array)) throw new RlpError(`${what}: unexpected list`);
  if (item.length > 0 && item[0] === 0) throw new RlpError(`${what}: leading zero`);
  if (item.length * 8 > bits) throw new RlpError(`${what}: overflow`);
  return bytesToBigint(item);
}

/** Header of one RLP item at `pos`. */
interface Header {
  list: boolean;
  /** Start of the payload. */
  start: number;
  /** End of the payload (exclusive). */
  end: number;
}

/** Read the header at `pos`; the item must end at or before `limit`. */
function readHeader(buf: Uint8Array, pos: number, limit: number): Header {
  if (pos >= limit) throw new RlpError('input too short');
  const b = buf[pos] as number;
  let list = false;
  let start: number;
  let length: number;
  if (b < SHORT_STRING) {
    return { list: false, start: pos, end: pos + 1 };
  } else if (b <= LONG_STRING) {
    start = pos + 1;
    length = b - SHORT_STRING;
    if (length === 1) {
      if (start >= limit) throw new RlpError('input too short');
      if ((buf[start] as number) < SHORT_STRING) throw new RlpError('non-canonical single byte');
    }
  } else if (b < SHORT_LIST || b > LONG_LIST) {
    list = b > LONG_LIST;
    const lenOfLen = b - (list ? LONG_LIST : LONG_STRING);
    const lenStart = pos + 1;
    if (lenStart + lenOfLen > limit) throw new RlpError('input too short');
    if (buf[lenStart] === 0) throw new RlpError('leading zero');
    let len = 0n;
    for (let i = 0; i < lenOfLen; i++) len = (len << 8n) | BigInt(buf[lenStart + i] as number);
    if (len < 56n) throw new RlpError('non-canonical size');
    start = lenStart + lenOfLen;
    if (len > BigInt(limit - start)) throw new RlpError('input too short');
    length = Number(len);
  } else {
    list = true;
    start = pos + 1;
    length = b - SHORT_LIST;
  }
  const end = start + length;
  if (end > limit) throw new RlpError('input too short');
  return { list, start, end };
}

function decodeAt(
  buf: Uint8Array,
  pos: number,
  limit: number,
  depth: number,
  maxDepth: number,
): [RlpItem, number] {
  const h = readHeader(buf, pos, limit);
  if (!h.list) return [buf.slice(h.start, h.end), h.end];
  if (depth >= maxDepth) throw new RlpError('nesting too deep');
  const items: RlpItem[] = [];
  let p = h.start;
  while (p < h.end) {
    const [item, next] = decodeAt(buf, p, h.end, depth + 1, maxDepth);
    items.push(item);
    p = next;
  }
  return [items, h.end];
}

/** Decode exactly one RLP item; trailing bytes are an error. */
export function decodeRlp(bytes: Uint8Array, options: { maxDepth?: number } = {}): RlpItem {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  if (!(bytes instanceof Uint8Array)) throw new TypeError('RLP input must be a Uint8Array');
  const [item, end] = decodeAt(bytes, 0, bytes.length, 0, maxDepth);
  if (end !== bytes.length) throw new RlpError('trailing bytes');
  return item;
}

/** Narrow an item to a list of exactly `length` items. */
export function expectList(item: RlpItem, length: number, what: string): readonly RlpItem[] {
  if (item instanceof Uint8Array) throw new RlpError(`${what}: unexpected string`);
  if (item.length !== length) {
    throw new RlpError(`${what}: expected ${length} items, got ${item.length}`);
  }
  return item;
}

/** Narrow an item to a byte string, optionally of an exact length. */
export function expectBytes(item: RlpItem | undefined, what: string, length?: number): Uint8Array {
  if (item === undefined) throw new RlpError(`${what}: missing`);
  if (!(item instanceof Uint8Array)) throw new RlpError(`${what}: unexpected list`);
  if (length !== undefined && item.length !== length) {
    throw new RlpError(`${what}: expected ${length} bytes, got ${item.length}`);
  }
  return item;
}
