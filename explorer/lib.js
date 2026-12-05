// Pure helpers of the Artex explorer: formatting, validation and a minimal
// parser for type 0x50 transaction envelopes. No DOM access here, so the same
// file runs in the browser (window.ArtexLib) and in Node tests (module.exports).
'use strict';

(function (root) {
  const PQ_TX_TYPE = 0x50;
  const PUBLIC_KEY_LENGTH = 1952; // ML-DSA-65
  const SIGNATURE_LENGTH = 3309; // ML-DSA-65
  const KEY_REGISTRY_ADDRESS = '0x0000000000000000000000000000000000005051';
  const ML_DSA_VERIFY_PRECOMPILE = '0x0000000000000000000000000000000000005052';

  // ------------------------------------------------------------ escaping ---

  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  /** Escape any value for safe insertion into HTML text or attributes. */
  function esc(value) {
    return String(value ?? '').replace(/[&<>"']/g, (c) => ESC[c]);
  }

  // ---------------------------------------------------------- validation ---

  const isHash = (s) => typeof s === 'string' && /^0x[0-9a-fA-F]{64}$/.test(s);
  const isAddress = (s) => typeof s === 'string' && /^0x[0-9a-fA-F]{40}$/.test(s);
  const isBlockNumber = (s) => typeof s === 'string' && /^\d{1,20}$/.test(s);

  /** Classify a search query: block number, 32-byte hash, address, or null. */
  function classifyQuery(raw) {
    const q = String(raw ?? '').trim();
    if (isBlockNumber(q)) return { kind: 'block', value: q };
    if (/^0x[0-9a-fA-F]+$/.test(q) && q.length <= 18 && q.length > 2) {
      return { kind: 'block', value: BigInt(q).toString() };
    }
    if (isHash(q)) return { kind: 'hash', value: q.toLowerCase() };
    if (isAddress(q)) return { kind: 'address', value: q.toLowerCase() };
    return null;
  }

  // ---------------------------------------------------------- quantities ---

  /** Parse a JSON-RPC hex quantity into a BigInt (null if absent or invalid). */
  function qty(value) {
    if (typeof value !== 'string' || !/^0x[0-9a-fA-F]+$/.test(value)) return null;
    return BigInt(value);
  }

  /** Group digits of an integer: 1234567 → "1 234 567". */
  function fmtInt(value) {
    if (value === null || value === undefined) return '—';
    const s = BigInt(value).toString();
    return s.replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
  }

  /** Format a fixed-point amount with `decimals` decimals, trimming zeros. */
  function fmtUnits(value, decimals, maxFraction) {
    if (value === null || value === undefined) return '—';
    let v = BigInt(value);
    const neg = v < 0n;
    if (neg) v = -v;
    const base = 10n ** BigInt(decimals);
    const whole = v / base;
    let frac = (v % base).toString().padStart(decimals, '0');
    if (maxFraction !== undefined && frac.length > maxFraction) frac = frac.slice(0, maxFraction);
    frac = frac.replace(/0+$/, '');
    return `${neg ? '-' : ''}${fmtInt(whole)}${frac ? `,${frac}` : ''}`;
  }

  const fmtCoin = (wei) => fmtUnits(wei, 18);
  const fmtGwei = (wei) => fmtUnits(wei, 9, 4);

  /** Block time in milliseconds from an RPC block (supports `timestampMs`). */
  function blockTimeMs(block) {
    if (!block) return null;
    const ms = qty(block.timestampMs);
    if (ms !== null) return Number(ms);
    const t = qty(block.timestamp);
    if (t === null) return null;
    // Seconds by Ethereum convention; tolerate nodes that report milliseconds.
    return t > 100000000000n ? Number(t) : Number(t) * 1000;
  }

  /** "5 с назад", "3 мин назад", ... */
  function fmtAgo(ms, now) {
    if (ms === null || ms === undefined) return '—';
    const d = Math.max(0, Math.round(((now ?? Date.now()) - ms) / 1000));
    if (d < 60) return `${d} с назад`;
    if (d < 3600) return `${Math.floor(d / 60)} мин назад`;
    if (d < 86400) return `${Math.floor(d / 3600)} ч назад`;
    return `${Math.floor(d / 86400)} дн назад`;
  }

  /** Shorten a long hex string: 0x1234…cdef. */
  function short(hex, keep) {
    const k = keep ?? 6;
    if (typeof hex !== 'string') return '—';
    return hex.length > 2 + 2 * k ? `${hex.slice(0, 2 + k)}…${hex.slice(-k)}` : hex;
  }

  /** Byte length of a 0x hex string. */
  function hexByteLength(hex) {
    if (typeof hex !== 'string' || !hex.startsWith('0x')) return 0;
    return Math.floor((hex.length - 2) / 2);
  }

  function hexToBytes(hex) {
    const body = hex.startsWith('0x') ? hex.slice(2) : hex;
    if (body.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(body)) throw new Error('invalid hex');
    const out = new Uint8Array(body.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(body.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    let s = '0x';
    for (const b of bytes) s += b.toString(16).padStart(2, '0');
    return s;
  }

  // ------------------------------------------------------- RLP / envelope ---

  /** Decode one RLP item at `pos` within `[pos, limit)`; returns [item, end]. */
  function rlpItem(buf, pos, limit, depth) {
    if (depth > 8) throw new Error('RLP: nesting too deep');
    if (pos >= limit) throw new Error('RLP: input too short');
    const b = buf[pos];
    let start;
    let len;
    let list = false;
    if (b < 0x80) return [buf.subarray(pos, pos + 1), pos + 1];
    if (b <= 0xb7) {
      start = pos + 1;
      len = b - 0x80;
    } else if (b < 0xc0 || b > 0xf7) {
      list = b > 0xf7;
      const ll = b - (list ? 0xf7 : 0xb7);
      if (pos + 1 + ll > limit) throw new Error('RLP: input too short');
      len = 0;
      for (let i = 0; i < ll; i++) len = len * 256 + buf[pos + 1 + i];
      start = pos + 1 + ll;
    } else {
      list = true;
      start = pos + 1;
      len = b - 0xc0;
    }
    const end = start + len;
    if (end > limit) throw new Error('RLP: input too short');
    if (!list) return [buf.subarray(start, end), end];
    const items = [];
    let p = start;
    while (p < end) {
      const [item, next] = rlpItem(buf, p, end, depth + 1);
      items.push(item);
      p = next;
    }
    return [items, end];
  }

  /**
   * Parse a raw type 0x50 envelope: `0x50 || rlp([tx, from, public_key | "", signature])`.
   * Returns sizes and whether the public key was attached, or throws.
   */
  function parseEnvelope(rawHex) {
    const bytes = hexToBytes(rawHex);
    if (bytes.length === 0 || bytes[0] !== PQ_TX_TYPE) {
      throw new Error(`not a type 0x50 transaction (type 0x${(bytes[0] ?? 0).toString(16)})`);
    }
    const [env, end] = rlpItem(bytes, 1, bytes.length, 0);
    if (end !== bytes.length) throw new Error('RLP: trailing bytes');
    if (!Array.isArray(env) || env.length !== 4 || !Array.isArray(env[0])) {
      throw new Error('unexpected envelope structure');
    }
    const [, from, publicKey, signature] = env;
    if (Array.isArray(from) || Array.isArray(publicKey) || Array.isArray(signature)) {
      throw new Error('unexpected envelope structure');
    }
    return {
      type: PQ_TX_TYPE,
      size: bytes.length,
      from: bytesToHex(from),
      publicKeyAttached: publicKey.length > 0,
      publicKeyLength: publicKey.length,
      publicKey: publicKey.length > 0 ? bytesToHex(publicKey) : null,
      signatureLength: signature.length,
      toIsCreate: env[0][5] instanceof Uint8Array && env[0][5].length === 0,
    };
  }

  /** Special protocol addresses. */
  function addressLabel(addr) {
    const a = String(addr ?? '').toLowerCase();
    if (a === KEY_REGISTRY_ADDRESS) return 'Системный реестр PQ-ключей';
    if (a === ML_DSA_VERIFY_PRECOMPILE) return 'Прекомпиляция проверки ML-DSA';
    return null;
  }

  const lib = {
    PQ_TX_TYPE,
    PUBLIC_KEY_LENGTH,
    SIGNATURE_LENGTH,
    KEY_REGISTRY_ADDRESS,
    ML_DSA_VERIFY_PRECOMPILE,
    esc,
    isHash,
    isAddress,
    isBlockNumber,
    classifyQuery,
    qty,
    fmtInt,
    fmtUnits,
    fmtCoin,
    fmtGwei,
    blockTimeMs,
    fmtAgo,
    short,
    hexByteLength,
    hexToBytes,
    bytesToHex,
    parseEnvelope,
    addressLabel,
  };

  if (typeof module === 'object' && module.exports) module.exports = lib;
  else root.ArtexLib = lib;
})(typeof window !== 'undefined' ? window : globalThis);
