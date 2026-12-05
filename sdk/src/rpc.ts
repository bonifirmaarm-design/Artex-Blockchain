/**
 * A tiny Ethereum-style JSON-RPC client over `fetch`.
 */

import {
  type BytesLike,
  type Hex,
  type Numberish,
  bytesToHex,
  hexToBytes,
  parseQuantity,
  toBigInt,
  toBytes,
  toQuantity,
} from './bytes.ts';
import { type Address, PUBLIC_KEY_LENGTH, addressOf, normalizeAddress } from './keys.ts';
import { KEY_REGISTRY_ADDRESS, keyRegistrySlot } from './system.ts';
import { type SignedTransaction, encodeSignedTransaction } from './transaction.ts';

/** A block number or tag. */
export type BlockTag = 'latest' | 'pending' | 'earliest' | 'safe' | 'finalized' | bigint | number;

/** Parameters of `eth_call` / `eth_estimateGas`. */
export interface CallRequest {
  from?: string | undefined;
  to?: string | null | undefined;
  gas?: Numberish | undefined;
  maxFeePerGas?: Numberish | undefined;
  maxPriorityFeePerGas?: Numberish | undefined;
  value?: Numberish | undefined;
  data?: BytesLike | undefined;
}

/** A log entry of a receipt. */
export interface Log {
  address: Address;
  topics: Hex[];
  data: Hex;
  logIndex: bigint | null;
}

/** A transaction receipt with quantities parsed. The untouched JSON is in `raw`. */
export interface TransactionReceipt {
  transactionHash: Hex;
  blockHash: Hex;
  blockNumber: bigint;
  transactionIndex: bigint;
  from: Address;
  to: Address | null;
  contractAddress: Address | null;
  /** `1n` success, `0n` reverted. */
  status: bigint;
  gasUsed: bigint;
  cumulativeGasUsed: bigint;
  effectiveGasPrice: bigint | null;
  logs: Log[];
  raw: Record<string, unknown>;
}

/** A JSON-RPC error returned by the node. */
export class RpcError extends Error {
  readonly code: number;
  readonly data: unknown;
  constructor(message: string, code: number, data?: unknown) {
    super(message);
    this.name = 'RpcError';
    this.code = code;
    this.data = data;
  }
}

/** JSON-RPC "method not found". */
export const METHOD_NOT_FOUND = -32601;

/** Options of {@link RpcClient}. */
export interface RpcClientOptions {
  /** Custom fetch implementation (tests, proxies). Defaults to `globalThis.fetch`. */
  fetch?: typeof fetch;
  /** Extra HTTP headers. */
  headers?: Record<string, string>;
  /** Per-request timeout. Default 30 s. */
  timeoutMs?: number;
}

function blockParam(block: BlockTag): string {
  return typeof block === 'string' ? block : toQuantity(block);
}

function callParam(req: CallRequest): Record<string, string> {
  const out: Record<string, string> = {};
  if (req.from !== undefined) out.from = normalizeAddress(req.from);
  if (req.to !== undefined && req.to !== null) out.to = normalizeAddress(req.to);
  if (req.gas !== undefined) out.gas = toQuantity(req.gas);
  if (req.maxFeePerGas !== undefined) out.maxFeePerGas = toQuantity(req.maxFeePerGas);
  if (req.maxPriorityFeePerGas !== undefined) {
    out.maxPriorityFeePerGas = toQuantity(req.maxPriorityFeePerGas);
  }
  if (req.value !== undefined) out.value = toQuantity(req.value);
  if (req.data !== undefined) out.data = bytesToHex(toBytes(req.data));
  return out;
}

function optQuantity(v: unknown, what: string): bigint | null {
  return v === undefined || v === null ? null : parseQuantity(v, what);
}

function optAddress(v: unknown): Address | null {
  return typeof v === 'string' ? normalizeAddress(v) : null;
}

function parseReceipt(r: Record<string, unknown>): TransactionReceipt {
  const logs = Array.isArray(r.logs) ? (r.logs as Record<string, unknown>[]) : [];
  return {
    transactionHash: r.transactionHash as Hex,
    blockHash: r.blockHash as Hex,
    blockNumber: parseQuantity(r.blockNumber, 'blockNumber'),
    transactionIndex: optQuantity(r.transactionIndex, 'transactionIndex') ?? 0n,
    from: normalizeAddress(String(r.from)),
    to: optAddress(r.to),
    contractAddress: optAddress(r.contractAddress),
    status: optQuantity(r.status, 'status') ?? 0n,
    gasUsed: parseQuantity(r.gasUsed, 'gasUsed'),
    cumulativeGasUsed: optQuantity(r.cumulativeGasUsed, 'cumulativeGasUsed') ?? 0n,
    effectiveGasPrice: optQuantity(r.effectiveGasPrice, 'effectiveGasPrice'),
    logs: logs.map((l) => ({
      address: normalizeAddress(String(l.address)),
      topics: (Array.isArray(l.topics) ? l.topics : []) as Hex[],
      data: (l.data ?? '0x') as Hex,
      logIndex: optQuantity(l.logIndex, 'logIndex'),
    })),
    raw: r,
  };
}

/** Minimal JSON-RPC client for an Artex node. */
export class RpcClient {
  readonly url: string;
  readonly #fetch: typeof fetch;
  readonly #headers: Record<string, string>;
  readonly #timeoutMs: number;
  #nextId = 1;

  constructor(url: string, options: RpcClientOptions = {}) {
    this.url = url;
    const f = options.fetch ?? globalThis.fetch;
    if (typeof f !== 'function') throw new Error('no fetch implementation available');
    this.#fetch = f;
    this.#headers = { 'content-type': 'application/json', ...options.headers };
    this.#timeoutMs = options.timeoutMs ?? 30_000;
  }

  /** Send a raw JSON-RPC request. */
  async request<T = unknown>(method: string, params: readonly unknown[] = []): Promise<T> {
    const id = this.#nextId++;
    const res = await this.#fetch(this.url, {
      method: 'POST',
      headers: this.#headers,
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    const text = await res.text();
    let body: { result?: unknown; error?: { code?: unknown; message?: unknown; data?: unknown } };
    try {
      body = JSON.parse(text) as typeof body;
    } catch {
      throw new RpcError(`HTTP ${res.status}: invalid JSON response`, -32700, text.slice(0, 200));
    }
    if (body.error) {
      const code = typeof body.error.code === 'number' ? body.error.code : -32603;
      throw new RpcError(String(body.error.message ?? 'RPC error'), code, body.error.data);
    }
    if (!res.ok) throw new RpcError(`HTTP ${res.status}`, -32603);
    if (!('result' in body)) throw new RpcError('response has no result', -32603);
    return body.result as T;
  }

  /** `eth_chainId`. */
  async chainId(): Promise<bigint> {
    return parseQuantity(await this.request('eth_chainId'), 'chainId');
  }

  /** `eth_blockNumber`. */
  async blockNumber(): Promise<bigint> {
    return parseQuantity(await this.request('eth_blockNumber'), 'blockNumber');
  }

  /** `eth_getBalance`, in wei. */
  async getBalance(address: string, block: BlockTag = 'latest'): Promise<bigint> {
    const r = await this.request('eth_getBalance', [normalizeAddress(address), blockParam(block)]);
    return parseQuantity(r, 'balance');
  }

  /** `eth_getTransactionCount` (the next nonce). Defaults to the `pending` block. */
  async getTransactionCount(address: string, block: BlockTag = 'pending'): Promise<bigint> {
    const r = await this.request('eth_getTransactionCount', [
      normalizeAddress(address),
      blockParam(block),
    ]);
    return parseQuantity(r, 'nonce');
  }

  /** `eth_getCode`. */
  async getCode(address: string, block: BlockTag = 'latest'): Promise<Hex> {
    return (await this.request('eth_getCode', [normalizeAddress(address), blockParam(block)])) as Hex;
  }

  /** `eth_getStorageAt`. */
  async getStorageAt(address: string, slot: Numberish, block: BlockTag = 'latest'): Promise<Hex> {
    const r = await this.request('eth_getStorageAt', [
      normalizeAddress(address),
      toQuantity(slot),
      blockParam(block),
    ]);
    return r as Hex;
  }

  /** `eth_gasPrice`, in wei. */
  async gasPrice(): Promise<bigint> {
    return parseQuantity(await this.request('eth_gasPrice'), 'gasPrice');
  }

  /** `eth_maxPriorityFeePerGas`, in wei. */
  async maxPriorityFeePerGas(): Promise<bigint> {
    return parseQuantity(await this.request('eth_maxPriorityFeePerGas'), 'maxPriorityFeePerGas');
  }

  /** `eth_estimateGas`. */
  async estimateGas(req: CallRequest, block?: BlockTag): Promise<bigint> {
    const params: unknown[] = [callParam(req)];
    if (block !== undefined) params.push(blockParam(block));
    return parseQuantity(await this.request('eth_estimateGas', params), 'gas');
  }

  /** `eth_call`; returns the raw return data. */
  async call(req: CallRequest, block: BlockTag = 'latest'): Promise<Hex> {
    return (await this.request('eth_call', [callParam(req), blockParam(block)])) as Hex;
  }

  /** `eth_sendRawTransaction`; returns the transaction hash. */
  async sendRawTransaction(raw: BytesLike | SignedTransaction): Promise<Hex> {
    const bytes =
      raw instanceof Uint8Array || typeof raw === 'string'
        ? toBytes(raw)
        : encodeSignedTransaction(raw);
    return (await this.request('eth_sendRawTransaction', [bytesToHex(bytes)])) as Hex;
  }

  /** `eth_getTransactionReceipt`; `null` while the transaction is pending or unknown. */
  async getTransactionReceipt(hash: string): Promise<TransactionReceipt | null> {
    const r = await this.request<Record<string, unknown> | null>('eth_getTransactionReceipt', [hash]);
    return r === null || r === undefined ? null : parseReceipt(r);
  }

  /** `eth_getTransactionByHash`, as returned by the node. */
  async getTransactionByHash(hash: string): Promise<Record<string, unknown> | null> {
    return this.request<Record<string, unknown> | null>('eth_getTransactionByHash', [hash]);
  }

  /** `eth_getBlockByNumber`, as returned by the node. */
  async getBlockByNumber(
    block: BlockTag = 'latest',
    fullTransactions = false,
  ): Promise<Record<string, unknown> | null> {
    return this.request<Record<string, unknown> | null>('eth_getBlockByNumber', [
      blockParam(block),
      fullTransactions,
    ]);
  }

  /**
   * `artex_getPublicKey(address)`: the ML-DSA public key registered on-chain for
   * `address`, or `null` if the account has not registered one yet.
   *
   * The returned key is checked: it must be 1952 bytes and hash to `address`.
   */
  async getPublicKey(address: string, block?: BlockTag): Promise<Uint8Array | null> {
    const addr = normalizeAddress(address);
    const params: unknown[] = [addr];
    if (block !== undefined) params.push(blockParam(block));
    const r = await this.request<unknown>('artex_getPublicKey', params);
    if (r === null || r === undefined || r === '0x') return null;
    if (typeof r !== 'string') throw new Error('artex_getPublicKey: expected hex string or null');
    const pk = hexToBytes(r);
    if (pk.length !== PUBLIC_KEY_LENGTH) {
      throw new Error(`artex_getPublicKey: key has ${pk.length} bytes, expected ${PUBLIC_KEY_LENGTH}`);
    }
    if (addressOf(pk) !== addr) throw new Error('artex_getPublicKey: key does not belong to address');
    return pk;
  }

  /**
   * Whether `address` already has a registered public key. Uses
   * `artex_getPublicKey`; if the node does not implement it, falls back to
   * reading the key registry slot with `eth_getStorageAt`.
   */
  async isKeyRegistered(address: string): Promise<boolean> {
    try {
      return (await this.getPublicKey(address)) !== null;
    } catch (e) {
      if (!(e instanceof RpcError) || e.code !== METHOD_NOT_FOUND) throw e;
    }
    const word = await this.getStorageAt(KEY_REGISTRY_ADDRESS, keyRegistrySlot(address));
    return toBigInt(word === '0x' ? 0n : word) !== 0n;
  }

  /** Poll until the receipt appears. */
  async waitForTransactionReceipt(
    hash: string,
    options: { timeoutMs?: number; pollIntervalMs?: number } = {},
  ): Promise<TransactionReceipt> {
    const timeoutMs = options.timeoutMs ?? 60_000;
    const pollMs = options.pollIntervalMs ?? 1_000;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const receipt = await this.getTransactionReceipt(hash);
      if (receipt) return receipt;
      if (Date.now() >= deadline) throw new Error(`timed out waiting for receipt of ${hash}`);
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }
}
