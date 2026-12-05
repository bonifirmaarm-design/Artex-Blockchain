/**
 * High-level wallet: fills nonce, fees and gas, attaches the public key on the
 * account's first transaction, signs and sends.
 */

import { type BytesLike, type Hex, type Numberish, parseQuantity, toBigInt, toBytes, utf8ToBytes } from './bytes.ts';
import { type Address, KeyPair, PUBLIC_KEY_LENGTH } from './keys.ts';
import { RpcClient, type RpcClientOptions, type TransactionReceipt } from './rpc.ts';
import {
  type SignedTransaction,
  type Transaction,
  buildTransaction,
  encodeSignedTransaction,
  signTransaction,
  transactionHash,
} from './transaction.ts';
import { GWEI } from './units.ts';

/** What to send. Everything except `to` / `value` / `data` is filled in when omitted. */
export interface SendTransactionRequest {
  /** Recipient; omit or `null` to deploy a contract with `data` as init code. */
  to?: string | null;
  value?: Numberish;
  data?: BytesLike;
  nonce?: Numberish;
  gasLimit?: Numberish;
  maxFeePerGas?: Numberish;
  maxPriorityFeePerGas?: Numberish;
  chainId?: Numberish;
  /** Force attaching (or not) the public key instead of asking the node. */
  attachPublicKey?: boolean;
}

/** A signed, ready-to-send transaction. */
export interface PreparedTransaction {
  signed: SignedTransaction;
  /** Canonical envelope (`eth_sendRawTransaction` payload). */
  raw: Uint8Array;
  hash: Hex;
}

/** A transaction accepted by the node. */
export interface SentTransaction extends PreparedTransaction {
  /** Poll for the receipt. */
  wait(options?: { timeoutMs?: number; pollIntervalMs?: number }): Promise<TransactionReceipt>;
}

/** Options of {@link Wallet}. */
export interface WalletOptions {
  /** Chain id to sign for; default: `eth_chainId` (fetched once). */
  chainId?: Numberish;
  /** Tip used when the node has no `eth_maxPriorityFeePerGas`. Default 1 gwei. */
  defaultPriorityFee?: Numberish;
  /**
   * Extra gas added to the estimate when the public key is attached
   * (16 gas per key byte in the draft gas schedule). Default 31 232.
   */
  keyAttachGas?: Numberish;
  /** Options for the RPC client when a URL is given. */
  rpc?: RpcClientOptions;
}

/** Gas per byte of an attached public key (docs/ARCHITECTURE.md, section 8, draft). */
export const KEY_BYTE_GAS = 16n;

/** A post-quantum account bound to a node. */
export class Wallet {
  readonly key: KeyPair;
  readonly rpc: RpcClient;
  #chainId: bigint | undefined;
  #keyRegistered = false;
  readonly #defaultPriorityFee: bigint;
  readonly #keyAttachGas: bigint;

  constructor(key: KeyPair, rpc: RpcClient | string, options: WalletOptions = {}) {
    this.key = key;
    this.rpc = typeof rpc === 'string' ? new RpcClient(rpc, options.rpc) : rpc;
    this.#chainId = options.chainId === undefined ? undefined : toBigInt(options.chainId, 'chainId');
    this.#defaultPriorityFee = toBigInt(options.defaultPriorityFee ?? GWEI, 'defaultPriorityFee');
    this.#keyAttachGas = toBigInt(
      options.keyAttachGas ?? BigInt(PUBLIC_KEY_LENGTH) * KEY_BYTE_GAS,
      'keyAttachGas',
    );
  }

  /** Wallet for a stored 32-byte seed. */
  static fromSeed(seed: BytesLike, rpc: RpcClient | string, options?: WalletOptions): Wallet {
    return new Wallet(KeyPair.fromSeed(seed), rpc, options);
  }

  /** Wallet with a fresh random key. Save `wallet.key.exportSeed()` or the funds are lost. */
  static generate(rpc: RpcClient | string, options?: WalletOptions): Wallet {
    return new Wallet(KeyPair.generate(), rpc, options);
  }

  get address(): Address {
    return this.key.address;
  }

  /** Balance in wei. */
  getBalance(): Promise<bigint> {
    return this.rpc.getBalance(this.address);
  }

  /** Next nonce, counting pending transactions. */
  getNonce(): Promise<bigint> {
    return this.rpc.getTransactionCount(this.address, 'pending');
  }

  /** Chain id (cached after the first call). */
  async getChainId(): Promise<bigint> {
    this.#chainId ??= await this.rpc.chainId();
    return this.#chainId;
  }

  /**
   * Whether the next transaction must carry the public key: true until the
   * node reports a registered key for this account. Once registered, the
   * answer is cached.
   */
  async needsPublicKey(): Promise<boolean> {
    if (this.#keyRegistered) return false;
    this.#keyRegistered = await this.rpc.isKeyRegistered(this.address);
    return !this.#keyRegistered;
  }

  /** Suggested EIP-1559 fees: `maxFee = 2 × baseFee + tip`. */
  async suggestFees(): Promise<{
    baseFeePerGas: bigint;
    maxFeePerGas: bigint;
    maxPriorityFeePerGas: bigint;
  }> {
    const [gasPrice, block] = await Promise.all([
      this.rpc.gasPrice(),
      this.rpc.getBlockByNumber('latest').catch(() => null),
    ]);
    const baseFeeRaw = block?.baseFeePerGas;
    const baseFee = typeof baseFeeRaw === 'string' ? parseQuantity(baseFeeRaw, 'baseFeePerGas') : null;
    let tip: bigint;
    try {
      tip = await this.rpc.maxPriorityFeePerGas();
    } catch {
      tip = baseFee !== null && gasPrice > baseFee ? gasPrice - baseFee : this.#defaultPriorityFee;
    }
    const base = baseFee ?? gasPrice;
    return { baseFeePerGas: base, maxFeePerGas: base * 2n + tip, maxPriorityFeePerGas: tip };
  }

  /** Fill in every missing field of `req`. */
  async populateTransaction(
    req: SendTransactionRequest,
  ): Promise<{ tx: Transaction; attachPublicKey: boolean }> {
    const to = req.to ?? null;
    const value = req.value ?? 0n;
    const data = req.data === undefined ? new Uint8Array(0) : toBytes(req.data);
    const needFees = req.maxFeePerGas === undefined || req.maxPriorityFeePerGas === undefined;

    const [chainId, nonce, attachPublicKey, fees] = await Promise.all([
      req.chainId === undefined ? this.getChainId() : toBigInt(req.chainId, 'chainId'),
      req.nonce === undefined ? this.getNonce() : toBigInt(req.nonce, 'nonce'),
      req.attachPublicKey ?? this.needsPublicKey(),
      needFees ? this.suggestFees() : null,
    ]);

    let tip =
      req.maxPriorityFeePerGas !== undefined
        ? toBigInt(req.maxPriorityFeePerGas, 'maxPriorityFeePerGas')
        : (fees?.maxPriorityFeePerGas ?? 0n);
    const maxFeePerGas =
      req.maxFeePerGas !== undefined
        ? toBigInt(req.maxFeePerGas, 'maxFeePerGas')
        : (fees?.baseFeePerGas ?? 0n) * 2n + tip;
    // A caller-chosen fee cap wins over the suggested tip.
    if (req.maxPriorityFeePerGas === undefined && tip > maxFeePerGas) tip = maxFeePerGas;

    let gasLimit: bigint;
    if (req.gasLimit !== undefined) {
      gasLimit = toBigInt(req.gasLimit, 'gasLimit');
    } else {
      gasLimit = await this.rpc.estimateGas({ from: this.address, to, value, data });
      if (attachPublicKey) gasLimit += this.#keyAttachGas;
    }

    const tx = buildTransaction({
      chainId,
      nonce,
      maxPriorityFeePerGas: tip,
      maxFeePerGas,
      gasLimit,
      to,
      value,
      input: data,
    });
    return { tx, attachPublicKey };
  }

  /** Populate and sign without sending. */
  async signTransaction(req: SendTransactionRequest): Promise<PreparedTransaction> {
    const { tx, attachPublicKey } = await this.populateTransaction(req);
    const signed = signTransaction(tx, this.key, { attachPublicKey });
    const raw = encodeSignedTransaction(signed);
    return { signed, raw, hash: transactionHash(raw) };
  }

  /** Populate, sign and send a transaction. */
  async sendTransaction(req: SendTransactionRequest): Promise<SentTransaction> {
    const prepared = await this.signTransaction(req);
    await this.rpc.sendRawTransaction(prepared.raw);
    return {
      ...prepared,
      wait: (options) => this.rpc.waitForTransactionReceipt(prepared.hash, options),
    };
  }

  /**
   * Sign a message in the `MESSAGE` domain (verifiable on-chain by the ML-DSA
   * precompile). A string is signed as UTF-8 text; pass bytes for binary data.
   */
  signMessage(message: Uint8Array | string): Uint8Array {
    return this.key.sign('MESSAGE', typeof message === 'string' ? utf8ToBytes(message) : message);
  }
}
