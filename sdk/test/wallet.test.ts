import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  GWEI,
  KEY_REGISTRY_ADDRESS,
  KeyPair,
  RpcClient,
  RpcError,
  Wallet,
  bytesToHex,
  decodeSignedTransaction,
  hexToBytes,
  keyRegistrySlot,
  toQuantity,
  transactionHash,
  verifySignature,
  verifyTransaction,
} from '../src/index.ts';

interface Call {
  method: string;
  params: unknown[];
}

/**
 * An in-memory fake node that speaks just enough JSON-RPC and enforces the
 * protocol rule the wallet depends on: a transaction verifies with the attached
 * key, or with the key registered on-chain.
 */
class FakeNode {
  calls: Call[] = [];
  nonces = new Map<string, bigint>();
  keys = new Map<string, Uint8Array>();
  receipts = new Map<string, Record<string, unknown>>();
  supportsGetPublicKey = true;
  supportsPriorityFee = true;
  chainId = 7777n;

  fetch = async (_url: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const req = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    this.calls.push({ method: req.method, params: req.params });
    try {
      const result = this.handle(req.method, req.params);
      return Response.json({ jsonrpc: '2.0', id: req.id, result });
    } catch (e) {
      const err = e as RpcError;
      return Response.json({ jsonrpc: '2.0', id: req.id, error: { code: err.code ?? -32000, message: err.message } });
    }
  };

  handle(method: string, params: unknown[]): unknown {
    const [a] = params as [string];
    switch (method) {
      case 'eth_chainId':
        return toQuantity(this.chainId);
      case 'eth_getTransactionCount':
        return toQuantity(this.nonces.get(a) ?? 0n);
      case 'eth_getBalance':
        return toQuantity(10n ** 18n);
      case 'eth_gasPrice':
        return toQuantity(3n * GWEI);
      case 'eth_maxPriorityFeePerGas':
        if (!this.supportsPriorityFee) throw new RpcError('method not found', -32601);
        return toQuantity(2n * GWEI);
      case 'eth_getBlockByNumber':
        return { number: '0x10', baseFeePerGas: toQuantity(GWEI) };
      case 'eth_estimateGas':
        return toQuantity(21_000);
      case 'artex_getPublicKey': {
        if (!this.supportsGetPublicKey) throw new RpcError('method not found', -32601);
        const k = this.keys.get(a);
        return k ? bytesToHex(k) : null;
      }
      case 'eth_getStorageAt': {
        assert.equal(a, KEY_REGISTRY_ADDRESS);
        for (const addr of this.keys.keys()) {
          if (BigInt(keyRegistrySlot(addr)) === BigInt(params[1] as string)) {
            return `0x${'00'.repeat(31)}01`;
          }
        }
        return `0x${'00'.repeat(32)}`;
      }
      case 'eth_sendRawTransaction': {
        const raw = hexToBytes(params[0] as string);
        const stx = decodeSignedTransaction(raw);
        const registered = this.keys.get(stx.from);
        const key = stx.publicKey ?? registered;
        if (!key) throw new RpcError('sender has no registered key; attach it', -32000);
        if (!verifyTransaction(stx, key)) throw new RpcError('invalid signature', -32000);
        if (stx.tx.chainId !== this.chainId) throw new RpcError('wrong chain id', -32000);
        const expected = this.nonces.get(stx.from) ?? 0n;
        if (stx.tx.nonce !== expected) throw new RpcError('bad nonce', -32000);
        this.nonces.set(stx.from, expected + 1n);
        if (stx.publicKey && !registered) this.keys.set(stx.from, stx.publicKey);
        const hash = transactionHash(raw);
        this.receipts.set(hash, {
          transactionHash: hash,
          blockHash: `0x${'11'.repeat(32)}`,
          blockNumber: '0x11',
          transactionIndex: '0x0',
          from: stx.from,
          to: stx.tx.to,
          contractAddress: null,
          status: '0x1',
          gasUsed: '0x5208',
          cumulativeGasUsed: '0x5208',
          effectiveGasPrice: toQuantity(2n * GWEI),
          logs: [],
        });
        return hash;
      }
      case 'eth_getTransactionReceipt':
        return this.receipts.get(a) ?? null;
      default:
        throw new RpcError(`method ${method} not found`, -32601);
    }
  }

  count(method: string): number {
    return this.calls.filter((c) => c.method === method).length;
  }
}

function setup(seedByte = 1) {
  const node = new FakeNode();
  const rpc = new RpcClient('http://node.invalid', { fetch: node.fetch });
  const wallet = new Wallet(KeyPair.fromSeed(new Uint8Array(32).fill(seedByte)), rpc);
  return { node, rpc, wallet };
}

test('rpc client parses quantities and errors', async () => {
  const { rpc, node } = setup();
  assert.equal(await rpc.chainId(), 7777n);
  assert.equal(await rpc.gasPrice(), 3n * GWEI);
  assert.equal(await rpc.getBalance('0x0909090909090909090909090909090909090909'), 10n ** 18n);
  await assert.rejects(rpc.request('eth_nope'), (e: unknown) => e instanceof RpcError && e.code === -32601);
  const call = node.calls.find((c) => c.method === 'eth_getBalance');
  assert.deepEqual(call?.params, ['0x0909090909090909090909090909090909090909', 'latest']);
});

test('first transaction attaches the key, the second does not', async () => {
  const { node, wallet } = setup();
  const to = '0x0909090909090909090909090909090909090909';

  const first = await wallet.sendTransaction({ to, value: 5n });
  const firstTx = decodeSignedTransaction(first.raw);
  assert.ok(firstTx.publicKey, 'key attached on first use');
  assert.equal(firstTx.tx.nonce, 0n);
  assert.equal(firstTx.tx.chainId, 7777n);
  assert.equal(firstTx.tx.value, 5n);
  assert.equal(firstTx.tx.to, to);
  // Fees: tip from eth_maxPriorityFeePerGas, maxFee = 2 × baseFee + tip.
  assert.equal(firstTx.tx.maxPriorityFeePerGas, 2n * GWEI);
  assert.equal(firstTx.tx.maxFeePerGas, 4n * GWEI);
  // Gas: estimate plus the cost of the attached key bytes.
  assert.equal(firstTx.tx.gasLimit, 21_000n + 1952n * 16n);
  assert.equal(first.hash, transactionHash(first.raw));

  const receipt = await first.wait({ pollIntervalMs: 1 });
  assert.equal(receipt.status, 1n);
  assert.equal(receipt.transactionHash, first.hash);

  const second = await wallet.sendTransaction({ to, value: 6n, data: '0xdeadbeef' });
  const secondTx = decodeSignedTransaction(second.raw);
  assert.equal(secondTx.publicKey, null, 'key already registered');
  assert.equal(secondTx.tx.nonce, 1n);
  assert.equal(secondTx.tx.gasLimit, 21_000n);
  assert.equal(bytesToHex(secondTx.tx.input), '0xdeadbeef');

  // Once registered, the wallet stops asking.
  const asked = node.count('artex_getPublicKey');
  await wallet.sendTransaction({ to, value: 7n });
  assert.equal(node.count('artex_getPublicKey'), asked);
  assert.equal(node.count('eth_chainId'), 1, 'chain id is cached');
});

test('falls back to the key registry storage when artex_getPublicKey is missing', async () => {
  const { node, wallet } = setup(3);
  node.supportsGetPublicKey = false;
  node.supportsPriorityFee = false;
  const to = '0x0909090909090909090909090909090909090909';

  const first = decodeSignedTransaction((await wallet.sendTransaction({ to, value: 1n })).raw);
  assert.ok(first.publicKey);
  // No eth_maxPriorityFeePerGas: tip = gasPrice - baseFee.
  assert.equal(first.tx.maxPriorityFeePerGas, 2n * GWEI);
  assert.equal(first.tx.maxFeePerGas, 4n * GWEI);

  const second = decodeSignedTransaction((await wallet.sendTransaction({ to, value: 1n })).raw);
  assert.equal(second.publicKey, null);
  assert.ok(node.count('eth_getStorageAt') >= 2);
});

test('explicit fields are respected and contract creation works', async () => {
  const { node, wallet } = setup(4);
  const sent = await wallet.sendTransaction({
    to: null,
    data: '0x6000',
    nonce: 0,
    gasLimit: 100_000,
    maxFeePerGas: 9n * GWEI,
    maxPriorityFeePerGas: GWEI,
    attachPublicKey: true,
  });
  const stx = decodeSignedTransaction(sent.raw);
  assert.equal(stx.tx.to, null);
  assert.equal(stx.tx.gasLimit, 100_000n);
  assert.equal(stx.tx.maxFeePerGas, 9n * GWEI);
  assert.equal(node.count('eth_estimateGas'), 0);
  assert.equal(node.count('eth_gasPrice'), 0);
  assert.equal(node.count('artex_getPublicKey'), 0);
});

test('partially given fees are completed consistently', async () => {
  const { wallet } = setup(9);
  const to = '0x0909090909090909090909090909090909090909';
  // Only a cap below the suggested tip: the tip is lowered to the cap.
  const capped = await wallet.populateTransaction({ to, maxFeePerGas: GWEI, attachPublicKey: false });
  assert.equal(capped.tx.maxFeePerGas, GWEI);
  assert.equal(capped.tx.maxPriorityFeePerGas, GWEI);
  // Only a tip: the cap is 2 × baseFee + that tip.
  const tipped = await wallet.populateTransaction({ to, maxPriorityFeePerGas: 5n * GWEI, attachPublicKey: false });
  assert.equal(tipped.tx.maxPriorityFeePerGas, 5n * GWEI);
  assert.equal(tipped.tx.maxFeePerGas, 7n * GWEI);
});

test('a node rejection surfaces as RpcError', async () => {
  const { wallet } = setup(5);
  await assert.rejects(
    wallet.sendTransaction({ to: null, data: '0x00', attachPublicKey: false }),
    (e: unknown) => e instanceof RpcError && /attach it/.test(e.message),
  );
});

test('getPublicKey rejects a key that does not belong to the address', async () => {
  const { node, rpc, wallet } = setup(6);
  const other = KeyPair.fromSeed(new Uint8Array(32).fill(7));
  node.keys.set(wallet.address, other.publicKey);
  await assert.rejects(rpc.getPublicKey(wallet.address), /does not belong/);
});

test('signMessage uses the MESSAGE domain', () => {
  const { wallet } = setup(8);
  const sig = wallet.signMessage('permit');
  assert.ok(verifySignature(wallet.key.publicKey, 'MESSAGE', new TextEncoder().encode('permit'), sig));
  assert.ok(!verifySignature(wallet.key.publicKey, 'TX', new TextEncoder().encode('permit'), sig));
});
