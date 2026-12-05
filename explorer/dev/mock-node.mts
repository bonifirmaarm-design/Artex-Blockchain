// Development-only fake Artex node: answers the JSON-RPC methods the explorer
// uses, with real ML-DSA-signed type 0x50 transactions built by @artex/sdk.
// A new block appears every 2 seconds.
//
//   (cd sdk && npm install)
//   node explorer/dev/mock-node.mts            # RPC on :8545, explorer on :8080
//
// Not a node implementation: no execution, no validation, data is synthetic.

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  GWEI,
  KeyPair,
  type SignedTransaction,
  bytesToHex,
  contractAddress,
  encodeSignedTransaction,
  parseUnits,
  signTransaction,
  buildTransaction,
  toQuantity,
  transactionHash,
} from '../../sdk/src/index.ts';

const RPC_PORT = Number(process.env.RPC_PORT ?? 8545);
const WEB_PORT = Number(process.env.WEB_PORT ?? 8080);
const CHAIN_ID = 7777n;
const EXPLORER_DIR = fileURLToPath(new URL('..', import.meta.url));

type Json = Record<string, unknown>;

const keys = [1, 2, 3].map((n) => KeyPair.fromSeed(new Uint8Array(32).fill(n)));
const nonces = new Map<string, bigint>();
const registered = new Map<string, Uint8Array>();
const code = new Map<string, string>();
const txs = new Map<string, { raw: string; tx: Json; receipt: Json }>();
const blocks: Json[] = [];

function addBlock(): void {
  const number = BigInt(blocks.length);
  const hash = bytesToHex(hashOf(number));
  const block: Json = {
    number: toQuantity(number),
    hash,
    parentHash: number === 0n ? `0x${'00'.repeat(32)}` : blocks[blocks.length - 1]!.hash,
    timestamp: toQuantity(Math.floor(Date.now() / 1000)),
    miner: keys[Number(number % 3n)]!.address,
    gasLimit: toQuantity(30_000_000),
    baseFeePerGas: toQuantity(GWEI),
    stateRoot: `0x${'ab'.repeat(32)}`,
    transactionsRoot: `0x${'cd'.repeat(32)}`,
    receiptsRoot: `0x${'ef'.repeat(32)}`,
    size: toQuantity(1024),
    transactions: [] as string[],
  };
  let gasUsed = 0n;
  // Every third block carries a transfer, every seventh a deployment.
  const senders = number % 3n === 1n ? [keys[Number(number % 2n)]!] : [];
  if (number % 7n === 3n) senders.push(keys[2]!);
  senders.forEach((key, i) => {
    const nonce = nonces.get(key.address) ?? 0n;
    const deploy = key === keys[2];
    const tx = buildTransaction({
      chainId: CHAIN_ID,
      nonce,
      maxPriorityFeePerGas: GWEI,
      maxFeePerGas: 3n * GWEI,
      gasLimit: deploy ? 300_000 : 52_232,
      to: deploy ? null : keys[(i + 1) % 2]!.address,
      value: deploy ? 0n : parseUnits('1.25'),
      data: deploy ? '0x6080604052348015600f57600080fd5b50603f80601d6000396000f3fe' : undefined,
    });
    const stx: SignedTransaction = signTransaction(tx, key, {
      attachPublicKey: !registered.has(key.address),
    });
    registered.set(key.address, key.publicKey);
    nonces.set(key.address, nonce + 1n);
    const created = deploy ? contractAddress(key.address, nonce) : null;
    if (created) code.set(created, '0x6080604052');
    const h = transactionHash(stx);
    const used = deploy ? 120_000n : 52_232n;
    gasUsed += used;
    txs.set(h, {
      raw: bytesToHex(encodeSignedTransaction(stx)),
      tx: {
        hash: h,
        type: '0x50',
        blockNumber: block.number,
        blockHash: hash,
        transactionIndex: toQuantity(i),
        from: stx.from,
        to: stx.tx.to,
        value: toQuantity(stx.tx.value),
        nonce: toQuantity(stx.tx.nonce),
        gas: toQuantity(stx.tx.gasLimit),
        maxFeePerGas: toQuantity(stx.tx.maxFeePerGas),
        maxPriorityFeePerGas: toQuantity(stx.tx.maxPriorityFeePerGas),
        input: bytesToHex(stx.tx.input),
        chainId: toQuantity(CHAIN_ID),
      },
      receipt: {
        transactionHash: h,
        blockHash: hash,
        blockNumber: block.number,
        transactionIndex: toQuantity(i),
        from: stx.from,
        to: stx.tx.to,
        contractAddress: created,
        status: '0x1',
        gasUsed: toQuantity(used),
        cumulativeGasUsed: toQuantity(gasUsed),
        effectiveGasPrice: toQuantity(2n * GWEI),
        logs: [],
      },
    });
    (block.transactions as string[]).push(h);
  });
  block.gasUsed = toQuantity(gasUsed);
  blocks.push(block);
}

function hashOf(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  new DataView(out.buffer).setBigUint64(24, n + 1n);
  out[0] = 0xa7;
  return out;
}

function withTxs(block: Json | undefined, full: unknown): Json | null {
  if (!block) return null;
  if (!full) return block;
  return { ...block, transactions: (block.transactions as string[]).map((h) => txs.get(h)!.tx) };
}

function handle(method: string, params: unknown[]): unknown {
  const p0 = params[0] as string;
  switch (method) {
    case 'eth_chainId':
      return toQuantity(CHAIN_ID);
    case 'eth_blockNumber':
      return toQuantity(blocks.length - 1);
    case 'eth_gasPrice':
      return toQuantity(2n * GWEI);
    case 'eth_getBlockByNumber':
      return withTxs(blocks[p0 === 'latest' ? blocks.length - 1 : Number(BigInt(p0))], params[1]);
    case 'eth_getBlockByHash':
      return withTxs(blocks.find((b) => b.hash === p0), params[1]);
    case 'eth_getTransactionByHash':
      return txs.get(p0)?.tx ?? null;
    case 'eth_getTransactionReceipt':
      return txs.get(p0)?.receipt ?? null;
    case 'eth_getRawTransactionByHash':
      return txs.get(p0)?.raw ?? null;
    case 'eth_getBalance':
      return toQuantity(parseUnits('100'));
    case 'eth_getTransactionCount':
      return toQuantity(nonces.get(p0) ?? 0n);
    case 'eth_getCode':
      return code.get(p0) ?? '0x';
    case 'artex_getPublicKey': {
      const k = registered.get(p0);
      return k ? bytesToHex(k) : null;
    }
    default:
      throw Object.assign(new Error(`method ${method} not found`), { code: -32601 });
  }
}

createServer((req, res) => {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-headers', 'content-type');
  if (req.method === 'OPTIONS') return void res.end();
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    let id: unknown = null;
    try {
      const r = JSON.parse(body) as { id: unknown; method: string; params?: unknown[] };
      id = r.id;
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: handle(r.method, r.params ?? []) }));
    } catch (e) {
      const err = e as { code?: number; message?: string };
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: err.code ?? -32000, message: err.message } }));
    }
  });
}).listen(RPC_PORT, '127.0.0.1');

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};
createServer(async (req, res) => {
  const url = (req.url ?? '/').split('?')[0]!;
  const file = url === '/' ? 'index.html' : url.slice(1);
  // Only the explorer's own files are served.
  if (!['index.html', 'app.js', 'lib.js', 'style.css'].includes(file)) {
    res.statusCode = 404;
    return void res.end('not found');
  }
  res.setHeader('content-type', TYPES[extname(file)] ?? 'application/octet-stream');
  res.end(await readFile(join(EXPLORER_DIR, file)));
}).listen(WEB_PORT, '127.0.0.1');

for (let i = 0; i < 12; i++) addBlock();
setInterval(addBlock, 2000);
console.log(`mock RPC:  http://127.0.0.1:${RPC_PORT}`);
console.log(`explorer:  http://127.0.0.1:${WEB_PORT}/`);
