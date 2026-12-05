/**
 * `@artex/sdk`: keys, transactions and RPC for the Artex post-quantum L1.
 */

export {
  type BytesLike,
  type Hex,
  type Numberish,
  bigintToBytes,
  bytesToBigint,
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  parseQuantity,
  toBigInt,
  toBytes,
  toQuantity,
  utf8ToBytes,
} from './bytes.ts';

export {
  type RlpItem,
  RlpError,
  decodeRlp,
  decodeUint,
  encodeRlp,
  encodeUint,
} from './rlp.ts';

export {
  type Address,
  type Domain,
  DOMAIN_CONTEXTS,
  KeyPair,
  PUBLIC_KEY_LENGTH,
  SEED_LENGTH,
  SIGNATURE_LENGTH,
  addressOf,
  domainContext,
  isAddress,
  keccak256,
  normalizeAddress,
  toChecksumAddress,
  verifySignature,
} from './keys.ts';

export {
  KEY_REGISTRY_ADDRESS,
  ML_DSA_VERIFY_PRECOMPILE,
  keyCommitment,
  keyRegistrySlot,
  mlDsaVerifyInput,
} from './system.ts';

export {
  MAX_TX_SIZE_BYTES,
  PQ_TX_TYPE,
  type SignOptions,
  type SignedTransaction,
  type Transaction,
  TransactionDecodeError,
  type TransactionFields,
  buildTransaction,
  contractAddress,
  decodeSignedTransaction,
  encodeSignedTransaction,
  encodeTransaction,
  signTransaction,
  signingHash,
  signingPayload,
  transactionHash,
  verifyTransaction,
} from './transaction.ts';

export {
  type BlockTag,
  type CallRequest,
  type Log,
  METHOD_NOT_FOUND,
  RpcClient,
  type RpcClientOptions,
  RpcError,
  type TransactionReceipt,
} from './rpc.ts';

export {
  KEY_BYTE_GAS,
  type PreparedTransaction,
  type SendTransactionRequest,
  type SentTransaction,
  Wallet,
  type WalletOptions,
} from './wallet.ts';

export { GWEI, NATIVE_DECIMALS, ONE_COIN, formatUnits, parseUnits } from './units.ts';
