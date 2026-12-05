# @artex/sdk

SDK на TypeScript для Artex — постквантового блокчейна, совместимого с EVM.

- ключи ML-DSA-65 (FIPS 204) из 32-байтового seed, адреса, подписи с доменами;
- транзакции типа `0x50`: сборка, подпись, кодирование, разбор, хеш;
- каноническое RLP (кодер и строгий декодер);
- маленький JSON-RPC клиент на `fetch`;
- класс `Wallet`: сам заполняет nonce, комиссии и газ, прикладывает ключ к первой
  транзакции аккаунта, подписывает и отправляет.

Вся криптография — из `@noble/post-quantum` (ML-DSA-65) и `@noble/hashes` (Keccak-256).
Своей криптографии в SDK нет. Подписи **байт в байт** совпадают с Rust-реализацией
узла (`crates/crypto`, `crates/primitives`) — это проверяют тестовые векторы.

## Установка

Нужен Node.js 22.18 или новее (тесты запускают TypeScript напрямую).

```bash
cd sdk
npm install
npm run build      # dist/: JavaScript (ESM) + .d.ts
npm test           # все тесты, включая векторы из Rust
```

Пакет пока не опубликован; подключайте его по пути (`"@artex/sdk": "file:../sdk"`).

## Ключи и адреса

```ts
import { KeyPair } from '@artex/sdk';

const key = KeyPair.generate();            // случайный seed из crypto.getRandomValues
console.log(key.address);                  // 0x… (20 байт, как в Ethereum)
console.log(key.publicKey.length);         // 1952

const seed = key.exportSeed();             // 32 байта — единственный секрет, храните зашифрованным
const same = KeyPair.fromSeed(seed);       // тот же ключ: ML-DSA.KeyGen_internal (FIPS 204)
```

Адрес: `keccak256("ARTEX-ADDRESS-v1" || public_key)[12..32]` (`addressOf(publicKey)`).
Seed совместим с консольным кошельком `artex-wallet`: файл ключа — это seed в hex.

## Подписи и домены

Каждая подпись привязана к домену через context string FIPS 204, поэтому подпись
из одного домена не проходит проверку в другом.

| Домен     | Context string   | Для чего                                  |
|-----------|------------------|-------------------------------------------|
| `TX`      | `ARTEX-TX-v1`    | транзакции                                |
| `MESSAGE` | `ARTEX-MSG-v1`   | сообщения (permit, мета-транзакции и т.п.), проверяются контрактом через прекомпиляцию `0x…5052` |
| `BLOCK`, `VOTE`, `P2P` | `ARTEX-BLOCK-v1`, `ARTEX-VOTE-v1`, `ARTEX-P2P-v1` | консенсус и сеть |

```ts
import { KeyPair, verifySignature, utf8ToBytes } from '@artex/sdk';

const msg = utf8ToBytes('permit: 100 токенов до 31.12');
const sig = key.sign('MESSAGE', msg);                     // 3309 байт, детерминированно
verifySignature(key.publicKey, 'MESSAGE', msg, sig);      // true
verifySignature(key.publicKey, 'TX', msg, sig);           // false — другой домен
```

Подпись детерминированная (вариант ML-DSA.Sign с `rnd = 0^32`): одинаковый вход
даёт одинаковую подпись, качество ГСЧ при подписании не важно.

## Транзакции вручную

```ts
import {
  KeyPair, buildTransaction, signTransaction, encodeSignedTransaction,
  decodeSignedTransaction, transactionHash, verifyTransaction, parseUnits, GWEI,
} from '@artex/sdk';

const tx = buildTransaction({
  chainId: 7777,
  nonce: 0,
  maxPriorityFeePerGas: 1n * GWEI,
  maxFeePerGas: 50n * GWEI,
  gasLimit: 60_000,
  to: '0x0909090909090909090909090909090909090909',   // null — развернуть контракт
  value: parseUnits('1.5'),                            // 1,5 монеты = 1.5e18 wei
  data: '0x',
});

// Первая транзакция аккаунта обязана нести публичный ключ (1952 байта).
const signed = signTransaction(tx, key, { attachPublicKey: true });
const raw = encodeSignedTransaction(signed);   // 0x50 || rlp([tx, from, public_key | "", signature])
const hash = transactionHash(raw);             // keccak256(raw)

const back = decodeSignedTransaction(raw);     // строгий разбор, как в узле
verifyTransaction(back);                       // проверка приложенным ключом
verifyTransaction(back, key.publicKey);        // или ключом, зарегистрированным в сети
```

Формат (как в `crates/primitives/src/transaction.rs`):

```
tx       = [chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, input]
payload  = 0x50 || rlp(tx)                                  ← подписывается в домене TX
envelope = 0x50 || rlp([tx, from, public_key | "", signature])
hash     = keccak256(envelope)
```

`to` — 20 байт или пустая строка (создание контракта). Целые — без ведущих нулей.
`decodeSignedTransaction` отвергает всё, что отвергает узел: неканоническое RLP,
лишние или недостающие поля, переполнение `u64`/`u128`/`u256`, ключ или подпись
не той длины, хвостовые байты.

## RPC-клиент

```ts
import { RpcClient } from '@artex/sdk';

const rpc = new RpcClient('http://127.0.0.1:8545');
await rpc.chainId();                         // 7777n
await rpc.getBalance(key.address);           // bigint, wei
await rpc.getTransactionCount(key.address);  // следующий nonce (по умолчанию 'pending')
await rpc.gasPrice();
await rpc.estimateGas({ from: key.address, to, value: 1n });
await rpc.call({ to: token, data: '0x70a08231…' });
await rpc.sendRawTransaction(raw);           // хеш транзакции
await rpc.getTransactionReceipt(hash);       // null, пока не в блоке
await rpc.waitForTransactionReceipt(hash);
await rpc.getPublicKey(key.address);         // artex_getPublicKey: Uint8Array | null
await rpc.isKeyRegistered(key.address);      // нужно ли прикладывать ключ
```

Числа возвращаются как `bigint`, ошибки узла — как `RpcError` (`code`, `message`, `data`).

## Wallet

```ts
import { Wallet, parseUnits } from '@artex/sdk';

const wallet = Wallet.fromSeed(seedHex, 'http://127.0.0.1:8545');

const sent = await wallet.sendTransaction({
  to: '0x0909090909090909090909090909090909090909',
  value: parseUnits('0.25'),
});
console.log(sent.hash);
const receipt = await sent.wait();           // status: 1n — успех

// Развернуть контракт: to не указан, data — init code.
const deploy = await wallet.sendTransaction({ data: bytecode });
const { contractAddress } = await deploy.wait();

// Подписать сообщение (домен MESSAGE).
const sig = wallet.signMessage('hello');
```

Что `sendTransaction` заполняет сам (любое поле можно передать явно):

| Поле | Откуда |
|---|---|
| `chainId` | `eth_chainId` (один раз, кешируется) |
| `nonce` | `eth_getTransactionCount(адрес, 'pending')` |
| `maxPriorityFeePerGas` | `eth_maxPriorityFeePerGas`; если метода нет — `gasPrice − baseFee`, иначе 1 gwei |
| `maxFeePerGas` | `2 × baseFee + чаевые` (baseFee из последнего блока, иначе `eth_gasPrice`) |
| `gasLimit` | `eth_estimateGas`, плюс `1952 × 16 = 31 232` газа, если прикладывается ключ |
| ключ | прикладывается, пока у аккаунта нет зарегистрированного ключа |

**Когда прикладывается ключ.** Кошелёк спрашивает `artex_getPublicKey(адрес)`.
Ответ `null` — ключа в сети нет, ключ прикладывается. Если узел не знает этот метод,
кошелёк читает слот реестра ключей напрямую: `eth_getStorageAt(0x…5051, keccak256(адрес))`
(ненулевое значение — ключ зарегистрирован). Как только ключ зарегистрирован, ответ
кешируется и запросы прекращаются. Ключ, который вернул узел, проверяется: 1952 байта
и хеш совпадает с адресом. Флаг `attachPublicKey` в запросе отменяет автоматику.

## Совместимость с Rust: тестовые векторы

`sdk/vectors/` — отдельная программа на Rust (свой `[workspace]`, в корневой workspace
не входит), которая берёт `crates/crypto` и `crates/primitives` и печатает векторы
в `test/vectors.json`:

- seed → публичный ключ, адрес, EIP-55, слот реестра, commitment;
- подписи сообщений во всех пяти доменах;
- транзакции: payload, хеш подписи, подпись, конверт, хеш — с ключом и без,
  создание контракта, нулевые и максимальные значения, деплой на 70 КБ;
- RLP: целые, строки (в т.ч. длина в 3 байта), вложенные списки;
- 35 испорченных конвертов, которые Rust отвергает (и 2 канонических, которые принимает);
- подделки: чужой ключ, изменённое поле, бит подписи, не тот домен.

`test/vectors.test.ts` воспроизводит каждый байт. Пересоздать векторы:

```bash
npm run vectors    # cargo run --release --manifest-path vectors/Cargo.toml > test/vectors.json
```

Детали совпадения с RustCrypto `ml-dsa`:

- генерация ключа: `ml_dsa65.keygen(seed)` — тот же ML-DSA.KeyGen_internal
  (`H(ξ || k || l)`), что и `ExpandedSigningKey::from_seed`;
- подпись: `ml_dsa65.sign(msg, sk, { context, extraEntropy: false })`. Оба параметра
  обязательны: по умолчанию noble подписывает **рандомизированно**, а без `context`
  подпись не совпадёт с узлом и не пройдёт проверку. SDK передаёт их всегда.
- нужна `@noble/post-quantum` ≥ 0.5 (FIPS 204 final с context string); зафиксирована 0.7.1.

## Скрипты

| Команда | Что делает |
|---|---|
| `npm test` | тесты (`node:test`) |
| `npm run typecheck` | проверка типов (strict) |
| `npm run build` | сборка в `dist/` |
| `npm run vectors` | пересоздать векторы из Rust |

## Ограничения

- Метода `artex_getPublicKey` в узле ещё нет (RPC — этап 6). SDK ожидает
  `artex_getPublicKey(address) → "0x…" (1952 байта) | null`; при `-32601` работает
  запасной путь через `eth_getStorageAt`.
- Газ за приложенный ключ (16 за байт) взят из черновой таблицы в
  `docs/ARCHITECTURE.md`; меняется опцией `keyAttachGas`.
- `contractAddress(from, nonce)` считает адрес по стандартному правилу CREATE (как в revm).
- Seed хранится в памяти как есть; `key.wipe()` затирает его, но JavaScript не даёт
  гарантий, что копий не осталось. Шифрование хранилища ключей — на стороне приложения.
