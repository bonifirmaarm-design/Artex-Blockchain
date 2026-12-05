//! # artex-rpc — API для кошельков и приложений
//!
//! **Поток:** C (инструменты) · **Этап:** 6 · **Статус:** готово для прототипа
//!
//! JSON-RPC сервер, совместимый с Ethereum: HTTP и WebSocket на одном порту
//! (`jsonrpsee` поверх tokio). Читает [`artex_interfaces::Storage`],
//! отправляет транзакции в [`artex_interfaces::TxPool`], выполняет
//! `eth_call` через [`artex_interfaces::Executor`].
//!
//! ```ignore
//! let handle = RpcServer::start(RpcConfig::new(chain_id), RpcDeps { storage, pool, executor }).await?;
//! println!("RPC на {}", handle.http_url()); // порт 0 → реальный порт
//! handle.stop();
//! ```
//!
//! ## Соглашения
//!
//! - Числа — hex без ведущих нулей (`0x0`), данные — `0x` + hex в нижнем регистре.
//! - Метки блоков: `latest`, `earliest`, `pending`, `safe`, `finalized`, номер,
//!   хеш (EIP-1898). Каждый блок с сертификатом коммита финален, поэтому
//!   `safe` = `finalized` = `latest`; отложенного блока нет, `pending` = `latest`.
//! - Транзакция: `type: "0x50"`, поля EIP-1559, плюс `pqSignature` (ML-DSA-65)
//!   и `pqPublicKey` (если ключ приложен). Поля ECDSA `v`/`r`/`s` — нули.
//! - Блок: `miner` = proposer, `difficulty`/`nonce`/`mixHash` — нули,
//!   `timestamp` в секундах; дополнительно `timestampMs` и `validatorsHash`.
//! - Коды ошибок как в geth/EIP-1474 (см. [`error`]): `-32602` неверные
//!   параметры, `-32000` ошибка узла (нет блока, нет истории, пул отказал),
//!   `-32005` превышен лимит, `3` — revert с данными в `data`.
//!
//! ## Методы
//!
//! - `web3_clientVersion`, `web3_sha3`, `net_version`, `net_listening`
//! - `eth_chainId`, `eth_syncing` (`false`), `eth_accounts` (`[]`), `eth_blockNumber`
//! - `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt`
//! - `eth_gasPrice` (следующая base fee + рекомендованные чаевые),
//!   `eth_maxPriorityFeePerGas`, `eth_feeHistory`
//! - `eth_getBlockByNumber`, `eth_getBlockByHash`,
//!   `eth_getBlockTransactionCountByNumber`, `eth_getBlockTransactionCountByHash`,
//!   `eth_getBlockReceipts`
//! - `eth_getTransactionByHash`, `eth_getRawTransactionByHash` (сначала блоки, затем пул),
//!   `eth_getTransactionByBlockNumberAndIndex`, `eth_getTransactionByBlockHashAndIndex`,
//!   `eth_getTransactionReceipt`
//! - `eth_sendRawTransaction` (конверт `0x50`, проверка chain id, `TxPool::insert`)
//! - `eth_call`, `eth_estimateGas` (двоичный поиск между `gas_used` и лимитом)
//! - `eth_getLogs` (`fromBlock`/`toBlock`/`blockHash`, адреса, темы с `null` и
//!   OR-списками; предфильтр по bloom заголовка; лимиты диапазона и числа логов)
//! - `artex_getPublicKey` (зарегистрированный ключ ML-DSA или `null`),
//!   `artex_getCertificate` (сертификат коммита блока или `null`)
//! - `eth_subscribe` / `eth_unsubscribe`: `newHeads`, `logs` (только WebSocket)
//!
//! ## Защита от враждебного ввода
//!
//! Лимиты размера запроса и ответа, числа соединений, подписок и вызовов в
//! пакете; разбор параметров никогда не паникует; запросы к хранилищу и EVM
//! выполняются в пуле блокирующих задач, не останавливая асинхронный runtime.
//!
//! - Блокирующая работа идёт по двум «полосам» с семафорами: тяжёлая (EVM,
//!   `eth_getLogs`, квитанции блока, `eth_feeHistory`) — половина ядер, но не
//!   меньше 2; лёгкая — 64. RPC не занимает весь пул блокирующих потоков tokio
//!   (512), общий с остальным узлом, и не забирает все ядра у консенсуса.
//! - WebSocket-соединение держит не больше 16 вызовов в работе и 16 готовых
//!   ответов: клиент, который не читает ответы, не раздувает память узла.
//! - `eth_getLogs`: не больше 1000 адресов и 1000 вариантов на позицию темы;
//!   блоки с пустым bloom не читаются; результат ограничен и числом логов, и
//!   размером ответа (проверяется по ходу сканирования); сканирование
//!   прерывается через 5 с (`-32005`).
//! - `eth_estimateGas` сдаётся через 5 с (проверка между запусками EVM;
//!   один запуск ограничен `gas_cap`).
//! - Подписки `logs` читают логи нового блока один раз на всех.
//!
//! ## Известные ограничения
//!
//! - Хранится только последнее состояние: `eth_getBalance` и др. для старого
//!   блока возвращают ошибку `-32000` (кроме блоков с тем же `state_root`,
//!   например после пустых блоков).
//! - `eth_getTransactionCount` с `pending` не учитывает транзакции пула:
//!   интерфейс `TxPool` не умеет отвечать по отправителю.
//! - `Storage` отдаёт квитанции только по одной (по хешу транзакции), а
//!   хранилище каждый раз декодирует все квитанции блока, поэтому логи и
//!   квитанции блока читаются за O(n²): `eth_getBlockReceipts` или
//!   `eth_getTransactionReceipt` последней транзакции блока из 1200
//!   транзакций — ~0,7 с CPU. Такие методы идут по тяжёлой полосе;
//!   `eth_feeHistory` с перцентилями ограничен 128 блоками.
//! - Нет лимитов на один IP: 100 соединений (даже не дославших тело
//!   запроса) занимают все слоты. Публичный RPC ставьте за обратный прокси с
//!   лимитами и тайм-аутами на клиента.
//! - `CallResult` не отличает revert от нехватки газа: неудача без данных
//!   возвращается как `-32000 "execution reverted"`.
//! - Подписки опрашивают голову хранилища (по умолчанию раз в 200 мс);
//!   `newPendingTransactions` не поддерживается.
//! - Нет `eth_getProof`, `debug_*`/`trace_*` и списка валидаторов.

mod config;
mod encoding;
pub mod error;
mod filter;
mod methods;
mod pubsub;
mod server;
mod types;

pub use config::{
    DEFAULT_GAS_CAP, DEFAULT_HEAD_POLL_INTERVAL, DEFAULT_LISTEN_ADDR, DEFAULT_MAX_BATCH_LEN,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_LOGS, DEFAULT_MAX_LOGS_BLOCK_RANGE,
    DEFAULT_MAX_REQUEST_SIZE, DEFAULT_MAX_RESPONSE_SIZE, DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION,
    DEFAULT_SUGGESTED_PRIORITY_FEE, RpcConfig,
};
pub use server::{RpcDeps, RpcHandle, RpcServer, RpcServerError};
