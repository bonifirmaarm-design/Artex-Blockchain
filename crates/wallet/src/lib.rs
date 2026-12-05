//! # artex-wallet
//!
//! **Поток:** C · **Этап:** 6 · **Статус:** готово для прототипа
//!
//! Консольный кошелёк и библиотека для постквантовых аккаунтов Artex.
//! Работает с узлом по JSON-RPC (HTTP или HTTPS, по умолчанию
//! `http://127.0.0.1:8545`).
//!
//! | Модуль | Что делает |
//! |---|---|
//! | [`keyfile`] | ключ — hex-seed (32 байта) в файле с правами `0600` |
//! | [`rpc`] | маленький блокирующий JSON-RPC клиент ([`RpcClient`]) |
//! | [`tx`] | заполнение nonce, комиссий и газа, подпись ML-DSA, отправка, ожидание квитанции |
//! | [`units`] | суммы в целых монетах с дробной частью (`1.5` = 1.5·10¹⁸ wei) |
//! | [`abi`] | кодирование вызова `transfer(address,uint256)` и т. п. (статические типы) |
//!
//! ## Как заполняется транзакция
//!
//! | Поле | Откуда |
//! |---|---|
//! | `chain_id` | `eth_chainId`; с `--chain-id` кошелёк откажется подписывать, если узел назвал другую сеть |
//! | `nonce` | `eth_getTransactionCount(адрес, "pending")` |
//! | `max_priority_fee_per_gas` | `eth_maxPriorityFeePerGas` |
//! | `max_fee_per_gas` | `2 × baseFee последнего блока + чаевые` |
//! | `gas_limit` | `eth_estimateGas` (уже включает PQ-газ: проверку подписи и регистрацию ключа); для вызовов контрактов и деплоя +20 % запаса |
//! | публичный ключ | прикладывается, если `artex_getPublicKey(адрес)` вернул `null` |
//!
//! Ключ, который вернул узел, сверяется с адресом. Хеш, который вернул
//! `eth_sendRawTransaction`, сверяется с локально посчитанным.
//!
//! ## Ограничения
//!
//! - Файл ключа не зашифрован паролем.
//! - Узлу RPC доверяют комиссии и оценку газа: злонамеренный узел может
//!   завысить чаевые. Задавайте `--max-fee`/`--tip` и `--chain-id`, если
//!   узел чужой.
//! - ABI: только статические типы (`address`, `bool`, `uintN`, `bytesN`).

pub mod abi;
mod error;
pub mod keyfile;
pub mod rpc;
pub mod tx;
pub mod units;

pub use error::WalletError;
pub use rpc::RpcClient;
pub use tx::{TxReceipt, TxRequest, prepare_transaction, send_transaction, wait_for_receipt};

/// Default JSON-RPC endpoint.
pub const DEFAULT_RPC_URL: &str = "http://127.0.0.1:8545";

/// Ticker shown next to amounts.
pub const COIN_SYMBOL: &str = "ARTEX";
