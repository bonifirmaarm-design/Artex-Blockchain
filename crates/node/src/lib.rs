//! # artex-node
//!
//! **Поток:** C · **Этап:** 3 (сборка модулей), 7 (запуск сети) · **Статус:** готово
//! для прототипа, консенсус BFT подключается через шов [`consensus`]
//!
//! Узел соединяет модули через трейты из `artex-interfaces`:
//! хранилище (`artex-storage`), EVM (`artex-execution`), пул (`artex-txpool`),
//! сеть (`artex-network`) и JSON-RPC (`artex-rpc`). Модули друг о друге не
//! знают — их связывает только этот крейт.
//!
//! ## Из чего состоит
//!
//! | Модуль | Что делает |
//! |---|---|
//! | [`app`] | [`NodeApp`] — реализация `Application` для консенсуса: сборка, проверка и коммит блоков |
//! | [`config`] | `genesis.json` (serde) → `Genesis` с проверкой; `config.toml` узла |
//! | [`keys`] | файлы ключей: hex-seed, тот же формат, что у `artex-wallet new` |
//! | [`handler`] | `NetworkHandler`: gossip транзакций, пересылка консенсуса, синхронизация; [`GossipPool`] |
//! | [`sync`] | протокол синхронизации блоков: `Status`, `GetBlocks`, `Blocks` |
//! | [`consensus`] | **шов для консенсуса BFT**: [`ConsensusEngine`], [`ConsensusContext`], [`consensus::start_consensus`] |
//! | [`producer`] | [`SoloProducer`] — блоки без консенсуса, когда валидатор один (режим `dev`) |
//! | [`node`] | сборка узла и запуск задач: [`Node`], [`NodeOptions`], [`RunningNode`] |
//! | [`dev`] | `artex-node dev`: цепочка с одним валидатором для разработчиков (как anvil) |
//! | [`testnet`] | генератор тестнета: ключи, `genesis.json`, `config.toml` для каждого узла |
//!
//! ## Правила проверки блока ([`NodeApp`], `verify`)
//!
//! chain id; номер = голова + 1; хеш родителя; время больше родительского и не
//! дальше 10 с в будущее по локальным часам (часы — только здесь, никогда в
//! исполнении); proposer входит в набор валидаторов и подписал заголовок;
//! `gas_limit` равен родительскому (фиксирован в прототипе); base fee ровно
//! `next_base_fee(родитель)`; `extra_data` ≤ 32 байт; `validators_hash`;
//! размер блока ≤ `MAX_BLOCK_SIZE_BYTES`; `tx_root`; затем строгое повторное
//! исполнение и сверка корня состояния, корня квитанций, bloom и `gas_used`.
//! Результат исполнения кешируется, поэтому `commit` после `propose` или
//! `verify` не исполняет блок второй раз.
//!
//! ## Синхронизация
//!
//! При подключении узлы обмениваются `Status {голова}`; новая голова
//! объявляется не чаще раза в секунду. Отставший узел просит у самого
//! «высокого» узла `GetBlocks {from, max}` и получает до 64 блоков (не больше
//! ~9 МиБ) вместе с сертификатами коммита. Каждый сертификат проверяется по
//! набору валидаторов, затем блок проходит полную проверку и коммит. Узел,
//! приславший мусор, на время исключается из синхронизации.
//!
//! ## Известные ограничения
//!
//! - Консенсус BFT ещё не подключён ([`consensus::start_consensus`] возвращает
//!   `None`): `artex-node run` с несколькими валидаторами только следует за
//!   сетью через синхронизацию. Если валидатор в генезисе один и его ключ
//!   у этого узла, `run` сам выпускает блоки ([`SoloProducer`]).
//! - Набор валидаторов статичен и берётся из генезиса.
//! - Пул транзакций живёт в памяти: после перезапуска он пуст.
//! - Нет бана узлов: нарушитель только исключается из синхронизации на 30 с.

pub mod app;
pub mod config;
pub mod consensus;
pub mod dev;
mod error;
pub mod handler;
pub mod keys;
pub mod node;
pub mod producer;
pub mod sync;
pub mod testnet;

pub use app::{Clock, NodeApp, SystemClock, unix_time_ms};
pub use config::{ConsensusConfig, GenesisFile, NodeConfig, P2pConfig, RpcSection};
pub use consensus::{ConsensusContext, ConsensusEngine, NoConsensus};
pub use error::NodeError;
pub use handler::{GossipPool, NetworkSlot, NodeHandler};
pub use node::{NetworkOptions, Node, NodeOptions, RpcOptions, RunningNode};
pub use producer::{SoloProducer, self_certificate};
