//! # artex-execution — исполнение транзакций (EVM)
//!
//! **Поток:** A (ядро и исполнение) · **Этап:** 2 · **Статус:** готово для прототипа
//!
//! Реализует [`artex_interfaces::Executor`] поверх [revm](https://github.com/bluealloy/revm)
//! (правила Ethereum Cancun, без blob-транзакций): [`EvmExecutor`].
//!
//! ## Что есть
//!
//! - **Проверка транзакции** (в блоке и при приёме в пул): chain id, размер
//!   ≤ [`artex_primitives::MAX_TX_SIZE_BYTES`], поля комиссии, внутренний газ,
//!   ML-DSA подпись приложенным или зарегистрированным ключом (если есть оба —
//!   они должны совпадать), nonce (в блоке — ровно текущий, в пуле — не из
//!   прошлого), баланс ≥ `gas_limit × max_fee + value`, у отправителя нет кода
//!   (EIP-3607), транзакция помещается в остаток газа блока.
//! - **Регистрация ключа:** первая транзакция аккаунта приносит ключ, он
//!   попадает в `public_key` записи отправителя в [`artex_interfaces::StateChanges`];
//!   слоты реестра ключей пишет хранилище, а не исполнение.
//! - **Газ** ([`gas`]): база Ethereum (21 000, calldata 4/16, создание контракта
//!   и EIP-3860) + 5 000 за проверку PQ-подписи + 16 за байт приложенного ключа.
//!   Эти затраты revm видит как внутренний газ, поэтому оплата, возвраты
//!   (London) и `gas_used` считаются им же.
//! - **EIP-1559:** `base_fee × gas_used` сжигается (исчезает из общего
//!   предложения), чаевые получает proposer (`block.coinbase`).
//! - **Прекомпайл ML-DSA** ([`precompile`]) по адресу
//!   [`artex_primitives::ML_DSA_VERIFY_PRECOMPILE`] рядом со стандартными
//!   прекомпайлами Cancun (все на чистом Rust).
//! - **Режимы:** `strict` — любая плохая транзакция роняет блок; нестрогий —
//!   пропускает её и пишет в `rejected`.
//! - **`call`** (основа `eth_call` / `eth_estimateGas`): без подписи, ничего не
//!   пишет; `gas_used` включает PQ-затраты.
//! - **Изменения состояния:** итоговые поля аккаунтов, изменённые слоты (ноль =
//!   удалить), новый код, `wipe_storage` при пересоздании, `Deleted` для пустых
//!   тронутых (EIP-161) и самоуничтоженных (EIP-6780) аккаунтов. Порядок
//!   детерминирован (`BTreeMap`).
//!
//! ## Известные ограничения
//!
//! - `BLOCKHASH` возвращает ноль: в [`artex_interfaces::StateView`] нет доступа
//!   к хешам прошлых блоков (нужно изменение интерфейса).
//! - `PREVRANDAO` всегда ноль — источника случайности в EVM нет.
//! - `validate_transaction` берёт chain id из конструктора [`EvmExecutor::new`]:
//!   в сигнатуре трейта его нет.
//! - Ошибка `call` (например, нехватка средств) возвращается как
//!   `InvalidTransaction` с нулевым хешем: у вызова нет хеша.
//! - Чтения из `StateView` между транзакциями блока не кешируются.
//!
//! ## Готово, когда
//! - Контракт ERC-20 из OpenZeppelin разворачивается, переводы работают, события
//!   пишутся — `tests/execution.rs`, исходник и байткод в `tests/fixtures/`.
//! - Одинаковый вход даёт побайтово одинаковый результат — property-тест
//!   `tests/determinism.rs`.

mod evm;
mod executor;
pub mod gas;
pub mod precompile;
mod state;

pub use executor::EvmExecutor;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executor_is_thread_safe_object() {
        fn assert_traits<T: artex_interfaces::Executor + Send + Sync + 'static>() {}
        assert_traits::<EvmExecutor>();
        let _: &dyn artex_interfaces::Executor = &EvmExecutor::new(1);
    }
}
