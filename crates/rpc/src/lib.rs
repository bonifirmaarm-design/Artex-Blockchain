//! # artex-rpc — API для кошельков и приложений
//!
//! **Поток:** C (инструменты) · **Этап:** 6 · **Статус:** не начат
//!
//! Читает [`artex_interfaces::Storage`], отправляет в [`artex_interfaces::TxPool`].
//!
//! ## Задачи
//! - `eth_*`: chainId, blockNumber, getBalance, getTransactionCount, getCode,
//!   getStorageAt, call, estimateGas, getBlockBy*, getTransactionBy*,
//!   getTransactionReceipt, getLogs, feeHistory, sendRawTransaction (тип `0x50`).
//! - `artex_*`: зарегистрированный ключ аккаунта, сертификат блока, валидаторы.
//! - WebSocket-подписки на новые блоки и логи.
//!
//! ## Готово, когда
//! - Обозреватель блоков и Foundry/`cast` читают данные сети без доработок.
