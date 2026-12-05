//! # artex-consensus — консенсус BFT
//!
//! **Поток:** B (сеть и консенсус) · **Этап:** 5 · **Статус:** готово для прототипа
//!
//! Работает через [`artex_interfaces::Application`] и [`artex_interfaces::Network`].
//!
//! ## Что сделано
//!
//! - Алгоритм Tendermint (Buchman, Kwon, Milosevic, arXiv:1807.04938) в виде
//!   чистого детерминированного автомата [`StateMachine`]: `handle(input) ->
//!   Vec<Output>`, без часов, случайности и ввода-вывода. Шаги Propose →
//!   Prevote → Precommit, `lockedValue/lockedRound`, `validValue/validRound`,
//!   растущие таймауты раундов, переход в старший раунд по f+1 голосов.
//!   Proposer — [`artex_primitives::ValidatorSet::proposer`], кворум — больше
//!   2/3 силы голоса ([`artex_primitives::ValidatorSet::quorum`]).
//! - Сообщения ([`ConsensusMessage`]): `Proposal`, `SignedVote`, `Decision`.
//!   Кодирование `тег || RLP`, жёсткие лимиты размера, подписи ML-DSA
//!   проверяются до подсчёта. Блок в предложении обязан нести верную подпись
//!   своего автора; заголовок сверяется с головой цепочки, затем блок
//!   проверяет `app.verify`.
//! - Коммит: по кворуму precommit собирается канонический
//!   [`artex_primitives::CommitCertificate`] (подписи по возрастанию индекса),
//!   вызывается `app.commit`, затем рассылается `Decision` — отстающий узел
//!   фиксирует высоту сразу после `CommitCertificate::verify`. Отстающему
//!   узлу отвечают следующим `Decision` из кэша, а более старые высоты
//!   берутся из [`artex_interfaces::BlockStore`]
//!   ([`ConsensusEngine::spawn_with_block_store`]), так что он догоняет сеть
//!   с любой высоты.
//! - Защита: дубликаты отбрасываются; двойное голосование и двойное
//!   предложение записываются как [`Evidence`] и второй голос не считается;
//!   сообщения не-валидаторов игнорируются; буферы будущих высот и раундов
//!   ограничены; свои сообщения периодически пересылаются (потери пакетов не
//!   останавливают раунд).
//! - Журнал [`Wal`]: перед рассылкой своего предложения или голоса оно
//!   вместе с состоянием блокировки пишется в файл с `fsync`. После падения
//!   журнал проигрывается, и узел не подписывает второй, другой голос.
//! - Драйвер на Tokio: [`ConsensusEngine::spawn`] → [`ConsensusHandle`]
//!   (`on_message`, `status`, `evidence`, `shutdown`). `app.propose/verify/
//!   commit` выполняются в пуле блокирующих задач и не тормозят автомат.
//!
//! ## Известные ограничения
//!
//! - Нет ретрансляции чужих сообщений (кроме голосов, доказывающих
//!   `validValue`): предполагается полносвязная сеть валидаторов.
//! - `Decision` рассылается всем после каждого коммита (трафик O(n²) блоков).
//!   Догоняние идёт по одному блоку за круг «запрос–ответ» и ограничено
//!   [`MAX_DECISION_REPLIES_PER_TICK`] ответами за такт; без `BlockStore`
//!   догнать можно только последние [`DECISION_CACHE`] высот. Для больших
//!   отставаний нужна отдельная синхронизация блоков (модуль сети).
//! - Запросы отстающих не проверяются по подписи, поэтому чужой узел может
//!   израсходовать бюджет ответов за такт (нужна оценка пиров в сети).
//! - Состояние высоты растёт с числом пройденных раундов; доказательства
//!   нарушений только собираются (штрафы — этап 8).
//! - Отказ хранилища или журнала останавливает движок (`status().halted`).
//!
//! ## Готово, когда
//! - 4 валидатора создают блоки; при падении одного сеть идёт дальше.
//! - Симуляция с задержками, потерями сообщений и злым валидатором: форков нет.

mod engine;
mod machine;
mod message;
mod votes;
mod wal;

pub use engine::{
    ConsensusConfig, ConsensusEngine, ConsensusHandle, ConsensusStatus, DEFAULT_INBOUND_CAPACITY,
    InboundError,
};
pub use machine::{
    DECISION_CACHE, Evidence, Input, LockState, MAX_DECISION_REPLIES_PER_TICK, MAX_EVIDENCE,
    MAX_FUTURE_BLOCK_MESSAGES, MAX_FUTURE_MESSAGES, MAX_FUTURE_MESSAGES_PER_PEER,
    MAX_FUTURE_ROUNDS_PER_VALIDATOR, Output, REBROADCAST_ROUNDS, RestoreError, StateMachine, Step,
    Timeout, TimeoutKind, Timeouts,
};
pub use message::{
    ConsensusMessage, DECISION_TAG, Decision, MAX_CERTIFICATE_SIGNATURES, MAX_DECISION_BYTES,
    MAX_MESSAGE_BYTES, MAX_PROPOSAL_BYTES, MAX_VOTE_BYTES, MessageError, PROPOSAL_TAG, Proposal,
    SignedVote, VOTE_TAG, proposal_signing_payload,
};
pub use wal::{WAL_FILE_NAME, Wal, WalError, WalRecord};
