//! Contracts between the modules of an Artex node.
//!
//! Each module of the node is developed independently against these traits.
//! A module may depend on `artex-interfaces` and `artex-primitives`, but
//! **never on another module's crate**: the node binary wires them together.
//!
//! ```text
//!              ┌──────────────┐  propose / verify / commit   ┌──────────────┐
//!   peers ⇄    │   Network    │ ───────────────────────────▶ │  Consensus   │
//!              └──────┬───────┘                              └──────┬───────┘
//!                     │ txs                                         │ Application
//!              ┌──────▼───────┐   select / on_committed      ┌──────▼───────┐
//!   RPC ─────▶ │    TxPool    │ ◀──────────────────────────▶ │     Node     │
//!              └──────────────┘                              │ (app glue)   │
//!                                                            └──┬────────┬──┘
//!                                                     execute   │        │ commit
//!                                                     ┌─────────▼──┐ ┌───▼────────┐
//!                                                     │  Executor  │ │  Storage   │
//!                                                     │   (EVM)    │ │ (MDBX+trie)│
//!                                                     └────────────┘ └────────────┘
//! ```
//!
//! Changing anything in this crate affects every team: it requires review by
//! the architecture owner (see `CONTRIBUTING.md`).

mod application;
mod execution;
mod network;
mod storage;
mod txpool;

pub use application::{AppError, Application, ProposalContext};
pub use execution::{
    BlockEnv, CallRequest, CallResult, ExecutionError, ExecutionOutcome, Executor, RejectedTx,
};
pub use network::{Misbehaviour, Network, NetworkError, NetworkHandler, PeerId, Topic};
pub use storage::{
    AccountChange, AccountInfo, BlockStore, StateChanges, StateStore, StateView, Storage,
    StorageError, TxLocation,
};
pub use txpool::{PoolError, TxPool};

#[cfg(test)]
mod tests {
    use super::*;

    /// Every interface must be usable as a trait object so the node can wire
    /// implementations at runtime (and tests can substitute mocks).
    #[test]
    fn traits_are_object_safe() {
        fn _assert(
            _: &dyn StateView,
            _: &dyn Storage,
            _: &dyn Executor,
            _: &dyn TxPool,
            _: &dyn Network,
            _: &dyn NetworkHandler,
            _: &dyn Application,
        ) {
        }
    }

    #[test]
    fn traits_are_thread_safe() {
        fn _send_sync<T: Send + Sync + ?Sized>() {}
        _send_sync::<dyn StateView>();
        _send_sync::<dyn Storage>();
        _send_sync::<dyn Executor>();
        _send_sync::<dyn TxPool>();
        _send_sync::<dyn Network>();
        _send_sync::<dyn NetworkHandler>();
        _send_sync::<dyn Application>();
    }
}
