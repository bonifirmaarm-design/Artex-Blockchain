//! Pool tests, against a mock executor and a mock storage.
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values

mod admission;
mod concurrency;
mod keys;
mod lifecycle;
mod limits;
mod mocks;
mod props;
mod select;

pub(crate) use mocks::*;
