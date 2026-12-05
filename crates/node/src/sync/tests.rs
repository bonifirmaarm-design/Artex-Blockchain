//! Sync codec limits, response building and certified imports.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::*;
use crate::dev::{DevOptions, dev_genesis, dev_validator_key};
use crate::{Node, SoloProducer};
use artex_crypto::Keypair;
use artex_primitives::{CommitSignature, Genesis};

fn status() -> Status {
    Status { genesis_hash: B256::repeat_byte(1), head: 7, head_hash: B256::repeat_byte(2) }
}

/// A node with `blocks` blocks produced by the dev validator.
fn chain(genesis: &Genesis, blocks: usize) -> Node {
    let node = Node::in_memory(genesis.clone()).unwrap();
    let producer = SoloProducer::new(Arc::clone(&node.app), dev_validator_key()).unwrap();
    for _ in 0..blocks {
        producer.produce().unwrap();
    }
    node
}

fn certified(node: &Node, from: u64, max: u64) -> Vec<CertifiedBlock> {
    build_response(node.storage.as_ref(), GetBlocks { from, max }).unwrap()
}

fn manager(node: &Node, runtime: &tokio::runtime::Runtime) -> Arc<SyncManager> {
    SyncManager::new(
        Arc::clone(&node.app),
        node.genesis_hash,
        Arc::new(NetworkSlot::default()),
        runtime.handle().clone(),
    )
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

#[test]
fn messages_round_trip() {
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = chain(&genesis, 2);
    for msg in [
        SyncMessage::Status(status()),
        SyncMessage::GetBlocks(GetBlocks { from: 3, max: 10 }),
        SyncMessage::Blocks(Vec::new()),
        SyncMessage::Blocks(certified(&node, 1, 10)),
    ] {
        assert_eq!(SyncMessage::decode(&msg.encode()).unwrap(), msg);
    }
}

#[test]
fn malformed_messages_are_rejected() {
    assert_eq!(SyncMessage::decode(&[]), Err(SyncDecodeError::Empty));
    assert_eq!(SyncMessage::decode(&[9, 0xc0]), Err(SyncDecodeError::UnknownTag(9)));
    for garbage in [&[TAG_STATUS][..], &[TAG_STATUS, 0xff, 0x00], &[TAG_BLOCKS, 0x01]] {
        assert!(SyncMessage::decode(garbage).is_err(), "{garbage:?}");
    }
    let good = SyncMessage::Status(status()).encode();
    assert!(SyncMessage::decode(&good[..good.len() - 1]).is_err(), "truncated");
    let mut trailing = good.clone();
    trailing.push(0x80);
    assert!(SyncMessage::decode(&trailing).is_err(), "trailing bytes");
    // A small message type padded beyond its limit.
    let mut huge = vec![TAG_GET_BLOCKS];
    huge.extend(rlp_encode(&vec![0u8; 400]));
    assert!(matches!(SyncMessage::decode(&huge), Err(SyncDecodeError::TooLarge(_))));
    let mut oversized = vec![TAG_BLOCKS];
    oversized.resize(MAX_SYNC_PAYLOAD + 1, 0);
    assert!(matches!(SyncMessage::decode(&oversized), Err(SyncDecodeError::TooLarge(_))));
}

#[test]
fn too_many_blocks_are_rejected() {
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = chain(&genesis, 1);
    let one = certified(&node, 1, 1).pop().unwrap();
    let many = vec![one; usize::try_from(MAX_BLOCKS_PER_RESPONSE).unwrap() + 1];
    let bytes = SyncMessage::Blocks(many).encode();
    assert!(matches!(SyncMessage::decode(&bytes), Err(SyncDecodeError::TooManyBlocks(_))));
}

#[test]
fn responses_are_bounded() {
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = chain(&genesis, 5);
    // Genesis is never sent; `from` 0 starts at 1.
    let all = certified(&node, 0, 100);
    assert_eq!(all.iter().map(|c| c.block.header.number).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
    assert_eq!(certified(&node, 2, 2).len(), 2);
    assert!(certified(&node, 6, 10).is_empty());
    assert!(certified(&node, u64::MAX, u64::MAX).is_empty());
    assert!(certified(&node, 1, 0).is_empty());
}

#[test]
fn import_checks_certificates_and_order() {
    let rt = runtime();
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let source = chain(&genesis, 3);
    let target = Node::in_memory(genesis).unwrap();
    let sync = manager(&target, &rt);
    let blocks = certified(&source, 1, 10);

    // A certificate signed by someone outside the validator set.
    let mut fake = blocks.clone();
    let outsider = Keypair::from_seed(&[0x55; 32]);
    let cert = &mut fake[0].certificate;
    let vote = cert.vote(target.genesis.chain_id);
    cert.signatures =
        vec![CommitSignature { validator_index: 0, signature: vote.sign(&outsider).unwrap() }];
    assert!(sync.import(&fake).unwrap_err().contains("certificate"));

    // No signatures at all.
    let mut unsigned = blocks.clone();
    unsigned[0].certificate.signatures.clear();
    assert!(sync.import(&unsigned).is_err());

    // A certificate for another block.
    let mut swapped = blocks.clone();
    swapped[0].certificate = blocks[1].certificate.clone();
    assert!(sync.import(&swapped).is_err());

    // A gap.
    assert!(sync.import(&blocks[1..]).unwrap_err().contains("does not follow"));
    assert!(sync.import(&[]).is_err());
    assert_eq!(target.storage.head().unwrap().number, 0);

    assert_eq!(sync.import(&blocks).unwrap(), 3);
    assert_eq!(target.storage.head().unwrap(), source.storage.head().unwrap());
    // Already known blocks are skipped.
    assert_eq!(sync.import(&blocks).unwrap(), 0);
}

#[test]
fn min_lag_is_at_least_one() {
    let rt = runtime();
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = Node::in_memory(genesis).unwrap();
    let sync = manager(&node, &rt);
    sync.set_min_lag(0);
    assert_eq!(sync.min_lag.load(Ordering::Relaxed), 1);
    sync.set_min_lag(crate::consensus::VALIDATOR_SYNC_LAG);
    assert_eq!(sync.min_lag.load(Ordering::Relaxed), crate::consensus::VALIDATOR_SYNC_LAG);
}

#[test]
fn foreign_status_is_ignored() {
    let rt = runtime();
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = Node::in_memory(genesis).unwrap();
    let sync = manager(&node, &rt);
    let peer = PeerId(B256::repeat_byte(3));
    sync.on_message(peer, Bytes::from(SyncMessage::Status(status()).encode()));
    assert_eq!(sync.best_peer_head(), None);
    let ours = Status { genesis_hash: node.genesis_hash, head: 9, head_hash: B256::ZERO };
    sync.on_message(peer, Bytes::from(SyncMessage::Status(ours).encode()));
    assert_eq!(sync.best_peer_head(), Some(9));
    // Garbage from the same peer gets it ignored.
    sync.on_message(peer, Bytes::from_static(&[0xff, 0x01]));
    assert_eq!(sync.best_peer_head(), None);
}
