//! Wire format: length-prefixed handshake messages and encrypted frames.
//!
//! Everything on the wire is `u32 big-endian length ‖ body`. During the
//! handshake bodies are plaintext of an exact, known length; afterwards every
//! body is a ChaCha20-Poly1305 ciphertext whose additional data is the 4-byte
//! length prefix:
//!
//! ```text
//! frame     = len: u32 ‖ AEAD(key, nonce = counter, aad = len, plaintext)
//! plaintext = kind: u8 ‖ payload
//! kind      = 0 keepalive (empty payload) | 1 Transactions | 2 Consensus | 3 Sync
//! ```

use crate::cipher::{CipherError, CipherState, TAG_LEN};
use artex_interfaces::Topic;
use artex_primitives::{Bytes, MAX_BLOCK_SIZE_BYTES, MAX_TX_SIZE_BYTES};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Extra room on top of [`MAX_TX_SIZE_BYTES`] for the gossip envelope.
const TX_MARGIN: usize = 16 * 1024;
/// Extra room on top of [`MAX_BLOCK_SIZE_BYTES`] for a commit certificate
/// (~3.3 KB per validator) and the message envelope.
const BLOCK_MARGIN: usize = 1024 * 1024;

/// Largest payload accepted on [`Topic::Transactions`].
pub const MAX_TRANSACTIONS_PAYLOAD: usize = MAX_TX_SIZE_BYTES + TX_MARGIN;
/// Largest payload accepted on [`Topic::Consensus`].
pub const MAX_CONSENSUS_PAYLOAD: usize = MAX_BLOCK_SIZE_BYTES + BLOCK_MARGIN;
/// Largest payload accepted on [`Topic::Sync`].
pub const MAX_SYNC_PAYLOAD: usize = MAX_BLOCK_SIZE_BYTES + BLOCK_MARGIN;

/// Largest accepted frame body (ciphertext + tag) for any topic. Larger
/// length prefixes are rejected before a single body byte is read.
pub(crate) const MAX_FRAME_LEN: usize = 1 + MAX_CONSENSUS_PAYLOAD + TAG_LEN;
/// Smallest valid frame body: the kind byte and the tag.
const MIN_FRAME_LEN: usize = 1 + TAG_LEN;

/// Body bytes are read in chunks of at most this size, so memory is only
/// committed for data the peer has actually sent.
const READ_CHUNK: usize = 64 * 1024;

const KIND_KEEPALIVE: u8 = 0;
const KIND_TRANSACTIONS: u8 = 1;
const KIND_CONSENSUS: u8 = 2;
const KIND_SYNC: u8 = 3;

/// Largest payload a peer may send on `topic`.
///
/// `Transactions`: one encoded transaction (≤ `MAX_TX_SIZE_BYTES`) plus
/// 16 KiB; `Consensus` and `Sync`: one block (≤ `MAX_BLOCK_SIZE_BYTES`) plus
/// 1 MiB for the certificate and envelope. A peer that exceeds the limit is
/// disconnected; [`artex_interfaces::Network::broadcast`] and `send` refuse
/// such payloads with `NetworkError::TooLarge`.
pub const fn max_payload_size(topic: Topic) -> usize {
    match topic {
        Topic::Transactions => MAX_TRANSACTIONS_PAYLOAD,
        Topic::Consensus => MAX_CONSENSUS_PAYLOAD,
        Topic::Sync => MAX_SYNC_PAYLOAD,
    }
}

fn topic_kind(topic: Topic) -> u8 {
    match topic {
        Topic::Transactions => KIND_TRANSACTIONS,
        Topic::Consensus => KIND_CONSENSUS,
        Topic::Sync => KIND_SYNC,
    }
}

/// Errors while reading or writing the wire format.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// Socket error, including EOF.
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    /// A length prefix exceeded the limit for this message.
    #[error("message of {0} bytes exceeds the limit")]
    Oversize(usize),
    /// A length prefix or body does not have the required shape.
    #[error("malformed message: {0}")]
    Malformed(&'static str),
    /// Record-layer failure (bad tag, counter exhausted).
    #[error(transparent)]
    Cipher(#[from] CipherError),
    /// A frame payload exceeds the per-topic limit.
    #[error("{len} byte payload exceeds the {topic:?} limit")]
    TopicLimit {
        /// The topic of the frame.
        topic: Topic,
        /// The payload length.
        len: usize,
    },
}

/// A decrypted frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Frame {
    /// Liveness signal; carries nothing.
    Keepalive,
    /// An application message.
    Message(Topic, Bytes),
}

/// Write `u32 len ‖ body` (plaintext handshake message).
#[cfg(test)]
pub(crate) async fn write_plain<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    body: &[u8],
) -> Result<(), WireError> {
    use tokio::io::AsyncWriteExt;
    let len = u32::try_from(body.len()).map_err(|_| WireError::Oversize(body.len()))?;
    let mut buf = Vec::with_capacity(body.len().saturating_add(4));
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Read a length prefix.
pub(crate) async fn read_len<R: AsyncRead + Unpin>(r: &mut R) -> Result<usize, WireError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    usize::try_from(u32::from_be_bytes(len)).map_err(|_| WireError::Malformed("length"))
}

/// Read exactly `len` body bytes, growing the buffer only as data arrives.
///
/// The buffer grows geometrically (amortised linear copying) but never past
/// `len`, so its final allocation is exactly the frame: a received payload
/// shares this allocation, and plain doubling would let a peer pin almost
/// twice the memory it actually sent.
pub(crate) async fn read_body<R: AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
) -> Result<Vec<u8>, WireError> {
    let mut buf = Vec::new();
    while buf.len() < len {
        let start = buf.len();
        let end = start.saturating_add(len.saturating_sub(start).min(READ_CHUNK));
        if buf.capacity() < end {
            let target = start.saturating_mul(2).max(end).min(len);
            buf.reserve_exact(target.saturating_sub(start));
        }
        buf.resize(end, 0);
        let dst = buf.get_mut(start..).ok_or(WireError::Malformed("buffer"))?;
        r.read_exact(dst).await?;
    }
    Ok(buf)
}

/// Read a plaintext handshake message whose body must be exactly `expected`
/// bytes. Any other length prefix is rejected before the body is read.
pub(crate) async fn read_plain_exact<R: AsyncRead + Unpin>(
    r: &mut R,
    expected: usize,
) -> Result<Vec<u8>, WireError> {
    let len = read_len(r).await?;
    if len > expected {
        return Err(WireError::Oversize(len));
    }
    if len < expected {
        return Err(WireError::Malformed("handshake message too short"));
    }
    read_body(r, len).await
}

/// Encrypt `plaintext_parts` (concatenated) into a complete wire frame.
pub(crate) fn seal_frame(
    cs: &mut CipherState,
    plaintext_parts: &[&[u8]],
) -> Result<Vec<u8>, WireError> {
    let pt_len = plaintext_parts.iter().try_fold(0usize, |acc, p| acc.checked_add(p.len()));
    let body_len =
        pt_len.and_then(|l| l.checked_add(TAG_LEN)).ok_or(WireError::Oversize(usize::MAX))?;
    let header = u32::try_from(body_len).map_err(|_| WireError::Oversize(body_len))?.to_be_bytes();
    let mut buf = Vec::with_capacity(body_len.saturating_add(4));
    buf.extend_from_slice(&header);
    for part in plaintext_parts {
        buf.extend_from_slice(part);
    }
    let pt = buf.get_mut(4..).ok_or(WireError::Malformed("buffer"))?;
    let tag = cs.seal_in_place(&header, pt)?;
    buf.extend_from_slice(&tag);
    Ok(buf)
}

/// Decrypt a frame body read after `header`. Returns the plaintext.
pub(crate) fn open_frame(
    cs: &mut CipherState,
    header: [u8; 4],
    mut body: Vec<u8>,
) -> Result<Vec<u8>, WireError> {
    let tag_at = body.len().checked_sub(TAG_LEN).ok_or(WireError::Malformed("frame too short"))?;
    let (ct, tag) = body.split_at_mut(tag_at);
    let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| WireError::Malformed("tag"))?;
    cs.open_in_place(&header, ct, &tag)?;
    body.truncate(tag_at);
    Ok(body)
}

/// Read one encrypted frame body of exactly `expected` bytes (handshake
/// authentication message) and decrypt it.
pub(crate) async fn read_sealed_exact<R: AsyncRead + Unpin>(
    r: &mut R,
    cs: &mut CipherState,
    expected: usize,
) -> Result<Vec<u8>, WireError> {
    let body = read_plain_exact(r, expected).await?;
    let header = u32::try_from(expected).map_err(|_| WireError::Oversize(expected))?.to_be_bytes();
    open_frame(cs, header, body)
}

/// Build the wire bytes of an application frame.
pub(crate) fn seal_message(
    cs: &mut CipherState,
    topic: Topic,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    seal_frame(cs, &[&[topic_kind(topic)], payload])
}

/// Build the wire bytes of a keepalive frame.
pub(crate) fn seal_keepalive(cs: &mut CipherState) -> Result<Vec<u8>, WireError> {
    seal_frame(cs, &[&[KIND_KEEPALIVE]])
}

/// Check a frame length prefix against the global limits.
pub(crate) fn check_frame_len(len: usize) -> Result<(), WireError> {
    if len > MAX_FRAME_LEN {
        return Err(WireError::Oversize(len));
    }
    if len < MIN_FRAME_LEN {
        return Err(WireError::Malformed("frame too short"));
    }
    Ok(())
}

/// Parse a decrypted frame plaintext and enforce the per-topic limit.
pub(crate) fn parse_frame(plaintext: Vec<u8>) -> Result<Frame, WireError> {
    let kind = *plaintext.first().ok_or(WireError::Malformed("empty frame"))?;
    let topic = match kind {
        KIND_KEEPALIVE => {
            return if plaintext.len() == 1 {
                Ok(Frame::Keepalive)
            } else {
                Err(WireError::Malformed("keepalive with payload"))
            };
        }
        KIND_TRANSACTIONS => Topic::Transactions,
        KIND_CONSENSUS => Topic::Consensus,
        KIND_SYNC => Topic::Sync,
        _ => return Err(WireError::Malformed("unknown frame kind")),
    };
    let len = plaintext.len().saturating_sub(1);
    if len > max_payload_size(topic) {
        return Err(WireError::TopicLimit { topic, len });
    }
    // Zero-copy: drop the kind byte by slicing the shared buffer.
    let all = Bytes::from(plaintext);
    Ok(Frame::Message(topic, all.slice(1..)))
}

/// Read and decrypt one frame, without rate limiting or timeouts (tests and
/// simple clients). The service uses the split steps directly.
#[cfg(test)]
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    cs: &mut CipherState,
) -> Result<Frame, WireError> {
    let len = read_len(r).await?;
    check_frame_len(len)?;
    let body = read_body(r, len).await?;
    let header = u32::try_from(len).map_err(|_| WireError::Oversize(len))?.to_be_bytes();
    parse_frame(open_frame(cs, header, body)?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn pair() -> (CipherState, CipherState) {
        (CipherState::new(&[3; 32]), CipherState::new(&[3; 32]))
    }

    #[tokio::test]
    async fn frame_roundtrip_every_topic() {
        let (mut tx, mut rx) = pair();
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        for topic in [Topic::Transactions, Topic::Consensus, Topic::Sync] {
            let bytes = seal_message(&mut tx, topic, b"payload").unwrap();
            a.write_all(&bytes).await.unwrap();
            let got = read_frame(&mut b, &mut rx).await.unwrap();
            assert_eq!(got, Frame::Message(topic, Bytes::from_static(b"payload")));
        }
        let bytes = seal_keepalive(&mut tx).unwrap();
        a.write_all(&bytes).await.unwrap();
        assert_eq!(read_frame(&mut b, &mut rx).await.unwrap(), Frame::Keepalive);
    }

    #[tokio::test]
    async fn empty_payload_is_allowed() {
        let (mut tx, mut rx) = pair();
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&seal_message(&mut tx, Topic::Sync, b"").unwrap()).await.unwrap();
        assert_eq!(
            read_frame(&mut b, &mut rx).await.unwrap(),
            Frame::Message(Topic::Sync, Bytes::new())
        );
    }

    #[tokio::test]
    async fn oversize_length_prefix_is_rejected_before_reading() {
        let (_, mut rx) = pair();
        let (mut a, mut b) = tokio::io::duplex(1024);
        let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
        a.write_all(&len.to_be_bytes()).await.unwrap();
        // No body is ever sent: the reader must fail on the prefix alone.
        assert!(matches!(read_frame(&mut b, &mut rx).await, Err(WireError::Oversize(_))));
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        assert!(matches!(read_frame(&mut b, &mut rx).await, Err(WireError::Oversize(_))));
    }

    #[tokio::test]
    async fn too_short_frames_are_rejected() {
        let (_, mut rx) = pair();
        for len in [0u32, 1, 16] {
            let (mut a, mut b) = tokio::io::duplex(1024);
            a.write_all(&len.to_be_bytes()).await.unwrap();
            assert!(matches!(read_frame(&mut b, &mut rx).await, Err(WireError::Malformed(_))));
        }
    }

    #[tokio::test]
    async fn flipped_ciphertext_bit_fails() {
        let (mut tx, mut rx) = pair();
        let mut bytes = seal_message(&mut tx, Topic::Consensus, b"vote").unwrap();
        for pos in [4, 6, bytes.len() - 1] {
            let (mut tx2, mut rx2) = pair();
            let mut frame = seal_message(&mut tx2, Topic::Consensus, b"vote").unwrap();
            frame[pos] ^= 0x04;
            let (mut a, mut b) = tokio::io::duplex(1024);
            a.write_all(&frame).await.unwrap();
            assert!(matches!(
                read_frame(&mut b, &mut rx2).await,
                Err(WireError::Cipher(CipherError::Decrypt))
            ));
        }
        // The length prefix is authenticated too: change it and pad.
        bytes[3] ^= 0x01;
        bytes.push(0);
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&bytes).await.unwrap();
        assert!(read_frame(&mut b, &mut rx).await.is_err());
    }

    #[tokio::test]
    async fn truncated_frame_is_an_error() {
        let (mut tx, mut rx) = pair();
        let bytes = seal_message(&mut tx, Topic::Sync, &[9u8; 100]).unwrap();
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&bytes[..bytes.len() - 5]).await.unwrap();
        drop(a);
        assert!(matches!(read_frame(&mut b, &mut rx).await, Err(WireError::Io(_))));
    }

    #[test]
    fn parse_rejects_garbage_kinds_and_topic_overflow() {
        assert!(parse_frame(vec![]).is_err());
        assert!(parse_frame(vec![9, 1, 2]).is_err());
        assert!(parse_frame(vec![KIND_KEEPALIVE, 1]).is_err());

        let mut big = vec![KIND_TRANSACTIONS];
        big.resize(1 + MAX_TRANSACTIONS_PAYLOAD, 0);
        assert!(parse_frame(big.clone()).is_ok());
        big.push(0);
        assert!(matches!(
            parse_frame(big),
            Err(WireError::TopicLimit { topic: Topic::Transactions, .. })
        ));
    }

    #[test]
    fn limits_cover_protocol_sizes() {
        assert!(max_payload_size(Topic::Transactions) > MAX_TX_SIZE_BYTES);
        assert!(max_payload_size(Topic::Consensus) > MAX_BLOCK_SIZE_BYTES);
        assert!(max_payload_size(Topic::Sync) > MAX_BLOCK_SIZE_BYTES);
        assert!(MAX_FRAME_LEN > max_payload_size(Topic::Sync));
        assert!(u32::try_from(MAX_FRAME_LEN).is_ok());
    }

    /// A received payload keeps its whole allocation alive (`Bytes` shares
    /// it), so the buffer must not be larger than the frame: unclamped
    /// doubling would let a peer pin almost twice the memory it sent.
    #[tokio::test]
    async fn read_body_allocates_exactly_the_frame_length() {
        for len in [1, READ_CHUNK + 1, 8 * 1024 * 1024 + 1] {
            let (mut a, mut b) = tokio::io::duplex(1 << 20);
            let writer =
                tokio::spawn(async move { a.write_all(&vec![5u8; len]).await.map(|()| a) });
            let body = read_body(&mut b, len).await.unwrap();
            assert_eq!(body.len(), len);
            assert_eq!(body.capacity(), len, "{len} byte body");
            assert!(body.iter().all(|&x| x == 5));
            writer.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn plain_messages_need_exact_length() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_plain(&mut a, &[1, 2, 3]).await.unwrap();
        assert_eq!(read_plain_exact(&mut b, 3).await.unwrap(), vec![1, 2, 3]);
        write_plain(&mut a, &[1, 2, 3]).await.unwrap();
        assert!(matches!(read_plain_exact(&mut b, 2).await, Err(WireError::Oversize(3))));
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_plain(&mut a, &[1, 2]).await.unwrap();
        assert!(matches!(read_plain_exact(&mut b, 3).await, Err(WireError::Malformed(_))));
    }
}
