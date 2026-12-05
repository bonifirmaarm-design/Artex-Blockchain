//! Write-ahead log of our own signed messages.
//!
//! Before a validator broadcasts a proposal or a vote it appends the message
//! and its lock state here and waits for `fsync`. After a crash the state
//! machine replays the log, so it re-sends exactly what it signed before and
//! never signs a conflicting message for the same `(height, round, step)`.
//!
//! File format: a sequence of frames `len: u32 BE || keccak256(payload)[..4]
//! || payload`, where `payload` is a [`WalRecord`] encoding. A damaged frame
//! at the very end of the file is a write torn by the crash: it was never
//! acknowledged, so nothing was broadcast, and it is cut off. Damage anywhere
//! else is reported as corruption and the node refuses to start.

use crate::machine::LockState;
use crate::message::{ConsensusMessage, Decision, MAX_MESSAGE_BYTES, encode_list, list_length};
use alloy_rlp::{BufMut, Decodable, Encodable};
use artex_crypto::keccak256;
use artex_primitives::{B256, Block, Bytes};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Name of the log file inside the configured directory.
pub const WAL_FILE_NAME: &str = "consensus.wal";

const SIGNED_TAG: u8 = 0x01;
const BLOCK_TAG: u8 = 0x02;
const DECISION_TAG: u8 = 0x03;
const FRAME_HEADER_LEN: usize = 8;
/// Largest record accepted when reading the log back.
const MAX_RECORD_BYTES: usize = MAX_MESSAGE_BYTES.saturating_add(4096);

/// WAL failures.
#[derive(Debug, thiserror::Error)]
pub enum WalError {
    /// The file system reported an error.
    #[error("WAL I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The log is damaged before its last record.
    #[error("WAL corrupted at byte {offset}: {reason}")]
    Corrupted {
        /// Offset of the damaged frame.
        offset: u64,
        /// What is wrong with it.
        reason: String,
    },
    /// A record is too large to be framed.
    #[error("WAL record too large: {0} bytes")]
    TooLarge(usize),
}

/// One entry of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalRecord {
    /// A proposal or vote we signed, with the lock state at signing time.
    Signed {
        /// Locked and valid values when the message was signed.
        lock: LockState,
        /// The signed message, exactly as broadcast.
        message: ConsensusMessage,
    },
    /// A block we locked on or consider valid, so it can be re-proposed
    /// after a restart.
    Block {
        /// Height of the block.
        height: u64,
        /// The block.
        block: Box<Block>,
    },
    /// The last committed block and its certificate, kept so that lagging
    /// peers can still be helped after a restart.
    Decision(Box<Decision>),
}

impl WalRecord {
    /// Height the record belongs to.
    pub fn height(&self) -> u64 {
        match self {
            Self::Signed { lock, .. } => lock.height,
            Self::Block { height, .. } => *height,
            Self::Decision(d) => d.certificate.height,
        }
    }

    /// Encoding stored in a frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Signed { lock, message } => {
                out.push(SIGNED_TAG);
                let msg = Bytes::from(message.encode());
                encode_list(&[lock, &msg], &mut out);
            }
            Self::Block { height, block } => {
                out.push(BLOCK_TAG);
                encode_list(&[height, block.as_ref()], &mut out);
            }
            Self::Decision(d) => {
                out.push(DECISION_TAG);
                encode_list(&[d.as_ref()], &mut out);
            }
        }
        out
    }

    /// Decode a record written by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, alloy_rlp::Error> {
        let (&tag, body) = bytes.split_first().ok_or(alloy_rlp::Error::InputTooShort)?;
        let mut buf = body;
        let mut payload = alloy_rlp::Header::decode_bytes(&mut buf, true)?;
        if !buf.is_empty() {
            return Err(alloy_rlp::Error::Custom("trailing bytes after WAL record"));
        }
        let record = match tag {
            SIGNED_TAG => {
                let lock = LockState::decode(&mut payload)?;
                let msg = Bytes::decode(&mut payload)?;
                let message = ConsensusMessage::decode(&msg)
                    .map_err(|_| alloy_rlp::Error::Custom("invalid message in WAL record"))?;
                if message.height() != lock.height {
                    return Err(alloy_rlp::Error::Custom("WAL record height mismatch"));
                }
                Self::Signed { lock, message }
            }
            BLOCK_TAG => {
                let height = u64::decode(&mut payload)?;
                let block = Block::decode(&mut payload)?;
                Self::Block { height, block: Box::new(block) }
            }
            DECISION_TAG => Self::Decision(Box::new(Decision::decode(&mut payload)?)),
            _ => return Err(alloy_rlp::Error::Custom("unknown WAL record type")),
        };
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::Custom("trailing fields in WAL record"));
        }
        Ok(record)
    }
}

/// `Option<(round, block_hash)>` as an RLP list of zero or two elements.
struct OptLock(Option<(u32, B256)>);

impl Encodable for OptLock {
    fn encode(&self, out: &mut dyn BufMut) {
        match &self.0 {
            Some((r, h)) => encode_list(&[r, h], out),
            None => encode_list(&[], out),
        }
    }
    fn length(&self) -> usize {
        match &self.0 {
            Some((r, h)) => list_length(&[r, h]),
            None => list_length(&[]),
        }
    }
}

impl Decodable for OptLock {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = alloy_rlp::Header::decode_bytes(buf, true)?;
        if payload.is_empty() {
            return Ok(Self(None));
        }
        let round = u32::decode(&mut payload)?;
        let hash = B256::decode(&mut payload)?;
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::Custom("trailing fields in lock"));
        }
        Ok(Self(Some((round, hash))))
    }
}

impl Encodable for LockState {
    fn encode(&self, out: &mut dyn BufMut) {
        encode_list(&[&self.height, &OptLock(self.locked), &OptLock(self.valid)], out);
    }
    fn length(&self) -> usize {
        list_length(&[&self.height, &OptLock(self.locked), &OptLock(self.valid)])
    }
}

impl Decodable for LockState {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = alloy_rlp::Header::decode_bytes(buf, true)?;
        let height = u64::decode(&mut payload)?;
        let locked = OptLock::decode(&mut payload)?.0;
        let valid = OptLock::decode(&mut payload)?.0;
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::Custom("trailing fields in lock state"));
        }
        Ok(Self { height, locked, valid })
    }
}

/// The append-only log file.
#[derive(Debug)]
pub struct Wal {
    file: File,
    path: PathBuf,
}

impl Wal {
    /// Open (or create) the log in `dir` and read back every record.
    ///
    /// A torn last frame is truncated away; damage before the end is an error.
    pub fn open(dir: &Path) -> Result<(Self, Vec<WalRecord>), WalError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(WAL_FILE_NAME);
        let mut file =
            OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let (records, good_len) = parse(&data)?;
        if good_len < data.len() {
            tracing::warn!(
                path = %path.display(),
                dropped = data.len().saturating_sub(good_len),
                "truncating torn write at the end of the consensus WAL"
            );
            file.set_len(u64::try_from(good_len).unwrap_or(u64::MAX))?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;
        // Make the file's directory entry durable too (best effort: not every
        // platform can open a directory).
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok((Self { file, path }, records))
    }

    /// Append a record and wait until it is on disk.
    pub fn append(&mut self, record: &WalRecord) -> Result<(), WalError> {
        let payload = record.encode();
        if payload.len() > MAX_RECORD_BYTES {
            return Err(WalError::TooLarge(payload.len()));
        }
        let len = u32::try_from(payload.len()).map_err(|_| WalError::TooLarge(payload.len()))?;
        let mut frame = Vec::with_capacity(payload.len().saturating_add(FRAME_HEADER_LEN));
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&checksum(&payload));
        frame.extend_from_slice(&payload);
        self.file.write_all(&frame)?;
        self.file.sync_data()?;
        Ok(())
    }

    /// Drop every record. Called once a height is committed by the
    /// application: we never sign at a committed height again.
    pub fn clear(&mut self) -> Result<(), WalError> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.sync_all()?;
        Ok(())
    }

    /// Path of the log file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn checksum(payload: &[u8]) -> [u8; 4] {
    let h = keccak256(payload);
    [h[0], h[1], h[2], h[3]]
}

/// Parse frames; returns the records and the length of the valid prefix.
fn parse(data: &[u8]) -> Result<(Vec<WalRecord>, usize), WalError> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while let Some(rest) = data.get(pos..).filter(|r| !r.is_empty()) {
        match parse_frame(rest) {
            Ok((record, len)) => {
                records.push(record);
                pos = pos.saturating_add(len);
            }
            Err(reason) => {
                if is_torn_tail(rest, &reason) {
                    break;
                }
                return Err(WalError::Corrupted {
                    offset: u64::try_from(pos).unwrap_or(u64::MAX),
                    reason: reason.to_string(),
                });
            }
        }
    }
    Ok((records, pos))
}

#[derive(Debug)]
enum FrameError {
    /// The frame extends past the end of the file.
    Short,
    /// The frame is complete but damaged.
    Damaged(&'static str),
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Short => f.write_str("truncated frame"),
            Self::Damaged(why) => f.write_str(why),
        }
    }
}

fn parse_frame(rest: &[u8]) -> Result<(WalRecord, usize), FrameError> {
    let header = rest.get(..FRAME_HEADER_LEN).ok_or(FrameError::Short)?;
    let len = usize::try_from(u32::from_be_bytes([header[0], header[1], header[2], header[3]]))
        .unwrap_or(usize::MAX);
    let sum = [header[4], header[5], header[6], header[7]];
    if len == 0 {
        return Err(FrameError::Damaged("empty frame"));
    }
    if len > MAX_RECORD_BYTES {
        return Err(FrameError::Damaged("frame length out of range"));
    }
    let end = FRAME_HEADER_LEN.saturating_add(len);
    let payload = rest.get(FRAME_HEADER_LEN..end).ok_or(FrameError::Short)?;
    if checksum(payload) != sum {
        return Err(FrameError::Damaged("checksum mismatch"));
    }
    let record =
        WalRecord::decode(payload).map_err(|_| FrameError::Damaged("undecodable record"))?;
    Ok((record, end))
}

/// A damaged frame is a torn write if nothing valid could follow it: it runs
/// past the end of the file, it is the last frame, or the rest is zeros
/// (some file systems extend the file before the data reaches the disk).
fn is_torn_tail(rest: &[u8], reason: &FrameError) -> bool {
    if matches!(reason, FrameError::Short) || rest.iter().all(|b| *b == 0) {
        return true;
    }
    let Some(header) = rest.get(..4) else { return true };
    let len = usize::try_from(u32::from_be_bytes([header[0], header[1], header[2], header[3]]))
        .unwrap_or(usize::MAX);
    FRAME_HEADER_LEN.saturating_add(len) >= rest.len()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;
    use crate::message::SignedVote;
    use artex_crypto::Keypair;
    use artex_primitives::{
        Bloom, Header, ProposedBlock, Vote, VoteKind, rlp_decode_exact, tx_root,
    };

    fn vote_record(round: u32) -> WalRecord {
        let key = Keypair::from_seed(&[1; 32]);
        let vote = Vote {
            kind: VoteKind::Prevote,
            chain_id: 7,
            height: 3,
            round,
            block_hash: B256::repeat_byte(9),
        };
        WalRecord::Signed {
            lock: LockState { height: 3, locked: Some((round, B256::repeat_byte(9))), valid: None },
            message: SignedVote::sign(vote, 0, &key).unwrap().into(),
        }
    }

    fn block_record() -> WalRecord {
        let key = Keypair::from_seed(&[1; 32]);
        let header = Header {
            chain_id: 7,
            parent_hash: B256::ZERO,
            number: 3,
            timestamp_ms: 1,
            proposer: key.address(),
            validators_hash: B256::ZERO,
            state_root: B256::ZERO,
            tx_root: tx_root(&[]),
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: 1,
            base_fee_per_gas: 1,
            extra_data: Bytes::new(),
        };
        let block = ProposedBlock { header, transactions: vec![] }.seal(&key).unwrap();
        WalRecord::Block { height: 3, block: Box::new(block) }
    }

    #[test]
    fn records_roundtrip() {
        for r in [vote_record(0), vote_record(4), block_record()] {
            assert_eq!(WalRecord::decode(&r.encode()).unwrap(), r);
        }
        let none = LockState { height: 1, locked: None, valid: Some((2, B256::ZERO)) };
        assert_eq!(rlp_decode_exact::<LockState>(&artex_primitives::rlp_encode(&none)), Ok(none));
    }

    #[test]
    fn records_reject_garbage() {
        assert!(WalRecord::decode(&[]).is_err());
        assert!(WalRecord::decode(&[9, 0xc0]).is_err());
        let mut bytes = vote_record(1).encode();
        bytes.push(0);
        assert!(WalRecord::decode(&bytes).is_err());
        let bytes = vote_record(1).encode();
        for len in 0..bytes.len() {
            assert!(WalRecord::decode(&bytes[..len]).is_err());
        }
    }

    #[test]
    fn append_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, records) = Wal::open(dir.path()).unwrap();
        assert!(records.is_empty());
        let written = [vote_record(0), block_record(), vote_record(1)];
        for r in &written {
            wal.append(r).unwrap();
        }
        drop(wal);
        let (_, records) = Wal::open(dir.path()).unwrap();
        assert_eq!(records, written);
    }

    #[test]
    fn clear_empties_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        wal.append(&vote_record(0)).unwrap();
        wal.clear().unwrap();
        wal.append(&vote_record(5)).unwrap();
        drop(wal);
        let (_, records) = Wal::open(dir.path()).unwrap();
        assert_eq!(records, [vote_record(5)]);
    }

    #[test]
    fn torn_tail_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        wal.append(&vote_record(0)).unwrap();
        wal.append(&vote_record(1)).unwrap();
        let path = wal.path().to_path_buf();
        drop(wal);
        let full = std::fs::read(&path).unwrap();
        let one = full.len() / 2;
        // Every possible cut inside the second frame loses only that frame.
        for cut in [one + 1, one + 7, one + 8, full.len() - 1] {
            std::fs::write(&path, &full[..cut]).unwrap();
            let (mut wal, records) = Wal::open(dir.path()).unwrap();
            assert_eq!(records, [vote_record(0)], "cut {cut}");
            // The log stays appendable after truncation.
            wal.append(&vote_record(2)).unwrap();
            drop(wal);
            let (_, records) = Wal::open(dir.path()).unwrap();
            assert_eq!(records, [vote_record(0), vote_record(2)]);
        }
    }

    #[test]
    fn zero_filled_tail_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        wal.append(&vote_record(0)).unwrap();
        let path = wal.path().to_path_buf();
        drop(wal);
        let mut data = std::fs::read(&path).unwrap();
        data.extend(vec![0u8; 5000]);
        std::fs::write(&path, &data).unwrap();
        let (_, records) = Wal::open(dir.path()).unwrap();
        assert_eq!(records, [vote_record(0)]);
    }

    #[test]
    fn damaged_last_frame_is_torn() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        wal.append(&vote_record(0)).unwrap();
        wal.append(&vote_record(1)).unwrap();
        let path = wal.path().to_path_buf();
        drop(wal);
        let mut data = std::fs::read(&path).unwrap();
        let last = data.len() - 10;
        data[last] ^= 0xff;
        std::fs::write(&path, &data).unwrap();
        let (_, records) = Wal::open(dir.path()).unwrap();
        assert_eq!(records, [vote_record(0)]);
    }

    #[test]
    fn damage_in_the_middle_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (mut wal, _) = Wal::open(dir.path()).unwrap();
        for r in 0..3 {
            wal.append(&vote_record(r)).unwrap();
        }
        let path = wal.path().to_path_buf();
        drop(wal);
        let mut data = std::fs::read(&path).unwrap();
        data[20] ^= 0xff;
        std::fs::write(&path, &data).unwrap();
        assert!(matches!(Wal::open(dir.path()), Err(WalError::Corrupted { offset: 0, .. })));
    }

    #[test]
    fn garbage_file_never_panics() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(WAL_FILE_NAME);
        let mut seed = 7u64;
        for len in [1usize, 7, 8, 9, 64, 1000] {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (seed >> 33) as u8
                })
                .collect();
            std::fs::write(&path, &data).unwrap();
            let _ = Wal::open(dir.path());
        }
    }
}
