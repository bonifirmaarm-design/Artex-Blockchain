//! Post-quantum signed transactions.

use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_rlp::{Decodable, Encodable, Header, RlpDecodable, RlpEncodable};
use artex_crypto::{CryptoError, Domain, Keypair, PublicKey, Signature};

/// Transaction type byte of the EIP-2718 envelope.
///
/// `0x50` ('P', post-quantum) does not clash with any Ethereum type in use.
pub const PQ_TX_TYPE: u8 = 0x50;

/// Errors from signing, verifying or decoding transactions.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum TxError {
    /// Signature or key problem.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The verifying key does not hash to the claimed sender address.
    #[error("public key does not belong to sender {0}")]
    KeyMismatch(Address),
    /// Malformed encoding.
    #[error("decoding error: {0}")]
    Decode(String),
}

/// The unsigned body of a transaction.
///
/// Fields mirror an Ethereum EIP-1559 transaction (minus the access list), so
/// the EVM consumes them directly and wallets estimate fees the usual way.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Transaction {
    /// Chain id; prevents replay on other networks.
    pub chain_id: u64,
    /// Sender nonce; prevents replay on this network.
    pub nonce: u64,
    /// Tip per gas paid to the block proposer, in wei.
    pub max_priority_fee_per_gas: u128,
    /// Maximum total price per gas (base fee + tip), in wei.
    pub max_fee_per_gas: u128,
    /// Maximum gas this transaction may consume.
    pub gas_limit: u64,
    /// Recipient, or `Create` to deploy a contract.
    pub to: TxKind,
    /// Native coin transferred, in wei.
    pub value: U256,
    /// Call data or contract init code.
    pub input: Bytes,
}

impl Transaction {
    /// The signed message: `PQ_TX_TYPE || rlp([tx, from, public_key | ""])`.
    ///
    /// It is the whole envelope except the signature, so nobody can attach,
    /// strip or swap the public key of a signed transaction: a changed
    /// envelope needs a new signature, and the transaction hash is stable.
    pub fn signing_payload(&self, from: &Address, public_key: Option<&PublicKey>) -> Vec<u8> {
        let key = MaybeKey(public_key);
        let payload_length =
            self.length().saturating_add(from.length()).saturating_add(key.length());
        let mut out = Vec::with_capacity(
            alloy_rlp::length_of_length(payload_length)
                .saturating_add(payload_length)
                .saturating_add(1),
        );
        out.push(PQ_TX_TYPE);
        Header { list: true, payload_length }.encode(&mut out);
        self.encode(&mut out);
        from.encode(&mut out);
        key.encode(&mut out);
        out
    }

    /// Keccak-256 of [`Self::signing_payload`].
    pub fn signing_hash(&self, from: &Address, public_key: Option<&PublicKey>) -> B256 {
        keccak256(self.signing_payload(from, public_key))
    }

    /// Gas price actually paid given the block base fee, or `None` if the
    /// transaction cannot pay the base fee.
    pub fn effective_gas_price(&self, base_fee: u64) -> Option<u128> {
        let base = u128::from(base_fee);
        if self.max_fee_per_gas < base {
            return None;
        }
        let tip = self.max_priority_fee_per_gas.min(self.max_fee_per_gas.saturating_sub(base));
        Some(base.saturating_add(tip))
    }

    /// Sign the transaction.
    ///
    /// With `attach_public_key` the 1952-byte ML-DSA key travels with the
    /// transaction. That is required for an account's first transaction;
    /// the key is then stored on-chain and later transactions omit it.
    pub fn sign(
        self,
        key: &Keypair,
        attach_public_key: bool,
    ) -> Result<SignedTransaction, TxError> {
        let from = key.address();
        let public_key = attach_public_key.then(|| key.public_key());
        let signature =
            key.sign(Domain::Transaction, &self.signing_payload(&from, public_key.as_ref()))?;
        Ok(SignedTransaction { tx: self, from, public_key, signature })
    }
}

/// A transaction with its post-quantum authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransaction {
    /// The transaction body.
    pub tx: Transaction,
    /// Claimed sender. Unlike ECDSA, ML-DSA has no public-key recovery, so
    /// the sender is explicit and checked against the verifying key.
    pub from: Address,
    /// Sender public key; mandatory if none is registered on-chain yet.
    pub public_key: Option<PublicKey>,
    /// ML-DSA-65 signature over [`SignedTransaction::signing_payload`].
    pub signature: Signature,
}

/// Optional public key, RLP-encoded as the empty string when absent.
struct MaybeKey<'a>(Option<&'a PublicKey>);

impl Encodable for MaybeKey<'_> {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        match self.0 {
            Some(pk) => pk.encode(out),
            None => out.put_u8(alloy_rlp::EMPTY_STRING_CODE),
        }
    }
    fn length(&self) -> usize {
        self.0.map_or(1, Encodable::length)
    }
}

fn decode_maybe_key(buf: &mut &[u8]) -> alloy_rlp::Result<Option<PublicKey>> {
    if buf.first() == Some(&alloy_rlp::EMPTY_STRING_CODE) {
        *buf = &buf[1..];
        return Ok(None);
    }
    PublicKey::decode(buf).map(Some)
}

impl SignedTransaction {
    /// Verify the signature with `key`, which must belong to [`Self::from`].
    ///
    /// The caller picks `key`: the attached one, or the key registered
    /// on-chain for the sender (that lookup lives in the execution layer).
    pub fn verify_with(&self, key: &PublicKey) -> Result<(), TxError> {
        if key.address() != self.from {
            return Err(TxError::KeyMismatch(self.from));
        }
        key.verify(Domain::Transaction, &self.signing_payload(), &self.signature)?;
        Ok(())
    }

    /// The message the signature covers: the envelope without the signature
    /// (see [`Transaction::signing_payload`]).
    pub fn signing_payload(&self) -> Vec<u8> {
        self.tx.signing_payload(&self.from, self.public_key.as_ref())
    }

    fn body_payload_len(&self) -> usize {
        self.tx
            .length()
            .saturating_add(self.from.length())
            .saturating_add(MaybeKey(self.public_key.as_ref()).length())
            .saturating_add(self.signature.length())
    }

    fn encode_body(&self, out: &mut dyn alloy_rlp::BufMut) {
        Header { list: true, payload_length: self.body_payload_len() }.encode(out);
        self.tx.encode(out);
        self.from.encode(out);
        MaybeKey(self.public_key.as_ref()).encode(out);
        self.signature.encode(out);
    }

    fn envelope_len(&self) -> usize {
        let payload = self.body_payload_len();
        alloy_rlp::length_of_length(payload).saturating_add(payload).saturating_add(1)
    }

    /// Canonical encoding: `PQ_TX_TYPE || rlp([tx, from, public_key, signature])`.
    pub fn encode_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.envelope_len());
        out.push(PQ_TX_TYPE);
        self.encode_body(&mut out);
        out
    }

    /// Decode from [`Self::encode_bytes`] output.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, TxError> {
        let decode = |e: alloy_rlp::Error| TxError::Decode(e.to_string());
        let (ty, mut buf) = bytes.split_first().ok_or_else(|| TxError::Decode("empty".into()))?;
        if *ty != PQ_TX_TYPE {
            return Err(TxError::Decode(format!("unknown transaction type 0x{ty:02x}")));
        }
        let header = Header::decode(&mut buf).map_err(decode)?;
        if !header.list {
            return Err(decode(alloy_rlp::Error::UnexpectedString));
        }
        if header.payload_length != buf.len() {
            return Err(TxError::Decode("length mismatch or trailing bytes".into()));
        }
        let tx = Transaction::decode(&mut buf).map_err(decode)?;
        let from = Address::decode(&mut buf).map_err(decode)?;
        let public_key = decode_maybe_key(&mut buf).map_err(decode)?;
        let signature = Signature::decode(&mut buf).map_err(decode)?;
        if !buf.is_empty() {
            return Err(TxError::Decode("trailing bytes".into()));
        }
        Ok(Self { tx, from, public_key, signature })
    }

    /// Transaction hash: Keccak-256 of the canonical encoding.
    pub fn hash(&self) -> B256 {
        keccak256(self.encode_bytes())
    }

    /// Size of the canonical encoding in bytes.
    pub fn encoded_len(&self) -> usize {
        self.envelope_len()
    }
}

// Inside blocks a transaction is an RLP byte string holding its typed
// envelope, exactly like EIP-2718 transactions in Ethereum blocks.
impl Encodable for SignedTransaction {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        Header { list: false, payload_length: self.envelope_len() }.encode(out);
        out.put_u8(PQ_TX_TYPE);
        self.encode_body(out);
    }
    fn length(&self) -> usize {
        let len = self.envelope_len();
        alloy_rlp::length_of_length(len).saturating_add(len)
    }
}

impl Decodable for SignedTransaction {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let header = Header::decode(buf)?;
        if header.list {
            return Err(alloy_rlp::Error::UnexpectedList);
        }
        let (payload, rest) =
            buf.split_at_checked(header.payload_length).ok_or(alloy_rlp::Error::InputTooShort)?;
        *buf = rest;
        Self::decode_bytes(payload).map_err(|_| alloy_rlp::Error::Custom("invalid transaction"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GWEI: u128 = 1_000_000_000;

    fn sample(to: Address) -> Transaction {
        Transaction {
            chain_id: 7777,
            nonce: 0,
            max_priority_fee_per_gas: GWEI,
            max_fee_per_gas: 50 * GWEI,
            gas_limit: 100_000,
            to: TxKind::Call(to),
            value: U256::from(12345u64),
            input: Bytes::from_static(b"memo"),
        }
    }

    fn key(n: u8) -> Keypair {
        Keypair::from_seed(&[n; 32])
    }

    #[test]
    fn sign_and_verify() {
        let k = key(1);
        let stx = sample(Address::repeat_byte(9)).sign(&k, true).unwrap();
        assert_eq!(stx.from, k.address());
        stx.verify_with(stx.public_key.as_ref().unwrap()).unwrap();
    }

    #[test]
    fn rejects_key_of_another_account() {
        let stx = sample(Address::ZERO).sign(&key(1), false).unwrap();
        assert_eq!(stx.verify_with(&key(2).public_key()), Err(TxError::KeyMismatch(stx.from)));
    }

    #[test]
    fn rejects_forged_sender() {
        // Mallory signs and claims to be Alice: the address check catches it.
        let mut stx = sample(Address::ZERO).sign(&key(66), true).unwrap();
        stx.from = key(1).address();
        assert!(stx.verify_with(stx.public_key.as_ref().unwrap()).is_err());
        assert!(stx.verify_with(&key(1).public_key()).is_err());
    }

    #[test]
    fn every_field_is_signed() {
        let k = key(1);
        let stx = sample(Address::ZERO).sign(&k, false).unwrap();
        let mutations: Vec<fn(&mut Transaction)> = vec![
            |t| t.chain_id = 1,
            |t| t.nonce = 1,
            |t| t.max_priority_fee_per_gas = 0,
            |t| t.max_fee_per_gas = 1,
            |t| t.gas_limit = 1,
            |t| t.to = TxKind::Create,
            |t| t.value = U256::MAX,
            |t| t.input = Bytes::new(),
        ];
        for (i, mutate) in mutations.into_iter().enumerate() {
            let mut bad = stx.clone();
            mutate(&mut bad.tx);
            assert!(bad.verify_with(&k.public_key()).is_err(), "field {i} not covered");
        }
    }

    #[test]
    fn encoding_roundtrip_is_canonical() {
        let k = key(4);
        for attach in [true, false] {
            for to in [TxKind::Call(Address::repeat_byte(3)), TxKind::Create] {
                let mut tx = sample(Address::ZERO);
                tx.to = to;
                let stx = tx.sign(&k, attach).unwrap();
                let bytes = stx.encode_bytes();
                assert_eq!(bytes.len(), stx.encoded_len());
                let back = SignedTransaction::decode_bytes(&bytes).unwrap();
                assert_eq!(back, stx);
                assert_eq!(back.encode_bytes(), bytes);

                let nested = crate::rlp_encode(&stx);
                assert_eq!(nested.len(), stx.length());
                assert_eq!(crate::rlp_decode_exact::<SignedTransaction>(&nested).unwrap(), stx);
            }
        }
    }

    #[test]
    fn attached_key_costs_its_size() {
        let k = key(4);
        let with = sample(Address::ZERO).sign(&k, true).unwrap().encoded_len();
        let without = sample(Address::ZERO).sign(&k, false).unwrap().encoded_len();
        assert!(with - without >= artex_crypto::PUBLIC_KEY_LEN);
    }

    #[test]
    fn rejects_malformed_envelopes() {
        assert!(SignedTransaction::decode_bytes(&[]).is_err());
        assert!(SignedTransaction::decode_bytes(&[0x02, 0xc0]).is_err());
        assert!(SignedTransaction::decode_bytes(&[PQ_TX_TYPE, 0xc0]).is_err());
        let mut bytes = sample(Address::ZERO).sign(&key(4), false).unwrap().encode_bytes();
        bytes.push(0x00);
        assert!(SignedTransaction::decode_bytes(&bytes).is_err(), "trailing byte accepted");
        bytes.truncate(bytes.len() - 2);
        assert!(SignedTransaction::decode_bytes(&bytes).is_err(), "truncation accepted");
    }

    #[test]
    fn effective_gas_price() {
        let tx = sample(Address::ZERO); // tip 1 gwei, max 50 gwei
        assert_eq!(tx.effective_gas_price(10 * GWEI as u64), Some(11 * GWEI));
        assert_eq!(tx.effective_gas_price(49_500_000_000), Some(50 * GWEI), "tip capped");
        assert_eq!(tx.effective_gas_price(51 * GWEI as u64), None);
    }

    #[test]
    fn hash_differs_from_signing_hash() {
        let stx = sample(Address::ZERO).sign(&key(4), false).unwrap();
        assert_ne!(stx.hash(), keccak256(stx.signing_payload()));
    }

    /// Byte mutations applied at `pos` to probe the decoder.
    fn mutations(bytes: &[u8], pos: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for x in [0x01u8, 0x80, 0xff] {
            let mut b = bytes.to_vec();
            b[pos] ^= x;
            out.push(b);
        }
        for v in [0x00u8, 0x7f, 0x80, 0x81, 0xb7, 0xb8, 0xbf, 0xc0, 0xf7, 0xf8, 0xff] {
            let mut b = bytes.to_vec();
            b[pos] = v;
            out.push(b);
        }
        for v in [0x00u8, 0x80] {
            let mut b = bytes.to_vec();
            b.insert(pos, v);
            out.push(b);
        }
        let mut b = bytes.to_vec();
        b.remove(pos);
        out.push(b);
        out
    }

    /// Hostile bytes around every framing header of a valid envelope: each
    /// mutation either fails to decode or decodes to a transaction whose
    /// canonical encoding is exactly the input, so no transaction has two
    /// accepted encodings (and therefore two hashes).
    #[test]
    fn mutated_envelopes_never_decode_non_canonically() {
        let k = key(4);
        for attach in [false, true] {
            let stx = sample(Address::repeat_byte(3)).sign(&k, attach).unwrap();
            let good = stx.encode_bytes();
            let key_off = 1
                + alloy_rlp::length_of_length(stx.body_payload_len())
                + stx.tx.length()
                + stx.from.length();
            let sig_off = key_off + MaybeKey(stx.public_key.as_ref()).length();
            let positions = (0..key_off + 4)
                .chain(sig_off.saturating_sub(2)..sig_off + 4)
                .chain(good.len() - 3..good.len());
            for pos in positions {
                for bytes in mutations(&good, pos) {
                    if let Ok(decoded) = SignedTransaction::decode_bytes(&bytes) {
                        assert_eq!(decoded.encode_bytes(), bytes, "pos {pos}");
                    }
                    let nested = crate::rlp_encode(bytes.as_slice());
                    if let Ok(decoded) = crate::rlp_decode_exact::<SignedTransaction>(&nested) {
                        assert_eq!(crate::rlp_encode(&decoded), nested, "nested pos {pos}");
                    }
                }
            }
        }
    }

    #[test]
    fn huge_length_prefixes_are_rejected() {
        for bytes in [
            vec![PQ_TX_TYPE, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            vec![PQ_TX_TYPE, 0xfb, 0x7f, 0xff, 0xff, 0xff],
            vec![PQ_TX_TYPE, 0xf8, 0x38],
        ] {
            assert!(SignedTransaction::decode_bytes(&bytes).is_err());
        }
        let nested = [0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, PQ_TX_TYPE];
        assert!(crate::rlp_decode_exact::<SignedTransaction>(&nested).is_err());
    }

    /// Regression (audit): the signature used to cover `0x50 || rlp(tx)` only,
    /// so anyone could attach a sender's public (registered) key to a later
    /// transaction, or strip an attached key, and get a second valid envelope
    /// under a new hash (charging the sender the key-registration gas again).
    /// The signed message is now the whole envelope minus the signature.
    #[test]
    fn third_party_cannot_attach_a_key_to_a_signed_transaction() {
        let alice = key(1);
        let original = sample(Address::ZERO).sign(&alice, false).unwrap();
        let mut mutated = original.clone();
        mutated.public_key = Some(alice.public_key());
        assert_ne!(mutated.hash(), original.hash());
        assert!(
            mutated.verify_with(mutated.public_key.as_ref().unwrap()).is_err(),
            "a third party re-encoded the transaction under a new hash and it still verifies"
        );

        // Stripping an attached key is caught the same way.
        let first = sample(Address::ZERO).sign(&alice, true).unwrap();
        first.verify_with(&alice.public_key()).unwrap();
        let mut stripped = first.clone();
        stripped.public_key = None;
        assert!(stripped.verify_with(&alice.public_key()).is_err());

        // The sender is bound too (a key always maps to one address, but the
        // payload must not depend on that argument alone).
        assert_ne!(
            first.tx.signing_payload(&alice.address(), None),
            first.tx.signing_payload(&Address::ZERO, None)
        );
    }
}
