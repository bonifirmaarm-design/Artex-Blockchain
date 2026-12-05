//! Cross-implementation test vectors for `@artex/sdk`.
//!
//! Everything here is produced by the Rust reference code (`artex-crypto`,
//! `artex-primitives`, `alloy-rlp`); the TypeScript SDK must reproduce every
//! byte. Run from `sdk/`:
//!
//! ```text
//! cargo run --release --manifest-path vectors/Cargo.toml > test/vectors.json
//! ```

use alloy_rlp::{Encodable, Header};
use artex_crypto::{Domain, Keypair, PublicKey, Signature, keccak256};
use artex_primitives::{
    Address, Bytes, KEY_REGISTRY_ADDRESS, ML_DSA_VERIFY_PRECOMPILE, PQ_TX_TYPE, SignedTransaction,
    Transaction, TxKind, U256, key_commitment, key_registry_slot, rlp_encode,
};
use serde_json::{Map, Value, json};

const GWEI: u128 = 1_000_000_000;

fn hx(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn seed_of(label: &str) -> [u8; 32] {
    keccak256(label.as_bytes()).0
}

fn pattern(len: usize, mul: usize, add: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * mul + add) % 256) as u8).collect()
}

fn domains() -> [(&'static str, Domain); 5] {
    [
        ("TX", Domain::Transaction),
        ("BLOCK", Domain::BlockProposal),
        ("VOTE", Domain::ConsensusVote),
        ("P2P", Domain::PeerHandshake),
        ("MESSAGE", Domain::Message),
    ]
}

// ---------------------------------------------------------------- RLP ----

/// A generic RLP item, encoded with `alloy_rlp` primitives only.
enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

impl Item {
    fn payload_len(&self) -> usize {
        match self {
            Item::Bytes(b) => b.as_slice().length(),
            Item::List(items) => items.iter().map(Item::length).sum(),
        }
    }

    fn json(&self) -> Value {
        match self {
            Item::Bytes(b) => Value::String(hx(b)),
            Item::List(items) => Value::Array(items.iter().map(Item::json).collect()),
        }
    }
}

impl Encodable for Item {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        match self {
            Item::Bytes(b) => b.as_slice().encode(out),
            Item::List(items) => {
                Header { list: true, payload_length: self.payload_len() }.encode(out);
                for item in items {
                    item.encode(out);
                }
            }
        }
    }
    fn length(&self) -> usize {
        match self {
            Item::Bytes(b) => b.as_slice().length(),
            Item::List(_) => {
                let p = self.payload_len();
                alloy_rlp::length_of_length(p) + p
            }
        }
    }
}

fn rlp_vectors() -> Value {
    let mut uints = Vec::new();
    let u64s: [u64; 10] = [0, 1, 0x7f, 0x80, 0xff, 0x100, 0x400, 0xffff_ffff, 1 << 32, u64::MAX];
    for v in u64s {
        uints.push(json!({ "bits": 64, "value": v.to_string(), "encoded": hx(rlp_encode(&v)) }));
    }
    for v in [u128::from(u64::MAX) + 1, 50 * GWEI, u128::MAX] {
        uints.push(json!({ "bits": 128, "value": v.to_string(), "encoded": hx(rlp_encode(&v)) }));
    }
    for v in
        [U256::ZERO, U256::from(1u64) << 128, U256::from(10u64).pow(U256::from(18u64)), U256::MAX]
    {
        uints.push(json!({ "bits": 256, "value": v.to_string(), "encoded": hx(rlp_encode(&v)) }));
    }

    let strings: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x01],
        vec![0x7f],
        vec![0x80],
        vec![0xff],
        b"dog".to_vec(),
        pattern(55, 3, 1),
        pattern(56, 5, 2),
        pattern(255, 7, 3),
        pattern(256, 11, 4),
        pattern(1024, 13, 5),
        pattern(70_000, 17, 6),
    ];
    let strings: Vec<Value> = strings
        .into_iter()
        .map(|s| {
            let enc = rlp_encode(s.as_slice());
            if s.len() > 2048 {
                // Large items are summarised to keep the file small: the
                // SDK regenerates the content from the pattern parameters.
                json!({
                    "pattern": { "length": s.len(), "mul": 17, "add": 6 },
                    "encodedLength": enc.len(),
                    "encodedPrefix": hx(&enc[..8]),
                    "encodedKeccak": hx(keccak256(&enc)),
                })
            } else {
                json!({ "value": hx(&s), "encoded": hx(&enc) })
            }
        })
        .collect();

    use Item::{Bytes as B, List as L};
    let lists = [
        L(vec![]),
        L(vec![B(b"cat".to_vec()), B(b"dog".to_vec())]),
        L(vec![L(vec![]), L(vec![L(vec![])]), L(vec![L(vec![]), L(vec![L(vec![])])])]),
        L(vec![B(vec![]), B(vec![0x00]), B(vec![0x80]), L(vec![B(vec![0x7f])])]),
        L(vec![B(pattern(30, 1, 0)), B(pattern(30, 1, 100))]),
        L(vec![B(pattern(1952, 3, 9)), B(pattern(3309, 5, 1))]),
    ];
    let lists: Vec<Value> =
        lists.iter().map(|l| json!({ "value": l.json(), "encoded": hx(rlp_encode(l)) })).collect();

    json!({ "uints": uints, "strings": strings, "lists": lists })
}

// --------------------------------------------------------------- keys ----

fn key_vectors() -> Value {
    let seeds: Vec<(&str, [u8; 32])> = vec![
        ("zero", [0u8; 32]),
        ("ones", [1u8; 32]),
        ("counting", core::array::from_fn(|i| i as u8)),
        ("ff", [0xffu8; 32]),
        ("hashed", seed_of("artex-sdk-vectors/key")),
    ];
    let keys: Vec<Value> = seeds
        .into_iter()
        .map(|(name, seed)| {
            let k = Keypair::from_seed(&seed);
            let addr = k.address();
            json!({
                "name": name,
                "seed": hx(seed),
                "publicKey": hx(k.public_key().as_bytes()),
                "address": hx(addr),
                "addressChecksum": addr.to_checksum(None),
                "keyRegistrySlot": hx(key_registry_slot(&addr).to_be_bytes::<32>()),
                "keyCommitment": hx(key_commitment(&k.public_key()).to_be_bytes::<32>()),
            })
        })
        .collect();
    Value::Array(keys)
}

fn message_vectors() -> Value {
    let key = Keypair::from_seed(&[1u8; 32]);
    let other = Keypair::from_seed(&[2u8; 32]);
    let messages: Vec<Vec<u8>> = vec![vec![], b"hello artex".to_vec(), pattern(1000, 7, 0)];
    let mut out = Vec::new();
    for msg in &messages {
        for (dname, domain) in domains() {
            let sig = key.sign(domain, msg).expect("sign");
            // Sanity: the signature verifies only in its own domain.
            for (_, d2) in domains() {
                assert_eq!(key.public_key().verify(d2, msg, &sig).is_ok(), d2 == domain);
            }
            assert!(other.public_key().verify(domain, msg, &sig).is_err());
            out.push(json!({
                "seed": hx([1u8; 32]),
                "domain": dname,
                "message": hx(msg),
                "signature": hx(sig.as_bytes()),
            }));
        }
    }
    Value::Array(out)
}

// -------------------------------------------------------- transactions ----

struct Case {
    name: &'static str,
    seed: [u8; 32],
    attach: bool,
    tx: Transaction,
    /// Input is `pattern(len, mul, add)`; blobs are summarised in the output.
    input_pattern: Option<(usize, usize, usize)>,
}

fn base_tx() -> Transaction {
    Transaction {
        chain_id: 7777,
        nonce: 0,
        max_priority_fee_per_gas: GWEI,
        max_fee_per_gas: 50 * GWEI,
        gas_limit: 21_000,
        to: TxKind::Call(Address::repeat_byte(0x09)),
        value: U256::from(10u64).pow(U256::from(18u64)),
        input: Bytes::new(),
    }
}

fn cases() -> Vec<Case> {
    let ones = [1u8; 32];
    let deployer = seed_of("artex-sdk-vectors/deployer");
    // A minimal init code: returns an empty runtime.
    let init_code =
        hex::decode("6080604052348015600f57600080fd5b50603f80601d6000396000f3fe").unwrap();
    // ERC-20 transfer(0x...05, 1000)
    let mut erc20 = hex::decode("a9059cbb").unwrap();
    erc20.extend_from_slice(&[0u8; 12]);
    erc20.extend_from_slice(&[0x05; 20]);
    erc20.extend_from_slice(&U256::from(1000u64).to_be_bytes::<32>());

    vec![
        Case {
            name: "transfer-first-tx-with-key",
            seed: ones,
            attach: true,
            tx: base_tx(),
            input_pattern: None,
        },
        Case {
            name: "transfer-without-key",
            seed: ones,
            attach: false,
            tx: Transaction {
                nonce: 1,
                value: U256::from(12345u64),
                input: Bytes::from_static(b"memo"),
                ..base_tx()
            },
            input_pattern: None,
        },
        Case {
            name: "contract-creation-with-key",
            seed: deployer,
            attach: true,
            tx: Transaction {
                to: TxKind::Create,
                value: U256::ZERO,
                gas_limit: 500_000,
                input: init_code.clone().into(),
                ..base_tx()
            },
            input_pattern: None,
        },
        Case {
            name: "contract-creation-without-key",
            seed: deployer,
            attach: false,
            tx: Transaction {
                nonce: 5,
                to: TxKind::Create,
                value: U256::from(1u64),
                gas_limit: 1_000_000,
                input: init_code.into(),
                ..base_tx()
            },
            input_pattern: None,
        },
        Case {
            name: "erc20-call",
            seed: seed_of("artex-sdk-vectors/erc20"),
            attach: false,
            tx: Transaction {
                nonce: 0x80,
                max_priority_fee_per_gas: 0x7f,
                max_fee_per_gas: 0x100,
                gas_limit: 65_000,
                to: TxKind::Call(Address::repeat_byte(0xaa)),
                value: U256::ZERO,
                input: erc20.into(),
                ..base_tx()
            },
            input_pattern: None,
        },
        Case {
            name: "zero-values-with-key",
            seed: [0u8; 32],
            attach: true,
            tx: Transaction {
                chain_id: 0,
                nonce: 0,
                max_priority_fee_per_gas: 0,
                max_fee_per_gas: 0,
                gas_limit: 0,
                to: TxKind::Call(Address::ZERO),
                value: U256::ZERO,
                input: Bytes::new(),
            },
            input_pattern: None,
        },
        Case {
            name: "max-values",
            seed: [0xffu8; 32],
            attach: false,
            tx: Transaction {
                chain_id: u64::MAX,
                nonce: u64::MAX,
                max_priority_fee_per_gas: u128::MAX,
                max_fee_per_gas: u128::MAX,
                gas_limit: u64::MAX,
                to: TxKind::Call(Address::repeat_byte(0xff)),
                value: U256::MAX,
                input: pattern(200, 3, 7).into(),
            },
            input_pattern: None,
        },
        Case {
            name: "large-deployment-with-key",
            seed: deployer,
            attach: true,
            tx: Transaction {
                nonce: 2,
                to: TxKind::Create,
                value: U256::ZERO,
                gas_limit: 15_000_000,
                input: pattern(70_000, 31, 11).into(),
                ..base_tx()
            },
            input_pattern: Some((70_000, 31, 11)),
        },
    ]
}

fn quantity(v: impl ToString) -> Value {
    Value::String(v.to_string())
}

fn tx_json(tx: &Transaction, input_pattern: Option<(usize, usize, usize)>) -> Value {
    let mut m = Map::new();
    m.insert("chainId".into(), quantity(tx.chain_id));
    m.insert("nonce".into(), quantity(tx.nonce));
    m.insert("maxPriorityFeePerGas".into(), quantity(tx.max_priority_fee_per_gas));
    m.insert("maxFeePerGas".into(), quantity(tx.max_fee_per_gas));
    m.insert("gasLimit".into(), quantity(tx.gas_limit));
    m.insert(
        "to".into(),
        match tx.to {
            TxKind::Call(a) => Value::String(hx(a)),
            TxKind::Create => Value::Null,
        },
    );
    m.insert("value".into(), quantity(tx.value));
    match input_pattern {
        Some((length, mul, add)) => {
            m.insert("inputPattern".into(), json!({ "length": length, "mul": mul, "add": add }));
        }
        None => {
            m.insert("input".into(), Value::String(hx(&tx.input)));
        }
    }
    Value::Object(m)
}

fn transaction_vectors() -> Value {
    let mut out = Vec::new();
    for case in cases() {
        let key = Keypair::from_seed(&case.seed);
        let payload = case.tx.signing_payload();
        let stx = case.tx.clone().sign(&key, case.attach).expect("sign");
        stx.verify_with(&key.public_key()).expect("verify");
        let envelope = stx.encode_bytes();
        let back = SignedTransaction::decode_bytes(&envelope).expect("decode");
        assert_eq!(back, stx);
        assert_eq!(envelope.len(), stx.encoded_len());
        assert_eq!(payload[0], PQ_TX_TYPE);

        let mut m = Map::new();
        m.insert("name".into(), json!(case.name));
        m.insert("seed".into(), json!(hx(case.seed)));
        m.insert("from".into(), json!(hx(key.address())));
        m.insert("attachPublicKey".into(), json!(case.attach));
        m.insert("tx".into(), tx_json(&case.tx, case.input_pattern));
        m.insert("signingHash".into(), json!(hx(case.tx.signing_hash())));
        m.insert("signature".into(), json!(hx(stx.signature.as_bytes())));
        m.insert("envelopeLength".into(), json!(envelope.len()));
        m.insert("hash".into(), json!(hx(stx.hash())));
        if case.input_pattern.is_some() {
            // Summarised: the signature covers the payload and the hash
            // covers the envelope, so both still pin every byte.
            m.insert("rlpTxKeccak".into(), json!(hx(keccak256(rlp_encode(&case.tx)))));
            m.insert("signingPayloadLength".into(), json!(payload.len()));
            m.insert("envelopePrefix".into(), json!(hx(&envelope[..8])));
        } else {
            m.insert("rlpTx".into(), json!(hx(rlp_encode(&case.tx))));
            m.insert("signingPayload".into(), json!(hx(&payload)));
            m.insert("envelope".into(), json!(hx(&envelope)));
        }
        out.push(Value::Object(m));
    }
    Value::Array(out)
}

// ------------------------------------------------- malformed envelopes ----

fn s(bytes: &[u8]) -> Vec<u8> {
    rlp_encode(bytes)
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload = items.concat();
    let mut out = Vec::new();
    Header { list: true, payload_length: payload.len() }.encode(&mut out);
    out.extend_from_slice(&payload);
    out
}

struct Parts {
    tx: Vec<Vec<u8>>,
    from: Vec<u8>,
    key: Vec<u8>,
    sig: Vec<u8>,
}

impl Parts {
    fn of(stx: &SignedTransaction) -> Self {
        let t = &stx.tx;
        Self {
            tx: vec![
                rlp_encode(&t.chain_id),
                rlp_encode(&t.nonce),
                rlp_encode(&t.max_priority_fee_per_gas),
                rlp_encode(&t.max_fee_per_gas),
                rlp_encode(&t.gas_limit),
                rlp_encode(&t.to),
                rlp_encode(&t.value),
                rlp_encode(&t.input),
            ],
            from: rlp_encode(&stx.from),
            key: match &stx.public_key {
                Some(pk) => rlp_encode(pk),
                None => vec![alloy_rlp::EMPTY_STRING_CODE],
            },
            sig: rlp_encode(&stx.signature),
        }
    }

    fn body(&self) -> Vec<u8> {
        list(&[list(&self.tx), self.from.clone(), self.key.clone(), self.sig.clone()])
    }

    fn envelope(&self) -> Vec<u8> {
        let mut out = vec![PQ_TX_TYPE];
        out.extend(self.body());
        out
    }
}

fn malformed_vectors() -> Value {
    let key = Keypair::from_seed(&[1u8; 32]);
    let tx = Transaction { nonce: 1, input: Bytes::from_static(b"memo"), ..base_tx() };
    let stx = tx.clone().sign(&key, false).expect("sign");
    let stx_key = tx.sign(&key, true).expect("sign");
    let good = stx.encode_bytes();

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let base = || Parts::of(&stx);
    let with = |f: &dyn Fn(&mut Parts)| {
        let mut p = Parts::of(&stx);
        f(&mut p);
        p.envelope()
    };

    let rebuilt = base().envelope();
    assert_eq!(rebuilt, good, "manual builder must match the canonical encoding");
    cases.push(("canonical-rebuild", rebuilt));
    cases.push(("canonical-rebuild-with-key", Parts::of(&stx_key).envelope()));
    cases.push(("empty", vec![]));
    cases.push(("type-byte-only", vec![PQ_TX_TYPE]));
    cases.push(("type-and-empty-list", vec![PQ_TX_TYPE, 0xc0]));
    let mut wrong_type = good.clone();
    wrong_type[0] = 0x02;
    cases.push(("wrong-type-byte", wrong_type));
    cases.push(("untyped-body", base().body()));
    let mut trailing = good.clone();
    trailing.push(0x00);
    cases.push(("trailing-byte", trailing));
    cases.push(("truncated-by-one", good[..good.len() - 1].to_vec()));
    cases.push(("truncated-to-half", good[..good.len() / 2].to_vec()));
    {
        let body = base().body();
        let h = Header::decode(&mut body.as_slice()).unwrap();
        let payload = &body[body.len() - h.payload_length..];
        let mut out = vec![PQ_TX_TYPE];
        out.extend(rlp_encode(payload));
        cases.push(("body-is-string", out));
    }
    {
        // Long-form list header with a leading zero in the length.
        let body = base().body();
        let h = Header::decode(&mut body.as_slice()).unwrap();
        let payload = &body[body.len() - h.payload_length..];
        let len = u16::try_from(payload.len()).unwrap().to_be_bytes();
        let mut out = vec![PQ_TX_TYPE, 0xfa, 0x00, len[0], len[1]];
        out.extend_from_slice(payload);
        cases.push(("length-with-leading-zero", out));
    }
    cases.push(("nonce-leading-zero", with(&|p| p.tx[1] = vec![0x82, 0x00, 0x01])));
    cases.push(("nonce-zero-as-0x00", with(&|p| p.tx[1] = vec![0x00])));
    cases.push(("nonce-non-canonical-single-byte", with(&|p| p.tx[1] = vec![0x81, 0x01])));
    cases.push(("nonce-as-list", with(&|p| p.tx[1] = vec![0xc0])));
    cases.push(("chain-id-overflows-u64", with(&|p| p.tx[0] = s(&[1, 0, 0, 0, 0, 0, 0, 0, 0]))));
    cases.push(("fee-overflows-u128", with(&|p| p.tx[3] = s(&[1u8; 17]))));
    cases.push(("gas-limit-overflows-u64", with(&|p| p.tx[4] = s(&[1u8; 9]))));
    cases.push(("value-overflows-u256", with(&|p| p.tx[6] = s(&[1u8; 33]))));
    cases.push(("value-leading-zero", with(&|p| p.tx[6] = s(&[0x00, 0x01]))));
    cases.push(("to-19-bytes", with(&|p| p.tx[5] = s(&[9u8; 19]))));
    cases.push(("to-21-bytes", with(&|p| p.tx[5] = s(&[9u8; 21]))));
    cases.push(("to-as-list", with(&|p| p.tx[5] = vec![0xc0])));
    cases.push(("input-as-list", with(&|p| p.tx[7] = vec![0xc0])));
    cases.push((
        "input-non-canonical-long-header",
        with(&|p| p.tx[7] = [&[0xb8, 4][..], b"memo"].concat()),
    ));
    cases.push(("tx-extra-field", with(&|p| p.tx.push(vec![0x80]))));
    cases.push((
        "tx-missing-field",
        with(&|p| {
            p.tx.pop();
        }),
    ));
    cases.push(("from-19-bytes", with(&|p| p.from = s(&[1u8; 19]))));
    cases.push(("from-empty", with(&|p| p.from = vec![0x80])));
    cases.push(("public-key-as-list", with(&|p| p.key = vec![0xc0])));
    cases.push(("public-key-too-short", with(&|p| p.key = s(&vec![7u8; 1951]))));
    cases.push(("public-key-too-long", with(&|p| p.key = s(&vec![7u8; 1953]))));
    cases.push(("signature-too-short", with(&|p| p.sig = s(&vec![7u8; 3308]))));
    cases.push(("signature-empty", with(&|p| p.sig = vec![0x80])));
    cases.push(("envelope-extra-item", {
        let p = base();
        let mut out = vec![PQ_TX_TYPE];
        out.extend(list(&[list(&p.tx), p.from, p.key, p.sig, vec![0x80]]));
        out
    }));
    cases.push(("envelope-missing-signature", {
        let p = base();
        let mut out = vec![PQ_TX_TYPE];
        out.extend(list(&[list(&p.tx), p.from, p.key]));
        out
    }));

    let out: Vec<Value> = cases
        .into_iter()
        .map(|(name, bytes)| {
            let result = SignedTransaction::decode_bytes(&bytes);
            let mut m = Map::new();
            m.insert("name".into(), json!(name));
            m.insert("envelope".into(), json!(hx(&bytes)));
            m.insert("rustDecodes".into(), json!(result.is_ok()));
            if let Err(e) = result {
                m.insert("rustError".into(), json!(e.to_string()));
            }
            Value::Object(m)
        })
        .collect();
    Value::Array(out)
}

/// Well-formed envelopes whose signature must NOT verify.
fn forgery_vectors() -> Value {
    let alice = Keypair::from_seed(&[1u8; 32]);
    let mallory = Keypair::from_seed(&seed_of("artex-sdk-vectors/mallory"));
    let tx = Transaction { nonce: 1, ..base_tx() };
    let mut out = Vec::new();

    // Mallory signs but claims to be Alice, attaching her own key.
    let mut forged = tx.clone().sign(&mallory, true).expect("sign");
    forged.from = alice.address();
    out.push(("forged-sender-with-own-key", forged, mallory.public_key()));

    // One flipped bit in the signature.
    let honest = tx.clone().sign(&alice, false).expect("sign");
    let mut bytes = honest.signature.as_bytes().to_vec();
    bytes[100] ^= 0x01;
    let mut flipped = honest.clone();
    flipped.signature = Signature::from_bytes(&bytes).expect("len");
    out.push(("flipped-signature-bit", flipped, alice.public_key()));

    // The body changed after signing.
    let mut altered = honest.clone();
    altered.tx.value = U256::from(1u64);
    out.push(("altered-value", altered, alice.public_key()));

    // A MESSAGE-domain signature over the transaction payload.
    let mut wrong_domain = honest.clone();
    wrong_domain.signature = alice.sign(Domain::Message, &tx.signing_payload()).expect("sign");
    out.push(("message-domain-signature", wrong_domain, alice.public_key()));

    let out: Vec<Value> = out
        .into_iter()
        .map(|(name, stx, pk): (&str, SignedTransaction, PublicKey)| {
            let bytes = stx.encode_bytes();
            assert!(SignedTransaction::decode_bytes(&bytes).is_ok());
            let verify = stx.verify_with(&pk);
            assert!(verify.is_err(), "{name} must not verify");
            json!({
                "name": name,
                "envelope": hx(&bytes),
                "verifyWithKey": hx(pk.as_bytes()),
                "rustVerifies": verify.is_ok(),
                "rustError": verify.err().map(|e| e.to_string()),
            })
        })
        .collect();
    Value::Array(out)
}

fn main() {
    let contexts: Map<String, Value> = domains()
        .into_iter()
        .map(|(name, d)| {
            (name.to_string(), Value::String(String::from_utf8(d.context().to_vec()).unwrap()))
        })
        .collect();

    let doc = json!({
        "description": "Artex SDK test vectors, generated by sdk/vectors (Rust reference implementation). Do not edit by hand.",
        "constants": {
            "txType": hx([PQ_TX_TYPE]),
            "publicKeyLength": artex_crypto::PUBLIC_KEY_LEN,
            "signatureLength": artex_crypto::SIGNATURE_LEN,
            "seedLength": artex_crypto::SEED_LEN,
            "keyRegistryAddress": hx(KEY_REGISTRY_ADDRESS),
            "mlDsaVerifyPrecompile": hx(ML_DSA_VERIFY_PRECOMPILE),
            "contexts": contexts,
        },
        "rlp": rlp_vectors(),
        "keys": key_vectors(),
        "messages": message_vectors(),
        "transactions": transaction_vectors(),
        "malformedEnvelopes": malformed_vectors(),
        "forgeries": forgery_vectors(),
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
