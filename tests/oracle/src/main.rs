// Copyright 2026 The ed25519-dalek-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Writes what the Rust crate `ed25519-dalek` 3.0.0 does with many inputs, for the vector test.
//!
//! It takes the path of the file, and creates the folder if need be. Each line is one case, and its words are
//! separated by spaces. Bytes and texts are in hex, and `-` stands for an empty one. A result is `=`, with bytes after
//! it if there are any, or `!` and the error's `Debug`:
//!
//! - `K seed public scalar`: the public key of a secret key, and its `to_scalar_bytes`.
//! - `S seed message signature`: signing.
//! - `V key message signature verify strict`: `verify` and `verify_strict`. For a key that isn't one, both words are
//!   the error of `VerifyingKey::from_bytes`.
//! - `D bytes result weak`: `VerifyingKey::from_bytes`, and `is_weak` or `-`.
//! - `P bytes result`: `SigningKey::from_keypair_bytes`, with the bytes of `to_keypair_bytes`.
//! - `L kind bytes result`: `try_from` of a slice, where the kind is `v` for a public key, `s` for a secret key and `g`
//!   for a signature.
//! - `T signature display lower debug`: the texts of a signature.
//!
//! It checks on the way that version 2.2.0 of the crate accepts the same signatures and signs alike, and that each
//! answer in Wycheproof's and in the RFC's vectors is the crate's.

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Digest, Sha512, Signature, SignatureError, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;
use wycheproof::{eddsa, TestResult};

mod differences;
mod rfc8032;

/// Numbers that are the same in every run (splitmix64).
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }

    /// Random bytes, but now and then all the same.
    fn seed(&mut self) -> [u8; 32] {
        match self.below(16) {
            0 => [0; 32],
            1 => [255; 32],
            2 => [self.next() as u8; 32],
            _ => self.bytes(),
        }
    }

    fn message(&mut self) -> Vec<u8> {
        let most = [1, 16, 64, 200, 600][self.below(5)];
        let length = self.below(most + 1);
        (0..length).map(|_| self.next() as u8).collect()
    }

    fn scalar(&mut self) -> Scalar {
        Scalar::from_bytes_mod_order_wide(&self.bytes())
    }

    /// The neutral point half of the time, and else one of small order.
    fn small(&mut self) -> EdwardsPoint {
        EIGHT_TORSION[if self.below(2) == 0 { 0 } else { self.below(8) }]
    }
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn shown(result: Result<Vec<u8>, SignatureError>) -> String {
    match result {
        Ok(bytes) if bytes.is_empty() => "=".to_string(),
        Ok(bytes) => format!("={}", hex(&bytes)),
        Err(error) => format!("!{}", hex(format!("{error:?}").as_bytes())),
    }
}

fn verdict(result: Result<(), SignatureError>) -> String {
    shown(result.map(|()| Vec::new()))
}

#[derive(Default)]
struct Cases {
    text: String,
    count: usize,
}

impl Cases {
    fn add(&mut self, line: String) {
        self.text.push_str(&line);
        self.text.push('\n');
        self.count += 1;
    }

    fn key(&mut self, seed: [u8; 32]) {
        let key = SigningKey::from_bytes(&seed);
        self.add(format!("K {} {} {}", hex(&seed), hex(key.verifying_key().as_bytes()), hex(&key.to_scalar_bytes())));
    }

    fn sign(&mut self, seed: [u8; 32], message: &[u8]) -> Signature {
        let signature = SigningKey::from_bytes(&seed).sign(message);
        let older = {
            use ed25519_dalek_2::Signer;
            ed25519_dalek_2::SigningKey::from_bytes(&seed).sign(message)
        };
        assert_eq!(signature.to_bytes(), older.to_bytes());
        self.add(format!("S {} {} {}", hex(&seed), hex(message), hex(&signature.to_bytes())));
        signature
    }

    /// Whether `verify` accepts it.
    fn verify(&mut self, key: [u8; 32], message: &[u8], signature: [u8; 64]) -> bool {
        let sign = Signature::from_bytes(&signature);
        let (plain, strict) = match VerifyingKey::from_bytes(&key) {
            Ok(key) => (key.verify(message, &sign), key.verify_strict(message, &sign)),
            Err(_) => (VerifyingKey::from_bytes(&key).map(|_| ()), VerifyingKey::from_bytes(&key).map(|_| ())),
        };
        let older = {
            use ed25519_dalek_2::Verifier;
            let sign = ed25519_dalek_2::Signature::from_bytes(&signature);
            ed25519_dalek_2::VerifyingKey::from_bytes(&key)
                .map(|key| (key.verify(message, &sign).is_ok(), key.verify_strict(message, &sign).is_ok()))
                .unwrap_or((false, false))
        };
        let accepted = plain.is_ok();
        assert_eq!((accepted, strict.is_ok()), older);
        let line = [hex(&key), hex(message), hex(&signature), verdict(plain), verdict(strict)].join(" ");
        self.add(format!("V {line}"));
        accepted
    }

    fn decode(&mut self, bytes: [u8; 32]) {
        let result = VerifyingKey::from_bytes(&bytes);
        let weak = match &result {
            Ok(key) => key.is_weak().to_string(),
            Err(_) => "-".to_string(),
        };
        self.add(format!("D {} {} {}", hex(&bytes), shown(result.map(|key| key.to_bytes().to_vec())), weak));
    }

    fn pair(&mut self, bytes: [u8; 64]) {
        let result = SigningKey::from_keypair_bytes(&bytes).map(|key| key.to_keypair_bytes().to_vec());
        self.add(format!("P {} {}", hex(&bytes), shown(result)));
    }

    fn slice(&mut self, bytes: &[u8]) {
        let results = [
            ("v", VerifyingKey::try_from(bytes).map(|key| key.to_bytes().to_vec())),
            ("s", SigningKey::try_from(bytes).map(|key| key.to_bytes().to_vec())),
            ("g", Signature::try_from(bytes).map(|signature| signature.to_vec())),
        ];
        for (kind, result) in results {
            self.add(format!("L {kind} {} {}", hex(bytes), shown(result)));
        }
    }

    fn texts(&mut self, signature: [u8; 64]) {
        let it = Signature::from_bytes(&signature);
        let words = [format!("{it}"), format!("{it:x}"), format!("{it:?}")].map(|text| hex(text.as_bytes()));
        self.add(format!("T {} {}", hex(&signature), words.join(" ")));
    }
}

/// Numbers around p, 2^255 and 2^256, and those that say nothing, with the sign bit clear and set.
fn odd_encodings() -> Vec<[u8; 32]> {
    let mut all = Vec::new();
    for low in 0..=40u8 {
        // low, p - 20 + low, and 2^255 - 1 - low
        let mut small = [0; 32];
        small[0] = low;
        let mut around = [255; 32];
        around[31] = 127;
        around[0] = 0xd9u8.wrapping_add(low);
        if low >= 39 {
            around[0] = 255;
        }
        let mut high = [255; 32];
        high[31] = 127;
        high[0] = 255 - low;
        for mut bytes in [small, around, high] {
            all.push(bytes);
            bytes[31] |= 128;
            all.push(bytes);
        }
    }
    for point in EIGHT_TORSION {
        let mut bytes = point.compress().to_bytes();
        all.push(bytes);
        bytes[31] ^= 128;
        all.push(bytes);
    }
    all
}

fn challenge(r: &[u8; 32], key: &[u8; 32], message: &[u8]) -> Scalar {
    let hash = Sha512::new().chain_update(r).chain_update(key).chain_update(message).finalize();
    Scalar::from_bytes_mod_order_wide(hash.as_slice().try_into().unwrap())
}

/// The bytes of a number plus the order, which is 2^252 + 27742317777372353535851937790883648493.
fn plus_order(s: &[u8]) -> [u8; 32] {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    std::array::from_fn(|i| {
        carry += s[i] as u16 + ORDER[i] as u16;
        let byte = carry as u8;
        carry >>= 8;
        byte
    })
}

fn joined(r: [u8; 32], s: [u8; 32]) -> [u8; 64] {
    std::array::from_fn(|i| if i < 32 { r[i] } else { s[i - 32] })
}

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    let mut cases = Cases::default();
    let mut numbers = Numbers(8032);

    for (seed, public, message, signature) in rfc8032::vectors() {
        assert_eq!(SigningKey::from_bytes(&seed).verifying_key().to_bytes(), public);
        cases.key(seed);
        assert_eq!(cases.sign(seed, &message).to_bytes(), signature);
        assert!(cases.verify(public, &message, signature));
    }
    let of_rfc = cases.count;

    for group in eddsa::TestSet::load(eddsa::TestName::Ed25519).unwrap().test_groups {
        let key: [u8; 32] = group.key.pk.as_ref().try_into().unwrap();
        for test in group.tests {
            cases.slice(&test.sig);
            if let Ok(signature) = test.sig.as_ref().try_into() {
                let accepted = cases.verify(key, &test.msg, signature);
                assert_eq!(accepted, test.result == TestResult::Valid, "Wycheproof {}", test.tc_id);
            } else {
                assert!(test.result == TestResult::Invalid);
            }
        }
    }
    let of_wycheproof = cases.count - of_rfc;

    // The README's table.
    for case in &differences::CASES {
        let (key, message, signature) = case.parts();
        let k = challenge(signature[..32].try_into().unwrap(), &key, &message);
        let of_rfc = differences::rfc_accepts(&key, &signature, k);
        let plain = cases.verify(key, &message, signature);
        let key = VerifyingKey::from_bytes(&key).unwrap();
        let strict = key.verify_strict(&message, &Signature::from_bytes(&signature)).is_ok();
        assert_eq!((of_rfc, plain, strict), case.accepted, "{}", case.what);
    }
    // Which bytes `from_bytes` takes although the RFC doesn't decode them: 24 with a y that isn't below p, and two with
    // y = 1 or y = -1 and the sign bit.
    let lenient: BTreeSet<[u8; 32]> = odd_encodings()
        .into_iter()
        .filter(|bytes| {
            VerifyingKey::from_bytes(bytes).is_ok_and(|key| key.to_edwards().compress().to_bytes() != *bytes)
        })
        .collect();
    let weak = lenient.iter().filter(|bytes| VerifyingKey::from_bytes(bytes).unwrap().is_weak()).count();
    assert_eq!((lenient.len(), weak), (26, 6));

    // Signing, and what is left of a signature when something in it changes.
    for turn in 0..3000 {
        let seed = numbers.seed();
        let message = if turn <= 300 { (0..turn).map(|i| i as u8).collect() } else { numbers.message() };
        cases.key(seed);
        let signature = cases.sign(seed, &message).to_bytes();
        let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert!(cases.verify(key, &message, signature));
        let mut spoiled = signature;
        spoiled[numbers.below(64)] ^= 1 << numbers.below(8);
        assert!(!cases.verify(key, &message, spoiled));
        let mut other = message.clone();
        other.push(0);
        assert!(!cases.verify(key, &other, signature));
        let larger = joined(signature[..32].try_into().unwrap(), plus_order(&signature[32..]));
        assert!(!cases.verify(key, &message, larger));
        let mut other_key = key;
        other_key[numbers.below(32)] ^= 1 << numbers.below(8);
        cases.verify(other_key, &message, signature);
        if turn % 10 == 0 {
            cases.texts(signature);
            let pair = joined(seed, key);
            cases.pair(pair);
            cases.pair(joined(seed, other_key));
            cases.pair(joined(numbers.bytes(), key));
        }
    }

    // Keys and R of small order, or with a part of small order.
    let odd = odd_encodings();
    let mut accepted = 0;
    for turn in 0..6000 {
        let (a, r) = (numbers.scalar(), numbers.scalar());
        let a = if turn % 3 == 0 { Scalar::ZERO } else { a };
        let r = if turn % 4 == 0 { Scalar::ZERO } else { r };
        let key = (ED25519_BASEPOINT_POINT * a + numbers.small()).compress().to_bytes();
        let first = (ED25519_BASEPOINT_POINT * r + numbers.small()).compress().to_bytes();
        let key = if turn % 6 == 0 { odd[numbers.below(odd.len())] } else { key };
        let first = if turn % 8 == 0 { odd[numbers.below(odd.len())] } else { first };
        let message = numbers.message();
        let s = r + challenge(&first, &key, &message) * a;
        accepted += cases.verify(key, &message, joined(first, s.to_bytes())) as usize;
    }
    for bytes in &odd {
        cases.decode(*bytes);
        for first in &odd {
            if numbers.below(8) == 0 {
                accepted += cases.verify(*bytes, &numbers.message(), joined(*first, [0; 32])) as usize;
            }
        }
    }
    for _ in 0..3000 {
        cases.decode(numbers.bytes());
        cases.pair(numbers.bytes());
    }
    for length in 0..100 {
        let bytes: Vec<u8> = (0..length).map(|_| numbers.next() as u8).collect();
        cases.slice(&bytes);
    }

    if let Some(folder) = Path::new(&path).parent() {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(&path, &cases.text).unwrap();
    println!(
        "{} cases, with {of_rfc} from RFC 8032, {of_wycheproof} from Wycheproof, and {accepted} signatures accepted \
         whose key or R has a part of small order",
        cases.count
    );
}
