// Copyright 2026 The ed25519-dalek-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times each function on 64 random keys and messages, one after the other. This file also compiles against the Rust
// crate `ed25519-dalek`, with which it compares: see README.md.

use std::hint::black_box;
use std::time::Instant;

#[allow(unused_imports)]
use super::*;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

const COUNT: usize = 64;
const RUNS: usize = 101;

struct Random {
    state: u64,
}

impl Random {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.state ^ self.state >> 32
    }
}

// The least time of all runs, for one call.
fn report<F: FnMut()>(name: &str, mut all: F) {
    let mut best = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        all();
        best = best.min(start.elapsed().as_nanos() as u64);
    }
    let nanos = best / COUNT as u64;
    println!("{:<34} {:>4}.{:02} us", name, nanos / 1000, nanos % 1000 / 10);
}

pub fn all() {
    let mut random = Random { state: 20261220 };
    let mut seeds: Vec<[u8; 32]> = Vec::new();
    let mut keys: Vec<SigningKey> = Vec::new();
    let mut publics: Vec<VerifyingKey> = Vec::new();
    let mut encoded: Vec<[u8; 32]> = Vec::new();
    let mut messages: Vec<[u8; 64]> = Vec::new();
    let mut signatures: Vec<Signature> = Vec::new();
    for _ in 0..COUNT {
        let (mut seed, mut message) = ([0; 32], [0; 64]);
        for byte in seed.iter_mut() {
            *byte = random.next() as u8;
        }
        for byte in message.iter_mut() {
            *byte = random.next() as u8;
        }
        let key = SigningKey::from_bytes(&seed);
        signatures.push(key.sign(&message));
        encoded.push(key.verifying_key().to_bytes());
        publics.push(key.verifying_key());
        seeds.push(seed);
        messages.push(message);
        keys.push(key);
    }

    report("key from its secret bytes", || {
        for seed in black_box(&seeds).iter() {
            black_box(SigningKey::from_bytes(seed));
        }
    });
    report("sign 64 bytes", || {
        for (key, message) in black_box(&keys).iter().zip(black_box(&messages).iter()) {
            black_box(key.sign(message));
        }
    });
    report("public key from its bytes", || {
        for bytes in black_box(&encoded).iter() {
            let _ = black_box(VerifyingKey::from_bytes(bytes));
        }
    });
    report("verify 64 bytes", || {
        for i in 0..COUNT {
            let _ = black_box(black_box(&publics)[i].verify(&messages[i], &signatures[i]));
        }
    });
    report("verify_strict 64 bytes", || {
        for i in 0..COUNT {
            let _ = black_box(black_box(&publics)[i].verify_strict(&messages[i], &signatures[i]));
        }
    });
}
