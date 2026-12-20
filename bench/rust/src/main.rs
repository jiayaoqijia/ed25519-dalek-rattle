// Copyright 2026 The ed25519-dalek-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

#[path = "../../src/times.rs"]
mod times;

// The Rust crate has these methods in traits, so that a file that also compiles with this library has to find them.
pub use ed25519_dalek::{Signer, Verifier};

fn main() {
    times::all();
}
