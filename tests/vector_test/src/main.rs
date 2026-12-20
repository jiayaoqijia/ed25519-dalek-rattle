// Copyright 2026 The ed25519-dalek-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Reads the file named on the command line, which tests/oracle wrote, and does each case again with this library.
// The first lines of tests/oracle/src/main.rs say what a line holds.

use ed25519_dalek::{Signature, SignatureError, SigningKey, VerifyingKey};

fn value(digit: u8) -> u8 {
    if digit <= b'9' { digit - b'0' } else { digit - b'a' + 10 }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    let mut bytes = Vec::new();
    if text == "-" {
        return bytes;
    }
    let mut i = 0;
    while i < digits.len() {
        bytes.push(value(digits[i]) << 4 | value(digits[i + 1]));
        i += 2;
    }
    bytes
}

fn push_hex(text: &mut String, bytes: &[u8]) {
    if bytes.is_empty() {
        text.push('-');
    }
    for byte in bytes {
        text.push(char::from(b"0123456789abcdef"[(*byte >> 4) as usize]));
        text.push(char::from(b"0123456789abcdef"[(*byte & 15) as usize]));
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    push_hex(&mut text, bytes);
    text
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    let bytes = unhex(text);
    let mut array = [0; N];
    array.copy_from_slice(&bytes);
    array
}

fn refused(error: SignatureError) -> String {
    format!("!{}", hex(format!("{:?}", error).as_bytes()))
}

fn verdict(result: Result<(), SignatureError>) -> String {
    match result {
        Ok(()) => "=".to_string(),
        Err(error) => refused(error),
    }
}

fn verified(key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> String {
    let signature = Signature::from_bytes(signature);
    match VerifyingKey::from_bytes(key) {
        Ok(key) => format!(
            "{} {}", verdict(key.verify(message, &signature)), verdict(key.verify_strict(message, &signature))
        ),
        Err(error) => format!("{} {}", refused(error), refused(error)),
    }
}

// The key has to come back from its own bytes, and to verify what it signs.
fn signed(seed: &[u8; 32], message: &[u8]) -> String {
    let key = SigningKey::from_bytes(seed);
    let signature = key.sign(message);
    let back = match SigningKey::from_keypair_bytes(&key.to_keypair_bytes()) {
        Ok(again) => again == key && again.verifying_key() == VerifyingKey::from(&key),
        Err(_) => false,
    };
    if !back || key.verify(message, &signature).is_err() || key.verify_strict(message, &signature).is_err() {
        return "its own signature".to_string();
    }
    hex(&signature.to_bytes())
}

fn converted(kind: &str, bytes: &[u8]) -> String {
    let result = match kind {
        "v" => VerifyingKey::try_from(bytes).map(|key| key.to_bytes().to_vec()),
        "s" => SigningKey::try_from(bytes).map(|key| key.to_bytes().to_vec()),
        _ => Signature::try_from(bytes).map(|signature| signature.to_vec()),
    };
    match result {
        Ok(bytes) => format!("={}", hex(&bytes)),
        Err(error) => refused(error),
    }
}

fn answer(words: &[&str]) -> String {
    match words[0] {
        "K" => {
            let key = SigningKey::from_bytes(&array::<32>(words[1]));
            format!("{} {}", hex(&key.verifying_key().to_bytes()), hex(&key.to_scalar_bytes()))
        }
        "S" => signed(&array::<32>(words[1]), &unhex(words[2])),
        "V" => verified(&array::<32>(words[1]), &unhex(words[2]), &array::<64>(words[3])),
        "D" => match VerifyingKey::from_bytes(&array::<32>(words[1])) {
            Ok(key) => format!("={} {}", hex(&key.to_bytes()), key.is_weak()),
            Err(error) => format!("{} -", refused(error)),
        },
        "P" => match SigningKey::from_keypair_bytes(&array::<64>(words[1])) {
            Ok(key) => format!("={}", hex(&key.to_keypair_bytes())),
            Err(error) => refused(error),
        },
        "L" => converted(words[1], &unhex(words[2])),
        "T" => {
            let it = Signature::from_bytes(&array::<64>(words[1]));
            let (display, lower, debug) = (format!("{}", it), format!("{:x}", it), format!("{:?}", it));
            format!("{} {} {}", hex(display.as_bytes()), hex(lower.as_bytes()), hex(debug.as_bytes()))
        }
        _ => "what is this?".to_string(),
    }
}

// How many words of a line are the question.
fn asked(kind: &str) -> usize {
    match kind {
        "V" => 4,
        "S" | "L" => 3,
        _ => 2,
    }
}

fn main() {
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read_to_string(&path) {
        Ok(data) => data,
        Err(error) => {
            println!("can't read {}: {}", path, error);
            std::process::exit(2);
        }
    };
    let (mut cases, mut valid, mut invalid, mut failed) = (0, 0, 0, 0);
    for line in data.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        let count = asked(words[0]);
        let expected = words[count..].join(" ");
        let found = answer(&words[..count]);
        if found != expected {
            failed += 1;
            if failed <= 20 {
                println!("{}\n  here:  {}\n  there: {}", words[..count].join(" "), found, expected);
            }
        }
        cases += 1;
        if words[0] == "V" {
            valid += expected.starts_with("=") as usize;
            invalid += expected.starts_with("!") as usize;
        }
    }
    println!("{} cases, with {} signatures that are valid and {} that aren't", cases, valid, invalid);
    println!("{} differ from the Rust crate", failed);
    if failed > 0 || cases == 0 {
        std::process::exit(1);
    }
}
