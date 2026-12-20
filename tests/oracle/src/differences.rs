// Copyright 2026 The ed25519-dalek-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! The signatures of the README's table, where `verify`, `verify_strict` and RFC 8032 may disagree. They were computed
//! from the formulas of RFC 8032, section 6, by a program that shares nothing with the crate.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;

use crate::rfc8032::unhex;

pub struct Case {
    pub what: &'static str,
    key: &'static str,
    message: &'static str,
    signature: &'static str,
    /// Whether section 5.1.7 of the RFC, `verify` and `verify_strict` accept it.
    pub accepted: (bool, bool, bool),
}

impl Case {
    pub fn parts(&self) -> ([u8; 32], Vec<u8>, [u8; 64]) {
        (unhex(self.key).try_into().unwrap(), unhex(self.message), unhex(self.signature).try_into().unwrap())
    }
}

/// Section 5.1.7 with its first equation, [8][S]B = [8]R + [8][k]A. `k` is the hash modulo the order.
pub fn rfc_accepts(key: &[u8; 32], signature: &[u8; 64], k: Scalar) -> bool {
    // The RFC takes only those bytes that the encoding of the point gives.
    let decode = |bytes: &[u8]| {
        CompressedEdwardsY::from_slice(bytes).unwrap().decompress().filter(|p| p.compress().to_bytes() == *bytes)
    };
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(signature[32..].try_into().unwrap()));
    match (decode(key), decode(&signature[..32]), s) {
        (Some(a), Some(r), Some(s)) => (ED25519_BASEPOINT_POINT * s - a * k - r).mul_by_cofactor().is_identity(),
        _ => false,
    }
}

pub const CASES: [Case; 11] = [
    Case {
        what: "an ordinary signature",
        key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "\
                    ef4f62f8479733ad879cfaced3c89a9c39dd4fc795ef2efa1c3eafe4d729a081\
                    ccc4587f4b5ced5fb7589503952a8e6682497a344cefcc507eeb915d8a330608",
        accepted: (true, true, true),
    },
    Case {
        what: "the same, with the order added to S",
        key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "\
                    ef4f62f8479733ad879cfaced3c89a9c39dd4fc795ef2efa1c3eafe4d729a081\
                    b9984edc65bfffb78df58ca673246d7b82497a344cefcc507eeb915d8a330618",
        accepted: (false, false, false),
    },
    Case {
        what: "R is the neutral point",
        key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "\
                    0100000000000000000000000000000000000000000000000000000000000000\
                    675d054595fa17cb6a44e3ada6ca385e55667e41a63fdab0ac22d10000354002",
        accepted: (true, true, false),
    },
    Case {
        what: "R has a part of order 2",
        key: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message: "72",
        signature: "\
                    feaf9d07b868cc52786305312c376563c622b0386a10d105e3c1501b28d65f7e\
                    9d543ad2bab8da3302993107aa652333aa5631c4d6146fb96b1af1d231569b0f",
        accepted: (true, false, false),
    },
    Case {
        what: "the key has a part of order 2, even k",
        key: "b0bfe83c17bc76a56d48f558b2e481436367d330d13b69733f32aa0ed50b99f3",
        message: "00",
        signature: "\
                    ef4f62f8479733ad879cfaced3c89a9c39dd4fc795ef2efa1c3eafe4d729a081\
                    c30ec668a696db41cfc4abbb824e3e068c27a2d62c971a8547c47b0aac411507",
        accepted: (true, true, true),
    },
    Case {
        what: "the key has a part of order 2, odd k",
        key: "b0bfe83c17bc76a56d48f558b2e481436367d330d13b69733f32aa0ed50b99f3",
        message: "01",
        signature: "\
                    ef4f62f8479733ad879cfaced3c89a9c39dd4fc795ef2efa1c3eafe4d729a081\
                    7a934c9affa5ff3a3d7bef251079dfa107c2b77bc89b5183cfeb99d5adeaa202",
        accepted: (true, false, false),
    },
    Case {
        what: "the key is the neutral point",
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        message: "72",
        signature: "\
                    0100000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000",
        accepted: (true, true, false),
    },
    Case {
        what: "the same with 'negative zero' x",
        key: "0100000000000000000000000000000000000000000000000000000000000080",
        message: "72",
        signature: "\
                    0100000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000",
        accepted: (false, true, false),
    },
    Case {
        what: "the same with y = p + 1",
        key: "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        message: "72",
        signature: "\
                    0100000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000",
        accepted: (false, true, false),
    },
    Case {
        what: "R is the neutral point with y = p + 1",
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        message: "72",
        signature: "\
                    eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f\
                    0000000000000000000000000000000000000000000000000000000000000000",
        accepted: (false, false, false),
    },
    Case {
        what: "R is the neutral point with 'negative zero' x",
        key: "0100000000000000000000000000000000000000000000000000000000000000",
        message: "72",
        signature: "\
                    0100000000000000000000000000000000000000000000000000000000000080\
                    0000000000000000000000000000000000000000000000000000000000000000",
        accepted: (false, false, false),
    },
];
