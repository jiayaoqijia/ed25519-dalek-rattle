# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crates `ed25519-dalek` and `curve25519-dalek`

`ed25519-dalek` is copyright (c) 2017-2019 isis agora lovecruft, under the [BSD 3-Clause
license](licenses/ed25519-dalek/LICENSE). `curve25519-dalek` is copyright (c) 2016-2021 isis agora lovecruft, (c)
2016-2021 Henry de Valence and (c) 2025-2026 The Beneficial AI Foundation, under the [BSD 3-Clause
license](licenses/curve25519-dalek/LICENSE). Their names don't endorse this project.

| Files | Follow |
|:--|:--|
| `ed25519_dalek/src/lib.rt`, `signing.rt`, `verifying.rt`, `signature.rt` | The interface of `ed25519-dalek` 3.0.0, and what it does. The code is new |
| `ed25519_dalek/src/error.rt` | The kinds of errors and their words, from its `src/errors.rs` |
| `decompress`, `verifies` and `verifies_strictly` in `ed25519_dalek/specs/Lib.antt` | Which keys and signatures the two crates accept |

`tests/oracle` and `bench/rust` depend on the crates, and `cargo` downloads them.

## OpenSSL, by way of openssl-rattle

The folder `sha512` is a copy of `crypto/sha512` from
[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/00ddabe19060a1f93ac50181524127a73b81368f/crypto/sha512)
at commit `00ddabe19060a1f93ac50181524127a73b81368f`. It follows OpenSSL's `crypto/sha/sha512.c`, copyright The OpenSSL
Project Authors, under the [Apache License 2.0](licenses/openssl/LICENSE). Its changes and proofs are under GPL-3.0-only.
Its definition is that of [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).

## RFC 8032

`ed25519_dalek/specs/Lib.antt` writes the rules of [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) in AnTT, and
`same_point` in `specs/Lemmas/Rfc.antt` is the RFC's `point_equal`. `ed25519_dalek/specs/Examples.antt`,
`tests/oracle/src/rfc8032.rs`, the example and the README have keys and signatures from its section 7.1. The RFC is
copyright (c) 2017 IETF Trust and the persons identified as the document authors.

## Wycheproof

`tests/oracle` reads the Ed25519 tests of [Wycheproof](https://github.com/C2SP/wycheproof), which are under the Apache
License 2.0, from the crate [`wycheproof`](https://crates.io/crates/wycheproof) 0.6.0. `cargo` downloads it, and nothing
of it is in this repository.

## Ed25519 elsewhere

The [README](README.md) names other projects that have proofs about Ed25519 or its curve. Nothing here comes from there.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
