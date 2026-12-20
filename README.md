<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">ed25519-dalek-rattle</h1>

<p align="center">
  <strong>Ed25519 signatures, proved correct</strong>
  <br />
  The Rust crate <a href="https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek"><code>ed25519-dalek</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20ed25519--dalek%203.0.0-44%2C153%20cases-blue" alt="tested against ed25519-dalek 3.0.0: 44,153 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20not%20for%20real%20keys-red" alt="status: research, not for real keys" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek"><img src="https://img.shields.io/badge/port%20of-ed25519--dalek-dea584?logo=rust&amp;logoColor=white" alt="port of: ed25519-dalek" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#which-signatures-are-valid">Valid signatures</a> &middot;
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **Don't use this with real keys.** It is a research project, Rattle is itself a research preview, and nobody has
> audited this code. The proofs say what the functions compute. They say nothing about time, so a secret key may leak
> through the time that signing takes. The secret key also stays in memory after use. The interface may change without
> notice.

Ed25519 signs a message with a secret key, and anybody who has the public key can check the signature. This library
makes keys, signs and verifies. The contracts say which bytes each function gives and which signatures it accepts, in
the words of [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), and each build proves them.

```rust
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

// The signer. These 32 bytes are from the RFC's tests. Real ones have to come from a generator that nobody can guess.
let secret = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f, 0x5b, 0x8a, 0x31,
    0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];
let key = SigningKey::from_bytes(&secret);
let public: [u8; 32] = key.verifying_key().to_bytes();
let signature: [u8; 64] = key.sign(b"a message").to_bytes();

// The receiver, who has the public key, the message and the signature.
let key = VerifyingKey::from_bytes(&public).unwrap();
let signature = Signature::from_bytes(&signature);
assert!(key.verify_strict(b"a message", &signature).is_ok());
assert!(key.verify_strict(b"another message", &signature).is_err());
```

> [!IMPORTANT]
> **`verify` and `verify_strict` don't accept the same signatures, and RFC 8032 differs from both.** If several programs
> have to agree on which signatures are valid, read [the table](#which-signatures-are-valid) first.

| Claim | Basis |
|:--|:--|
| Public keys and signatures are the bytes that RFC 8032 defines, for every secret key and every message | **Proved** |
| `verify` and `verify_strict` accept exactly the signatures that the [definition](ed25519_dalek/specs/Lib.antt) calls valid | **Proved**, for every key, message and signature |
| What `sign` makes passes `verify` | **Proved**, for every secret key and every message |
| What passes `verify` also passes the RFC's check, if the RFC's decoding takes the key | **Proved** |
| The results and the reasons of errors are those of the Rust crate | **Tested**, in 44,153 cases |
| It is slower than the Rust crate: making keys and signing take 5 to 14 % more time, and verifying 19 to 25 % more. See [below](#benchmarks) | **Measured**, on one machine |
| The time that signing takes doesn't depend on the secret key | **Neither proved nor measured.** See [below](#secrets-and-time) |

**Related work.** Ed25519 has been proved before, outside of Rattle:

- [Verified Garbage](https://github.com/pyca/verified-garbage/tree/5e994175760f86828b6b6b503ad7bd97ba4969dc) has it in
  assembly for six kinds of processors, with proofs in Lean. Its
  [specification](https://github.com/pyca/verified-garbage/blob/5e994175760f86828b6b6b503ad7bd97ba4969dc/lean/VerifiedGarbage/Spec/Ed25519.lean)
  is written from RFC 8032. It uses the equation without the 8, as `verify` does here, but decodes the key and R as
  strictly as the RFC.
- [HACL*](https://github.com/hacl-star/hacl-star/tree/f557259007db9933442dde10aa995c1b00bd3446/code/ed25519) has keys,
  signing and verifying in F\*, proved against a specification there, and compiles them to C.
- [fiat-crypto](https://github.com/mit-plv/fiat-crypto/tree/88d4884b1206953d47654a6d91b0fab7849a4866) generates field
  arithmetic with proofs in Coq, and `curve25519-dalek` can be built with it.
  [dalek-lite](https://github.com/Beneficial-AI-Foundation/dalek-lite/tree/d899ea7858bc7c421b4beb50dddad2426bd5c36d)
  has Verus proofs for a selection of the functions of `curve25519-dalek`.

In Rattle there are these:

- [rattle-libs](https://github.com/johnpyp/rattle-libs/tree/e5e4f1ad5a638eefd3b581063ae24d91573d05be/lib/cryptography)
  calls the assembly of Verified Garbage. Lean's proofs cover the assembly. The Rattle code around it is built with
  `proved = False`, and its README says that calls and linking are tested, and that there is no proof from end to end.
- [rattle-crypto](https://github.com/safdafang/rattle-crypto/tree/f8c04ae78eb9a23abd0f68c13692b89665d924f8) has
  `sign`, `verify` and `verify_strict` in Rattle itself. Its field arithmetic is proved modulo p. The contracts of its
  Ed25519 code are bounds on limbs, so they don't say which signatures are valid.
- [kurokeep-rattle](https://github.com/greglum/kurokeep-rattle/tree/d0c0b38b31634c7415a20875220d88fc6dbc8d2f) has no
  Ed25519, but X25519 on the same field, proved against RFC 7748.

No code here comes from any of them.

## Which signatures are valid

A signature has two halves: R, which is a point of the curve, and the number S. With the public key A, the hash k of R,
A and the message, and the base point B, RFC 8032 checks

> `[8][S]B = [8]R + [8][k]A`

and says that the same equation without the three 8s is enough, but not required. Programs differ here, and also in
which bytes they take for a point. The curve has eight points of small order. A key can be one of them, or have one of
them as a part, and then the two equations don't agree.

`verify` is the crate's, and its contract states this: the bytes of A are a point, S is below the order of B, and
**the encoding of `[S]B - [k]A` is the first half of the signature, byte for byte**. That is the equation without the 8.
R is never decoded. `verify_strict` also refuses an R and a key of small order. This is what follows:

| The signature and its key | RFC 8032 | `verify` | `verify_strict` |
|:--|:--:|:--:|:--:|
| Made by `sign` | valid | valid | valid, but see [^strict] |
| S is the order of B or more | no | no | no |
| The key isn't a point of the curve | no | no | no |
| The key has y ≥ p, or x = 0 and the sign bit ("negative zero") | no | **taken** | **taken**, unless its order is small |
| The key has small order | taken | taken | **no** |
| The key has a part of small order, and more | taken | only if the small parts of R and `[k]A` cancel | as `verify` |
| R has small order, and the equation without the 8 holds | taken | taken | **no** |
| R has a part of small order, and the key has none | taken | **no** | **no** |
| R has y ≥ p, or is "negative zero" | no | no | no |

*Taken* means that this alone is no reason to refuse the signature. There are 26 keys in the fourth row: 24 with y ≥ p,
and two others with "negative zero". Six of the 26 have small order. For the other 20, the crate's documentation
[says](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html) that `verify_strict` rejects their
signatures, but neither the crate nor this library checks for that. No such signature is known, since nobody is known to
have the secret number of one of these keys.

Compare keys by their bytes, as `==` does here and in the crate. Two keys can be the same point and still be different.

<details>
<summary><b>The bytes of some signatures on which they disagree</b></summary>

```
The key is the neutral point with "negative zero" x
  RFC 8032: refused, verify: valid, verify_strict: refused
  key     0100000000000000000000000000000000000000000000000000000000000080
  message 72
  R       0100000000000000000000000000000000000000000000000000000000000000
  S       0000000000000000000000000000000000000000000000000000000000000000

The key is the neutral point with y = p + 1
  RFC 8032: refused, verify: valid, verify_strict: refused
  key     eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
  message 72
  R       0100000000000000000000000000000000000000000000000000000000000000
  S       0000000000000000000000000000000000000000000000000000000000000000

An ordinary key, and an R with a part of order 2
  RFC 8032: valid, verify: refused, verify_strict: refused
  key     3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
  message 72
  R       feaf9d07b868cc52786305312c376563c622b0386a10d105e3c1501b28d65f7e
  S       9d543ad2bab8da3302993107aa652333aa5631c4d6146fb96b1af1d231569b0f

The key has a part of order 2, and R has none
  RFC 8032: valid, verify: refused, verify_strict: refused
  key     b0bfe83c17bc76a56d48f558b2e481436367d330d13b69733f32aa0ed50b99f3
  message 01
  R       ef4f62f8479733ad879cfaced3c89a9c39dd4fc795ef2efa1c3eafe4d729a081
  S       7a934c9affa5ff3a3d7bef251079dfa107c2b77bc89b5183cfeb99d5adeaa202

An ordinary key, and R is the neutral point
  RFC 8032: valid, verify: valid, verify_strict: refused
  key     3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
  message 72
  R       0100000000000000000000000000000000000000000000000000000000000000
  S       675d054595fa17cb6a44e3ada6ca385e55667e41a63fdab0ac22d10000354002
```

[`tests/oracle/src/differences.rs`](tests/oracle/src/differences.rs) has these and more. The test asks the crate and an
implementation of the RFC's equation for each of them.

</details>

[^strict]: This one isn't proved. If a hash of 512 bits is a multiple of the order of B, then `sign` gives an R of small
    order, and `verify_strict` refuses it. The chance of that is about 1 in 2^252, if the hash is as good as random.

## Features

- **Proved against the standard**: [one file](ed25519_dalek/specs/Lib.antt) defines the field, the curve, keys, signing
  and verifying, with the section numbers of RFC 8032. [Another](ed25519_dalek/specs/Examples.antt) computes three of
  the RFC's tests with it, and the proof checker compares the bytes.
- **The whole way down**: the field in limbs of 51 bits, the scalars, the tables, the hash and the group law are proved,
  with no axiom.
- **Verifying as the crate does it**, to the byte, with the same reasons for a refusal.
- **A secret key signs only with its own public key.** `from_keypair_bytes` checks that they belong together. Signing
  with another one gives the secret key away
  ([RUSTSEC-2022-0093](https://rustsec.org/advisories/RUSTSEC-2022-0093.html)), and here the type rules it out.
- **No `panic` and no `unsafe`**, and every call ends.
- **Laws for your own proofs**, such as that `verify` accepts what `sign` makes.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk), installed as
`bazel`. Rattle has no package manager and no binary release, so build its compiler from source first. That takes four
to six hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)
```

Then get this repository beside it, check every proof, and run the tests:

```bash
git clone https://github.com/jiayaoqijia/ed25519-dalek-rattle.git
cd ed25519-dalek-rattle
bazel build //...
bazel run //example

# Write what the Rust crate does in each case, and compare that with the proved program
cargo run --release --manifest-path tests/oracle/Cargo.toml -- tests/vectors/all.txt
bazel run //tests/vector_test -- $PWD/tests/vectors/all.txt
```

The first build also checks the proofs of Rattle's standard library, which took about half an hour on 8 cores. This
library's own proofs took about two minutes more, on a shared machine with 32 cores.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "ed25519_dalek_rattle")
local_path_override(module_name = "ed25519_dalek_rattle", path = "../ed25519-dalek-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@ed25519_dalek_rattle//ed25519_dalek",
    ],
    o3 = True,
)
```

No function asks anything of its caller, so a program without contracts of its own needs no proofs.

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. These are parts of the
definition that the contracts rest on, from [`ed25519_dalek/specs/Lib.antt`](ed25519_dalek/specs/Lib.antt). Keys,
messages and signatures are lists of bytes, and `++` joins two lists:

```
public_key seed = encode (times (secret_number seed) base)

sign seed message =
    let r = hashed (secret_prefix seed ++ message) in
    let R = encode (times r base) in
    let k = hashed (R ++ public_key seed ++ message) in
    R ++ little_endian 32 ((r + k * secret_number seed) % order)

verifies key message signature =
    let R = take 32 signature in
    let S = of_little_endian (drop 32 signature) in
    let k = hashed (R ++ key ++ message) in
    elim (decompress key) [
      | none ↦ false
      | some A ↦ ltb S order && equal (encode (plus (times k (negative A)) (times S base))) R
    ]

verifies_strictly key message signature =
    verifies key message signature && is_strong (take 32 signature) && is_strong key
```

```mermaid
flowchart LR
    src["<b>ed25519_dalek/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>ed25519_dalek/specs</b><br/>what RFC 8032 says"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>ed25519_dalek/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `SigningKey::from_bytes`, `verifying_key` | The public key of section 5.1.5 |
| `sign`, `try_sign` | The 64 bytes of section 5.1.6 |
| `VerifyingKey::from_bytes`, `TryFrom<&[u8]>` | The key if `decompress` finds a point for the bytes, and else an error |
| `verify` | `Ok` exactly if `verifies` is true, and else the reason |
| `verify_strict` | `Ok` exactly if `verifies_strictly` is true, and else the reason |
| `is_weak` | Whether eight times the key is the neutral point |
| `from_keypair_bytes`, `to_keypair_bytes` | The secret key and its own public key. Any other public key is an error |
| `to_scalar_bytes` | The first half of the secret key's hash |
| `Signature::from_bytes`, `from_components`, `from_slice`, `to_bytes`, `r_bytes`, `s_bytes` | The same bytes, and an error for a slice of any other length |
| `==`, `hash` | All bytes are the same, and a hasher gets the bytes |

The `Display` and `Debug` texts are only tested. The files in
[`ed25519_dalek/specs/Lemmas`](ed25519_dalek/specs/Lemmas) have laws for callers:

| Lemma | Says |
|:--|:--|
| `Signing.signatures-verify` | `verifies` is true for what `sign` makes |
| `Signing.public_key-decodes` | The public key of every secret key is a point, so `from_bytes` takes it |
| `Rfc.verifies-rfc` | What passes `verifies` passes the RFC's equation with the 8, if the RFC's `decode` takes the key. k is reduced modulo the order, as in section 6 |
| `Rfc.strictly-verifies` | What passes `verifies_strictly` passes `verifies` |
| `Decoding.decompress-fine`, `Decoding.decompress-is` | `decompress` gives points of the curve, and undoes `encode` |
| `Curve.join-associative` and others beside it | The points of the curve are a group |
| `Multiples.times-is`, `Multiples.mult-add` | The RFC's method gives the multiples of a point in that group |

[`example`](example) signs a message and verifies it, with a proof that this gives the RFC's bytes and never panics.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definition and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: [`ed25519_dalek/specs/Lib.antt`](ed25519_dalek/specs/Lib.antt), the definition of
  [SHA-512](sha512/specs/Fips.antt), and the contracts in [`ed25519_dalek/src`](ed25519_dalek/src).
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how hard it is to forge a signature. That is what people believe of Ed25519, and not a
theorem. [SOUNDNESS.md](SOUNDNESS.md) has the whole list.

### Secrets and time

`from_bytes` and `sign` are written without a branch or a place in memory that depends on the secret key. Where they need
one row of a table, they read all eight that it can be, and choose with masks. Verifying has no secrets, so it branches
freely.

**No proof covers this, and nobody has checked the machine code.** A compiler may turn a choice with masks into a
branch. `std::hint::black_box` around the masks makes that less likely, and no more than that. Nothing has been
measured either. The crate's authors take the same care, and still had to fix such a case in 2024
([RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344.html)). The Rust crate also wipes a secret key
from memory when it is dropped, and this library doesn't.

## What it took

| Lines, without comments and blank ones | |
|:--|--:|
| Code | 1,238 |
| The two fixed tables | 1,993 |
| Contracts | 263 |
| The definition | 139 |
| What the limbs of a number stand for | 46 |
| The RFC's examples | 220 |
| Proofs, with the laws for callers | 4,281 |
| SHA-512 from openssl-rattle, with its definition and its proofs | 1,544 |

The code adds points in another order than the RFC does, so the proof needs that the points of the curve are a group.
The hard part of that is associativity. It comes down to two identities between polynomials in seven unknowns. A script
found how the curve's equation makes them true, and the proof checker confirms it. That p is prime is proved with a
certificate, which the checker computes through.

## Design

```mermaid
flowchart TB
    api["keys, signing and verifying<br/><code>signing.rt</code>, <code>verifying.rt</code>"]
    hash["SHA-512<br/><code>sha512</code>"]
    scalar["numbers modulo the order of B<br/><code>scalar.rt</code>, limbs of 42 bits"]
    point["points, multiples, encoding<br/><code>point.rt</code>, <code>table.rt</code>"]
    field["numbers modulo 2^255 - 19<br/><code>field.rt</code>, limbs of 51 bits"]
    api --> hash
    api --> scalar
    api --> point
    point --> field
    classDef part fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    class api,hash,scalar,point,field part
```

- **Points** have four numbers, and the formulas are those of section 5.1.4. They have no exceptions, so adding a point
  to itself or to the neutral point needs no test.
- **Multiples of the base point**, for keys and signing, take the number in 64 digits from -8 to 7. The table has eight
  rows for every second place, and the code reads all eight of them. The other places share four doublings.
- **`[S]B - [k]A`**, for verifying, goes through both numbers at once. k has digits of four bits and a table that is
  made for the key, and S has digits of eight bits and a fixed table.
- **The digits have no carries.** A constant is added to the number first, and each digit then stands for itself less 8
  or 128. The proof shows that the constant cancels.
- **Both fixed tables** are in the source, and the proof checker computes each of their 385 rows.

The interface is that of the Rust crate. The code is new, apart from [SHA-512](THIRD_PARTY.md).

## API

`SigningKey` has `from_bytes`, `to_bytes`, `as_bytes`, `from_keypair_bytes`, `to_keypair_bytes`, `verifying_key`,
`sign`, `try_sign`, `verify`, `verify_strict` and `to_scalar_bytes`. `VerifyingKey` has `from_bytes`, `to_bytes`,
`as_bytes`, `is_weak`, `verify` and `verify_strict`. `Signature` has `from_bytes`, `from_components`, `from_slice`,
`r_bytes`, `s_bytes`, `to_bytes` and `to_vec`. There are the crate's conversions from slices and arrays, `==`, `Hash`,
and the texts of a signature. `SignatureError` shows the reason by `Debug`.

Three things that this library does as the Rust crate does, and that can surprise:

- `verify` accepts a key of small order, and such a key has signatures that fit almost every message. Use
  `verify_strict`, or ask `is_weak`, if a key comes from somebody else.
- The `Display` of every error is `signature error`. Only `Debug` says why.
- If S is out of range, then that is the reason, whatever else is wrong. All other refusals have one reason.

Two things differ: `sign` and `verify` are methods here, and not those of the traits `Signer` and `Verifier`. And a
secret key isn't wiped from memory.

### What is missing

- **Random numbers**, so there is no `generate`. Bring 32 bytes from the operating system's generator for secrets.
- **Wiping** a secret key when it is dropped.
- **Ed25519ph and contexts** (`sign_prehashed`, `with_context`), verifying a message in parts, and verifying many
  signatures at once.
- **The `hazmat` module**, `to_scalar`, `to_montgomery` and `to_edwards`.
- **PKCS #8, PEM and Serde**, `Default`, and reading a `Signature` from a text.
- A `no_std` build, and other systems than x86-64 Linux.

## Use it with an AI model

[`skills/ed25519-dalek-rattle`](skills/ed25519-dalek-rattle/SKILL.md) is a skill for Claude Code and other tools that
read [Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and how to use that in a proof. It also tells it to keep real keys away. In Claude Code:

```
/plugin marketplace add jiayaoqijia/ed25519-dalek-rattle
/plugin install ed25519-dalek-rattle@ed25519-dalek-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/ed25519-dalek-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Read a key, a message and a signature from three files, and prove that the program prints "valid" only if
> `verifies_strictly` is true for them.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`ed25519_dalek/src`](ed25519_dalek/src) | The code with its contracts |
| [`ed25519_dalek/specs`](ed25519_dalek/specs) | The definition, the RFC's examples, and laws for callers |
| [`ed25519_dalek/proofs`](ed25519_dalek/proofs) | The proofs |
| [`sha512`](sha512) | SHA-512 with its proofs, from [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle) |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes what the Rust crate does in each case |
| [`tests/vector_test`](tests/vector_test) | The proved program that compares its own results with that |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

The proved program does the same as the Rust crate 3.0.0 in all of 44,153 cases. In 29,931 of them it verifies a
signature. The cases are:

- the five tests of RFC 8032, section 7.1
- the Ed25519 tests of [Wycheproof](https://github.com/C2SP/wycheproof)
- 3,000 random keys and messages, each with one wrong bit in the signature and in the key, with another message, and
  with the order added to S
- 6,000 signatures whose key or R has a part of small order, or is written in an odd way. 1,768 such signatures are
  accepted
- all bytes near 0, p, 2^255 and 2^256 as a key, and 3,000 random ones
- pairs of keys, slices of wrong lengths, and the texts of signatures and errors

While it writes the answers, the Rust program also checks that version 2.2.0 of the crate signs alike and accepts the
same signatures. The [quickstart](#quickstart) has the commands.

<details>
<summary><b>Sixty-two planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

**The field and the scalars**

- a sum takes one limb from the wrong number
- a difference adds a number that isn't twice p
- a product counts 2^255 as 18 and not 19, in one place
- a square takes two of its products once and not twice
- one carry is shifted by 52 and not 51
- the last carry comes back without its factor 19
- the number p isn't reduced to 0
- comparing two numbers leaves out the last word
- the choice between two numbers gives the other one
- the highest limb is shifted one bit too far when a number is read
- the power for an inverse has one squaring less
- the power for a square root lacks its last factor
- d has one wrong limb
- the order has one wrong limb
- the order is never taken away at the end
- `r + k * a` lacks one product
- the hash is reduced without its highest byte
- the order itself counts as reduced
- the range check of S doesn't look at the third word
- the constant for the digits is added without one carry

**Points and their bytes**

- two bytes are swapped when a number is written
- comparing 32 bytes leaves out the last eight
- adding a row of a table swaps F and G
- doubling has the wrong sign in G
- a point is prepared with d and not 2d
- the opposite point keeps its T
- a turned row of a table keeps its last number
- the row for 2 is also taken for 3
- the last row of a table is never read
- a negative digit stands for one too little
- the last place of the number is left out
- the digits of the lower half are taken twice
- the digits are made with another constant
- the table of the key has 2A where A belongs
- the digits of S are taken in the wrong places
- two digits have three doublings between them and not four
- the sign bit is that of y and not of x
- a point counts as small if four times it is the neutral point
- the second square root is left as it is
- `from_bytes` takes only keys with an even x
- one bit is wrong in the table for signing
- one bit is wrong in the table for verifying

**Keys, signing and verifying**

- the hash leaves out its second part
- `verify` doesn't check the range of S
- `verify` gives the wrong reason for an S out of range
- `verify` uses A and not its opposite
- `verify` hashes the key before R
- `verify_strict` accepts a key of small order
- `verify_strict` accepts an R of small order
- a key with y ≥ p is written with its own y after reading
- only two of the three low bits of the secret number are cleared
- bit 254 of the secret number isn't set
- r comes from the wrong half of the secret key's hash
- r doesn't depend on the message, which would give the secret key away after two signatures
- r and k are swapped in S
- `from_keypair_bytes` takes any public key
- `to_keypair_bytes` puts the public key first
- `to_scalar_bytes` gives the second half of the hash

**Signatures and traits**

- `from_slice` takes the first 64 bytes of a longer slice
- `r_bytes` gives S
- `==` looks at R only
- a hasher gets R only

Some proofs name the steps of the code, so a build also refuses a harmless change that gives a step another name. No
bug above was refused for that: each log shows a value that differs, an equation that no longer follows, or a goal of
the contract that stays open. For the two bugs that take a wrong number of doublings, a harmless twin was built too. It
differs from the bug in one variable, and the build accepts it.

</details>

## Benchmarks

The time for one call, with 64 random keys and messages of 64 bytes, and the lower the better. `Rust` is
`ed25519-dalek` 3.0.0, compiled by rustc 1.97 with LTO. Rattle always assumes a processor with AVX2, and the last column
lets rustc assume it too.

| | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| Key from its secret bytes | 19.78 µs | 18.51 µs | **17.38 µs** |
| Sign | 20.85 µs | 19.81 µs | **18.60 µs** |
| Public key from its bytes | 4.54 µs | 4.17 µs | **4.16 µs** |
| `verify` | 50.48 µs | **40.24 µs** | 40.43 µs |
| `verify_strict` | 55.77 µs | **46.95 µs** | 47.06 µs |

This library is slower in every row. `verify` takes 25 % more time than in the Rust crate, and `verify_strict` 19 %.
Keys and signatures take 5 to 7 % more to make, or 12 to 14 % more if Rust may assume AVX2. The Rust crate asks the
processor by itself when it verifies, and uses AVX2 for four numbers at once if it is there. This library computes with
one number at a time.

These are the best of 15 runs on a shared cloud machine (Intel Xeon at 2.2 GHz). `bazel run //bench` and
`cargo run --release` in `bench/rust` time the same source.

## FAQ

### Is it ready for production?

No. Don't give it a secret key that protects anything. Rattle is a research preview, and this code has had no security
audit and has no users yet.

### May I use it to verify only?

Verifying has no secrets, so the warning about time doesn't apply. The other one does: nobody has audited this code.

### Which one do I want, `verify` or `verify_strict`?

`verify_strict`, unless you have to accept what another program accepts with `verify`. Neither one fits a protocol that
asks for the equation with the 8, such as [ZIP 215](https://zips.z.cash/zip-0215).

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `ed25519-dalek` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the definition in `ed25519_dalek/specs/Lib.antt` and the contracts in `ed25519_dalek/src`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //ed25519_dalek:ed25519_dalek.dev` is faster than a build and
lists the goals that are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/ed25519-dalek-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

ed25519-dalek-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study,
change and share it. If you distribute a program that contains it, that program has to be under a compatible license,
with its source.

The interface, the words of the errors and the choice of which signatures are valid are those of
[`ed25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek), by isis agora
lovecruft and others, which is under the BSD 3-Clause license. They have no part in this port, and don't endorse it.
SHA-512 follows OpenSSL's. [THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
