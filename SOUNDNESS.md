# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Keys and signatures are the bytes of RFC 8032.** For every 32 secret bytes and every message, the public key is that
of section 5.1.5, and the signature that of section 5.1.6. The definition is in
[`ed25519_dalek/specs/Lib.antt`](ed25519_dalek/specs/Lib.antt), and that of SHA-512 in
[`sha512/specs/Fips.antt`](sha512/specs/Fips.antt).

**`verify` accepts a signature exactly if `verifies` is true for it, and `verify_strict` exactly if
`verifies_strictly` is.** Both say which equation counts, and which bytes are a key. The [table in the
README](README.md#which-signatures-are-valid) compares them with the RFC. The reason of a refusal is part of the
contract.

**What `sign` makes is valid for `verify`**, and **what `verify` accepts passes the check of section 5.1.7 of the RFC**,
the one with the factor 8, if the RFC's decoding takes the key. Both are laws in
[`ed25519_dalek/specs/Lemmas`](ed25519_dalek/specs/Lemmas).

**The points of the curve are a group**, as another law says, and the faster methods of the code give the same multiples
as the RFC's.

**Nothing panics, and every call ends.** No function asks anything of its caller.

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an axiom. None has `unsafe`
  code.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Does the time of signing depend on the secret key? | Nothing proved and nothing measured. The source has no branch and no place in memory that depends on it, but a compiler can add branches. Nobody has checked the machine code |
| Can power use, faults or other programs on the machine give the key away? | Nothing |
| Is the secret key gone after use? | No. It isn't wiped, and copies may stay on the stack and in registers |
| Is it hard to forge a signature? | That is what people believe of Ed25519 and SHA-512. The proofs are about what is computed |
| Is the secret key hard to guess? | The caller has to bring it |
| Does the definition say what RFC 8032 says? | [`ed25519_dalek/specs/Examples.antt`](ed25519_dalek/specs/Examples.antt) computes three of the RFC's tests with it, and the proof checker compares the results. The rest is for a reader to judge |
| Does `verify_strict` accept what `sign` makes? | It does unless R has small order, which takes a hash that is a multiple of the order. The law is about `verify` |
| What do `Display` and `Debug` write? | The test compares them with the Rust crate |
| Does it behave as the Rust crate does? | The results are the same in 44,153 cases. The contracts say nothing of the crate |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definition and the contracts.** A proof shows that the code does what they say, not that they say what you
  want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
- The last check used Bazel's disk cache from earlier builds.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
