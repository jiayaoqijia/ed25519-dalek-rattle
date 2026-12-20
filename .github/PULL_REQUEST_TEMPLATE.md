## What and why



## What was run

There is no CI, so please say what you ran and what it printed.

- [ ] `bazel build //...` on x86-64 Linux, with exit status 0, or: not run
- [ ] `bazel run //tests/vector_test`, with the answers that the Rust crate wrote
- [ ] A test covers the change, and fails without it

## If it touches a contract or a proof

- [ ] No contract promises less than before, and none asks more of its caller
- [ ] No axiom, `unproved` or `proved = False`

## If it touches the definition

- [ ] It still says what RFC 8032 says, in the section that is named there, or names the difference
- [ ] `verify` and `verify_strict` accept the same signatures as those of the Rust crate

## If it touches `from_bytes` or `sign`

- [ ] Nothing branches on a secret, or uses one as a place in memory

## If it adds code or test cases from elsewhere

- [ ] `THIRD_PARTY.md` names the source and its license
