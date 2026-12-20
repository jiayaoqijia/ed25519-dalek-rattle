# Security

**Don't use this with real keys, and not in production.** It is a research project, nobody has audited it, and only the
newest commit on `main` gets fixes.

## Report a bug

Please report security bugs [privately on
GitHub](https://github.com/jiayaoqijia/ed25519-dalek-rattle/security/advisories/new), and not in a public issue. Say
which commit you used, and give the input or the code that shows the bug. Never send a secret key that is in use.

These count as security bugs:

- Undefined behaviour in a program that Rattle has verified, such as a read outside an array.
- A result that breaks a function's contract.
- A signature that the Rust crate accepts and this library refuses, or the other way round.
- A contract that is proved but says the wrong thing or too little, or a proof that rests on an axiom.
- A definition that doesn't say what RFC 8032 or FIPS 180-4 says, where it names no difference.
- A branch or a place in memory in the source of `from_bytes` or `sign` that depends on the secret key.

These are known, so they need no report:

- The proofs say nothing about time, so the machine code may still leak the secret key by its timing.
- A secret key isn't wiped from memory.
- `verify` accepts keys of small order, as the Rust crate's does. `verify_strict` doesn't.
- Both take keys that RFC 8032 refuses. The [README](README.md#which-signatures-are-valid) lists them.
- A program can end because it has no stack or heap left.

Three advisories are known for the Rust crates.
[RUSTSEC-2022-0093](https://rustsec.org/advisories/RUSTSEC-2022-0093.html), about signing with a public key that isn't
one's own, can't happen here: a `SigningKey` always holds its own public key, and that is proved.
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) was about wrong multiples of some points with
AVX-512, and the proofs here cover that kind of bug.
[RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344.html) was about timing, and nothing here rules that
out.

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
