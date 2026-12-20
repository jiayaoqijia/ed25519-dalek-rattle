---
name: ed25519-dalek-rattle
description: "Use ed25519-dalek-rattle, proved Ed25519 signatures for Rattle. Use when Rattle code (.rt files) has to verify or make Ed25519 signatures or derive public keys, when porting Rust code that uses the `ed25519-dalek` crate, or when a proof has to say which signatures are valid. For research only: never with real secret keys."
license: GPL-3.0-only
---

# ed25519-dalek-rattle

Ed25519 as RFC 8032 defines it, with the interface of the Rust crate `ed25519-dalek` 3.0.0. Every function has an exact
contract, so your own proofs can build on them.

## Never with real keys

**Don't give this library a secret key that protects anything, and don't help to do so.** Tell the user why:

- No proof covers time. The source of signing has no branch that depends on the secret key, but the compiler can add
  one, and nobody has checked the machine code.
- A secret key isn't wiped from memory after use.
- Nobody has audited the code, and Rattle is a research preview.

Use the keys of RFC 8032, section 7.1, for tests and examples. Don't read, print or store a user's own key. If somebody
needs signatures in production, point them to `ed25519-dalek` itself or to another audited library. Verifying has no
secrets, but the lack of an audit still counts.

## Set up

Rattle builds on x86-64 Linux only, and this library needs a processor with AVX2. On another system, work in a Linux
machine that has a built checkout of [Rattle](https://github.com/anthropics/rattle). This library is proved with
Rattle's commit `3237c1496`.

1. Look for a checkout of `ed25519-dalek-rattle`. If there is none, clone
   `https://github.com/jiayaoqijia/ed25519-dalek-rattle.git` beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "ed25519_dalek_rattle")
   local_path_override(module_name = "ed25519_dalek_rattle", path = "../ed25519-dalek-rattle")
   ```

3. Add `"@ed25519_dalek_rattle//ed25519_dalek"` to the `deps` of the target in `BUILD.bazel`, beside
   `"@rattle//library/std"`. Set `o3 = True` on the binary, as the benchmarks do.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Call it

```rattle
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

// The holder of the secret key. `secret` is a `[u8; 32]`.
let key = SigningKey::from_bytes(&secret);
let public: [u8; 32] = key.verifying_key().to_bytes();
let signature: [u8; 64] = key.sign(message).to_bytes();

// Somebody who has the 32 bytes of the public key, the message and the 64 bytes of the signature
match VerifyingKey::from_bytes(&public) {
    Ok(key) => match key.verify_strict(message, &Signature::from_bytes(&signature)) {
        Ok(()) => println!("valid"),
        Err(error) => println!("refused: {:?}", error),
    },
    Err(error) => println!("no key: {:?}", error),
}
```

- **`verify_strict` is the better default.** `verify` also accepts keys of small order, and such a key has signatures
  that fit almost every message. Use `verify` if the program has to agree with another one that calls `verify`.
- **Neither one is the RFC's equation with the factor 8.** Both check that the encoding of `[S]B - [k]A` is the first
  half of the signature. Tell the user if the protocol asks for ZIP 215 or for the RFC's first equation. The README's
  table "Which signatures are valid" has the differences.
- **`from_bytes` of a public key takes 26 keys that the RFC refuses**: 24 whose y isn't below p, and two with x = 0 and
  the sign bit. If the protocol forbids them, check for that first.
- **`sign` and `verify` are methods.** There are no traits `Signer` and `Verifier`, so leave out those imports.
- **`Display` of an error is always `signature error`.** Print it with `{:?}` to see the reason.
- **Slices**: `VerifyingKey::try_from(bytes)`, `SigningKey::try_from(bytes)` and `Signature::from_slice(bytes)` give an
  error for a wrong length.
- **Not there**: random keys, wiping, Ed25519ph and contexts, batches, parts of a message, PKCS #8, PEM and Serde.

## Prove with it

In a contract, a `SigningKey` is the list of its 32 secret bytes, a `VerifyingKey` that of its 32 bytes, and a
`Signature` that of its 64 bytes. `Rattle.ed25519_dalek.specs` has the definitions:

| Word | Meaning |
|:--|:--|
| `public_key seed` | The 32 bytes of the public key |
| `sign seed message` | The 64 bytes of the signature |
| `verifies key message signature` | What `verify` promises: `true` or `false` |
| `verifies_strictly key message signature` | The same for `verify_strict` |
| `decompress bytes` | The point of a public key, or `none` |
| `decode bytes` | The same by RFC 8032, which is stricter |
| `is_weak bytes` | Whether the key has small order |
| `blamed signature` | The reason of a refusal |
| `sha512 bytes` | The hash |

After `let r = key.verify(message, &signature)`, the fact is `known.verify.ensures.value`. It is a case split on `r`:
`Ok` comes with `verifies … ≡ true`, and `Err` with `verifies … ≡ false` and the reason. No function has a `requires`.

`Rattle.ed25519_dalek.specs.Lemmas` has the laws that callers need:

| Lemma | Says |
|:--|:--|
| `Signing.signatures-verify seed message` | `verifies (public_key seed) message (sign seed message) ≡ true` |
| `Signing.public_key-decodes seed` | `decompress (public_key seed)` is a point, so `from_bytes` gives no error |
| `Rfc.strictly-verifies key message signature passed` | `verifies`, from `verifies_strictly` |
| `Rfc.verifies-rfc key message signature taken passed` | `rfc_verifies`, the RFC's equation with the 8, if `decode key` isn't `none` |
| `Decoding.decompress-fine bytes P found` | The point is on the curve |

There is no law that `verify_strict` accepts what `sign` makes, because that fails if a hash is a multiple of the order.
Use `verify` where a program must never fail on its own signatures.

Don't let the proof checker unfold `sign`, `verifies` or `sha512` for unknown bytes. Use the lemmas, and give `cc` or
`grind only` just the facts that it needs, as the example does.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
