# LWE SIS With Aborts (Fiat–Shamir Demo)

This crate provides a compact, educational implementation of a Fiat–Shamir-with-aborts protocol for lattice relations, following the Lyubashevski–Peikert–Regev signature blueprint (Eurocrypt 2008). The code is intentionally simplified for clarity and is **not** hardened for production use.

## What It Implements
- `prove_fswa`: constructs a zero-knowledge proof of knowledge of a short integer vector `w` such that `M · w = u (mod q)`.
- `verify_fswa`: checks the proof using the reconstructed Fiat–Shamir challenge.
- Support utilities for modular arithmetic, dot products, challenge derivation, and a toy small-integer sampler.

The design assumes small integer witnesses, unoptimized matrix–vector multiplication, and a domain-separated SHA-512 hash to derive the challenge. Randomness is drawn from the host's `OsRng`.

## Warning & Scope
- No constant-time guarantees; side channels are unaddressed.
- Parameter handling is minimal and not validated against cryptographic best practices.
- Challenge derivation uses SHA-512 in a non-standard manner.
- Sampling and rejection logic are simplified and may leak timing information.

Use this crate for experimentation, demos, or pedagogical explorations—**not** for real-world deployments.

## Getting Started
```bash
cargo test
```

The tests exercise helper functions and an end-to-end prove/verify round-trip. A cross-device link error during compilation indicates that the incremental compilation cache cannot hard-link to the target directory; rerun the command after adjusting the build cache location or compiling on a filesystem that supports hard links.

## Usage Example
```rust
use lwe_sis_with_aborts::{Instance, Params, prove_fswa, verify_fswa};

let inst = Instance {
    q: 97,
    n: 2,
    m: 2,
    M: vec![vec![11, 7], vec![3, 5]],
    u: vec![0, 0],
};
let params = Params {
    C: 1,
    sigma_like: 3,
    beta: 4,
    max_tries: 8,
};
let witness = vec![0, 0];
let domain = b"example";

let proof = prove_fswa(&inst, &witness, &params, domain).expect("should produce proof");
assert!(verify_fswa(&inst, &proof, &params, domain));
```

## Parameters Overview
- `Instance`
  - `q`: modulus.
  - `n`, `m`: matrix dimensions.
  - `M`: public matrix with entries in `[0, q)`.
  - `u`: public target vector.
- `Params`
  - `C`: challenge bound; actual challenges lie in `[-C, C]`.
  - `sigma_like`: width for the centered binomial sampler.
  - `beta`: bound on proof vector entries.
  - `max_tries`: number of rejection-sampling attempts.

## Running & Extending Tests
Additional tests live in `src/lib.rs` under the `tests` module. Add new scenarios alongside the existing ones to cover alternative parameter sets, failure cases, or helper edge conditions.

## References
- Vadim Lyubashevski, Chris Peikert, Oded Regev. *Lattice Signatures and Bimodal Gaussians.* Eurocrypt 2008.

