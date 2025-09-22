// Fiat-Shamir with aborts for lattice relations, following
// "Lattice Signatures and Bimodal Gaussians" by Lyubashevski, Peikert, and Regev
// (Eurocrypt 2008).
// This is a simplified version for educational/demo purposes only.
// Not suitable for production use.
// Assumes the witness is small integers in [-W∞, W∞].
// The matrix-vector multiplications are unoptimized O(n*m).
// The small integer sampler is a toy and not constant-time.
// The challenge derivation uses SHA-512 in a non-standard way.

use rand::Rng;
use rand::rngs::OsRng;
use sha2::{Digest, Sha512};

#[derive(Clone)]
pub struct Instance {
    pub q: u64,
    pub n: usize,
    pub m: usize,
    pub M: Vec<Vec<u64>>,    // n×m, entries in [0,q)
    pub u: Vec<u64>,         // length n
}

#[derive(Clone)]
pub struct Params {
    pub C: i32,     // challenge in [-C, C]
    pub sigma_like: i64, // width for centered binomial sampler
    pub beta: i64,  // max |z_i|
    pub max_tries: usize,
}

#[derive(Clone)]
pub struct Proof {
    pub a: Vec<u64>,   // length n
    pub c: i32,
    pub z: Vec<i64>,   // length m
}

fn mod_q(q: u64, x: i128) -> u64 {
    let mut r = x % (q as i128);
    if r < 0 { r += q as i128; }
    r as u64
}

fn dot_row_mod_q(q: u64, row: &[u64], v: &[i64]) -> u64 {
    let acc: i128 = row.iter().zip(v).fold(0i128, |acc, (&a, &b)| {
        acc + (a as i128) * (b as i128)
    });
    mod_q(q, acc)
}

// Centered-binomial-ish small integer; for demo only.
fn sample_small<R: Rng>(rng: &mut R, sigma_like: i64) -> i64 {
    // produce something in roughly [-sigma_like, sigma_like]
    let k = 8.max((sigma_like / 2).clamp(1, 64) as i32) as usize;
    let mut s: i64 = 0;
    for _ in 0..k {
        let b1: u8 = rng.gen_range(0..=255) & 1;
        let b2: u8 = rng.gen_range(0..=255) & 1;
        s += (b1 as i64) - (b2 as i64);
    }
    let scaled = s * (sigma_like.max(1) / (k as i64 / 2).max(1));
    scaled.clamp(-sigma_like, sigma_like)
}

fn derive_challenge(q: u64, inst: &Instance, a: &[u64], C: i32, domain: &[u8]) -> i32 {
    let mut h = Sha512::new();
    h.update(b"FSwA/lattice/v1/");
    h.update(domain);
    h.update(&(q.to_le_bytes()));
    h.update(&(inst.n as u64).to_le_bytes());
    h.update(&(inst.m as u64).to_le_bytes());
    for i in 0..inst.n {
        for j in 0..inst.m {
            h.update(&inst.M[i][j].to_le_bytes());
        }
    }
    for i in 0..inst.n {
        h.update(&inst.u[i].to_le_bytes());
        h.update(&a[i].to_le_bytes());
    }
    let bytes = h.finalize();
    let two_c_plus_one = (2 * C as i64 + 1) as u64;
    let mut acc: u64 = 0;
    for i in 0..8 { acc |= (bytes[i] as u64) << (8*i); }
    let r = (acc % two_c_plus_one) as i64;
    (r as i32) - C
}

/// Prover: witness w with |w_i| <= W∞ supplied by caller.
pub fn prove_fswa(
    inst: &Instance,
    w: &[i64],
    params: &Params,
    domain: &[u8],
) -> Result<Proof, &'static str> {
    if w.len() != inst.m { return Err("len mismatch"); }

    let mut rng = OsRng;

    for _ in 0..params.max_tries {
        // mask y
        let mut y = vec![0i64; inst.m];
        for yi in y.iter_mut() {
            *yi = sample_small(&mut rng, params.sigma_like);
        }
        // a = M*y mod q
        let mut a = vec![0u64; inst.n];
        for i in 0..inst.n {
            a[i] = dot_row_mod_q(inst.q, &inst.M[i], &y);
        }
        // FS challenge
        let c = derive_challenge(inst.q, inst, &a, params.C, domain);
        // z = y + c*w ; size check
        let mut z = vec![0i64; inst.m];
        let mut ok = true;
        for j in 0..inst.m {
            let t = y[j] + (c as i64) * w[j];
            if t.abs() > params.beta { ok = false; break; }
            z[j] = t;
        }
        if !ok { continue; }

        // optional self-check before returning
        let mut lhs = vec![0u64; inst.n];
        for i in 0..inst.n {
            lhs[i] = dot_row_mod_q(inst.q, &inst.M[i], &z);
            let rhs = mod_q(inst.q, (a[i] as i128) + (c as i128)*(inst.u[i] as i128));
            if lhs[i] != rhs { ok = false; break; }
        }
        if !ok { continue; }

        return Ok(Proof { a, c, z });
    }
    Err("too many aborts")
}

pub fn verify_fswa(inst: &Instance, prf: &Proof, params: &Params, domain: &[u8]) -> bool {
    if prf.z.iter().any(|&zi| zi.abs() > params.beta) { return false; }
    let c_chk = derive_challenge(inst.q, inst, &prf.a, params.C, domain);
    if c_chk != prf.c { return false; }
    for i in 0..inst.n {
        let lhs = dot_row_mod_q(inst.q, &inst.M[i], &prf.z);
        let rhs = mod_q(inst.q, (prf.a[i] as i128) + (prf.c as i128)*(inst.u[i] as i128));
        if lhs != rhs { return false; }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_q_handles_negative_inputs() {
        assert_eq!(mod_q(17, 34), 0);
        assert_eq!(mod_q(17, -3), 14);
        assert_eq!(mod_q(17, -51), 0);
    }

    #[test]
    fn dot_product_respects_modulus() {
        let row = vec![3, 5, 7];
        let v = vec![2, -4, 6];
        assert_eq!(dot_row_mod_q(17, &row, &v), 11);
    }

    #[test]
    fn derive_challenge_is_deterministic() {
        let inst = Instance {
            q: 23,
            n: 2,
            m: 2,
            M: vec![vec![1, 2], vec![3, 4]],
            u: vec![5, 6],
        };
        let a = vec![7, 8];
        let c = derive_challenge(inst.q, &inst, &a, 5, b"deterministic");
        assert_eq!(c, 2);
    }

    #[test]
    fn prove_and_verify_roundtrip() {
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
        let domain = b"roundtrip";

        let proof = prove_fswa(&inst, &witness, &params, domain).expect("should produce proof");
        assert!(verify_fswa(&inst, &proof, &params, domain));

        let mut tampered = proof.clone();
        tampered.c = if tampered.c == params.C { tampered.c - 1 } else { tampered.c + 1 };
        assert!(!verify_fswa(&inst, &tampered, &params, domain));

        let mut oversized = proof.clone();
        oversized.z[0] = params.beta + 1;
        assert!(!verify_fswa(&inst, &oversized, &params, domain));
    }
}
