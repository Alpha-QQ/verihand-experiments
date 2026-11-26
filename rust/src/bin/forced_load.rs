//! Work that one party spends on the worst-case forced publications of one handoff
//! (supplementary Table VII), single-threaded, in G1:
//!   D3: check every published digest-complaint answer (salt, vector of Gamma scalars)
//!       against its digest, for (t-1)(2n-t+1) answers;
//!   D6: check every published share-key vector (Gamma G1 points) against its hash,
//!       n per attempt, t attempts;
//!   D8: for every opening, check its digest and (b_jk), for (t-1)(n+t) openings.
//! Each kind is timed on `samples` items and scaled to the worst-case count.
//! Usage: forced_load <N> <t> <Gamma> <samples>

use blstrs::{G1Projective, Scalar};
use ff::Field;
use group::Group;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::time::Instant;

fn digest(salt: &[u8; 32], v: &[Scalar]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(salt);
    for s in v { h.update(s.to_bytes_le()); }
    h.finalize().to_vec()
}

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let (n, t, gamma, samples) = (a[0], a[1], a[2], a[3].max(1));
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let g = G1Projective::generator();
    let n3 = (t - 1) * (2 * n - t + 1);
    let n6 = n * t;
    let n8 = (t - 1) * (n + t);
    // one dealer's polynomials, combined with rho, and its commitment F_j
    let rho = Scalar::random(&mut rng);
    let mut rp = Vec::with_capacity(gamma);
    let mut p = rho;
    for _ in 0..gamma { rp.push(p); p *= rho; }
    let polys: Vec<Vec<Scalar>> = (0..gamma).map(|_| (0..t).map(|_| Scalar::random(&mut rng)).collect()).collect();
    let mut fc = vec![Scalar::ZERO; t];
    for (i, q) in polys.iter().enumerate() { for l in 0..t { fc[l] += rp[i] * q[l]; } }
    let f: Vec<G1Projective> = fc.iter().map(|c| g * c).collect();
    let x = Scalar::from(5u64);
    let vec_s: Vec<Scalar> = polys.iter().map(|q| { let mut acc = Scalar::ZERO; for c in q.iter().rev() { acc = acc * x + c; } acc }).collect();
    let mut salt = [0u8; 32];
    rng.fill_bytes(&mut salt);
    let dg = digest(&salt, &vec_s);
    // D3: digest checks of published answers
    let st = Instant::now();
    let mut ok3 = true;
    for _ in 0..samples { ok3 &= digest(&salt, &vec_s) == dg; }
    let d3_each = st.elapsed().as_secs_f64() / samples as f64;
    // D6: hash checks of published share-key vectors
    let pts: Vec<G1Projective> = (0..gamma).map(|i| g * vec_s[i]).collect();
    let mut hh = Sha256::new();
    for q in &pts { hh.update(q.to_compressed()); }
    let hv = hh.finalize().to_vec();
    let st = Instant::now();
    let mut ok6 = true;
    for _ in 0..samples {
        let mut h = Sha256::new();
        for q in &pts { h.update(q.to_compressed()); }
        ok6 &= h.finalize().to_vec() == hv;
    }
    let d6_each = st.elapsed().as_secs_f64() / samples as f64;
    // D8: digest check plus (b_jk) for one opening
    let st = Instant::now();
    let mut ok8 = true;
    for _ in 0..samples {
        let mut s = Scalar::ZERO;
        for i in 0..gamma { s += rp[i] * vec_s[i]; }
        let mut xp = Vec::with_capacity(t);
        let mut pw = Scalar::ONE;
        for _ in 0..t { xp.push(pw); pw *= x; }
        let rhs = G1Projective::multi_exp(&f, &xp);
        ok8 &= digest(&salt, &vec_s) == dg && (g * s) == rhs;
    }
    let d8_each = st.elapsed().as_secs_f64() / samples as f64;
    println!("{{\"N\":{n},\"t\":{t},\"Gamma\":{gamma},\"samples\":{samples},\
\"d3_answers\":{n3},\"d3_check_each_ms\":{:.4},\"d3_total_s\":{:.3},\
\"d6_vectors\":{n6},\"d6_check_each_ms\":{:.4},\"d6_total_s\":{:.3},\
\"d8_openings\":{n8},\"d8_check_each_ms\":{:.4},\"d8_total_s\":{:.3},\
\"checks_ok\":{}}}",
        d3_each * 1e3, d3_each * n3 as f64, d6_each * 1e3, d6_each * n6 as f64,
        d8_each * 1e3, d8_each * n8 as f64, ok3 && ok6 && ok8);
}
