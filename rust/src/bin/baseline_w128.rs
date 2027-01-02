//! v1.6: per-secret Feldman baseline with 128-bit weights and an optional faster
//! fixed-base routine. Same dealer policy and timing boundaries as baseline.rs:
//!   dealer   = sub-shares for all n receivers + n salted digests + Gamma(t-1) commitments
//!   receiver = check of the n received vectors against their digests
//!            + one random-weight test over all t dealings of Q
//!            + the new shares p'_k = sum_j lambda_j Q_ij(x'_k), their share keys V'_k
//!              and the hash of the compressed V'_k.
//! The random-weight test is timed in three versions on the same dealings:
//!   full     : full-length weights, one multi-exponentiation of size t^2*Gamma
//!              (exactly the test of baseline.rs, blstrs multi_exp with 255-bit scalars)
//!   w_single : weight_bits-bit weights w_ij, one multi-exponentiation of size t^2*Gamma with
//!              scalars w_ij and w_ij*x^l, so its exponents have weight_bits + bits(x^(t-1))
//!              bits (blst Pippenger called with that bit length)
//!   w_grouped: weight_bits-bit weights, t multi-exponentiations of size t*Gamma, one per
//!              coefficient index l, with exponents w_ij only, combined as sum_l x^l M_l
//! A random-weight test with b-bit weights accepts a wrong dealing with probability at most
//! 2^-b (Bellare, Garay and Rabin, EUROCRYPT 1998). As in baseline.rs, the weights are
//! sampled outside the timing (in practice they are hashed from the transcript) and each
//! multi-exponentiation includes the conversion of its points to affine coordinates.
//! Each version is checked to accept the honest dealings and to reject a sub-share changed
//! by one. The receiver is the member with point x = receiver_x; receiver_x = N gives the
//! largest exponents in w_single.
//! window: 0 = the original 8-bit projective fixed-base routine, c > 0 = fixed_base.rs.
//! fb_samples exponentiations time the routine in use and the original routine and check
//! that both give the same points.
//! Usage: baseline_w128 <N> <t> <Gamma> <weight_bits> <window> <receiver_x> [fb_samples]

#[path = "../fixed_base.rs"]
mod fixed_base;

use blst::{blst_p1, p1_affines};
use blstrs::{G1Projective, Scalar};
use ff::Field;
use group::Group;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

fn eval(coeffs: &[Scalar], x: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

fn salted_digest(salt: &[u8; 32], v: &[Scalar]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(salt);
    for s in v {
        h.update(s.to_bytes_le());
    }
    h.finalize().to_vec()
}

fn lagrange_at0(xs: &[Scalar]) -> Vec<Scalar> {
    xs.iter()
        .enumerate()
        .map(|(i, xi)| {
            let (mut num, mut den) = (Scalar::ONE, Scalar::ONE);
            for (j, xj) in xs.iter().enumerate() {
                if i != j {
                    num *= -*xj;
                    den *= *xi - xj;
                }
            }
            num * den.invert().unwrap()
        })
        .collect()
}

/// The original fixed-base routine of main.rs and baseline.rs (8-bit windows, projective).
struct FixedBase8 {
    table: Vec<Vec<G1Projective>>,
}
impl FixedBase8 {
    fn new(g: G1Projective) -> Self {
        let mut table = Vec::with_capacity(32);
        let mut base = g;
        for _ in 0..32 {
            let mut row = Vec::with_capacity(256);
            let mut acc = G1Projective::identity();
            for _ in 0..256 {
                row.push(acc);
                acc += base;
            }
            table.push(row);
            base = acc;
        }
        FixedBase8 { table }
    }
    fn mul(&self, s: &Scalar) -> G1Projective {
        let b = s.to_bytes_le();
        let mut acc = G1Projective::identity();
        for (w, byte) in b.iter().enumerate() {
            if *byte != 0 {
                acc += self.table[w][*byte as usize];
            }
        }
        acc
    }
}

/// The routine in use: window 0 = FixedBase8, otherwise the affine routine.
enum Fb {
    Orig(FixedBase8),
    Fast(fixed_base::AffineFixedBase),
}
impl Fb {
    fn mul(&self, s: &Scalar) -> G1Projective {
        match self {
            Fb::Orig(f) => f.mul(s),
            Fb::Fast(f) => f.mul(s),
        }
    }
}

fn bitlen(s: &Scalar) -> usize {
    let b = s.to_bytes_le();
    for i in (0..32).rev() {
        if b[i] != 0 {
            return 8 * i + 8 - b[i].leading_zeros() as usize;
        }
    }
    0
}

fn small_scalar(rng: &mut ChaCha20Rng, bits: usize) -> Scalar {
    assert!(bits >= 1 && bits <= 192);
    let mut l = [0u64; 4];
    let mut left = bits;
    for limb in l.iter_mut() {
        if left == 0 {
            break;
        }
        let v = rng.next_u64();
        *limb = if left >= 64 { v } else { v & ((1u64 << left) - 1) };
        left = left.saturating_sub(64);
    }
    Scalar::from_u64s_le(&l).unwrap()
}

/// Pippenger multi-exponentiation with nbits-bit exponents (blst, single-threaded build).
fn msm_bits(points: &[G1Projective], scalars: &[Scalar], nbits: usize) -> G1Projective {
    let nbytes = (nbits + 7) / 8;
    let raw = unsafe { std::slice::from_raw_parts(points.as_ptr() as *const blst_p1, points.len()) };
    let aff = p1_affines::from(raw);
    let mut bytes = Vec::with_capacity(scalars.len() * nbytes);
    for s in scalars {
        bytes.extend_from_slice(&s.to_bytes_le()[..nbytes]);
    }
    let r: blst_p1 = aff.mult(&bytes, nbits);
    // G1Projective is #[repr(transparent)] over blst_p1
    unsafe { std::mem::transmute::<blst_p1, G1Projective>(r) }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn main() {
    let args: Vec<usize> = std::env::args().skip(1).map(|a| a.parse().unwrap()).collect();
    let (n, t, gamma, wbits, window, rx) = (args[0], args[1], args[2], args[3], args[4], args[5]);
    let fb_samples = args.get(6).copied().unwrap_or(20000);
    assert!(rx >= 1 && rx <= n, "receiver_x must be in 1..=N");
    assert!(wbits >= 64 && wbits <= 192, "weight_bits must be in 64..=192");
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let g = G1Projective::generator();

    // ---- fixed-base routines ----
    let st = Instant::now();
    let fb = if window == 0 { Fb::Orig(FixedBase8::new(g)) } else { Fb::Fast(fixed_base::AffineFixedBase::new(g, window)) };
    let fb_table_ms = ms(st.elapsed());
    let fb8 = FixedBase8::new(g);
    let samples: Vec<Scalar> = (0..fb_samples).map(|_| Scalar::random(&mut rng)).collect();
    // warm-up of both routines before timing
    let warm: G1Projective = samples.iter().take(2000).map(|s| fb.mul(s) + fb8.mul(s)).sum();
    std::hint::black_box(warm);
    let st = Instant::now();
    let a: Vec<G1Projective> = samples.iter().map(|s| fb.mul(s)).collect();
    let fb_us = st.elapsed().as_secs_f64() * 1e6 / fb_samples as f64;
    let st = Instant::now();
    let b: Vec<G1Projective> = samples.iter().map(|s| fb8.mul(s)).collect();
    let fb8_us = st.elapsed().as_secs_f64() * 1e6 / fb_samples as f64;
    let fb_matches = a == b;
    drop((a, b, samples, fb8));

    let k_idx = rx - 1;
    let xk = Scalar::from(rx as u64);
    let xs: Vec<Scalar> = (1..=t as u64).map(Scalar::from).collect(); // dealers of Q
    let lam = lagrange_at0(&xs);

    // ---- dealers of Q ----
    let mut deal_max = Duration::ZERO;
    let mut all_vk: Vec<Vec<G1Projective>> = Vec::with_capacity(t);
    let mut all_com: Vec<Vec<G1Projective>> = Vec::with_capacity(t);
    let mut inbox: Vec<([u8; 32], Vec<Scalar>, Vec<u8>)> = Vec::with_capacity(n);
    for _j in 0..t {
        let shares: Vec<Scalar> = (0..gamma).map(|_| Scalar::random(&mut rng)).collect();
        let vk: Vec<G1Projective> = shares.iter().map(|s| fb.mul(s)).collect();
        let st = Instant::now();
        let mut com: Vec<G1Projective> = Vec::with_capacity(gamma * (t - 1));
        let mut sub = vec![vec![Scalar::ZERO; gamma]; n];
        for i in 0..gamma {
            let mut q = vec![shares[i]];
            q.extend((1..t).map(|_| Scalar::random(&mut rng)));
            for k in 0..n {
                sub[k][i] = eval(&q, Scalar::from(k as u64 + 1));
            }
            for l in 1..t {
                com.push(fb.mul(&q[l]));
            }
        }
        let salts: Vec<[u8; 32]> = (0..n).map(|_| { let mut b = [0u8; 32]; rng.fill_bytes(&mut b); b }).collect();
        let dg: Vec<Vec<u8>> = (0..n).map(|k| salted_digest(&salts[k], &sub[k])).collect();
        deal_max = deal_max.max(st.elapsed());
        inbox.push((salts[k_idx], sub.swap_remove(k_idx), dg[k_idx].clone()));
        all_vk.push(vk);
        all_com.push(com);
    }
    for _ in t..n {
        let v: Vec<Scalar> = (0..gamma).map(|_| Scalar::random(&mut rng)).collect();
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let d = salted_digest(&salt, &v);
        inbox.push((salt, v, d));
    }
    let mut xpow = vec![Scalar::ONE; t];
    for l in 1..t {
        xpow[l] = xpow[l - 1] * xk;
    }
    let w_full: Vec<Vec<Scalar>> = (0..t).map(|_| (0..gamma).map(|_| Scalar::random(&mut rng)).collect()).collect();
    let w_small: Vec<Vec<Scalar>> = (0..t).map(|_| (0..gamma).map(|_| small_scalar(&mut rng, wbits)).collect()).collect();
    let nbits_single = (wbits + bitlen(&xpow[t - 1])).min(255);

    // ---- receiver: digests (common to all versions) ----
    let st = Instant::now();
    let digests_ok = inbox.iter().all(|(s, v, d)| salted_digest(s, v) == *d);
    let digests_ms = ms(st.elapsed());

    let lhs_of = |w: &Vec<Vec<Scalar>>| {
        let mut lhs = Scalar::ZERO;
        for j in 0..t {
            for i in 0..gamma {
                lhs += w[j][i] * inbox[j].1[i];
            }
        }
        lhs
    };
    // one multi-exponentiation of size t^2*Gamma with exponents w and w*x^l
    let single = |w: &Vec<Vec<Scalar>>, nbits: usize| {
        let mut pts = Vec::with_capacity(t * t * gamma);
        let mut scs = Vec::with_capacity(t * t * gamma);
        for j in 0..t {
            for i in 0..gamma {
                pts.push(all_vk[j][i]);
                scs.push(w[j][i]);
                for l in 1..t {
                    pts.push(all_com[j][i * (t - 1) + l - 1]);
                    scs.push(w[j][i] * xpow[l]);
                }
            }
        }
        if nbits >= 255 { G1Projective::multi_exp(&pts, &scs) } else { msm_bits(&pts, &scs, nbits) }
    };
    let eps_check = |lhs: Scalar, w00: Scalar, rhs: G1Projective| fb.mul(&(lhs + w00)) != rhs;

    // full-length weights (the test of baseline.rs)
    let st = Instant::now();
    let lhs = lhs_of(&w_full);
    let rhs = single(&w_full, 255);
    let ok_full = fb.mul(&lhs) == rhs;
    let check_full_ms = ms(st.elapsed());
    let tamper_full = eps_check(lhs, w_full[0][0], rhs);

    // short weights, one multi-exponentiation
    let st = Instant::now();
    let lhs = lhs_of(&w_small);
    let rhs = single(&w_small, nbits_single);
    let ok_single = fb.mul(&lhs) == rhs;
    let check_single_ms = ms(st.elapsed());
    let tamper_single = eps_check(lhs, w_small[0][0], rhs);

    // short weights, t multi-exponentiations grouped by coefficient index
    let st = Instant::now();
    let lhs = lhs_of(&w_small);
    let mut m: Vec<G1Projective> = Vec::with_capacity(t);
    let mut scs = Vec::with_capacity(t * gamma);
    for j in 0..t {
        scs.extend_from_slice(&w_small[j]);
    }
    for l in 0..t {
        let mut pts = Vec::with_capacity(t * gamma);
        for j in 0..t {
            for i in 0..gamma {
                pts.push(if l == 0 { all_vk[j][i] } else { all_com[j][i * (t - 1) + l - 1] });
            }
        }
        m.push(msm_bits(&pts, &scs, wbits));
    }
    let mut rhs = m[t - 1];
    for l in (0..t - 1).rev() {
        rhs = rhs * xk + m[l];
    }
    let ok_grouped = fb.mul(&lhs) == rhs;
    let check_grouped_ms = ms(st.elapsed());
    let tamper_grouped = eps_check(lhs, w_small[0][0], rhs);
    drop(scs);

    // ---- receiver: new shares, share keys and their hash (common to all versions) ----
    let st = Instant::now();
    let mut newp = vec![Scalar::ZERO; gamma];
    for j in 0..t {
        for i in 0..gamma {
            newp[i] += lam[j] * inbox[j].1[i];
        }
    }
    let newv: Vec<G1Projective> = newp.iter().map(|s| fb.mul(s)).collect();
    let mut h = Sha256::new();
    for p in &newv {
        h.update(p.to_compressed());
    }
    std::hint::black_box(h.finalize());
    let newkeys_ms = ms(st.elapsed());

    let recv_full = digests_ms + check_full_ms + newkeys_ms;
    let recv_single = digests_ms + check_single_ms + newkeys_ms;
    let recv_grouped = digests_ms + check_grouped_ms + newkeys_ms;
    println!(
        "{{\"scheme\":\"per-secret\",\"N\":{n},\"t\":{t},\"Gamma\":{gamma},\"weight_bits\":{wbits},\"fb_window\":{window},\"receiver_x\":{rx},\
\"nbits_single\":{nbits_single},\"fb_table_ms\":{fb_table_ms:.1},\"fb_us_per_exp\":{fb_us:.3},\"fb8_us_per_exp\":{fb8_us:.3},\"fb_matches\":{fb_matches},\
\"deal_member_ms\":{:.1},\"recv_digests_ms\":{digests_ms:.1},\"recv_newkeys_ms\":{newkeys_ms:.1},\
\"check_full_ms\":{check_full_ms:.1},\"check_w_single_ms\":{check_single_ms:.1},\"check_w_grouped_ms\":{check_grouped_ms:.1},\
\"recv_full_ms\":{recv_full:.1},\"recv_w_single_ms\":{recv_single:.1},\"recv_w_grouped_ms\":{recv_grouped:.1},\
\"digests_ok\":{digests_ok},\"ok_full\":{ok_full},\"ok_w_single\":{ok_single},\"ok_w_grouped\":{ok_grouped},\
\"tamper_caught_full\":{tamper_full},\"tamper_caught_w_single\":{tamper_single},\"tamper_caught_w_grouped\":{tamper_grouped}}}",
        ms(deal_max)
    );
}
