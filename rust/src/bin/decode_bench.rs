//! Cost of receiving compressed G1 points (Section VI: every received group element is
//! checked for membership in the prime-order subgroup), single-threaded:
//!   checked   : G1Affine::from_compressed (decompression and subgroup check)
//!   unchecked : G1Affine::from_compressed_unchecked (decompression only)
//! Points are distinct multiples of the generator. Totals are scaled to the number of
//! points a member receives per handoff.
//! Usage: decode_bench <N> <t> <Gamma> <points> <reps>

use blstrs::{G1Affine, G1Projective, Scalar};
use ff::Field;
use group::{Curve, Group};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::time::Instant;

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let (n, t, gamma, points, reps) = (a[0], a[1], a[2], a[3].max(1), a[4].max(1));
    let mut rng = ChaCha20Rng::seed_from_u64(17);
    let g = G1Projective::generator();
    let step = g * Scalar::random(&mut rng);
    let mut p = g * Scalar::random(&mut rng);
    let mut proj = Vec::with_capacity(points);
    for _ in 0..points { proj.push(p); p += step; }
    let mut aff = vec![G1Affine::default(); points];
    G1Projective::batch_normalize(&proj, &mut aff);
    let comp: Vec<[u8; 48]> = aff.iter().map(|q| q.to_compressed()).collect();
    let (mut checked, mut unchecked) = (Vec::new(), Vec::new());
    let mut ok = true;
    for _ in 0..reps {
        let st = Instant::now();
        let mut cnt = 0usize;
        for c in &comp { if bool::from(G1Affine::from_compressed(c).is_some()) { cnt += 1; } }
        checked.push(st.elapsed().as_secs_f64() * 1e6 / points as f64);
        ok &= cnt == points;
        let st = Instant::now();
        let mut cnt = 0usize;
        for c in &comp { if bool::from(G1Affine::from_compressed_unchecked(c).is_some()) { cnt += 1; } }
        unchecked.push(st.elapsed().as_secs_f64() * 1e6 / points as f64);
        ok &= cnt == points;
    }
    let mean = |v: &Vec<f64>| v.iter().sum::<f64>() / v.len() as f64;
    let sd = |v: &Vec<f64>| { let m = mean(v); (v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / v.len() as f64).sqrt() };
    let (c_us, u_us) = (mean(&checked), mean(&unchecked));
    let audit = (n - 1) * gamma;          // share-key vectors of the other incoming members
    let old_keys = n * gamma;             // old share keys fetched by a joining member
    let forced = t * n * gamma;           // availability answers over t attempts (worst case)
    let baseline_recv = t * (t - 1) * gamma; // per-secret commitments a baseline receiver gets
    println!("{{\"N\":{n},\"t\":{t},\"Gamma\":{gamma},\"points\":{points},\"reps\":{reps},\
\"checked_us_per_point\":{:.3},\"checked_us_sd\":{:.3},\"unchecked_us_per_point\":{:.3},\"unchecked_us_sd\":{:.3},\
\"member_audit_points\":{audit},\"member_audit_checked_s\":{:.2},\
\"joining_old_keys_points\":{old_keys},\"joining_old_keys_checked_s\":{:.2},\
\"forced_availability_points\":{forced},\"forced_availability_checked_s\":{:.1},\
\"baseline_receiver_points\":{baseline_recv},\"baseline_receiver_checked_s\":{:.2},\
\"decode_ok\":{ok}}}",
        c_us, sd(&checked), u_us, sd(&unchecked),
        c_us * audit as f64 / 1e6, c_us * old_keys as f64 / 1e6,
        c_us * forced as f64 / 1e6, c_us * baseline_recv as f64 / 1e6);
}
