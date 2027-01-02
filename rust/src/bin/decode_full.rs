//! v1.8: decoding and subgroup checks timed for the full number of points instead of
//! scaled from a sample (decode_bench), single-threaded. One pass decodes the largest
//! count of distinct compressed G1 points in order and records the elapsed time when each
//! requested count is reached, so each count is the time to decode that many points.
//! The points are distinct multiples of the generator; the decoded points are kept, as a
//! member keeps them.
//! Usage: decode_full <reps> <count_1> [count_2 ...]

use blstrs::{G1Affine, G1Projective, Scalar};
use ff::Field;
use group::{Curve, Group};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::time::Instant;

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let reps = a[0].max(1);
    let mut counts: Vec<usize> = a[1..].to_vec();
    counts.sort();
    counts.dedup();
    let total = *counts.last().unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(23);
    let g = G1Projective::generator();
    let step = g * Scalar::random(&mut rng);
    let mut pnt = g * Scalar::random(&mut rng);
    let mut comp: Vec<[u8; 48]> = Vec::with_capacity(total);
    let chunk = 100_000usize;
    while comp.len() < total {
        let m = chunk.min(total - comp.len());
        let mut proj = Vec::with_capacity(m);
        for _ in 0..m {
            proj.push(pnt);
            pnt += step;
        }
        let mut aff = vec![G1Affine::default(); m];
        G1Projective::batch_normalize(&proj, &mut aff);
        comp.extend(aff.iter().map(|q| q.to_compressed()));
    }
    let mut times: Vec<Vec<f64>> = vec![Vec::new(); counts.len()];
    let mut ok = true;
    for _ in 0..reps {
        let mut out: Vec<G1Affine> = Vec::with_capacity(total);
        let mut next = 0usize;
        let st = Instant::now();
        for (i, c) in comp.iter().enumerate() {
            let q = G1Affine::from_compressed(c);
            if bool::from(q.is_some()) {
                out.push(q.unwrap());
            } else {
                ok = false;
                out.push(G1Affine::default());
            }
            if i + 1 == counts[next] {
                times[next].push(st.elapsed().as_secs_f64());
                next += 1;
                if next == counts.len() {
                    break;
                }
            }
        }
        ok &= out.len() == total;
        std::hint::black_box(&out);
    }
    let mut parts = Vec::new();
    for (c, v) in counts.iter().zip(&times) {
        let m = v.iter().sum::<f64>() / v.len() as f64;
        let sd = (v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / v.len() as f64).sqrt();
        parts.push(format!("{{\"points\":{c},\"seconds\":{m:.6},\"sd\":{sd:.6},\"us_per_point\":{:.3}}}", m * 1e6 / *c as f64));
    }
    println!("{{\"reps\":{reps},\"total_points\":{total},\"checkpoints\":[{}],\"decode_ok\":{ok}}}", parts.join(","));
}
