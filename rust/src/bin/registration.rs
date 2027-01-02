//! v1.8: the computation of one member, C_1, in a registration batch of Gamma_b counted
//! posts (Section VI-B), single-threaded, at full size:
//!   shares   : its Gamma_b private share messages (user's signature, TDH2 validity,
//!              decryption, decoding of the share)
//!   decode   : decoding and subgroup checks of the (n+1) Gamma_b points pk_j, V_jk
//!   posts    : each counted post: DID = H(DID || pk_j) and h_j = H(pk_j, V_j1..V_jn)
//!              (post_hashes), and the user's signature on the post (post_signatures)
//!   batched  : after the beacon, the dual-codeword check over all vectors,
//!              prod_j (pk_j^c0 prod_k V_jk^ck)^(rho^j) = 1, a multi-exponentiation of size
//!              (n+1) Gamma_b, and C_1's share check g^(sum_j rho^j p_j1) = prod_j V_j1^(rho^j),
//!              of size Gamma_b + 1; once on a correct batch and once on a batch with one
//!              altered share key
//!   individual: on the altered batch, each vector with the same dual codeword (size n+1,
//!              individual_vectors) and each share against its share key (individual_shares)
//! Multi-exponentiations run on the decoded affine points (blst, Pippenger).
//! The dual codeword (c_0, ..., c_n) at (0, x_1, ..., x_n), x_k = k, is
//! c_i = v_i f(alpha_i) with v_i = prod_{l != i} 1/(alpha_i - alpha_l) and a random f of
//! degree n - t; it is orthogonal to every polynomial of degree t - 1 (checked).
//! Usage: registration <n> <t> <Gamma_b> <reps>

#[path = "../vhcrypto.rs"]
mod vhcrypto;

use blstrs::{G1Affine, G1Projective, Scalar};
use ff::Field;
use group::{Curve, Group};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::time::Instant;
use vhcrypto::*;

fn msm_affine(points: &[G1Affine], scalars: &[u8]) -> G1Projective {
    // G1Affine and G1Projective are transparent wrappers of blst's types
    let pts: &[blst::blst_p1_affine] =
        unsafe { std::slice::from_raw_parts(points.as_ptr() as *const blst::blst_p1_affine, points.len()) };
    let r = blst::MultiPoint::mult(pts, scalars, 255);
    unsafe { std::mem::transmute::<blst::blst_p1, G1Projective>(r) }
}

fn ctx(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn dual_codeword(alphas: &[Scalar], n: usize, t: usize, seed: &[u8]) -> Vec<Scalar> {
    let f: Vec<Scalar> = (0..=(n - t)).map(|l| hash_to_scalar(b"dual", &[seed, &(l as u32).to_le_bytes()])).collect();
    alphas.iter().enumerate().map(|(i, ai)| {
        let mut v = Scalar::ONE;
        for (l, al) in alphas.iter().enumerate() {
            if l != i {
                v *= *ai - al;
            }
        }
        v.invert().unwrap() * eval(&f, *ai)
    }).collect()
}

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let (n, t, gb, reps) = (a[0], a[1], a[2], a[3].max(1));
    let mut rng = ChaCha20Rng::seed_from_u64(19);
    let p = Params::new();
    let xs: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
    let mut alphas = vec![Scalar::ZERO];
    alphas.extend_from_slice(&xs);
    let beta = 7u64.to_le_bytes();
    let member = tdh2_keygen(&p, &mut rng); // C_1's channel key

    // ---- batch (untimed): users, polynomials, share keys, posts, private share messages
    let st_setup = Instant::now();
    let mut secrets = Vec::with_capacity(gb);
    let mut shares1 = Vec::with_capacity(gb); // p_j1
    let mut comp: Vec<[u8; 48]> = Vec::with_capacity((n + 1) * gb); // [pk_j, V_j1..V_jn] per post
    let chunk = 2000usize;
    let mut j0 = 0;
    while j0 < gb {
        let j1 = (j0 + chunk).min(gb);
        let mut proj = Vec::with_capacity((j1 - j0) * (n + 1));
        for _ in j0..j1 {
            let poly: Vec<Scalar> = (0..t).map(|_| Scalar::random(&mut rng)).collect();
            proj.push(p.fb_g.mul(&poly[0]));
            for (kx, x) in xs.iter().enumerate() {
                let s = eval(&poly, *x);
                if kx == 0 {
                    shares1.push(s);
                }
                proj.push(p.fb_g.mul(&s));
            }
            secrets.push(poly[0]);
        }
        comp.extend(compress_many(&proj));
        j0 = j1;
    }
    let dids: Vec<[u8; 32]> = (0..gb).map(|j| {
        let mut h = Sha256::new();
        h.update(b"DID");
        h.update(comp[j * (n + 1)]);
        h.finalize().into()
    }).collect();
    let hashes: Vec<[u8; 32]> = (0..gb).map(|j| {
        let mut h = Sha256::new();
        for c in &comp[j * (n + 1)..(j + 1) * (n + 1)] {
            h.update(c);
        }
        h.finalize().into()
    }).collect();
    let keys: Vec<SigKey> = (0..gb).map(|j| {
        let pk = p.fb_g.mul(&secrets[j]);
        SigKey { sk: secrets[j], pk, pk_c: comp[j * (n + 1)] }
    }).collect();
    let posts: Vec<Vec<u8>> = (0..gb).map(|j| {
        let mut rk = [0u8; 48];
        rng.fill_bytes(&mut rk);
        ctx(&[b"RPOST", &beta, &dids[j], &comp[j * (n + 1)], &rk, &hashes[j]])
    }).collect();
    let post_sigs: Vec<Sig> = (0..gb).map(|j| sign(&p, &mut rng, &keys[j], &posts[j])).collect();
    let labels: Vec<Vec<u8>> = (0..gb).map(|j| ctx(&[b"VH-REG", &dids[j], &beta, &1u16.to_le_bytes()])).collect();
    let msgs: Vec<(Ciphertext, Sig)> = (0..gb).map(|j| {
        let ct = encrypt(&p, &mut rng, &member.h, &shares1[j].to_bytes_le(), &labels[j]);
        let sg = sign(&p, &mut rng, &keys[j], &ct.signed_bytes(&member.h_c));
        (ct, sg)
    }).collect();
    let setup_s = st_setup.elapsed().as_secs_f64();
    // an altered batch: one share key of one post replaced
    let bad_post = gb / 2;
    let mut comp_bad = comp.clone();
    comp_bad[bad_post * (n + 1) + 3] = compress(&p.fb_g.mul(&Scalar::random(&mut rng)));
    // dual codeword from a beacon value, orthogonal to degree t-1
    let seed = b"beacon output of the batch";
    let cw = dual_codeword(&alphas, n, t, seed);
    let test_poly: Vec<Scalar> = (0..t).map(|_| Scalar::random(&mut rng)).collect();
    let mut dot = Scalar::ZERO;
    for (c, al) in cw.iter().zip(&alphas) {
        dot += *c * eval(&test_poly, *al);
    }
    let dual_ok = dot == Scalar::ZERO;
    let rho = hash_to_scalar(b"rho", &[seed]);

    let mut tm: Vec<Vec<f64>> = vec![Vec::new(); 8];
    let (mut shares_ok, mut decode_ok, mut posts_ok, mut batched_ok) = (true, true, true, true);
    let (mut tamper_caught, mut individual_exact, mut share_checks_ok) = (true, true, true);
    for _ in 0..reps {
        // shares: C_1's private share messages
        let st = Instant::now();
        let mut got = Vec::with_capacity(gb);
        for (j, (ct, sg)) in msgs.iter().enumerate() {
            let okm = ct.label == labels[j]
                && verify(&p, &keys[j].pk, &keys[j].pk_c, &ct.signed_bytes(&member.h_c), sg);
            let s = if okm { valid(&p, ct).and_then(|u| scalar_from_bytes(&decrypt(&member.x, &u, ct))) } else { None };
            got.push(s.unwrap_or(Scalar::ZERO));
            shares_ok &= s == Some(shares1[j]);
        }
        tm[0].push(st.elapsed().as_secs_f64());
        // decode: all points of the batch
        let st = Instant::now();
        let mut pts: Vec<G1Affine> = Vec::with_capacity(comp.len());
        for c in &comp {
            match decode(c) {
                Some(q) => pts.push(q),
                None => {
                    decode_ok = false;
                    pts.push(G1Affine::default());
                }
            }
        }
        tm[1].push(st.elapsed().as_secs_f64());
        // posts: DID and vector hash, then the user's signature
        let st = Instant::now();
        for j in 0..gb {
            let pkc = &comp[j * (n + 1)];
            let mut h = Sha256::new();
            h.update(b"DID");
            h.update(pkc);
            let did_ok: [u8; 32] = h.finalize().into();
            let mut h = Sha256::new();
            for c in &comp[j * (n + 1)..(j + 1) * (n + 1)] {
                h.update(c);
            }
            let hv: [u8; 32] = h.finalize().into();
            posts_ok &= did_ok == dids[j] && hv == hashes[j];
        }
        tm[2].push(st.elapsed().as_secs_f64());
        let st = Instant::now();
        for j in 0..gb {
            let pk = G1Projective::from(pts[j * (n + 1)]);
            posts_ok &= verify(&p, &pk, &comp[j * (n + 1)], &posts[j], &post_sigs[j]);
        }
        tm[7].push(st.elapsed().as_secs_f64());
        // batched checks on the correct batch
        let st = Instant::now();
        let batched = |pts: &[G1Affine], shares: &[Scalar]| -> (bool, bool) {
            let mut sc = Vec::with_capacity(32 * pts.len());
            let mut rj = rho;
            for _ in 0..gb {
                for c in &cw {
                    sc.extend_from_slice(&(*c * rj).to_bytes_le());
                }
                rj *= rho;
            }
            let vec_ok = bool::from(msm_affine(pts, &sc).is_identity());
            let mut v1 = Vec::with_capacity(gb + 1);
            let mut s1 = Vec::with_capacity(32 * (gb + 1));
            let mut rj = rho;
            let mut sum = Scalar::ZERO;
            for j in 0..gb {
                v1.push(pts[j * (n + 1) + 1]);
                s1.extend_from_slice(&rj.to_bytes_le());
                sum += rj * shares[j];
                rj *= rho;
            }
            v1.push(p.g.to_affine());
            s1.extend_from_slice(&(-sum).to_bytes_le());
            (vec_ok, bool::from(msm_affine(&v1, &s1).is_identity()))
        };
        let (v_ok, s_ok) = batched(&pts, &got);
        batched_ok &= v_ok && s_ok;
        tm[3].push(st.elapsed().as_secs_f64());
        // the altered batch (the decoded batch with one point replaced): batched check,
        // then individual checks
        let bad_idx = bad_post * (n + 1) + 3;
        let mut pts_bad = pts.clone();
        pts_bad[bad_idx] = decode(&comp_bad[bad_idx]).unwrap();
        let st = Instant::now();
        let (vb, _) = batched(&pts_bad, &got);
        tamper_caught &= !vb;
        tm[4].push(st.elapsed().as_secs_f64());
        let st = Instant::now();
        let mut cwb = Vec::with_capacity(32 * (n + 1));
        for c in &cw {
            cwb.extend_from_slice(&c.to_bytes_le());
        }
        let mut failing = Vec::new();
        for j in 0..gb {
            let slice = &pts_bad[j * (n + 1)..(j + 1) * (n + 1)];
            if !bool::from(msm_affine(slice, &cwb).is_identity()) {
                failing.push(j);
            }
        }
        individual_exact &= failing == vec![bad_post];
        tm[5].push(st.elapsed().as_secs_f64());
        let st = Instant::now();
        for j in 0..gb {
            share_checks_ok &= p.fb_g.mul(&got[j]) == G1Projective::from(pts_bad[j * (n + 1) + 1]);
        }
        tm[6].push(st.elapsed().as_secs_f64());
        drop(pts_bad);
        drop(pts);
    }
    let names = ["shares_s", "decode_s", "post_hashes_s", "batched_s", "batched_altered_s",
                 "individual_vectors_s", "individual_shares_s", "post_signatures_s"];
    let mut parts = Vec::new();
    for (i, nm) in names.iter().enumerate() {
        let (m, sd) = mean_sd(&tm[i]);
        parts.push(format!("\"{nm}\":{m:.3},\"{nm}_sd\":{sd:.3}"));
    }
    let all = dual_ok && shares_ok && decode_ok && posts_ok && batched_ok && tamper_caught && individual_exact && share_checks_ok;
    println!("{{\"N\":{n},\"t\":{t},\"Gamma_b\":{gb},\"reps\":{reps},\"points\":{},\"setup_s\":{setup_s:.1},{},\
\"dual_codeword_ok\":{dual_ok},\"shares_ok\":{shares_ok},\"decode_ok\":{decode_ok},\"posts_ok\":{posts_ok},\
\"batched_ok\":{batched_ok},\"tamper_caught\":{tamper_caught},\"individual_finds_exactly_the_altered_post\":{individual_exact},\
\"share_checks_ok\":{share_checks_ok},\"registration_ok\":{all}}}",
        (n + 1) * gb, parts.join(","));
}
