//! Handoff of the committee key sk_C: Algorithm 1 instantiated over G2 (Section VI-E).
//! Same steps and timing boundaries as the G1 handoff in main.rs, with Gamma secrets
//! (Gamma = 1 for sk_C) and share keys, commitments and checks in G2.
//!   dealer   : sub-shares for n receivers, n salted digests, commitment F_j (t points)
//!   receiver : digest checks, combine over Q, share key V'_k, hash h'_k, check (b)
//!   public   : check (a) over Q and check (c) for one member
//!   audit    : check (a) and check (c) for all n members
//! Usage: g2_handoff <N> <t> <Gamma> [threads]

use blstrs::{G2Projective, Scalar};
use ff::Field;
use group::{Group, prime::PrimeCurveAffine};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::time::Instant;

fn eval(c: &[Scalar], x: Scalar) -> Scalar {
    let mut a = Scalar::ZERO;
    for v in c.iter().rev() {
        a = a * x + v;
    }
    a
}

fn lagrange_at0(xs: &[Scalar]) -> Vec<Scalar> {
    xs.iter().enumerate().map(|(i, xi)| {
        let (mut num, mut den) = (Scalar::ONE, Scalar::ONE);
        for (j, xj) in xs.iter().enumerate() {
            if i != j { num *= -*xj; den *= *xi - xj; }
        }
        num * den.invert().unwrap()
    }).collect()
}

fn h2s(chunks: &[&[u8]]) -> Scalar {
    let mut h = Sha256::new();
    for c in chunks { h.update(c); }
    let d = h.finalize();
    let mut l = [0u64; 4];
    for i in 0..4 { l[i] = u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap()); }
    l[3] &= 0x0fff_ffff_ffff_ffff;
    Scalar::from_u64s_le(&l).unwrap()
}

fn digest(salt: &[u8; 32], v: &[Scalar]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(salt);
    for s in v { h.update(s.to_bytes_le()); }
    h.finalize().to_vec()
}

fn msm(p: &[G2Projective], s: &[Scalar]) -> G2Projective { G2Projective::multi_exp(p, s) }

fn feval(com: &[G2Projective], x: Scalar) -> G2Projective {
    let mut xp = Vec::with_capacity(com.len());
    let mut p = Scalar::ONE;
    for _ in 0..com.len() { xp.push(p); p *= x; }
    msm(com, &xp)
}

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let (n, t, gamma) = (a[0], a[1], a[2]);
    if let Some(th) = a.get(3) {
        rayon::ThreadPoolBuilder::new().num_threads(*th).build_global().unwrap();
    }
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let g = G2Projective::generator();
    let xs: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
    // shares of the old committee and their public share keys
    let secrets: Vec<Scalar> = (0..gamma).map(|_| Scalar::random(&mut rng)).collect();
    let polys: Vec<Vec<Scalar>> = secrets.iter().map(|s| {
        let mut c = vec![*s]; c.extend((1..t).map(|_| Scalar::random(&mut rng))); c }).collect();
    let shares: Vec<Vec<Scalar>> = (0..n).map(|k| polys.iter().map(|p| eval(p, xs[k])).collect()).collect();
    let vk: Vec<Vec<G2Projective>> = shares.iter().map(|r| r.iter().map(|s| g * s).collect()).collect();
    let q: Vec<usize> = (0..t).collect();
    // ---- dealer ----
    let mut deal_ms = 0f64;
    let mut qs_all = Vec::new();
    let mut subs = Vec::new();
    let mut salts = Vec::new();
    let mut digs = Vec::new();
    for j in 0..n {
        let st = Instant::now();
        let mut qs = Vec::with_capacity(gamma);
        let mut sub = vec![vec![Scalar::ZERO; gamma]; n];
        for i in 0..gamma {
            let mut c = vec![shares[j][i]];
            c.extend((1..t).map(|_| Scalar::random(&mut rng)));
            for k in 0..n { sub[k][i] = eval(&c, xs[k]); }
            qs.push(c);
        }
        let sl: Vec<[u8; 32]> = (0..n).map(|_| { let mut b = [0u8; 32]; rng.fill_bytes(&mut b); b }).collect();
        let dg: Vec<Vec<u8>> = (0..n).map(|k| digest(&sl[k], &sub[k])).collect();
        deal_ms = deal_ms.max(st.elapsed().as_secs_f64() * 1e3);
        qs_all.push(qs); subs.push(sub); salts.push(sl); digs.push(dg);
    }
    // ---- receivers: digest checks and combine, share keys, hashes ----
    let lam = lagrange_at0(&q.iter().map(|&j| xs[j]).collect::<Vec<_>>());
    let mut recv_ms = vec![0f64; n];
    let mut newp = vec![vec![Scalar::ZERO; gamma]; n];
    let mut newv = vec![vec![G2Projective::identity(); gamma]; n];
    let mut hk = Vec::new();
    let mut digests_ok = true;
    for k in 0..n {
        let st = Instant::now();
        digests_ok &= (0..n).all(|j| digest(&salts[j][k], &subs[j][k]) == digs[j][k]);
        for (idx, &j) in q.iter().enumerate() {
            for i in 0..gamma { newp[k][i] += lam[idx] * subs[j][k][i]; }
        }
        newv[k] = newp[k].iter().map(|s| g * s).collect();
        let mut h = Sha256::new();
        for p in &newv[k] { h.update(p.to_compressed()); }
        hk.push(h.finalize().to_vec());
        recv_ms[k] += st.elapsed().as_secs_f64() * 1e3;
    }
    // ---- challenge 1 and commitments (dealers of Q) ----
    let mut bc: Vec<&[u8]> = vec![b"VeriHand G2 handoff"];
    for d in digs.iter().flatten().chain(hk.iter()) { bc.push(d); }
    let rho = h2s(&bc);
    let mut rp = Vec::with_capacity(gamma);
    let mut p = rho;
    for _ in 0..gamma { rp.push(p); p *= rho; }
    let mut commit_ms = 0f64;
    let mut f: Vec<Vec<G2Projective>> = Vec::new();
    for &j in &q {
        let st = Instant::now();
        let mut c = vec![Scalar::ZERO; t];
        for (i, qq) in qs_all[j].iter().enumerate() { for l in 0..t { c[l] += rp[i] * qq[l]; } }
        f.push(c.iter().map(|x| g * x).collect());
        commit_ms = commit_ms.max(st.elapsed().as_secs_f64() * 1e3);
    }
    // ---- challenge 2: tau over (tag, e, att, rho, Q, F) ----
    let st_pub = Instant::now();
    let mut fd = Sha256::new();
    for row in &f { for pt in row { fd.update(pt.to_compressed()); } }
    let fd = fd.finalize().to_vec();
    let qb: Vec<u8> = q.iter().flat_map(|&j| (j as u32).to_le_bytes()).collect();
    let tau: Vec<Scalar> = (0..t).map(|i| h2s(&[b"G2", &1u32.to_le_bytes(), &1u32.to_le_bytes(),
        &rho.to_bytes_le(), &qb, &fd, &(i as u32).to_le_bytes()])).collect();
    // ---- check (a) ----
    let mut pts = Vec::new();
    let mut scs = Vec::new();
    for (idx, &j) in q.iter().enumerate() {
        for i in 0..gamma { pts.push(vk[j][i]); scs.push(rp[i] * tau[idx]); }
        pts.push(f[idx][0]); scs.push(-tau[idx]);
    }
    let a_ok = bool::from(msm(&pts, &scs).is_identity());
    let a_ms = st_pub.elapsed().as_secs_f64() * 1e3;
    // ---- check (b) at every receiver ----
    let mut b_ok = true;
    for k in 0..n {
        let st = Instant::now();
        let mut lhs = Scalar::ZERO;
        let mut pts = Vec::new();
        let mut scs = Vec::new();
        for (idx, &j) in q.iter().enumerate() {
            let mut s = Scalar::ZERO;
            for i in 0..gamma { s += rp[i] * subs[j][k][i]; }
            lhs += tau[idx] * s;
            let mut xp = Scalar::ONE;
            for l in 0..t { pts.push(f[idx][l]); scs.push(tau[idx] * xp); xp *= xs[k]; }
        }
        b_ok &= bool::from((g * lhs - msm(&pts, &scs)).is_identity());
        recv_ms[k] += st.elapsed().as_secs_f64() * 1e3;
    }
    // ---- check (c) for one member, then the audit of all members ----
    let c_for = |k: usize| -> bool {
        let l = msm(&newv[k], &rp);
        let r = msm(&(0..t).map(|idx| feval(&f[idx], xs[k])).collect::<Vec<_>>(), &lam);
        l == r
    };
    let st = Instant::now();
    let c_ok = c_for(0);
    let public_ms = a_ms + st.elapsed().as_secs_f64() * 1e3;
    let st = Instant::now();
    let audit_ok = a_ok && (0..n).all(|k| c_for(k));
    let audit_ms = a_ms + st.elapsed().as_secs_f64() * 1e3;
    // ---- correctness of the new sharing ----
    let lr = lagrange_at0(&xs[..t]);
    let correct = (0..gamma).all(|i| {
        let s: Scalar = (0..t).map(|k| lr[k] * newp[k][i]).sum();
        s == secrets[i] && (g * s) == G2Projective::from(blstrs::G2Affine::generator()) * secrets[i]
    });
    let recv_max = recv_ms.iter().cloned().fold(0f64, f64::max);
    println!("{{\"N\":{n},\"t\":{t},\"Gamma\":{gamma},\"g2_deal_member_ms\":{:.3},\
\"g2_commit_ms\":{:.3},\"g2_recv_member_ms\":{:.3},\"g2_public_ms\":{:.3},\"g2_audit_all_ms\":{:.3},\
\"digests_ok\":{digests_ok},\"const_ok\":{a_ok},\"recv_ok\":{b_ok},\"newv_ok\":{c_ok},\"audit_ok\":{audit_ok},\
\"correct\":{correct}}}", deal_ms + commit_ms, commit_ms, recv_max, public_ms, audit_ms);
}
