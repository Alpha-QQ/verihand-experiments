//! Signatures and complaint-answer encryption of VeriHand in G1 of BLS12-381 (v1.8).
//!
//! * Schnorr signatures: pk = g^sk, signature (c, s) with c = H(R, pk, m), R = g^k,
//!   s = k + c sk; verification recomputes R = g^s pk^(-c). Users sign under pk_i and
//!   members under spk_k (Section VI-A of the paper).
//! * TDH2 of Shoup and Gennaro with one decryption server, the encryption of private
//!   messages and of complaint answers (Section III):
//!     encrypt: r, s random; c = m xor H1(h^r); u = g^r; ubar = gbar^r; w = g^s;
//!              wbar = gbar^s; e = H2(c, L, u, w, ubar, wbar); f = s + r e.
//!     valid:   decode u, ubar with subgroup checks; w = g^f u^(-e); wbar = gbar^f ubar^(-e);
//!              e == H2(c, L, u, w, ubar, wbar).
//!     decrypt: m = c xor H1(u^x) (after valid).
//!     share:   u_i = u^x with a proof of equal discrete logarithms:
//!              s random; uhat = u^s; hhat = g^s; e_i = H4(u_i, uhat, hhat); f_i = s + x e_i.
//!     verify:  decode u_i; uhat = u^(f_i) u_i^(-e_i); hhat = g^(f_i) h^(-e_i);
//!              e_i == H4(u_i, uhat, hhat); then m = c xor H1(u_i).
//!   A ciphertext is its plaintext plus 160 bytes (u, ubar, e, f), a share 48 bytes and its
//!   proof 64 bytes.
//! H1 is SHA-256 in counter mode, H2, H4 and the signature hash are SHA-256 with distinct
//! tags and length-prefixed inputs, reduced like hash_to_scalar in main.rs. Fixed-base
//! exponentiations of g and gbar use the 8-bit projective routine of main.rs (FixedBase),
//! which the handoff timings use; variable-base exponentiations use blst_p1_mult.

#![allow(dead_code)]

use blstrs::{G1Affine, G1Projective, Scalar};
use ff::Field;
use group::{Curve, Group};
use rand::RngCore;
use sha2::{Digest, Sha256};

// ---------- fixed-base exponentiation (the routine of main.rs, 8-bit windows) ----------
pub struct FixedBase {
    table: Vec<Vec<G1Projective>>, // table[w][d] = d * 256^w * base
}

impl FixedBase {
    pub fn new(base: G1Projective) -> Self {
        let mut table = Vec::with_capacity(32);
        let mut b = base;
        for _ in 0..32 {
            let mut row = Vec::with_capacity(256);
            let mut acc = G1Projective::identity();
            for _ in 0..256 {
                row.push(acc);
                acc += b;
            }
            table.push(row);
            b = acc; // 256 * b
        }
        FixedBase { table }
    }

    pub fn mul(&self, s: &Scalar) -> G1Projective {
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

// ---------- hashing ----------
/// SHA-256 over a tag and length-prefixed chunks, reduced to a scalar below r by clearing
/// the top four bits (as hash_to_scalar in main.rs).
pub fn hash_to_scalar(tag: &[u8], chunks: &[&[u8]]) -> Scalar {
    let mut h = Sha256::new();
    h.update((tag.len() as u64).to_le_bytes());
    h.update(tag);
    for c in chunks {
        h.update((c.len() as u64).to_le_bytes());
        h.update(c);
    }
    let d = h.finalize();
    let mut l = [0u64; 4];
    for i in 0..4 {
        l[i] = u64::from_le_bytes(d[8 * i..8 * i + 8].try_into().unwrap());
    }
    l[3] &= 0x0fff_ffff_ffff_ffff;
    Scalar::from_u64s_le(&l).unwrap()
}

/// data ^= H1(key), with H1 = SHA-256(tag16 || key48 || counter) per 32-byte block. The
/// 64-byte prefix fills one SHA-256 block, so each block of output costs one compression.
pub fn kdf_xor(key: &[u8; 48], data: &mut [u8]) {
    let mut base = Sha256::new();
    base.update(b"VeriHand-TDH2-H1"); // 16 bytes
    base.update(key);
    for (i, chunk) in data.chunks_mut(32).enumerate() {
        let mut h = base.clone();
        h.update((i as u64).to_le_bytes());
        let block = h.finalize();
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
    }
}

pub fn compress(p: &G1Projective) -> [u8; 48] {
    p.to_affine().to_compressed()
}

pub fn compress_many(ps: &[G1Projective]) -> Vec<[u8; 48]> {
    let mut aff = vec![G1Affine::default(); ps.len()];
    G1Projective::batch_normalize(ps, &mut aff);
    aff.iter().map(|a| a.to_compressed()).collect()
}

/// Decoding with the subgroup check that every received group element undergoes.
pub fn decode(b: &[u8; 48]) -> Option<G1Affine> {
    let p = G1Affine::from_compressed(b);
    if bool::from(p.is_some()) { Some(p.unwrap()) } else { None }
}

pub fn scalar_from_bytes(b: &[u8]) -> Option<Scalar> {
    let arr: [u8; 32] = b.try_into().ok()?;
    let s = Scalar::from_bytes_le(&arr);
    if bool::from(s.is_some()) { Some(s.unwrap()) } else { None }
}

pub fn scalars_to_bytes(v: &[Scalar]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 * v.len());
    for s in v {
        out.extend_from_slice(&s.to_bytes_le());
    }
    out
}

/// Decodes a byte string of 32-byte little-endian scalars; None on a wrong length or a
/// non-canonical element (such data count as missing).
pub fn bytes_to_scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    if b.len() % 32 != 0 {
        return None;
    }
    b.chunks(32).map(scalar_from_bytes).collect()
}

// ---------- parameters ----------
pub struct Params {
    pub g: G1Projective,
    pub gbar: G1Projective,
    pub fb_g: FixedBase,
    pub fb_gbar: FixedBase,
}

impl Params {
    pub fn new() -> Self {
        let g = G1Projective::generator();
        // second generator with unknown discrete logarithm to base g
        let gbar = G1Projective::hash_to_curve(b"second generator", b"VeriHand-TDH2-gbar", &[]);
        Params { g, gbar, fb_g: FixedBase::new(g), fb_gbar: FixedBase::new(gbar) }
    }
}

// ---------- Schnorr signatures ----------
#[derive(Clone, Copy)]
pub struct Sig {
    pub c: Scalar,
    pub s: Scalar,
}

pub struct SigKey {
    pub sk: Scalar,
    pub pk: G1Projective,
    pub pk_c: [u8; 48],
}

pub fn sig_keygen(p: &Params, rng: &mut impl RngCore) -> SigKey {
    let sk = Scalar::random(&mut *rng);
    let pk = p.fb_g.mul(&sk);
    SigKey { sk, pk, pk_c: compress(&pk) }
}

pub fn sign(p: &Params, rng: &mut impl RngCore, key: &SigKey, msg: &[u8]) -> Sig {
    let k = Scalar::random(&mut *rng);
    let r = compress(&p.fb_g.mul(&k));
    let c = hash_to_scalar(b"VeriHand-sig", &[&r, &key.pk_c, msg]);
    Sig { c, s: k + c * key.sk }
}

/// pk is the signer's decoded key, pk_c its encoding.
pub fn verify(p: &Params, pk: &G1Projective, pk_c: &[u8; 48], msg: &[u8], sig: &Sig) -> bool {
    let r = compress(&(p.fb_g.mul(&sig.s) - pk * sig.c));
    hash_to_scalar(b"VeriHand-sig", &[&r, pk_c, msg]) == sig.c
}

// ---------- TDH2 with one decryption server ----------
#[derive(Clone)]
pub struct Ciphertext {
    pub c: Vec<u8>,
    pub label: Vec<u8>,
    pub u: [u8; 48],
    pub ubar: [u8; 48],
    pub e: Scalar,
    pub f: Scalar,
}

impl Ciphertext {
    /// Ledger size: plaintext plus 160 bytes (the label is the context, known to all).
    pub fn size(&self) -> usize {
        self.c.len() + 160
    }
    /// Encoding that the sender signs together with the context and the receiver's key.
    pub fn signed_bytes(&self, receiver_key: &[u8; 48]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.c.len() + self.label.len() + 256);
        out.extend_from_slice(&(self.label.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.label);
        out.extend_from_slice(receiver_key);
        out.extend_from_slice(&self.u);
        out.extend_from_slice(&self.ubar);
        out.extend_from_slice(&self.e.to_bytes_le());
        out.extend_from_slice(&self.f.to_bytes_le());
        out.extend_from_slice(&self.c);
        out
    }
}

#[derive(Clone, Copy)]
pub struct Share {
    pub ui: [u8; 48],
    pub ei: Scalar,
    pub fi: Scalar,
}

pub struct ChannelKey {
    pub x: Scalar,
    pub h: G1Projective,
    pub h_c: [u8; 48],
}

pub fn tdh2_keygen(p: &Params, rng: &mut impl RngCore) -> ChannelKey {
    let x = Scalar::random(&mut *rng);
    let h = p.fb_g.mul(&x);
    ChannelKey { x, h, h_c: compress(&h) }
}

pub fn encrypt(p: &Params, rng: &mut impl RngCore, h: &G1Projective, m: &[u8], label: &[u8]) -> Ciphertext {
    let r = Scalar::random(&mut *rng);
    let s = Scalar::random(&mut *rng);
    let pts = [h * r, p.fb_g.mul(&r), p.fb_g.mul(&s), p.fb_gbar.mul(&r), p.fb_gbar.mul(&s)];
    let enc = compress_many(&pts);
    let mut c = m.to_vec();
    kdf_xor(&enc[0], &mut c);
    let e = hash_to_scalar(b"VeriHand-TDH2-H2", &[&c, label, &enc[1], &enc[2], &enc[3], &enc[4]]);
    Ciphertext { c, label: label.to_vec(), u: enc[1], ubar: enc[3], e, f: s + r * e }
}

/// Public validity check; returns the decoded u on success.
pub fn valid(p: &Params, ct: &Ciphertext) -> Option<G1Affine> {
    let u = decode(&ct.u)?;
    let ub = decode(&ct.ubar)?;
    let w = p.fb_g.mul(&ct.f) - u * ct.e;
    let wb = p.fb_gbar.mul(&ct.f) - ub * ct.e;
    let enc = compress_many(&[w, wb]);
    let e = hash_to_scalar(b"VeriHand-TDH2-H2", &[&ct.c, &ct.label, &ct.u, &enc[0], &ct.ubar, &enc[1]]);
    if e == ct.e { Some(u) } else { None }
}

/// Decryption by the receiver, after the validity check.
pub fn decrypt(x: &Scalar, u: &G1Affine, ct: &Ciphertext) -> Vec<u8> {
    let k = compress(&(u * x));
    let mut m = ct.c.clone();
    kdf_xor(&k, &mut m);
    m
}

/// Decryption share with its proof, published in a dispute.
pub fn dec_share(p: &Params, rng: &mut impl RngCore, x: &Scalar, u: &G1Affine) -> Share {
    let s = Scalar::random(&mut *rng);
    let up = G1Projective::from(u);
    let enc = compress_many(&[up * x, up * s, p.fb_g.mul(&s)]);
    let ei = hash_to_scalar(b"VeriHand-TDH2-H4", &[&enc[0], &enc[1], &enc[2]]);
    Share { ui: enc[0], ei, fi: s + *x * ei }
}

/// Checks a dispute's proof against the receiver's channel key h; returns true if valid.
pub fn verify_share(p: &Params, h: &G1Projective, u: &G1Affine, sh: &Share) -> bool {
    let ui = match decode(&sh.ui) {
        Some(v) => v,
        None => return false,
    };
    let uhat = u * sh.fi - ui * sh.ei;
    let hhat = p.fb_g.mul(&sh.fi) - h * sh.ei;
    let enc = compress_many(&[uhat, hhat]);
    hash_to_scalar(b"VeriHand-TDH2-H4", &[&sh.ui, &enc[0], &enc[1]]) == sh.ei
}

/// Decryption by anyone from a verified share.
pub fn open_with_share(ct: &Ciphertext, sh: &Share) -> Vec<u8> {
    let mut m = ct.c.clone();
    kdf_xor(&sh.ui, &mut m);
    m
}

// ---------- small helpers ----------
pub fn eval(coeffs: &[Scalar], x: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

pub fn lagrange_at0(xs: &[Scalar]) -> Vec<Scalar> {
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

pub fn mean_sd(v: &[f64]) -> (f64, f64) {
    let m = v.iter().sum::<f64>() / v.len() as f64;
    let sd = (v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / v.len() as f64).sqrt();
    (m, sd)
}
