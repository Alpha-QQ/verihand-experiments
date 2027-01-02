//! A faster fixed-base exponentiation for the generator g of G1 (v1.6).
//!
//! The routine used for every earlier result (FixedBase in main.rs and baseline.rs) keeps
//! 32 windows of 8 bits in projective coordinates, so one exponentiation costs up to 32
//! projective additions. AffineFixedBase keeps ceil(255/c) windows of c bits in affine
//! coordinates and adds them with mixed (projective + affine) additions:
//!   table[w * 2^c + d] = d * 2^(c*w) * g,   g^s = sum_w table[w * 2^c + digit_w(s)].
//! For c = 16 this is 16 mixed additions per exponentiation and a table of
//! 16 * 65536 affine points (about 100 MB); c = 12 needs 22 additions and about 8 MB.
//! Both schemes can be timed with either routine (argument `window`, 0 = original).

use blstrs::{G1Affine, G1Projective, Scalar};
use group::{Curve, Group};

pub struct AffineFixedBase {
    c: usize,
    windows: usize,
    table: Vec<G1Affine>,
}

impl AffineFixedBase {
    pub fn new(g: G1Projective, c: usize) -> Self {
        assert!((4..=20).contains(&c), "window must be between 4 and 20 bits");
        let windows = (255 + c - 1) / c;
        let size = 1usize << c;
        let mut proj = Vec::with_capacity(windows * size);
        let mut base = g;
        for _ in 0..windows {
            let mut acc = G1Projective::identity();
            for _ in 0..size {
                proj.push(acc);
                acc += base;
            }
            base = acc; // 2^c * base
        }
        let mut table = vec![G1Affine::default(); proj.len()];
        G1Projective::batch_normalize(&proj, &mut table);
        AffineFixedBase { c, windows, table }
    }

    /// c-bit digit number w of the little-endian scalar bytes.
    #[inline]
    fn digit(bytes: &[u8; 32], w: usize, c: usize) -> usize {
        let start = w * c;
        let (byte, shift) = (start / 8, start % 8);
        let mut v: u32 = 0;
        for i in 0..4 {
            if byte + i < 32 {
                v |= (bytes[byte + i] as u32) << (8 * i);
            }
        }
        ((v >> shift) & ((1u32 << c) - 1)) as usize
    }

    pub fn mul(&self, s: &Scalar) -> G1Projective {
        let b = s.to_bytes_le();
        let mut acc = G1Projective::identity();
        for w in 0..self.windows {
            let d = Self::digit(&b, w, self.c);
            if d != 0 {
                acc += &self.table[(w << self.c) + d];
            }
        }
        acc
    }
}
