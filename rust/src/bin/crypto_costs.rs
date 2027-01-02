//! v1.8: the work that the timings of v1.0-v1.6 left out, single-threaded in G1 of BLS12-381:
//! message signatures, encryption of private messages, complaint answers and disputes
//! (TDH2, one decryption server, see vhcrypto.rs), openings at D8, recovery, and the
//! weights tau_j with all their inputs.
//!
//! Registration (per item, plaintext = one 32-byte share):
//!   post signature, complaint signature, answer check (context, validity, user's
//!   signature), own answer (decryption, share against its share key), dispute (decryption
//!   share, proof, member's signature) and dispute check (signature, proof, decryption,
//!   share against its share key), and the user's cost of one answer.
//! Handoff (per item, plaintext = salt and Gamma sub-shares, 32(Gamma+1) bytes):
//!   private message (encrypt-then-sign; receiver: signature, validity, decryption,
//!   decoding), answer check at D3, dispute and dispute check at D4 (with the digest check
//!   of the decrypted opening), opening check at D8 (digest and (b_jk)), and per role:
//!   a dealer's n private messages and its signed posts, a receiver's n private messages
//!   and the signed posts it reads (n digest posts, t commitment posts, n hash posts,
//!   n END posts) and signs (hash post, END). The plaintexts are prepared before the clock
//!   starts, since the sub-shares and their salted digests belong to the dealing timed in
//!   the earlier runs. The same per role for the G2 instance (Gamma = 1) and for key
//!   generation (GJKR: f_j(x_k), f'_j(x_k); commitment and A_jl posts of all n members).
//!   A received vector of Gamma compressed share keys checked against its hash.
//! G2 points: decoding and subgroup checks per point and for the exact counts of the G2
//!   instance (share keys and commitments of Q) and of key generation (2nt points).
//! Recovery (per request): one member's answer (its share and the n share keys, encrypted
//!   to the holder's fresh key and signed) and the holder's work for n answers.
//! tau_j: the prototype's inputs (rho, commitments, j) and all inputs of Algorithm 1.
//! Each per-item cost is the mean over `samples` distinct items, repeated `reps` times.
//! Usage: crypto_costs <n> <t> <Gamma> <samples_small> <samples_large> <reps>

#[path = "../vhcrypto.rs"]
mod vhcrypto;

use blstrs::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use ff::Field;
use group::{Curve, Group};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::hint::black_box;
use std::time::Instant;
use vhcrypto::*;

fn ctx(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn digest_opening(label: &[u8], opening: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VeriHand-digest");
    h.update((label.len() as u64).to_le_bytes());
    h.update(label);
    h.update(opening);
    h.finalize().into()
}

fn share_bytes(s: &Share) -> Vec<u8> {
    let mut v = s.ui.to_vec();
    v.extend_from_slice(&s.ei.to_bytes_le());
    v.extend_from_slice(&s.fi.to_bytes_le());
    v
}

/// Runs f over `samples` items and returns microseconds per item.
fn per_item<F: FnMut(usize)>(samples: usize, mut f: F) -> f64 {
    let st = Instant::now();
    for i in 0..samples {
        f(i);
    }
    st.elapsed().as_secs_f64() * 1e6 / samples as f64
}

struct Acc {
    names: Vec<&'static str>,
    vals: Vec<Vec<f64>>,
}

impl Acc {
    fn new() -> Self {
        Acc { names: Vec::new(), vals: Vec::new() }
    }
    fn push(&mut self, name: &'static str, v: f64) {
        match self.names.iter().position(|n| *n == name) {
            Some(i) => self.vals[i].push(v),
            None => {
                self.names.push(name);
                self.vals.push(vec![v]);
            }
        }
    }
    fn json(&self) -> String {
        let mut parts = Vec::new();
        for (n, v) in self.names.iter().zip(&self.vals) {
            let (m, sd) = mean_sd(v);
            parts.push(format!("\"{n}\":{m:.4},\"{n}_sd\":{sd:.4}"));
        }
        parts.join(",")
    }
}

/// One role's channel work in one instance. The dealer encrypts and signs its n private
/// messages and signs its posts; the receiver checks n private messages (context,
/// signature, validity, decryption, parsing of the scalars), verifies the posts it reads
/// and signs its own.
struct RoleSpec<'a> {
    labels: Vec<Vec<u8>>,
    plain_d: Vec<Vec<u8>>,
    plain_r: Vec<u8>,
    salt_len: usize,
    scalars: usize,
    dealer_signs: Vec<&'a [u8]>,
    receiver_reads: Vec<(&'a [u8], &'a [Sig], usize)>,
    receiver_signs: Vec<&'a [u8]>,
}

fn role_times(p: &Params, rng: &mut ChaCha20Rng, ch: &[ChannelKey], sg: &[SigKey], rx: usize,
              r: &RoleSpec) -> (f64, f64, bool) {
    let n = ch.len();
    let dealer = &sg[0];
    let st = Instant::now();
    let mut sent = Vec::with_capacity(n);
    for kx in 0..n {
        let ct = encrypt(p, rng, &ch[kx].h, &r.plain_d[kx], &r.labels[kx]);
        let s = sign(p, rng, dealer, &ct.signed_bytes(&ch[kx].h_c));
        sent.push((ct, s));
    }
    for post in &r.dealer_signs {
        black_box(sign(p, rng, dealer, post));
    }
    let dealer_ms = st.elapsed().as_secs_f64() * 1e3;
    black_box(&sent);
    drop(sent);
    // receiver rx gets one message from each of the n dealers (here all under one key)
    let msgs: Vec<(Ciphertext, Sig)> = (0..n).map(|_| {
        let ct = encrypt(p, rng, &ch[rx].h, &r.plain_r, &r.labels[rx]);
        let s = sign(p, rng, dealer, &ct.signed_bytes(&ch[rx].h_c));
        (ct, s)
    }).collect();
    let st = Instant::now();
    let mut good = true;
    for (ct, s) in &msgs {
        let c1 = ct.label == r.labels[rx]
            && verify(p, &dealer.pk, &dealer.pk_c, &ct.signed_bytes(&ch[rx].h_c), s);
        let okm = match valid(p, ct) {
            Some(u) => {
                let m = decrypt(&ch[rx].x, &u, ct);
                m.len() == r.salt_len + 32 * r.scalars
                    && bytes_to_scalars(&m[r.salt_len..]).map(|v| v.len() == r.scalars).unwrap_or(false)
            }
            None => false,
        };
        good &= c1 && okm;
    }
    for (post, sigs, cnt) in &r.receiver_reads {
        for j in 0..*cnt {
            good &= verify(p, &sg[j].pk, &sg[j].pk_c, post, &sigs[j]);
        }
    }
    for post in &r.receiver_signs {
        black_box(sign(p, rng, &sg[rx], post));
    }
    let receiver_ms = st.elapsed().as_secs_f64() * 1e3;
    (dealer_ms, receiver_ms, good)
}

/// Milliseconds to decode the first m points of `comp` (G2, with the subgroup check).
fn decode_g2_ms(comp: &[[u8; 96]], m: usize) -> (f64, bool) {
    let st = Instant::now();
    let mut good = true;
    for c in &comp[..m] {
        let q = G2Affine::from_compressed(c);
        good &= bool::from(q.is_some());
        black_box(q);
    }
    (st.elapsed().as_secs_f64() * 1e3, good)
}

fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|x| x.parse().unwrap()).collect();
    let (n, t, gamma, ns, nl, reps) = (a[0], a[1], a[2], a[3].max(1), a[4].max(1), a[5].max(1));
    let mut rng = ChaCha20Rng::seed_from_u64(18);
    let p = Params::new();
    let mut acc = Acc::new();
    let mut ok = std::collections::BTreeMap::<&str, bool>::new();
    let mut flag = |k: &'static str, v: bool| {
        let e = ok.entry(k).or_insert(true);
        *e &= v;
    };

    // members: channel keys and signing keys
    let members_ch: Vec<ChannelKey> = (0..n).map(|_| tdh2_keygen(&p, &mut rng)).collect();
    let members_sig: Vec<SigKey> = (0..n).map(|_| sig_keygen(&p, &mut rng)).collect();
    let beta = 7u64.to_le_bytes();
    let epoch = 3u64.to_le_bytes();
    // distinct G2 points: a random start plus multiples of a random step
    let g2_counts = [("g2_decode_staying_ms", n - 1 + t * t), ("g2_decode_departing_ms", n + t * t),
                     ("g2_decode_joining_ms", 2 * n - 1 + t * t), ("keygen_decode_ms", 2 * n * t)];
    let g2_items = ns.min(2000).max(g2_counts.iter().map(|c| c.1).max().unwrap());
    let g2_comp: Vec<[u8; 96]> = {
        let step = G2Projective::generator() * Scalar::random(&mut rng);
        let mut q = G2Projective::generator() * Scalar::random(&mut rng);
        let mut proj = Vec::with_capacity(g2_items);
        for _ in 0..g2_items {
            proj.push(q);
            q += step;
        }
        let mut aff = vec![G2Affine::default(); g2_items];
        G2Projective::batch_normalize(&proj, &mut aff);
        aff.iter().map(|x| x.to_compressed()).collect()
    };

    for _rep in 0..reps {
        // ---------------- primitives and registration items ----------------
        // users: keys, DIDs, one share and share key at member k = 0
        let users: Vec<SigKey> = (0..ns).map(|_| sig_keygen(&p, &mut rng)).collect();
        let dids: Vec<[u8; 32]> = users.iter().map(|u| {
            let mut h = Sha256::new();
            h.update(b"DID");
            h.update(u.pk_c);
            h.finalize().into()
        }).collect();
        let k = 0usize;
        let kk = (k as u16).to_le_bytes();
        let shares: Vec<Scalar> = (0..ns).map(|_| Scalar::random(&mut rng)).collect();
        let skeys: Vec<G1Affine> = shares.iter().map(|s| p.fb_g.mul(s).to_affine()).collect();
        let posts: Vec<Vec<u8>> = (0..ns).map(|i| {
            let mut rk = [0u8; 48];
            rng.fill_bytes(&mut rk);
            let mut hv = [0u8; 32];
            rng.fill_bytes(&mut hv);
            ctx(&[b"RPOST", &beta, &dids[i], &users[i].pk_c, &rk, &hv])
        }).collect();
        let post_sigs: Vec<Sig> = (0..ns).map(|i| sign(&p, &mut rng, &users[i], &posts[i])).collect();
        let comps: Vec<Vec<u8>> = (0..ns).map(|i| ctx(&[b"RCOMP", &beta, &epoch, &dids[i], &kk])).collect();
        let comp_sigs: Vec<Sig> = (0..ns).map(|i| sign(&p, &mut rng, &members_sig[k], &comps[i])).collect();
        let labels: Vec<Vec<u8>> = (0..ns).map(|i| ctx(&[b"VH-REG", &dids[i], &beta, &kk])).collect();

        // primitives
        let scal: Vec<Scalar> = (0..ns).map(|_| Scalar::random(&mut rng)).collect();
        let pts: Vec<G1Affine> = scal.iter().map(|s| p.fb_g.mul(s).to_affine()).collect();
        let comp_pts: Vec<[u8; 48]> = pts.iter().map(|q| q.to_compressed()).collect();
        acc.push("decode_us", per_item(ns, |i| { black_box(decode(&comp_pts[i])); }));
        acc.push("fixed_base_us", per_item(ns, |i| { black_box(p.fb_g.mul(&scal[i])); }));
        acc.push("var_base_us", per_item(ns, |i| { black_box(pts[i] * scal[(i + 1) % ns]); }));

        // signatures (registration post, about 170 bytes)
        acc.push("sig_sign_us", per_item(ns, |i| { black_box(sign(&p, &mut rng, &users[i], &posts[i])); }));
        let mut good = true;
        let pks: Vec<G1Projective> = users.iter().map(|u| u.pk).collect();
        acc.push("reg_post_sig_us", per_item(ns, |i| {
            good &= verify(&p, &pks[i], &users[i].pk_c, &posts[i], &post_sigs[i]);
        }));
        flag("sig_ok", good);
        let mut good = true;
        let mpk = members_sig[k].pk;
        acc.push("reg_complaint_sig_us", per_item(ns, |i| {
            good &= verify(&p, &mpk, &members_sig[k].pk_c, &comps[i], &comp_sigs[i]);
        }));
        flag("sig_ok", good);
        flag("sig_wrong_msg_rejected", !verify(&p, &pks[0], &users[0].pk_c, &posts[1], &post_sigs[0]));
        flag("sig_wrong_key_rejected", !verify(&p, &pks[1], &users[1].pk_c, &posts[0], &post_sigs[0]));

        // user's answer: encrypt its share to C_k and sign (ciphertext, context, C_k's key)
        let hk = members_ch[k].h;
        let hk_c = members_ch[k].h_c;
        let mut answers: Vec<Ciphertext> = Vec::with_capacity(ns);
        let mut answer_sigs: Vec<Sig> = Vec::with_capacity(ns);
        acc.push("reg_answer_make_us", per_item(ns, |i| {
            let ct = encrypt(&p, &mut rng, &hk, &shares[i].to_bytes_le(), &labels[i]);
            let sg = sign(&p, &mut rng, &users[i], &ct.signed_bytes(&hk_c));
            answers.push(ct);
            answer_sigs.push(sg);
        }));
        // anyone: does the answer count? (context, validity, signature of the user)
        let mut us: Vec<G1Affine> = Vec::with_capacity(ns);
        let mut good = true;
        acc.push("reg_answer_check_us", per_item(ns, |i| {
            let ct = &answers[i];
            let c1 = ct.label == labels[i];
            let u = valid(&p, ct);
            let c3 = verify(&p, &pks[i], &users[i].pk_c, &ct.signed_bytes(&hk_c), &answer_sigs[i]);
            good &= c1 && u.is_some() && c3;
            us.push(u.unwrap_or(G1Affine::default()));
        }));
        flag("answers_count", good);
        // parts of the check, for reference
        acc.push("tdh2_valid_us", per_item(ns, |i| { black_box(valid(&p, &answers[i])); }));
        // C_k: decrypt its own answer and check the share against its share key
        let mut good = true;
        let xk = members_ch[k].x;
        acc.push("reg_answer_decrypt_us", per_item(ns, |i| {
            let m = decrypt(&xk, &us[i], &answers[i]);
            let s = scalar_from_bytes(&m);
            good &= match s {
                Some(s) => p.fb_g.mul(&s) == G1Projective::from(skeys[i]),
                None => false,
            };
        }));
        flag("tdh2_roundtrip_ok", good);
        acc.push("tdh2_decrypt_us", per_item(ns, |i| { black_box(decrypt(&xk, &us[i], &answers[i])); }));
        acc.push("tdh2_encrypt_us", per_item(ns, |i| {
            black_box(encrypt(&p, &mut rng, &hk, &shares[i].to_bytes_le(), &labels[i]));
        }));
        // a wrong answer: valid ciphertext of a wrong share, which C_k disputes
        let wrong: Vec<Ciphertext> = (0..ns).map(|i| {
            encrypt(&p, &mut rng, &hk, &(shares[i] + Scalar::ONE).to_bytes_le(), &labels[i])
        }).collect();
        let wrong_u: Vec<G1Affine> = wrong.iter().map(|c| valid(&p, c).unwrap()).collect();
        let mut disputes: Vec<Share> = Vec::with_capacity(ns);
        let mut dispute_sigs: Vec<Sig> = Vec::with_capacity(ns);
        acc.push("reg_dispute_make_us", per_item(ns, |i| {
            let sh = dec_share(&p, &mut rng, &xk, &wrong_u[i]);
            let msg = ctx(&[b"RDISP", &labels[i], &share_bytes(&sh)]);
            dispute_sigs.push(sign(&p, &mut rng, &members_sig[k], &msg));
            disputes.push(sh);
        }));
        // anyone: check the dispute and decide it (the share does not match: user at fault)
        let mut good = true;
        acc.push("reg_dispute_check_us", per_item(ns, |i| {
            let msg = ctx(&[b"RDISP", &labels[i], &share_bytes(&disputes[i])]);
            let c1 = verify(&p, &mpk, &members_sig[k].pk_c, &msg, &dispute_sigs[i]);
            let c2 = verify_share(&p, &hk, &wrong_u[i], &disputes[i]);
            let m = open_with_share(&wrong[i], &disputes[i]);
            let user_at_fault = match scalar_from_bytes(&m) {
                Some(s) => p.fb_g.mul(&s) != G1Projective::from(skeys[i]),
                None => true,
            };
            good &= c1 && c2 && user_at_fault;
        }));
        flag("dispute_decides_ok", good);
        acc.push("tdh2_share_us", per_item(ns, |i| { black_box(dec_share(&p, &mut rng, &xk, &wrong_u[i])); }));
        acc.push("tdh2_verify_share_us", per_item(ns, |i| { black_box(verify_share(&p, &hk, &wrong_u[i], &disputes[i])); }));
        // a false dispute of a correct answer decides against the member
        let sh = dec_share(&p, &mut rng, &xk, &us[0]);
        let m = open_with_share(&answers[0], &sh);
        flag("dispute_decides_ok", verify_share(&p, &hk, &us[0], &sh)
            && p.fb_g.mul(&scalar_from_bytes(&m).unwrap()) == G1Projective::from(skeys[0]));
        // rejections: relabeled, altered, other receiver's share, unsigned by the owner
        let mut relabeled = answers[0].clone();
        relabeled.label = labels[1 % ns].clone();
        flag("relabel_rejected", ns < 2 || valid(&p, &relabeled).is_none());
        let mut altered = answers[0].clone();
        altered.c[0] ^= 1;
        flag("tamper_rejected", valid(&p, &altered).is_none());
        let other = &members_ch[(k + 1) % n];
        let bad_sh = dec_share(&p, &mut rng, &other.x, &us[0]);
        flag("bad_share_rejected", !verify_share(&p, &hk, &us[0], &bad_sh));
        let forged = sign(&p, &mut rng, &users[1 % ns], &answers[0].signed_bytes(&hk_c));
        flag("answer_of_other_signer_rejected", ns < 2
            || !verify(&p, &pks[0], &users[0].pk_c, &answers[0].signed_bytes(&hk_c), &forged));

        // ---------------- handoff items (Gamma sub-shares per message) ----------------
        let xs: Vec<Scalar> = (1..=n as u64).map(Scalar::from).collect();
        let dealer = &members_sig[0];
        let rho = Scalar::random(&mut rng);
        let mut rp = Vec::with_capacity(gamma);
        let mut pw = rho;
        for _ in 0..gamma {
            rp.push(pw);
            pw *= rho;
        }
        // one dealer's polynomials, combined with rho, and its commitment F_j
        let polys: Vec<Vec<Scalar>> = (0..gamma).map(|_| (0..t).map(|_| Scalar::random(&mut rng)).collect()).collect();
        let mut fc = vec![Scalar::ZERO; t];
        for (i, q) in polys.iter().enumerate() {
            for l in 0..t {
                fc[l] += rp[i] * q[l];
            }
        }
        let fcom: Vec<G1Projective> = fc.iter().map(|c| p.fb_g.mul(c)).collect();
        let sub = |kx: usize| -> Vec<Scalar> { polys.iter().map(|q| eval(q, xs[kx])).collect() };
        let openings: Vec<Vec<u8>> = (0..nl).map(|s| {
            let kx = s % n;
            let mut salt = [0u8; 32];
            rng.fill_bytes(&mut salt);
            let mut o = salt.to_vec();
            o.extend_from_slice(&scalars_to_bytes(&sub(kx)));
            o
        }).collect();
        let ho_labels: Vec<Vec<u8>> = (0..nl).map(|s| {
            ctx(&[b"VH-HANDOFF-G1", &epoch, &0u16.to_le_bytes(), &((s % n) as u16).to_le_bytes()])
        }).collect();
        let digests: Vec<[u8; 32]> = (0..nl).map(|s| digest_opening(&ho_labels[s], &openings[s])).collect();
        // dealer: encrypt-then-sign one private message
        let mut ho_cts: Vec<Ciphertext> = Vec::with_capacity(nl);
        let mut ho_sigs: Vec<Sig> = Vec::with_capacity(nl);
        acc.push("ho_message_make_ms", per_item(nl, |s| {
            let kx = s % n;
            let ct = encrypt(&p, &mut rng, &members_ch[kx].h, &openings[s], &ho_labels[s]);
            ho_sigs.push(sign(&p, &mut rng, dealer, &ct.signed_bytes(&members_ch[kx].h_c)));
            ho_cts.push(ct);
        }) / 1e3);
        // receiver: signature, validity, decryption, decoding of the sub-shares
        let mut ho_us: Vec<G1Affine> = Vec::with_capacity(nl);
        let mut good = true;
        acc.push("ho_message_receive_ms", per_item(nl, |s| {
            let kx = s % n;
            let ct = &ho_cts[s];
            let c1 = verify(&p, &dealer.pk, &dealer.pk_c, &ct.signed_bytes(&members_ch[kx].h_c), &ho_sigs[s]);
            let u = valid(&p, ct);
            let okm = match u {
                Some(u) => {
                    let m = decrypt(&members_ch[kx].x, &u, ct);
                    ho_us.push(u);
                    m == openings[s] && bytes_to_scalars(&m[32..]).map(|v| v.len() == gamma).unwrap_or(false)
                }
                None => {
                    ho_us.push(G1Affine::default());
                    false
                }
            };
            good &= c1 && okm;
        }) / 1e3);
        flag("ho_roundtrip_ok", good);
        // anyone at D3: does the posted answer count?
        let mut good = true;
        acc.push("ho_answer_check_ms", per_item(nl, |s| {
            let kx = s % n;
            let ct = &ho_cts[s];
            good &= ct.label == ho_labels[s]
                && valid(&p, ct).is_some()
                && verify(&p, &dealer.pk, &dealer.pk_c, &ct.signed_bytes(&members_ch[kx].h_c), &ho_sigs[s]);
        }) / 1e3);
        flag("answers_count", good);
        // receiver at D4: dispute (decryption share, proof, signature)
        let mut ho_disp: Vec<Share> = Vec::with_capacity(nl);
        let mut ho_disp_sigs: Vec<Sig> = Vec::with_capacity(nl);
        acc.push("ho_dispute_make_ms", per_item(nl, |s| {
            let kx = s % n;
            let sh = dec_share(&p, &mut rng, &members_ch[kx].x, &ho_us[s]);
            let msg = ctx(&[b"DISP", &ho_labels[s], &share_bytes(&sh)]);
            ho_disp_sigs.push(sign(&p, &mut rng, &members_sig[kx], &msg));
            ho_disp.push(sh);
        }) / 1e3);
        // anyone at D4: check the dispute, decrypt the answer and compare with the digest
        let mut good = true;
        acc.push("ho_dispute_check_ms", per_item(nl, |s| {
            let kx = s % n;
            let msg = ctx(&[b"DISP", &ho_labels[s], &share_bytes(&ho_disp[s])]);
            let c1 = verify(&p, &members_sig[kx].pk, &members_sig[kx].pk_c, &msg, &ho_disp_sigs[s]);
            let c2 = verify_share(&p, &members_ch[kx].h, &ho_us[s], &ho_disp[s]);
            let m = open_with_share(&ho_cts[s], &ho_disp[s]);
            // the opening matches its digest, so this dispute disqualifies the receiver
            good &= c1 && c2 && digest_opening(&ho_labels[s], &m) == digests[s];
        }) / 1e3);
        flag("dispute_decides_ok", good);
        // anyone at D8: an opening posted in the clear, its digest and (b_jk)
        let mut good = true;
        acc.push("ho_opening_check_ms", per_item(nl, |s| {
            let kx = s % n;
            let o = &openings[s];
            let d_ok = digest_opening(&ho_labels[s], o) == digests[s];
            let v = bytes_to_scalars(&o[32..]).unwrap();
            let mut sum = Scalar::ZERO;
            for i in 0..gamma {
                sum += rp[i] * v[i];
            }
            let mut xp = Vec::with_capacity(t);
            let mut pw = Scalar::ONE;
            for _ in 0..t {
                xp.push(pw);
                pw *= xs[kx];
            }
            good &= d_ok && p.fb_g.mul(&sum) == G1Projective::multi_exp(&fcom, &xp);
        }) / 1e3);
        flag("opening_ok", good);

        // signed posts of one handoff
        let dig_post = {
            let mut v = ctx(&[b"DIGESTS", &epoch, &0u16.to_le_bytes()]);
            for s in 0..n {
                v.extend_from_slice(&digests[s % nl]);
            }
            v
        };
        let com_post = {
            let mut v = ctx(&[b"COMMIT", &epoch, &1u32.to_le_bytes()]);
            for c in compress_many(&fcom) {
                v.extend_from_slice(&c);
            }
            v
        };
        let hash_post = ctx(&[b"HASH", &epoch, &1u32.to_le_bytes(), &digests[0]]);
        let end_post = {
            let mut v = ctx(&[b"END", b"G1", &epoch, &1u32.to_le_bytes()]);
            for j in 0..t {
                v.extend_from_slice(&(j as u16).to_le_bytes());
            }
            for kx in 0..n {
                v.extend_from_slice(&(kx as u16).to_le_bytes());
                v.extend_from_slice(&digests[kx % nl]);
            }
            v
        };
        let signers = &members_sig;
        let sig_all = |m: &[u8], rng: &mut ChaCha20Rng| -> Vec<Sig> {
            signers.iter().map(|s| sign(&p, rng, s, m)).collect()
        };
        let dsig = sig_all(&dig_post, &mut rng);
        let csig = sig_all(&com_post, &mut rng);
        let hsig = sig_all(&hash_post, &mut rng);
        let esig = sig_all(&end_post, &mut rng);
        let lab = |tag: &[u8], kx: usize| ctx(&[tag, &epoch, &0u16.to_le_bytes(), &(kx as u16).to_le_bytes()]);
        let rx = 1usize;
        // per role, G1 instance: the plaintexts (salt and Gamma sub-shares) are prepared
        // before the clock starts
        let mut plain_g1 = Vec::with_capacity(n);
        for kx in 0..n {
            let mut o = vec![0u8; 32];
            rng.fill_bytes(&mut o);
            o.extend_from_slice(&scalars_to_bytes(&sub(kx)));
            plain_g1.push(o);
        }
        let plain_g1_r = plain_g1[rx].clone();
        let spec = RoleSpec {
            labels: (0..n).map(|kx| lab(b"VH-HANDOFF-G1", kx)).collect(),
            plain_d: plain_g1,
            plain_r: plain_g1_r,
            salt_len: 32,
            scalars: gamma,
            dealer_signs: vec![&dig_post, &com_post],
            receiver_reads: vec![(&dig_post, &dsig, n), (&hash_post, &hsig, n), (&end_post, &esig, n),
                                 (&com_post, &csig, t)],
            receiver_signs: vec![&hash_post, &end_post],
        };
        let (d_ms, r_ms, good) = role_times(&p, &mut rng, &members_ch, &members_sig, rx, &spec);
        drop(spec);
        acc.push("role_dealer_ms", d_ms);
        acc.push("role_receiver_ms", r_ms);
        flag("role_checks_ok", good);
        // per role, G2 instance of the same handoff: Gamma = 1, commitments of 96 bytes each
        let g2_dig = {
            let mut v = ctx(&[b"DIGESTS", b"G2", &epoch, &0u16.to_le_bytes()]);
            for s in 0..n {
                v.extend_from_slice(&digests[s % nl]);
            }
            v
        };
        let g2_com = {
            let mut v = ctx(&[b"COMMIT", b"G2", &epoch, &1u32.to_le_bytes()]);
            let mut b = vec![0u8; 96 * t];
            rng.fill_bytes(&mut b);
            v.extend_from_slice(&b);
            v
        };
        let g2_hash = ctx(&[b"HASH", b"G2", &epoch, &1u32.to_le_bytes(), &digests[0]]);
        let g2_end = {
            let mut v = ctx(&[b"END", b"G2", &epoch, &1u32.to_le_bytes()]);
            v.extend_from_slice(&end_post[end_post.len() - (2 * t + 34 * n)..]);
            v
        };
        let g2_dsig = sig_all(&g2_dig, &mut rng);
        let g2_csig = sig_all(&g2_com, &mut rng);
        let g2_hsig = sig_all(&g2_hash, &mut rng);
        let g2_esig = sig_all(&g2_end, &mut rng);
        let one = |rng: &mut ChaCha20Rng, parts: usize, salt: bool| -> Vec<u8> {
            let mut o = vec![0u8; if salt { 32 } else { 0 }];
            rng.fill_bytes(&mut o);
            for _ in 0..parts {
                o.extend_from_slice(&Scalar::random(&mut *rng).to_bytes_le());
            }
            o
        };
        let spec = RoleSpec {
            labels: (0..n).map(|kx| lab(b"VH-HANDOFF-G2", kx)).collect(),
            plain_d: (0..n).map(|_| one(&mut rng, 1, true)).collect(),
            plain_r: one(&mut rng, 1, true),
            salt_len: 32,
            scalars: 1,
            dealer_signs: vec![&g2_dig, &g2_com],
            receiver_reads: vec![(&g2_dig, &g2_dsig, n), (&g2_hash, &g2_hsig, n), (&g2_end, &g2_esig, n),
                                 (&g2_com, &g2_csig, t)],
            receiver_signs: vec![&g2_hash, &g2_end],
        };
        let (d_ms, r_ms, good) = role_times(&p, &mut rng, &members_ch, &members_sig, rx, &spec);
        acc.push("role_dealer_g2_ms", d_ms);
        acc.push("role_receiver_g2_ms", r_ms);
        flag("role_checks_ok", good);
        // per member, key generation (GJKR in G2): f_j(x_k) and f'_j(x_k) to each member,
        // a post of t Pedersen commitments and one of t values A_jl, from each of n members
        let kg_com = {
            let mut v = ctx(&[b"KG-COMMIT", &1u64.to_le_bytes(), &0u16.to_le_bytes()]);
            let mut b = vec![0u8; 96 * t];
            rng.fill_bytes(&mut b);
            v.extend_from_slice(&b);
            v
        };
        let kg_rev = {
            let mut v = ctx(&[b"KG-REVEAL", &1u64.to_le_bytes(), &0u16.to_le_bytes()]);
            let mut b = vec![0u8; 96 * t];
            rng.fill_bytes(&mut b);
            v.extend_from_slice(&b);
            v
        };
        let kg_csig = sig_all(&kg_com, &mut rng);
        let kg_rsig = sig_all(&kg_rev, &mut rng);
        let spec = RoleSpec {
            labels: (0..n).map(|kx| ctx(&[b"VH-KEYGEN", &1u64.to_le_bytes(), &0u16.to_le_bytes(),
                                          &(kx as u16).to_le_bytes()])).collect(),
            plain_d: (0..n).map(|_| one(&mut rng, 2, false)).collect(),
            plain_r: one(&mut rng, 2, false),
            salt_len: 0,
            scalars: 2,
            dealer_signs: vec![&kg_com, &kg_rev],
            receiver_reads: vec![(&kg_com, &kg_csig, n), (&kg_rev, &kg_rsig, n)],
            receiver_signs: vec![],
        };
        let (d_ms, r_ms, good) = role_times(&p, &mut rng, &members_ch, &members_sig, rx, &spec);
        acc.push("role_dealer_keygen_ms", d_ms);
        acc.push("role_receiver_keygen_ms", r_ms);
        flag("role_checks_ok", good);
        // a received vector of Gamma compressed share keys against its hash on the ledger
        // (SHA-256 time does not depend on the content, so the bytes are random)
        let vbufs: Vec<Vec<u8>> = (0..n).map(|_| {
            let mut b = vec![0u8; 48 * gamma];
            rng.fill_bytes(&mut b);
            b
        }).collect();
        let vhash: Vec<[u8; 32]> = vbufs.iter().map(|b| Sha256::digest(b).into()).collect();
        let mut good = true;
        acc.push("vector_hash_ms", per_item(n, |i| {
            let h: [u8; 32] = Sha256::digest(&vbufs[i]).into();
            good &= h == vhash[i];
        }) / 1e3);
        flag("role_checks_ok", good);
        drop(vbufs);
        // G2 points: per point, and the exact counts
        let mut good = true;
        acc.push("decode_g2_us", per_item(ns.min(2000), |i| {
            good &= bool::from(G2Affine::from_compressed(&g2_comp[i]).is_some());
        }));
        for (name, cnt) in g2_counts.iter() {
            let (ms, ok_d) = decode_g2_ms(&g2_comp, *cnt);
            acc.push(*name, ms);
            good &= ok_d;
        }
        flag("decode_g2_ok", good);

        // ---------------- recovery ----------------
        let s_i = Scalar::random(&mut rng);
        let poly: Vec<Scalar> = std::iter::once(s_i).chain((1..t).map(|_| Scalar::random(&mut rng))).collect();
        let pk_i = p.fb_g.mul(&s_i);
        let rshares: Vec<Scalar> = xs.iter().map(|x| eval(&poly, *x)).collect();
        let rkeys_c = compress_many(&rshares.iter().map(|s| p.fb_g.mul(s)).collect::<Vec<_>>());
        let holder = tdh2_keygen(&p, &mut rng); // fresh (esk, epk)
        let rk = sig_keygen(&p, &mut rng);
        let req = ctx(&[b"RREQ", &dids[0], &epoch, &holder.h_c]);
        let req_sig = sign(&p, &mut rng, &rk, &req);
        let hreq: [u8; 32] = Sha256::digest(&req).into();
        let mut good = true;
        acc.push("rec_request_check_us", per_item(ns.min(1000), |_| {
            good &= verify(&p, &rk.pk, &rk.pk_c, &req, &req_sig);
        }));
        flag("recovery_ok", good);
        let mut rec_answers: Vec<(Ciphertext, Sig)> = Vec::with_capacity(n);
        let st = Instant::now();
        for kx in 0..n {
            let mut m = rshares[kx].to_bytes_le().to_vec();
            for c in &rkeys_c {
                m.extend_from_slice(c);
            }
            let lab = ctx(&[b"VH-REC", &dids[0], &hreq, &(kx as u16).to_le_bytes()]);
            let ct = encrypt(&p, &mut rng, &holder.h, &m, &lab);
            let sg = sign(&p, &mut rng, &members_sig[kx], &ct.signed_bytes(&holder.h_c));
            rec_answers.push((ct, sg));
        }
        acc.push("rec_member_answer_ms", st.elapsed().as_secs_f64() * 1e3 / n as f64);
        // holder: n answers -> S_i
        let st = Instant::now();
        let mut plain: Vec<(usize, Vec<u8>)> = Vec::with_capacity(n);
        for (kx, (ct, sg)) in rec_answers.iter().enumerate() {
            let lab = ctx(&[b"VH-REC", &dids[0], &hreq, &(kx as u16).to_le_bytes()]);
            if ct.label != lab
                || !verify(&p, &members_sig[kx].pk, &members_sig[kx].pk_c, &ct.signed_bytes(&holder.h_c), sg) {
                continue;
            }
            if let Some(u) = valid(&p, ct) {
                plain.push((kx, decrypt(&holder.x, &u, ct)));
            }
        }
        // share keys sent by at least t members
        let mut chosen: Option<Vec<u8>> = None;
        for (_, m) in &plain {
            let keys = &m[32..];
            if plain.iter().filter(|(_, m2)| &m2[32..] == keys).count() >= t {
                chosen = Some(keys.to_vec());
                break;
            }
        }
        let keys = chosen.expect("t members agree");
        let vkeys: Vec<G1Projective> = keys.chunks(48)
            .map(|c| G1Projective::from(decode(c.try_into().unwrap()).unwrap())).collect();
        let mut pts_x = Vec::new();
        let mut vals = Vec::new();
        for (kx, m) in &plain {
            if let Some(s) = scalar_from_bytes(&m[..32]) {
                if p.fb_g.mul(&s) == vkeys[*kx] {
                    pts_x.push(xs[*kx]);
                    vals.push(s);
                }
            }
            if vals.len() == t {
                break;
            }
        }
        let lam = lagrange_at0(&pts_x);
        let mut rec = Scalar::ZERO;
        for (l, v) in lam.iter().zip(&vals) {
            rec += *l * v;
        }
        let rec_ok = p.fb_g.mul(&rec) == pk_i;
        acc.push("rec_holder_ms", st.elapsed().as_secs_f64() * 1e3);
        flag("recovery_ok", rec_ok && rec == s_i);

        // ---------------- tau_j ----------------
        let fall: Vec<G1Projective> = (0..t * t).map(|_| p.fb_g.mul(&Scalar::random(&mut rng))).collect();
        let qlist: Vec<u8> = (0..t as u16).flat_map(|j| j.to_le_bytes()).collect();
        let reps_tau = 1000usize;
        acc.push("tau_prototype_us", per_item(reps_tau, |_| {
            let mut h = Sha256::new();
            for q in &fall {
                h.update(q.to_compressed());
            }
            let fd = h.finalize();
            for j in 0..t {
                black_box(hash_to_scalar(b"tau", &[&rho.to_bytes_le(), &fd, &(j as u32).to_le_bytes()]));
            }
        }));
        acc.push("tau_full_us", per_item(reps_tau, |_| {
            let fb: Vec<u8> = fall.iter().flat_map(|q| q.to_compressed()).collect();
            for j in 0..t {
                black_box(hash_to_scalar(b"tau", &[b"VH-HANDOFF-G1", &epoch, &1u32.to_le_bytes(),
                    &rho.to_bytes_le(), &qlist, &fb, &(j as u32).to_le_bytes()]));
            }
        }));
    }

    let sizes = format!(
        "\"reg_answer_bytes\":{},\"ho_answer_bytes\":{},\"dispute_bytes\":112,\"signature_bytes\":64",
        32 + 160, 32 * (gamma + 1) + 160);
    let flags: Vec<String> = ok.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
    let all = ok.values().all(|v| *v);
    println!("{{\"N\":{n},\"t\":{t},\"Gamma\":{gamma},\"samples_small\":{ns},\"samples_large\":{nl},\"reps\":{reps},{},{},{},\"crypto_ok\":{all}}}",
        acc.json(), sizes, flags.join(","));
    let _ = G1Projective::identity().is_identity();
}
