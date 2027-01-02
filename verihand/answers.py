"""Encrypted complaint answers and disputes (Section III, Erasure and channels).

An answer to a complaint about a private message is a TDH2 ciphertext of the
requested value, with the value's context as label, posted on the ledger with the
sender's signature on the ciphertext, the context and the receiver's channel key.
It counts only if its label equals the context of the requested value, it passes
the TDH2 validity check and the signature verifies under the key of the party that
owes the value; any other answer counts as missing. The receiver of an answer that
counts may dispute it by publishing its decryption share with a proof. The dispute
counts only if the proof verifies under the receiver's registered channel key, and
then anyone decrypts that answer alone. Each context begins with a protocol tag,
so contexts of the handoff, registration and recovery differ.

This module holds the answer and dispute operations, the faulty variants the
simulations use, and check_rules(), which tests each rule on its own.
"""
import hashlib
from collections import namedtuple

from . import tdh2
from .field import R

TAGS = {"handoff": "VH-HANDOFF", "registration": "VH-REG", "recovery": "VH-REC"}
Answer = namedtuple("Answer", "ct sig poster")

# dealer behaviours on the complaint path, and what they do
ANSWER_FAULTS = {
    "refuse_open": "posts no answer",
    "ans_wrong_opening": "encrypts an opening that does not match the digest",
    "ans_wrong_key": "encrypts the opening to another member's key",
    "ans_wrong_context": "labels the answer with the context of another pair",
    "ans_invalid": "posts a ciphertext whose validity proof fails",
    "ans_unsigned": "signs the answer with a key other than its registered key",
    "ans_replay": "reposts another dealer's answer to the same receiver, signed by itself",
    "ans_relabel": "reposts another dealer's answer relabeled with its own context",
}
# a dealer that otherwise behaves honestly but first posts, for a complaint against an
# honest dealer, an answer in that dealer's context signed with its own key
FORGERS = {"forge_for_honest"}


def context(protocol, *fields):
    """Context of a value; it begins with the tag of its protocol."""
    return tdh2._enc(TAGS[protocol], *fields)


def encode_opening(salt, vec):
    """(r_jk, s_jk) as bytes: 32-byte salt, then 32 bytes per field element."""
    return salt + b"".join(x.to_bytes(32, "big") for x in vec)


def decode_opening(pt, G):
    """Inverse of encode_opening; None for wrong length or encoding."""
    if not isinstance(pt, (bytes, bytearray)) or len(pt) != 32 + 32 * G:
        return None
    vec = [int.from_bytes(pt[32 + 32 * i: 64 + 32 * i], "big") for i in range(G)]
    if any(x >= R for x in vec):
        return None
    return bytes(pt[:32]), vec


def digest(ctx, pt):
    """Salted digest h_jk of an opening in its context."""
    return hashlib.sha256(tdh2._enc("DIGEST", ctx, pt)).digest()


def matches(h, ctx, pt, G):
    """A value matches a digest only if it decodes and hashes to it."""
    return pt is not None and decode_opening(pt, G) is not None and digest(ctx, pt) == h


def _signed(ct, ctx, receiver_h):
    return tdh2._enc("ANSWER", tuple(ct), ctx, receiver_h)


def make_answer(rng, sender_sk, receiver_h, ctx, pt, poster, enc_key=None, label=None):
    """Encrypt-then-sign. enc_key and label default to the receiver's key and ctx;
    faulty senders may set them otherwise."""
    ct = tdh2.encrypt(rng, receiver_h if enc_key is None else enc_key, pt,
                      ctx if label is None else label)
    return Answer(ct, tdh2.sign(rng, sender_sk, _signed(ct, ctx, receiver_h)), poster)


def resign(rng, sender_sk, ct, ctx, receiver_h, poster):
    """Post an existing ciphertext as one's own answer (replay)."""
    return Answer(ct, tdh2.sign(rng, sender_sk, _signed(ct, ctx, receiver_h)), poster)


def counts(ans, ctx, owner_pk, receiver_h, check_context=True, check_signature=True):
    """(counts, reason). The checks use only ledger data and registered keys.
    check_context and check_signature exist only to show what each rule prevents."""
    if ans is None:
        return False, "missing"
    if check_context and ans.ct.label != ctx:
        return False, "context"
    if not tdh2.valid(ans.ct):
        return False, "validity"
    if check_signature and not tdh2.verify(owner_pk, _signed(ans.ct, ctx, receiver_h), ans.sig):
        return False, "signature"
    return True, "counts"


def faulty_answer(rng, behaviour, j, k, n, ctx_of, sk_j, keys_h, pt_true, pt_wrong, posted):
    """Answer of dealer j to receiver k under one of ANSWER_FAULTS (None if it posts none).
    ctx_of(j, k) gives the context of a pair; posted maps (j2, k2) to answers already
    on the ledger; pt_wrong is an opening that does not match the digest."""
    ctx, h_k = ctx_of(j, k), keys_h[k]
    if behaviour == "refuse_open":
        return None
    if behaviour == "ans_wrong_opening":
        return make_answer(rng, sk_j, h_k, ctx, pt_wrong, j)
    if behaviour == "ans_wrong_key":
        return make_answer(rng, sk_j, h_k, ctx, pt_true, j, enc_key=keys_h[(k + 1) % n])
    if behaviour == "ans_wrong_context":
        return make_answer(rng, sk_j, h_k, ctx, pt_true, j, label=ctx_of(j, (k + 1) % n))
    if behaviour == "ans_invalid":
        a = make_answer(rng, sk_j, h_k, ctx, pt_true, j)
        bad = a.ct._replace(f=(a.ct.f + 1) % tdh2.Q)
        return resign(rng, sk_j, bad, ctx, h_k, j)
    if behaviour == "ans_unsigned":
        other_sk, _ = tdh2.sig_keygen(rng)
        return make_answer(rng, other_sk, h_k, ctx, pt_true, j)
    if behaviour in ("ans_replay", "ans_relabel"):
        src = [a for (j2, k2), a in sorted(posted.items()) if k2 == k and j2 != j and a is not None]
        if not src:
            return None
        ct = src[0].ct
        if behaviour == "ans_relabel":
            ct = ct._replace(label=ctx)
        return resign(rng, sk_j, ct, ctx, h_k, j)
    raise ValueError(behaviour)


def dispute_share(rng, x_k, ans, valid_proof=True):
    """Decryption share of a disputed answer; a faulty receiver may break the proof."""
    sh = tdh2.dec_share(rng, x_k, ans.ct)
    return sh if valid_proof else sh._replace(f_i=(sh.f_i + 1) % tdh2.Q)


def decide_dispute(ans, sh, receiver_h, h, ctx, G):
    """('invalid', None) if the proof fails; otherwise anyone decrypts the answer:
    ('dealer', pt) if the value does not match the digest, ('receiver', pt) if it does."""
    if not tdh2.verify_share(receiver_h, ans.ct, sh):
        return "invalid", None
    pt = tdh2.open_with_share(ans.ct, sh)
    return ("receiver" if matches(h, ctx, pt, G) else "dealer"), pt


def check_rules(rng, G=3):
    """Each counting and dispute rule on its own, with honest and faulty parties."""
    x_k, h_k = tdh2.keygen(rng)                    # receiver's channel key
    x_o, h_o = tdh2.keygen(rng)                    # another member's channel key
    sk_j, pk_j = tdh2.sig_keygen(rng)              # dealer j
    sk_c, pk_c = tdh2.sig_keygen(rng)              # a corrupted dealer c
    ctx = context("handoff", "G1", 1, 0, 4)
    ctx_c = context("handoff", "G1", 1, 2, 4)      # pair (c = 2, k = 4)
    salt = bytes(rng.getrandbits(8) for _ in range(32))
    vec = [rng.randrange(R) for _ in range(G)]
    pt = encode_opening(salt, vec)
    h = digest(ctx, pt)
    wrong = encode_opening(salt, [(vec[0] + 1) % R] + vec[1:])
    a = make_answer(rng, sk_j, h_k, ctx, pt, 0)
    out = {}
    out["honest_answer_counts"] = counts(a, ctx, pk_j, h_k) == (True, "counts")
    out["receiver_decrypts_matching_opening"] = matches(h, ctx, tdh2.decrypt(x_k, a.ct), G)
    out["other_key_cannot_decrypt"] = not matches(h, ctx, tdh2.decrypt(x_o, a.ct), G)
    # replay of j's answer by c, as is and relabeled, and under other protocols
    rep = resign(rng, sk_c, a.ct, ctx_c, h_k, 2)
    out["replayed_answer_does_not_count"] = counts(rep, ctx_c, pk_c, h_k) == (False, "context")
    rel = resign(rng, sk_c, a.ct._replace(label=ctx_c), ctx_c, h_k, 2)
    out["relabeled_answer_fails_validity"] = counts(rel, ctx_c, pk_c, h_k) == (False, "validity")
    ctx_reg = context("registration", "DID-1", 3, 4)
    ctx_rec = context("recovery", "DID-1", 3, 4)
    out["handoff_answer_does_not_count_in_registration"] = not counts(
        resign(rng, sk_j, a.ct, ctx_reg, h_k, 0), ctx_reg, pk_j, h_k)[0]
    out["protocol_contexts_differ"] = len({ctx, ctx_reg, ctx_rec,
                                           context("handoff", "G2", 1, 0, 4)}) == 4
    out["other_instance_context_does_not_count"] = not counts(
        a, context("handoff", "G2", 1, 0, 4), pk_j, h_k)[0]
    out["answer_signed_by_other_key_does_not_count"] = counts(
        make_answer(rng, sk_c, h_k, ctx, pt, 0), ctx, pk_j, h_k) == (False, "signature")
    bad = a.ct._replace(f=(a.ct.f + 1) % tdh2.Q)
    out["invalid_proof_does_not_count"] = counts(
        resign(rng, sk_j, bad, ctx, h_k, 0), ctx, pk_j, h_k) == (False, "validity")
    out["missing_answer_does_not_count"] = counts(None, ctx, pk_j, h_k) == (False, "missing")
    # disputes
    wk = make_answer(rng, sk_j, h_k, ctx, pt, 0, enc_key=h_o)        # to another key
    out["wrong_key_answer_counts"] = counts(wk, ctx, pk_j, h_k)[0]
    out["wrong_key_answer_does_not_decrypt_to_match"] = not matches(h, ctx, tdh2.decrypt(x_k, wk.ct), G)
    out["dispute_of_wrong_key_answer_blames_dealer"] = decide_dispute(
        wk, dispute_share(rng, x_k, wk), h_k, h, ctx, G)[0] == "dealer"
    wo = make_answer(rng, sk_j, h_k, ctx, wrong, 0)
    out["dispute_of_wrong_opening_blames_dealer"] = decide_dispute(
        wo, dispute_share(rng, x_k, wo), h_k, h, ctx, G)[0] == "dealer"
    out["dispute_of_correct_answer_blames_receiver"] = decide_dispute(
        a, dispute_share(rng, x_k, a), h_k, h, ctx, G)[0] == "receiver"
    out["dispute_with_invalid_proof_does_not_count"] = decide_dispute(
        a, dispute_share(rng, x_k, a, valid_proof=False), h_k, h, ctx, G)[0] == "invalid"
    out["dispute_with_other_members_share_does_not_count"] = decide_dispute(
        a, dispute_share(rng, x_o, a), h_k, h, ctx, G)[0] == "invalid"
    # a decryption share opens only the answer it was computed for
    a2 = make_answer(rng, sk_j, h_k, ctx, pt, 0)
    sh = dispute_share(rng, x_k, a)
    out["share_opens_only_its_answer"] = (not tdh2.verify_share(h_k, a2.ct, sh)
                                          and tdh2.open_with_share(a2.ct, sh) != pt)
    out["wrong_length_or_encoding_matches_nothing"] = (
        not matches(h, ctx, pt[:-1], G) and not matches(h, ctx, pt + b"\x00", G)
        and decode_opening(salt + (R).to_bytes(32, "big") * G, G) is None)
    out["all_pass"] = all(out.values())
    return out
