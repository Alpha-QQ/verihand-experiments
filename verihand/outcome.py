"""D9 of Algorithm 1: END posts and their tally (v1.8).

Each member of C^e that kept its role posts, for each instance,
(END, tag, e, att, Q, K, (h'_k)_{k in K}), signed under its key in Reg^e. The outcome
of the window is the tuple posted by at least t members listed in Reg^e. A post counts
only by D9 and only with a valid signature under the key of the member it names, and a
member counts once per tuple.

Honest members post the tuple of their common view. Every corrupted member of C^e
posts one wrong tuple with a valid signature: the honest tuple without the first
honest member of K (so it would disqualify an honest member). The corrupted members
then try the posts that the rule must not count: their own post again, the wrong tuple
in the names of honest members (signed with a corrupted member's key, or with a random
signature), and, after D9, another wrong tuple. Enough posts are named for honest
members that the wrong tuple would reach t if they counted. Signatures are the Schnorr
signatures of tdh2.py. check_tally_rules() also tallies without the signature check and
counting posts instead of members, to show what each part of the rule prevents.
"""
import hashlib
import random

from . import tdh2


def vector_hash(vec):
    """Hash h'_k of a share-key vector (share keys are held as discrete logs here)."""
    h = hashlib.sha256(b"VeriHand share-key vector")
    for v in vec:
        h.update(int(v).to_bytes(48, "big"))
    return h.hexdigest()


def end_tuple(inst, e, att, Q, K, hashes):
    return ("END", inst, e, att, tuple(Q), tuple(K), tuple(hashes[k] for k in K))


def _enc(tup):
    return repr(tup).encode()


def posts_for(seed, n, t, views, corrupt):
    """views {inst: (e, att, Q, K, hashes)}. Returns (keys, posts, true tuples), with
    posts as (inst, named member, tuple, signature, by_D9)."""
    rng = random.Random(seed)
    keys = [tdh2.sig_keygen(rng) for _ in range(n)]              # (sk, pk) of Reg^e
    honest = [k for k in range(n) if k not in corrupt]
    bad = sorted(corrupt)
    posts, truth = [], {}
    for inst, (e, att, Q, K, hashes) in sorted(views.items()):
        true = end_tuple(inst, e, att, Q, K, hashes)
        truth[inst] = true
        K_wrong = [k for k in K if k != honest[0]]
        wrong = end_tuple(inst, e, att, Q, K_wrong, hashes)
        for k in honest:
            posts.append((inst, k, true, tdh2.sign(rng, keys[k][0], _enc(true)), True))
        for i, k in enumerate(bad):
            sig = tdh2.sign(rng, keys[k][0], _enc(wrong))
            posts.append((inst, k, wrong, sig, True))
            posts.append((inst, k, wrong, sig, True))            # the same post again
        if bad:
            need = max(1, t - len(bad))
            for i, k in enumerate(honest[:need]):
                forger = bad[i % len(bad)]
                posts.append((inst, k, wrong, tdh2.sign(rng, keys[forger][0], _enc(wrong)), True))
                posts.append((inst, k, wrong, tdh2.Signature(rng.randrange(1, tdh2.Q),
                                                             rng.randrange(1, tdh2.Q)), True))
            late = end_tuple(inst, e, att, Q, K_wrong[:-1], hashes)
            for k in bad:                                         # after D9
                posts.append((inst, k, late, tdh2.sign(rng, keys[k][0], _enc(late)), False))
    return keys, posts, truth


def tally(n, t, keys, posts, check_signature=True, count_members=True):
    """Outcome per instance (the tuple that at least t listed members posted, or None)
    and counts of posts by reason. count_members=False counts posts instead of members
    (only for check_tally_rules)."""
    supporters, stats = {}, {"posts": len(posts), "counted": 0, "late": 0,
                             "bad_signature": 0, "repeated": 0}
    for inst, k, tup, sig, on_time in posts:
        if not 0 <= k < n:
            continue
        if not on_time:
            stats["late"] += 1
            continue
        if check_signature and not tdh2.verify(keys[k][1], _enc(tup), sig):
            stats["bad_signature"] += 1
            continue
        s = supporters.setdefault((inst, tup), [])
        if k in s:
            stats["repeated"] += 1
            if count_members:
                continue
        s.append(k)
        stats["counted"] += 1
    outcome = {}
    for (inst, tup), s in supporters.items():
        if len(s) >= t:
            outcome.setdefault(inst, []).append(tup)
    return {inst: (v[0] if len(v) == 1 else None) for inst, v in outcome.items()}, stats


def run_d9(seed, n, t, views, corrupt):
    """Posts and tally for one window; ok if every instance's outcome is its honest tuple."""
    keys, posts, truth = posts_for(seed, n, t, views, corrupt)
    out, stats = tally(n, t, keys, posts)
    ok = all(out.get(inst) == tup for inst, tup in truth.items())
    return ok, out, stats


def check_tally_rules(n, t, seed=20270104):
    """With t-1 corrupted members: the full rule yields the honest tuple; without the
    signature check, or counting posts instead of members, the wrong tuple also
    reaches t, so no tuple is the unique outcome."""
    corrupt = set(range(n - t + 1, n))                            # t-1 members
    K = list(range(n))
    hashes = {k: vector_hash([k, 1, 2]) for k in K}
    views = {"G1": (1, 1, list(range(t)), K, hashes)}
    keys, posts, truth = posts_for(seed, n, t, views, corrupt)
    full, st_full = tally(n, t, keys, posts)
    nosig, _ = tally(n, t, keys, posts, check_signature=False)
    noset, _ = tally(n, t, keys, posts, count_members=False)
    res = {"n": n, "t": t, "corrupted": len(corrupt),
           "full_rule_gives_honest_tuple": full.get("G1") == truth["G1"],
           "without_signature_check_no_unique_outcome": nosig.get("G1") is None,
           "counting_posts_no_unique_outcome": noset.get("G1") is None,
           "posts": st_full}
    res["rules_needed"] = (res["full_rule_gives_honest_tuple"]
                           and res["without_signature_check_no_unique_outcome"]
                           and res["counting_posts_no_unique_outcome"])
    return res
