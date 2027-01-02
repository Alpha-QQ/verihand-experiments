"""Fault handling of Algorithm 1 with encrypted complaint answers and disputes (v1.7).

fault_handling.py (v1.2) answers digest complaints in the clear; it is kept to
reproduce the earlier result files. This module follows the current Algorithm 1:

  D1  dealing and digests; a private message may be lost or late (network fault);
  D2  a receiver complains against every dealer without a matching message;
  D3  the dealer answers each complaint with a TDH2 ciphertext (answers.py); a dealer
      with a complaint and no answer that counts is disqualified; Q is then formed;
  D4  (first attempt only) a receiver disputes every answer that counts but does not
      decrypt to a matching opening; a valid dispute disqualifies the dealer if the
      decrypted value does not match its digest, and the receiver otherwise; if this
      disqualifies a dealer of Q, the attempt ends at D4. Receivers post the hashes of
      their new share keys by D4; one without a hash is disqualified unless its
      dispute disqualified a dealer of Q;
  D5-D6 availability, D7 commitments, D8 attribution, and restarts of D4-D8 with the
      outcome of D2, D3 and the disputes kept.

The resharing checks use discrete logs as in fault_handling.py. The answers are real
TDH2 ciphertexts with Schnorr signatures (tdh2.py). Every pair (j, k) whose opening
becomes public, by a dispute or by a D8 opening, is recorded, and a run is ok only
if no such pair has an honest dealer and an honest receiver, no honest party is
disqualified in its role, every secret is reconstructed and at most t attempts run.
v1.8 adds D9: the END posts and their tally (outcome.py); a run is also ok only if the
tally yields the honest tuple.
"""
import random

from . import answers as A, outcome as O, tdh2
from .field import R as r, evaluate as ev, hash_to_field as H, lagrange_coeffs as lagr

# dealers: a private message to the target receiver that does not match its digest,
# then the complaint answer of answers.ANSWER_FAULTS (digest_mismatch answers correctly)
MISDELIVER = {"digest_mismatch", "refuse_open"}
UNDELIVERED = {"ans_wrong_opening", "ans_wrong_key", "ans_wrong_context", "ans_invalid",
               "ans_unsigned", "ans_replay", "ans_relabel"}
# receivers that file a false digest complaint against the first dealer, then:
FALSE_COMPLAINERS = {"false_digest_complaint": "uses the answer",
                     "false_dispute": "disputes the correct answer with a valid proof",
                     "invalid_dispute": "disputes with an invalid proof, posts its hash",
                     "dispute_no_hash": "disputes with an invalid proof, posts no hash"}


def handoff(n, t, G, bad_dealers, bad_receivers, lost=(), seed=0, e=1, inst="G1", rules=None):
    """bad_dealers {j: behaviour}, bad_receivers {k: behaviour}, lost: pairs (j, k)
    whose private message does not arrive by D1. rules switches off the context or the
    signature check of the counting rule, only for rule_ablation(). Returns a report."""
    rules = {"context": True, "signature": True, **(rules or {})}
    rng = random.Random(seed)
    X = list(range(1, n + 1))
    P = [[rng.randrange(r) for _ in range(t)] for _ in range(G)]
    S = [P[i][0] for i in range(G)]
    p = [[ev(P[i], X[j]) for j in range(n)] for i in range(G)]
    V = p                                                         # dlogs of V_ij
    sig = [tdh2.sig_keygen(rng) for _ in range(n)]                # dealers' signing keys
    chan = [tdh2.keygen(rng) for _ in range(n)]                   # receivers' channel keys
    ch = [h for _, h in chan]
    honest_recv = [k for k in range(n) if k not in bad_receivers]
    target = honest_recv[0]
    ctx_of = lambda j, k: A.context("handoff", inst, e, j, k)
    lost = set(lost)
    log = []
    st = {"complaints": 0, "answers": 0, "answers_honest_pairs": 0, "answers_not_counted": {},
          "disputes_valid": 0, "disputes_invalid": 0, "attempts_ended_at_D4": 0}
    # ---- D1: dealing, digests, private messages ----
    Qp, dig, pt_true, pt_wrong, got = {}, {}, {}, {}, {}
    excluded = set()
    for j in range(n):
        b = bad_dealers.get(j)
        if b == "no_digest":
            excluded.add(j)
            log.append(f"dealer {j} posted no digests by D1: excluded")
            continue
        Qp[j] = [[p[i][j]] + [rng.randrange(r) for _ in range(t - 1)] for i in range(G)]
        for k in range(n):
            salt = rng.getrandbits(256).to_bytes(32, "big")
            vec = [ev(Qp[j][i], X[k]) for i in range(G)]
            if b == "bad_sub" and k == target:
                vec[0] = (vec[0] + 1) % r                         # inconsistent, digest matches
            pt_true[(j, k)] = A.encode_opening(salt, vec)
            pt_wrong[(j, k)] = A.encode_opening(salt, [(vec[0] + 1) % r] + vec[1:])
            dig[(j, k)] = A.digest(ctx_of(j, k), pt_true[(j, k)])
            if (j, k) in lost or (b in UNDELIVERED and k == target):
                got[(j, k)] = None
            elif b in MISDELIVER and k == target:
                got[(j, k)] = pt_wrong[(j, k)]
            else:
                got[(j, k)] = pt_true[(j, k)]
    live = sorted(Qp)
    first = live[0]
    owner = {pt: pair for pair, pt in pt_true.items()}            # opening -> its pair
    sent = {}                                                     # (j, k) -> vector held by k
    for (j, k), m in got.items():
        if A.matches(dig[(j, k)], ctx_of(j, k), m, G):
            sent[(j, k)] = A.decode_opening(m, G)[1]
    # ---- D2: digest complaints ----
    complaints = set()
    for k in range(n):
        for j in live:
            if (j, k) not in sent:
                complaints.add((j, k))
            elif bad_receivers.get(k) in FALSE_COMPLAINERS and j == first:
                complaints.add((j, k))                            # false complaint
    st["complaints"] = len(complaints)
    # ---- D3: encrypted answers; a dealer without an answer that counts is disqualified ----
    disq_d, disq_r, exposed = set(), set(), set()
    posted = {}                                                   # each dealer's own answers
    replayers = {"ans_replay", "ans_relabel"}
    for (j, k) in sorted(complaints, key=lambda c: (bad_dealers.get(c[0]) in replayers, c)):
        b = bad_dealers.get(j)
        if b in A.ANSWER_FAULTS:
            posted[(j, k)] = A.faulty_answer(rng, b, j, k, n, ctx_of, sig[j][0], ch,
                                             pt_true[(j, k)], pt_wrong[(j, k)], posted)
        else:
            posted[(j, k)] = A.make_answer(rng, sig[j][0], ch[k], ctx_of(j, k), pt_true[(j, k)], j)
        if posted[(j, k)] is not None:
            st["answers"] += 1
            if j not in bad_dealers and k not in bad_receivers:
                st["answers_honest_pairs"] += 1
    cands = {c: [posted[c]] for c in complaints}                  # records for each complaint
    for c_ in sorted(j for j, b in bad_dealers.items() if b in A.FORGERS):
        victim = next(((j, k) for (j, k) in sorted(complaints)
                       if j not in bad_dealers and j != c_), None)
        if victim is not None:                                    # posted before the real answer
            j, k = victim
            cands[victim].insert(0, A.make_answer(rng, sig[c_][0], ch[k], ctx_of(j, k),
                                                  pt_wrong[(j, k)], c_))
            log.append(f"dealer {c_} posted a forged answer for the complaint of {k} against {j}")
    counted = {}
    for (j, k) in sorted(complaints):
        why = "missing"
        for ans in cands[(j, k)]:
            ok, why = A.counts(ans, ctx_of(j, k), sig[j][1], ch[k],
                               check_context=rules["context"], check_signature=rules["signature"])
            if ok:
                counted[(j, k)] = ans                             # first record that counts
                break
            st["answers_not_counted"][why] = st["answers_not_counted"].get(why, 0) + 1
        if (j, k) not in counted:
            if j not in disq_d:
                log.append(f"dealer {j}: complaint of {k} without an answer that counts ({why}) at D3: disqualified")
            disq_d.add(j)
    attempts = 0
    while True:
        attempts += 1
        assert attempts <= t, "more than t attempts"
        eligible = [j for j in live if j not in disq_d]
        assert len(eligible) >= t, "fewer than t qualified dealers"
        Q = eligible[:t]
        lam = lagr([X[j] for j in Q])
        excused, end_at_d4 = set(), False
        # ---- D4, first attempt: disputes ----
        if attempts == 1:
            for (j, k), ans in sorted(counted.items()):
                if j in disq_d:
                    continue
                b = bad_receivers.get(k)
                pt = tdh2.decrypt(chan[k][0], ans.ct)
                good = A.matches(dig[(j, k)], ctx_of(j, k), pt, G)
                share = None
                if b in ("invalid_dispute", "dispute_no_hash") and j == first:
                    share = A.dispute_share(rng, chan[k][0], ans, valid_proof=False)
                elif b == "false_dispute" and j == first:
                    share = A.dispute_share(rng, chan[k][0], ans)
                elif good:
                    sent[(j, k)] = A.decode_opening(pt, G)[1]
                else:
                    share = A.dispute_share(rng, chan[k][0], ans)
                if share is None:
                    continue
                outcome, pub = A.decide_dispute(ans, share, ch[k], dig[(j, k)], ctx_of(j, k), G)
                if outcome == "invalid":
                    st["disputes_invalid"] += 1
                    log.append(f"receiver {k} disputed the answer of {j} with an invalid proof: dispute void")
                    if good and (j, k) not in sent:
                        sent[(j, k)] = A.decode_opening(pt, G)[1]
                    continue
                st["disputes_valid"] += 1
                if pub in owner:                                  # whose opening became public
                    exposed.add(owner[pub])
                if outcome == "dealer":
                    disq_d.add(j)
                    log.append(f"receiver {k} disputed the answer of {j}; it does not match: dealer disqualified")
                    if j in Q:
                        excused.add(k)
                        end_at_d4 = True
                else:
                    disq_r.add(k)
                    log.append(f"receiver {k} disputed a matching answer of {j}: receiver disqualified")
        # ---- D4: new share keys and their hashes ----
        newp, Vn = {}, {}
        for k in range(n):
            if k in disq_r:
                continue
            b = bad_receivers.get(k)
            if any((j, k) not in sent for j in Q):
                continue                                          # cannot combine
            newp[k] = [sum(lam[a] * sent[(j, k)][i] for a, j in enumerate(Q)) % r for i in range(G)]
            if b in ("withhold_V", "dispute_no_hash"):
                continue
            Vn[k] = newp[k][:]
            if b == "wrong_V":
                Vn[k][0] = (Vn[k][0] + 5) % r
        for k in range(n):
            if k not in disq_r and k not in Vn and k not in excused:
                disq_r.add(k)
                log.append(f"attempt {attempts}: receiver {k} posted no hash by D4: disqualified")
        if end_at_d4:
            st["attempts_ended_at_D4"] += 1
            log.append(f"attempt {attempts}: a dispute disqualified a dealer of Q: the attempt ends at D4")
            continue
        # ---- D5-D6: availability ----
        complained = {k for k in Vn if bad_receivers.get(k) in ("withhold_vec_refuse", "withhold_vec_publish")}
        if any(b == "false_avail_complaint" for b in bad_receivers.values()):
            complained |= {k for k in Vn if k not in bad_receivers}
        for k in sorted(complained):
            if bad_receivers.get(k) == "withhold_vec_refuse":
                del Vn[k]
                disq_r.add(k)
                log.append(f"receiver {k} withheld its share-key vector after an availability complaint: disqualified")
        # ---- challenge 1, D7 commitments ----
        rho = rng.randrange(1, r)
        rp = [pow(rho, i + 1, r) for i in range(G)]
        F = {}
        for j in Q:
            b = bad_dealers.get(j)
            if b == "withhold_F":
                continue
            F[j] = [sum(rp[i] * Qp[j][i][l] for i in range(G)) % r for l in range(t)]
            if b == "bad_F":
                F[j][0] = (F[j][0] + 7) % r
        missing = [j for j in Q if j not in F]
        if missing:
            disq_d |= set(missing)
            log.append(f"attempt {attempts}: dealers {missing} posted no commitment by D7: disqualified, restart")
            continue
        # ---- challenge 2, aggregate checks ----
        tau = {j: H(inst, e, attempts, rho, tuple(Q), tuple(tuple(F[x]) for x in Q), j) for j in Q}
        Fx = lambda j, x: ev(F[j], x)
        ca = sum(tau[j] * (sum(rp[i] * V[i][j] for i in range(G)) - F[j][0]) for j in Q) % r == 0
        cb = {k: sum(tau[j] * (sum(rp[i] * sent[(j, k)][i] for i in range(G)) - Fx(j, X[k])) for j in Q) % r == 0
              for k in Vn}
        cc = {k: (sum(rp[i] * Vn[k][i] for i in range(G)) - sum(lam[a] * Fx(j, X[k]) for a, j in enumerate(Q))) % r == 0
              for k in Vn}
        for k in list(cb):
            if bad_receivers.get(k) == "false_b_complaint":
                cb[k] = False
        if ca and all(cb.values()) and all(cc.values()):
            break
        # ---- D8: attribution ----
        new_dq = set()
        for j in Q:
            if (sum(rp[i] * V[i][j] for i in range(G)) - F[j][0]) % r:
                new_dq.add(j)
                log.append(f"attempt {attempts}: dealer {j} fails (a_j): disqualified")
        for k in Vn:
            if cb[k]:
                continue
            for j in Q:
                ok = (sum(rp[i] * sent[(j, k)][i] for i in range(G)) - Fx(j, X[k])) % r == 0
                claims = (not ok) or (bad_receivers.get(k) == "false_b_complaint" and j == Q[0])
                if not claims:
                    continue
                opened = A.encode_opening(pt_true[(j, k)][:32], sent[(j, k)])
                if opened in owner:                               # opening posted at D8
                    exposed.add(owner[opened])
                if not A.matches(dig[(j, k)], ctx_of(j, k), opened, G) or ok:
                    disq_r.add(k)
                    log.append(f"attempt {attempts}: receiver {k} opened a vector of {j} that passes (b_jk): receiver disqualified")
                else:
                    new_dq.add(j)
                    log.append(f"attempt {attempts}: dealer {j} fails (b_jk) on an opening that matches its digest: disqualified")
        if new_dq:
            disq_d |= new_dq
            continue
        for k, ok in cc.items():
            if not ok:
                disq_r.add(k)
                log.append(f"attempt {attempts}: all dealers pass, receiver {k} fails (c): disqualified")
        break
    # ---- D9 (v1.8): END posts and their tally ----
    K = [k for k in range(n) if k not in disq_r]
    hashes = {k: O.vector_hash(Vn[k]) for k in K if k in Vn}
    end_ok, end_stats = len(hashes) == len(K), {}
    if end_ok:
        end_ok, _, end_stats = O.run_d9(f"END|{seed}|{e}|{inst}|{n}|{t}", n, t,
                                        {inst: (e, attempts, Q, K, hashes)}, set(bad_receivers))
    honest_new = [k for k in range(n) if k not in disq_r and k not in bad_receivers]
    correct = len(honest_new) >= t
    for rec in (honest_new[:t], honest_new[-t:]):
        if not correct:
            break
        lr = lagr([X[k] for k in rec])
        correct = all(sum(lr[a] * newp[k][i] for a, k in enumerate(rec)) % r == S[i] for i in range(G))
    honest_dq = (disq_d - set(bad_dealers)) | (disq_r - set(bad_receivers))
    honest_exposed = sorted((j, k) for j, k in exposed if j not in bad_dealers and k not in bad_receivers)
    return dict(attempts=attempts, disq_dealers=sorted(disq_d), disq_receivers=sorted(disq_r),
                honest_disqualified=sorted(honest_dq), honest_pairs_exposed=honest_exposed,
                exposed_pairs=len(exposed), correct=correct, stats=st, log=log,
                end_outcome_ok=end_ok, end_posts=end_stats)


def _lost_all_from(j):
    return lambda n, t, target: {(j, k) for k in range(n)}


def _lost_all_to_target():
    return lambda n, t, target: {(j, target) for j in range(n)}


def _lost_one(j):
    return lambda n, t, target: {(j, target)}


NONE = lambda n, t, target: set()

SCEN = [
    ("dealer in Q withholds F", {2: "withhold_F"}, {}, NONE),
    ("dealer in Q posts a wrong constant term", {1: "bad_F"}, {}, NONE),
    ("dealer sends an inconsistent sub-share (digest matches)", {0: "bad_sub"}, {}, NONE),
    ("dealer refuses to answer a digest complaint", {3: "refuse_open"}, {}, NONE),
    ("dealer misdelivers and answers the complaint correctly", {1: "digest_mismatch"}, {}, NONE),
    ("dealer posts no digest", {0: "no_digest"}, {}, NONE),
    ("dealer in Q answers with a wrong opening (attempt ends at D4)", {1: "ans_wrong_opening"}, {}, NONE),
    ("dealer in Q encrypts its answer to another key (attempt ends at D4)", {2: "ans_wrong_key"}, {}, NONE),
    ("dealer outside Q answers with a wrong opening", {-1: "ans_wrong_opening"}, {}, NONE),
    ("dealer labels its answer with another pair's context", {0: "ans_wrong_context"}, {}, NONE),
    ("dealer posts an answer with an invalid proof", {1: "ans_invalid"}, {}, NONE),
    ("dealer signs its answer with another key", {2: "ans_unsigned"}, {}, NONE),
    ("dealer replays an honest dealer's answer", {1: "ans_replay"}, {}, _lost_one(0)),
    ("dealer relabels an honest dealer's answer", {1: "ans_relabel"}, {}, _lost_one(0)),
    ("dealer forges an answer for an honest dealer", {1: "forge_for_honest"}, {}, _lost_one(0)),
    ("receiver withholds its new share keys", {}, {-1: "withhold_V"}, NONE),
    ("receiver posts wrong share keys", {}, {-2: "wrong_V"}, NONE),
    ("receiver posts the hash but withholds its share-key vector", {}, {-1: "withhold_vec_refuse"}, NONE),
    ("receiver withholds its vector until an availability complaint", {}, {-1: "withhold_vec_publish"}, NONE),
    ("false availability complaints against honest receivers", {}, {-1: "false_avail_complaint"}, NONE),
    ("false digest complaint against an honest dealer", {}, {-1: "false_digest_complaint"}, NONE),
    ("receiver disputes a correct answer", {}, {-1: "false_dispute"}, NONE),
    ("receiver disputes with an invalid proof", {}, {-1: "invalid_dispute"}, NONE),
    ("receiver disputes with an invalid proof and posts no hash", {}, {-1: "dispute_no_hash"}, NONE),
    ("false (b) complaint against an honest dealer", {}, {-1: "false_b_complaint"}, NONE),
    ("private messages of an honest dealer lost to all receivers", {}, {}, _lost_all_from(0)),
    ("private messages to an honest receiver lost from all dealers", {}, {}, _lost_all_to_target()),
]

DEALER_FAULTS = ["withhold_F", "bad_F", "bad_sub", "refuse_open", "no_digest", "digest_mismatch",
                 "ans_wrong_opening", "ans_wrong_key", "ans_wrong_context", "ans_invalid",
                 "ans_unsigned", "ans_replay", "ans_relabel", "forge_for_honest"]
RECEIVER_FAULTS = ["withhold_V", "wrong_V", "withhold_vec_refuse", "withhold_vec_publish",
                   "false_avail_complaint", "false_digest_complaint", "false_dispute",
                   "invalid_dispute", "dispute_no_hash", "false_b_complaint"]


def chain(t):
    kinds = ["ans_wrong_opening", "withhold_F", "ans_replay", "bad_F", "bad_sub",
             "ans_wrong_key", "refuse_open"]
    return {j: kinds[j % len(kinds)] for j in range(t - 1)}


COMBINED = [
    ("dealer posts a wrong constant term; receiver posts wrong share keys", {1: "bad_F"}, {-2: "wrong_V"}, NONE),
    ("dealer sends an inconsistent sub-share; receiver files a false (b) complaint", {0: "bad_sub"}, {-1: "false_b_complaint"}, NONE),
    ("dealer refuses a digest complaint; receiver withholds its share-key vector", {3: "refuse_open"}, {-1: "withhold_vec_refuse"}, NONE),
    ("dealer withholds F; false availability complaints", {2: "withhold_F"}, {-1: "false_avail_complaint"}, NONE),
    ("dealer in Q answers wrongly; receiver disputes a correct answer", {1: "ans_wrong_opening"}, {-1: "false_dispute"}, NONE),
    ("dealer replays; private messages of an honest dealer lost", {2: "ans_replay"}, {-1: "invalid_dispute"}, _lost_all_from(0)),
]


def _clip(n, bd, br):
    """Drop dealer indices beyond n; negative indices count from the end."""
    return ({j % n: b for j, b in bd.items() if j < n}, {k % n: b for k, b in br.items()})


def _record(n, t, G, name, bd, br, lost, res, with_faults=False):
    rec = {"n": n, "t": t, "gamma": G, "scenario": name}
    if with_faults:
        rec["faulty_dealers"] = {str(j): b for j, b in sorted(bd.items())}
        rec["faulty_receivers"] = {str(k): b for k, b in sorted(br.items())}
    rec.update({"lost_private_messages": len(lost), "attempts": res["attempts"],
                "disqualified_dealers": res["disq_dealers"],
                "disqualified_receivers": res["disq_receivers"],
                "honest_disqualified": res["honest_disqualified"],
                "honest_pairs_exposed": res["honest_pairs_exposed"],
                "exposed_pairs": res["exposed_pairs"], "secrets_correct": res["correct"],
                **res["stats"], "end_outcome_ok": res["end_outcome_ok"],
                "end_posts": res["end_posts"],
                "ok": (res["correct"] and not res["honest_disqualified"]
                       and not res["honest_pairs_exposed"] and res["attempts"] <= t
                       and res["end_outcome_ok"])})
    return rec


def run_scenarios(configs, gamma, seed):
    """Each scenario of SCEN, and t-1 faulty dealers in Q, for each (n, t)."""
    out = []
    for (n, t) in configs:
        cases = SCEN + [(f"{t-1} faulty dealers in Q, mixed faults", chain(t), {}, _lost_one(t - 1))]
        for idx, (name, bd, br, lost_f) in enumerate(cases):
            bd, br = _clip(n, bd, br)
            target = min(k for k in range(n) if k not in br)
            lost = {(j, k) for (j, k) in lost_f(n, t, target)
                    if j not in bd and k not in br}                # losses between honest parties
            res = handoff(n, t, gamma, bd, br, lost, seed=seed + 1009 * idx + 7919 * n + t)
            out.append(_record(n, t, gamma, name, bd, br, lost, res))
    return out


def _random_case(n, t, rng, p_loss):
    dealers = rng.sample(range(n), t - 1)
    receivers = rng.sample(range(n), t - 1)
    bd = {j: rng.choice(DEALER_FAULTS) for j in dealers}
    br = {k: rng.choice(RECEIVER_FAULTS) for k in receivers}
    lost = {(j, k) for j in range(n) for k in range(n)
            if j not in bd and k not in br and rng.random() < p_loss}
    return bd, br, lost


def run_combined(configs, gamma, random_runs, seed, p_loss):
    """Faulty dealers and receivers together: fixed pairs, t-1 of each with mixed
    faults, then seeded random patterns with t-1 faulty members in each committee and
    each private message between honest parties lost with probability p_loss."""
    rng = random.Random(seed)
    out = []
    for (n, t) in configs:
        cases = [(name, bd, br, None, lf) for name, bd, br, lf in COMBINED]
        cases.append((f"{t-1} faulty dealers and {t-1} faulty receivers, mixed faults", chain(t),
                      {n - 1 - k: RECEIVER_FAULTS[k % len(RECEIVER_FAULTS)] for k in range(t - 1)},
                      None, _lost_one(t - 1)))
        for a in range(random_runs):
            bd, br, lost = _random_case(n, t, rng, p_loss)
            cases.append((f"random pattern {a + 1}", bd, br, lost, None))
        for idx, (name, bd, br, lost, lost_f) in enumerate(cases):
            bd, br = _clip(n, bd, br)
            if lost is None:
                target = min(k for k in range(n) if k not in br)
                lost = {(j, k) for (j, k) in lost_f(n, t, target) if j not in bd and k not in br}
            res = handoff(n, t, gamma, bd, br, lost, seed=seed + 1009 * idx + 7919 * n + t)
            out.append(_record(n, t, gamma, name, bd, br, lost, res, with_faults=True))
    return out


def rule_ablation(n, t, G, seed):
    """What each part of the counting rule prevents. A dealer replays an honest dealer's
    answer, or forges one in its context, first with the full rule and then without
    the context check or without the signature check. The message of honest dealer 0
    to honest receiver 0 is lost, so dealer 0 answers a complaint."""
    out = {}
    for name, bd, off in (("replay", {1: "ans_replay"}, {"context": False}),
                          ("forgery", {1: "forge_for_honest"}, {"signature": False})):
        row = {}
        for label, rules in (("full_rule", None), (f"without_{next(iter(off))}_check", off)):
            res = handoff(n, t, G, bd, {}, {(0, 0)}, seed=seed, rules=rules)
            row[label] = {"honest_pairs_exposed": res["honest_pairs_exposed"],
                          "honest_disqualified": res["honest_disqualified"],
                          "disqualified_dealers": res["disq_dealers"],
                          "attempts": res["attempts"]}
        out[name] = row
    out["rules_prevent_both"] = (
        not out["replay"]["full_rule"]["honest_pairs_exposed"]
        and bool(out["replay"]["without_context_check"]["honest_pairs_exposed"])
        and not out["forgery"]["full_rule"]["honest_disqualified"]
        and bool(out["forgery"]["without_signature_check"]["honest_disqualified"]))
    return out


def summary(runs):
    """Totals over runs, per (n, t)."""
    out = {"runs": len(runs), "all_ok": all(x["ok"] for x in runs)}
    for key in sorted({(x["n"], x["t"]) for x in runs}):
        rs = [x for x in runs if (x["n"], x["t"]) == key]
        out[f"n{key[0]}_t{key[1]}"] = {
            "runs": len(rs), "max_attempts": max(x["attempts"] for x in rs),
            "runs_with_attempt_ended_at_D4": sum(1 for x in rs if x["attempts_ended_at_D4"]),
            "answers": sum(x["answers"] for x in rs),
            "answers_between_honest_parties": sum(x["answers_honest_pairs"] for x in rs),
            "answers_not_counted": sum(sum(x["answers_not_counted"].values()) for x in rs),
            "disputes_valid": sum(x["disputes_valid"] for x in rs),
            "disputes_invalid": sum(x["disputes_invalid"] for x in rs),
            "runs_with_lost_messages": sum(1 for x in rs if x["lost_private_messages"]),
            "lost_private_messages": sum(x["lost_private_messages"] for x in rs),
            "honest_parties_disqualified": sum(len(x["honest_disqualified"]) for x in rs),
            "honest_pairs_exposed": sum(len(x["honest_pairs_exposed"]) for x in rs),
            "secrets_correct_all": all(x["secrets_correct"] for x in rs),
            "end_outcome_honest_tuple_all": all(x["end_outcome_ok"] for x in rs),
            "end_posts_not_counted": sum(x["end_posts"].get(w, 0) for x in rs
                                         for w in ("late", "bad_signature", "repeated"))}
    return out
