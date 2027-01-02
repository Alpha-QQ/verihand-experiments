"""Two consecutive handoffs of both instances with encrypted complaint answers (v1.7).

multi_handoff.py (v1.3) answers digest complaints in the clear; it is kept to
reproduce the earlier result files. This module runs the same plans with the
complaint path of the current Algorithm 1 (see fault_handling_enc.py): answers are
TDH2 ciphertexts whose context names the instance, the epoch and the pair, disputes
are decided at D4 of the first attempt, and a dispute that disqualifies a dealer of
Q ends the attempt at D4. Both instances share deadlines, exclusions and
disqualifications, so a dispute in one instance ends the attempt of both. Private
messages between honest parties may be lost. Every pair whose opening becomes
public is recorded; a handoff is ok only if no such pair has an honest dealer and an
honest receiver, no honest party is disqualified in its role, all secrets of both
instances reconstruct and at most t attempts run.
v1.8 adds D9: each member that kept its role posts END for each instance, the tally of
outcome.py decides the outcome, and the next handoff takes its dealers and old share
keys from the tallied tuples (each vector is checked against its hash there); a handoff
is also ok only if the tally yields the honest tuple of both instances.
"""
import random

from . import answers as A, outcome as O, tdh2
from .field import R as r, evaluate as ev, hash_to_field as H, lagrange_coeffs as lagr

INSTANCES = ("G1", "G2")
MISDELIVER = {"digest_mismatch", "refuse_open"}
UNDELIVERED = {"ans_wrong_opening", "ans_wrong_key", "ans_wrong_context", "ans_invalid",
               "ans_unsigned", "ans_replay", "ans_relabel"}
FALSE_COMPLAINERS = {"false_digest_complaint", "false_dispute", "invalid_dispute", "dispute_no_hash"}

DEALER_FAULTS = ["no_digest", "refuse_open", "digest_mismatch", "bad_sub", "withhold_F",
                 "bad_F", "altered_share", "ans_wrong_opening", "ans_wrong_key",
                 "ans_wrong_context", "ans_invalid", "ans_unsigned", "ans_replay", "ans_relabel"]
RECEIVER_FAULTS = ["withhold_V", "wrong_V", "withhold_vec_refuse", "false_b_complaint",
                   "false_digest_complaint", "silent", "false_dispute", "invalid_dispute",
                   "dispute_no_hash"]


def setup(n, t, gammas, rng):
    """Shares of epoch 0 for each instance; gammas = {"G1": Gamma, "G2": 1}."""
    X = list(range(1, n + 1))
    st = {"n": n, "t": t, "X": X, "gammas": dict(gammas), "epoch": 0,
          "active": set(range(n)), "secrets": {}, "p": {}, "V": {}}
    for inst, G in gammas.items():
        P = [[rng.randrange(r) for _ in range(t)] for _ in range(G)]
        st["secrets"][inst] = [P[i][0] for i in range(G)]
        st["p"][inst] = {k: [ev(P[i], X[k]) for i in range(G)] for k in range(n)}
        st["V"][inst] = {k: list(st["p"][inst][k]) for k in range(n)}
    return st


def _fault(spec, idx, inst):
    if idx not in spec:
        return None
    b, where = spec[idx]
    return b if where in ("both", inst) else None


def handoff(st, dealer_faults, receiver_faults, corrupt_old, corrupt_new, lost, rng):
    """One handoff. lost: triples (inst, j, k) whose private message does not arrive by
    D1. Returns (new_state, report)."""
    n, t, X = st["n"], st["t"], st["X"]
    e = st["epoch"] + 1
    dealers = sorted(st["active"])
    gam = st["gammas"]
    log = []
    sig = {j: tdh2.sig_keygen(rng) for j in dealers}               # dealers' signing keys
    chan = [tdh2.keygen(rng) for _ in range(n)]                    # channel keys of epoch e
    ch = [h for _, h in chan]
    ctx_of = {inst: (lambda j, k, inst=inst: A.context("handoff", inst, e, j, k)) for inst in INSTANCES}
    stats = {"answers": 0, "answers_honest_pairs": 0, "answers_not_counted": 0,
             "disputes_valid": 0, "disputes_invalid": 0, "attempts_ended_at_D4": 0,
             "lost_private_messages": len(lost)}
    # ---- D1: dealing, digests, private messages (both instances) ----
    Qp = {i: {} for i in INSTANCES}
    dig, pt_true, pt_wrong = ({i: {} for i in INSTANCES} for _ in range(3))
    sent = {i: {} for i in INSTANCES}
    excluded = {j for j in dealers for inst in INSTANCES
                if _fault(dealer_faults, j, inst) == "no_digest"}
    for j in sorted(excluded):
        log.append(f"dealer {j} missed D1 in one instance: excluded in both")
    target = next(k for k in range(n) if k not in corrupt_new)
    for j in dealers:
        if j in excluded:
            continue
        for inst in INSTANCES:
            G = gam[inst]
            b = _fault(dealer_faults, j, inst)
            share = list(st["p"][inst][j])
            if b == "altered_share":
                share = [(s + 11) % r for s in share]
            Qp[inst][j] = [[share[i]] + [rng.randrange(r) for _ in range(t - 1)] for i in range(G)]
            for k in range(n):
                salt = rng.getrandbits(256).to_bytes(32, "big")
                vec = [ev(Qp[inst][j][i], X[k]) for i in range(G)]
                if b == "bad_sub" and k == target:
                    vec[0] = (vec[0] + 1) % r
                pt_true[inst][(j, k)] = A.encode_opening(salt, vec)
                pt_wrong[inst][(j, k)] = A.encode_opening(salt, [(vec[0] + 1) % r] + vec[1:])
                dig[inst][(j, k)] = A.digest(ctx_of[inst](j, k), pt_true[inst][(j, k)])
                if (inst, j, k) in lost or (b in UNDELIVERED and k == target):
                    m = None
                elif b in MISDELIVER and k == target:
                    m = pt_wrong[inst][(j, k)]
                else:
                    m = pt_true[inst][(j, k)]
                if A.matches(dig[inst][(j, k)], ctx_of[inst](j, k), m, G):
                    sent[inst][(j, k)] = A.decode_opening(m, G)[1]
    live = [j for j in dealers if j not in excluded]
    first = live[0] if live else None
    owner = {pt: (inst, j, k) for inst in INSTANCES for (j, k), pt in pt_true[inst].items()}
    disq_d, disq_r, exposed = set(), set(), set()
    # ---- D2-D3: complaints and encrypted answers, per instance ----
    counted = {i: {} for i in INSTANCES}
    replayers = {"ans_replay", "ans_relabel"}
    comp = {}
    for inst in INSTANCES:
        comp[inst] = set()
        for k in range(n):
            for j in live:
                if (j, k) not in sent[inst]:
                    comp[inst].add((j, k))
                elif _fault(receiver_faults, k, inst) in FALSE_COMPLAINERS and j == first:
                    comp[inst].add((j, k))
    # answers of both instances; replaying dealers answer last and may copy an answer
    # of either instance (same instance first)
    order = sorted(((inst, j, k) for inst in INSTANCES for (j, k) in comp[inst]),
                   key=lambda c: (_fault(dealer_faults, c[1], c[0]) in replayers, c))
    posted = {}
    for (inst, j, k) in order:
        b = _fault(dealer_faults, j, inst)
        if b in A.ANSWER_FAULTS:
            pool = {(j2, k2): a for (i2, j2, k2), a in posted.items() if i2 == inst}
            for (i2, j2, k2), a in posted.items():
                pool.setdefault((j2, k2), a)
            ans = A.faulty_answer(rng, b, j, k, n, ctx_of[inst], sig[j][0], ch,
                                  pt_true[inst][(j, k)], pt_wrong[inst][(j, k)], pool)
        else:
            ans = A.make_answer(rng, sig[j][0], ch[k], ctx_of[inst](j, k), pt_true[inst][(j, k)], j)
        posted[(inst, j, k)] = ans
        if ans is not None:
            stats["answers"] += 1
            if j not in corrupt_old and k not in corrupt_new:
                stats["answers_honest_pairs"] += 1
    for (inst, j, k) in sorted(posted):
        ok, why = A.counts(posted[(inst, j, k)], ctx_of[inst](j, k), sig[j][1], ch[k])
        if ok:
            counted[inst][(j, k)] = posted[(inst, j, k)]
        else:
            stats["answers_not_counted"] += 1
            if j not in disq_d:
                log.append(f"{inst}: dealer {j} has no answer that counts ({why}) for {k} at D3: disqualified in both")
            disq_d.add(j)
    # ---- attempts ----
    att = 0
    while True:
        att += 1
        if att > t:
            raise AssertionError("more than t attempts")
        eligible = [j for j in live if j not in disq_d]
        if len(eligible) < t:
            raise AssertionError("fewer than t qualified dealers")
        Q = eligible[:t]
        lam = lagr([X[j] for j in Q])
        excused, end_at_d4 = set(), False
        if att == 1:                                               # D4 disputes
            for inst in INSTANCES:
                G = gam[inst]
                for (j, k), ans in sorted(counted[inst].items()):
                    if j in disq_d:
                        continue
                    b = _fault(receiver_faults, k, inst)
                    pt = tdh2.decrypt(chan[k][0], ans.ct)
                    good = A.matches(dig[inst][(j, k)], ctx_of[inst](j, k), pt, G)
                    share = None
                    if b in ("invalid_dispute", "dispute_no_hash") and j == first:
                        share = A.dispute_share(rng, chan[k][0], ans, valid_proof=False)
                    elif b == "false_dispute" and j == first:
                        share = A.dispute_share(rng, chan[k][0], ans)
                    elif good:
                        sent[inst][(j, k)] = A.decode_opening(pt, G)[1]
                    else:
                        share = A.dispute_share(rng, chan[k][0], ans)
                    if share is None:
                        continue
                    outcome, pub = A.decide_dispute(ans, share, ch[k], dig[inst][(j, k)],
                                                    ctx_of[inst](j, k), G)
                    if outcome == "invalid":
                        stats["disputes_invalid"] += 1
                        if good:
                            sent[inst][(j, k)] = A.decode_opening(pt, G)[1]
                        continue
                    stats["disputes_valid"] += 1
                    if pub in owner:                               # whose opening became public
                        exposed.add(owner[pub])
                    if outcome == "dealer":
                        disq_d.add(j)
                        log.append(f"{inst}: dispute of {k} against {j}: the answer does not match, dealer disqualified in both")
                        if j in Q:
                            excused.add(k)
                            end_at_d4 = True
                    else:
                        disq_r.add(k)
                        log.append(f"{inst}: receiver {k} disputed a matching answer of {j}: disqualified in both")
        newp = {i: {} for i in INSTANCES}
        Vn = {i: {} for i in INSTANCES}
        for k in range(n):                                         # D4 hashes
            if k in disq_r:
                continue
            for inst in INSTANCES:
                G = gam[inst]
                if any((j, k) not in sent[inst] for j in Q):
                    continue
                newp[inst][k] = [sum(lam[a] * sent[inst][(j, k)][i] for a, j in enumerate(Q)) % r
                                 for i in range(G)]
                b = _fault(receiver_faults, k, inst)
                if b in ("withhold_V", "withhold_vec_refuse", "dispute_no_hash"):
                    continue
                Vn[inst][k] = newp[inst][k][:]
                if b == "wrong_V":
                    Vn[inst][k][0] = (Vn[inst][k][0] + 5) % r
        for k in range(n):
            if k in disq_r:
                continue
            if any(k not in Vn[inst] for inst in INSTANCES):
                for inst in INSTANCES:
                    Vn[inst].pop(k, None)
                if k not in excused:
                    disq_r.add(k)
                    log.append(f"attempt {att}: receiver {k} missed D4 or D6 in one instance: disqualified in both")
        if end_at_d4:
            stats["attempts_ended_at_D4"] += 1
            log.append(f"attempt {att}: a dispute disqualified a dealer of Q: the attempt ends at D4")
            continue
        rho, rp, F = {}, {}, {}
        missing = set()
        for inst in INSTANCES:                                     # challenge 1, D7
            G = gam[inst]
            rho[inst] = rng.randrange(1, r)
            rp[inst] = [pow(rho[inst], i + 1, r) for i in range(G)]
            F[inst] = {}
            for j in Q:
                b = _fault(dealer_faults, j, inst)
                if b == "withhold_F":
                    missing.add(j)
                    continue
                F[inst][j] = [sum(rp[inst][i] * Qp[inst][j][i][l] for i in range(G)) % r
                              for l in range(t)]
                if b == "bad_F":
                    F[inst][j][0] = (F[inst][j][0] + 7) % r
        if missing:
            disq_d |= missing
            log.append(f"attempt {att}: dealers {sorted(missing)} missed D7 in one instance: disqualified in both, restart")
            continue
        new_dq, fail_c = set(), set()
        all_pass = True
        for inst in INSTANCES:                                     # challenge 2, checks, D8
            G = gam[inst]
            Fi, rpi = F[inst], rp[inst]
            Vold = st["V"][inst]
            tau = {j: H(inst, e, att, rho[inst], tuple(Q), tuple(tuple(Fi[x]) for x in Q), j) for j in Q}
            Fx = lambda j, x: ev(Fi[j], x)
            ca = sum(tau[j] * (sum(rpi[i] * Vold[j][i] for i in range(G)) - Fi[j][0]) for j in Q) % r == 0
            cb = {k: sum(tau[j] * (sum(rpi[i] * sent[inst][(j, k)][i] for i in range(G)) - Fx(j, X[k]))
                         for j in Q) % r == 0 for k in Vn[inst]}
            cc = {k: (sum(rpi[i] * Vn[inst][k][i] for i in range(G))
                      - sum(lam[a] * Fx(j, X[k]) for a, j in enumerate(Q))) % r == 0 for k in Vn[inst]}
            for k in list(cb):
                if _fault(receiver_faults, k, inst) == "false_b_complaint":
                    cb[k] = False
            if ca and all(cb.values()) and all(cc.values()):
                continue
            all_pass = False
            for j in Q:
                if (sum(rpi[i] * Vold[j][i] for i in range(G)) - Fi[j][0]) % r:
                    new_dq.add(j)
                    log.append(f"attempt {att}: {inst}: dealer {j} fails (a_j): disqualified in both")
            for k in Vn[inst]:
                if cb[k]:
                    continue
                for j in Q:
                    ok = (sum(rpi[i] * sent[inst][(j, k)][i] for i in range(G)) - Fx(j, X[k])) % r == 0
                    false_claim = _fault(receiver_faults, k, inst) == "false_b_complaint" and j == Q[0]
                    if ok and not false_claim:
                        continue
                    opened = A.encode_opening(pt_true[inst][(j, k)][:32], sent[inst][(j, k)])
                    if opened in owner:                            # opening posted at D8
                        exposed.add(owner[opened])
                    if not A.matches(dig[inst][(j, k)], ctx_of[inst](j, k), opened, G) or ok:
                        disq_r.add(k)
                        log.append(f"attempt {att}: {inst}: receiver {k} opened a vector of {j} that passes (b_jk): disqualified in both")
                    else:
                        new_dq.add(j)
                        log.append(f"attempt {att}: {inst}: dealer {j} fails (b_jk) on a matching opening")
            fail_c |= {k for k, ok in cc.items() if not ok}
        if all_pass:
            break
        if new_dq:
            disq_d |= new_dq
            continue
        for k in sorted(fail_c):
            disq_r.add(k)
            log.append(f"attempt {att}: all dealers pass, receiver {k} fails (c): disqualified in both")
        break
    honest_recv = [k for k in range(n) if k not in disq_r and k not in corrupt_new]
    correct = len(honest_recv) >= t
    for inst in INSTANCES:
        for rec in (honest_recv[:t], honest_recv[-t:]):
            if not correct:
                break
            lr = lagr([X[k] for k in rec])
            correct = all(sum(lr[a] * newp[inst][k][i] for a, k in enumerate(rec)) % r
                          == st["secrets"][inst][i] for i in range(gam[inst]))
    # ---- D9 (v1.8): END posts of both instances and their tally ----
    K = [k for k in range(n) if k not in disq_r]
    views, end_ok, end_stats, tallied = {}, True, {}, {}
    for inst in INSTANCES:
        hs = {k: O.vector_hash(Vn[inst][k]) for k in K if k in Vn[inst]}
        end_ok &= len(hs) == len(K)
        views[inst] = (e, att, Q, K, hs)
    if end_ok:
        end_ok, tallied, end_stats = O.run_d9(f"END|{e}|{att}|{Q}|{K}|{n}|{t}", n, t,
                                              views, set(corrupt_new))
    # the next handoff takes its dealers and old share keys from the tallied tuples
    K_next = list(tallied["G1"][5]) if end_ok else K
    V_next = {inst: {} for inst in INSTANCES}
    for inst in INSTANCES:
        tup = tallied.get(inst)
        for pos, k in enumerate(K_next):
            if tup is None or list(tup[5]) != K_next or O.vector_hash(Vn[inst][k]) != tup[6][pos]:
                end_ok = False
            V_next[inst][k] = Vn[inst][k]
    nxt = {"n": n, "t": t, "X": X, "gammas": gam, "epoch": e,
           "active": set(K_next), "secrets": st["secrets"],
           "p": {inst: {k: newp[inst][k] for k in K_next} for inst in INSTANCES},
           "V": V_next}
    honest_dq_dealers = sorted(disq_d - set(corrupt_old))
    honest_dq_receivers = sorted(disq_r - set(corrupt_new))
    honest_exposed = sorted([i, j, k] for i, j, k in exposed if j not in corrupt_old and k not in corrupt_new)
    report = {"epoch": e, "attempts": att, "dealers": len(dealers),
              "honest_dealers": len([j for j in dealers if j not in corrupt_old]),
              "excluded": sorted(excluded), "disqualified_dealers": sorted(disq_d),
              "disqualified_receivers": sorted(disq_r),
              "honest_disqualified_as_dealer": honest_dq_dealers,
              "honest_disqualified_as_receiver": honest_dq_receivers,
              "honest_pairs_exposed": honest_exposed, "exposed_pairs": len(exposed),
              "secrets_correct_both_instances": correct, **stats,
              "end_outcome_ok": end_ok, "end_posts": end_stats,
              "ok": (correct and not honest_dq_dealers and not honest_dq_receivers
                     and not honest_exposed and att <= t and end_ok),
              "log": log}
    return nxt, report


def _honest_losses(st, plan_lost, corrupt_old, corrupt_new, p_loss, rng):
    """Lost private messages of one handoff: the listed ones and, with probability
    p_loss each, any other, all between honest parties."""
    n = st["n"]
    lost = set()
    for (inst, j, k) in plan_lost:
        if j in st["active"] and j not in corrupt_old and k not in corrupt_new:
            lost.add((inst, j, k))
    if p_loss:
        for inst in INSTANCES:
            for j in sorted(st["active"]):
                for k in range(n):
                    if j not in corrupt_old and k not in corrupt_new and rng.random() < p_loss:
                        lost.add((inst, j, k))
    return lost


def two_handoffs(n, t, gamma, plan, seed, p_loss):
    """plan = [(dealer_faults, receiver_faults, corrupt_old, corrupt_new, lost)] * 2."""
    rng = random.Random(seed)
    st = setup(n, t, {"G1": gamma, "G2": 1}, rng)
    reps = []
    for dealer_f, recv_f, b_old, b_new, plan_lost in plan:
        dealer_f = {j: v for j, v in dealer_f.items() if j in st["active"]}
        lost = _honest_losses(st, plan_lost, set(b_old), set(b_new), p_loss, rng)
        st, rep = handoff(st, dealer_f, recv_f, set(b_old), set(b_new), lost, rng)
        reps.append(rep)
    return reps


def _named_plans(n, t):
    """The plans of multi_handoff.py, plus answer faults, disputes and lost messages."""
    m = t - 1
    tail = list(range(n - m, n))
    head = list(range(m))
    h = max(1, m // 2)
    dq, silent = head[:h], head[h:]
    kinds = ["withhold_F", "bad_F", "bad_sub", "refuse_open", "ans_wrong_opening", "ans_wrong_key"]
    plans = [
        ("refill: t-1 receivers disqualified, honest second handoff", [
            ({}, {k: ("wrong_V", "G1") for k in tail}, set(), set(tail), ()),
            ({}, {}, set(tail), set(), ())]),
        ("refill plus faulty dealers in the second handoff", [
            ({}, {**{k: ("wrong_V", "G2") for k in dq}, **{k: ("silent", "both") for k in silent}},
             set(), set(head), ()),
            ({j: (kinds[a % len(kinds)], "both" if a % 2 == 0 else "G2") for a, j in enumerate(silent)},
             {}, set(head), set(), ())]),
        ("restored member deals from a changed share", [
            ({}, {0: ("silent", "both")}, set(), {0}, ()),
            ({0: ("altered_share", "G1")}, {}, {0}, set(), ())]),
    ]
    for b in ["no_digest", "refuse_open", "bad_sub", "withhold_F", "bad_F", "ans_wrong_opening",
              "ans_wrong_key", "ans_wrong_context", "ans_invalid", "ans_unsigned"]:
        plans.append((f"dealer fault {b} in G2 only", [
            ({1: (b, "G2")}, {}, {1}, set(), ()), ({}, {}, set(), set(), ())]))
    for b in ["ans_replay", "ans_relabel"]:                       # source: a lost G2 message of dealer 0
        plans.append((f"dealer fault {b} in G2 only", [
            ({1: (b, "G2")}, {}, {1}, set(), {("G2", 0, k) for k in range(n)}),
            ({}, {}, set(), set(), ())]))
    plans.append(("dealer replays a G2 answer in G1", [
        ({1: ("ans_replay", "G1")}, {}, {1}, set(), {("G2", 0, k) for k in range(n)}),
        ({}, {}, set(), set(), ())]))
    for b in ["withhold_V", "wrong_V", "withhold_vec_refuse", "false_b_complaint",
              "false_digest_complaint", "false_dispute", "invalid_dispute", "dispute_no_hash"]:
        plans.append((f"receiver fault {b} in G2 only", [
            ({}, {n - 1: (b, "G2")}, set(), {n - 1}, ()), ({}, {}, {n - 1}, set(), ())]))
    plans.append(("private messages of an honest dealer lost in both instances, twice", [
        ({}, {}, set(), set(), {(i, 0, k) for i in INSTANCES for k in range(n)}),
        ({}, {}, set(), set(), {(i, 1, k) for i in INSTANCES for k in range(n)})]))
    plans.append(("t-1 faulty dealers split over instances, then refill", [
        ({j: (kinds[j % len(kinds)], INSTANCES[j % 2]) for j in range(m)},
         {k: ("withhold_V", INSTANCES[k % 2]) for k in tail}, set(range(m)), set(tail), ()),
        ({}, {}, set(tail), set(), ())]))
    return plans


def _random_plan(n, t, rng):
    m = t - 1
    b1 = set(rng.sample(range(n), rng.randint(0, m)))
    b2 = set(rng.sample(range(n), rng.randint(0, m)))
    b3 = set(rng.sample(range(n), rng.randint(0, m)))
    where = lambda: rng.choice(["both", "G1", "G2"])
    d1 = {j: (rng.choice(DEALER_FAULTS), where()) for j in b1}
    r1 = {k: (rng.choice(RECEIVER_FAULTS), where()) for k in b2}
    d2 = {j: (rng.choice(DEALER_FAULTS), where()) for j in b2}
    r2 = {k: (rng.choice(RECEIVER_FAULTS), where()) for k in b3}
    return [(d1, r1, b1, b2, ()), (d2, r2, b2, b3, ())]


def run(configs, gamma, random_runs, seed, p_loss):
    """All named plans for each (n, t), then seeded random two-handoff patterns in which
    each private message between honest parties is lost with probability p_loss."""
    out = []
    rng = random.Random(seed)
    for (n, t) in configs:
        cases = [(name, plan, 0.0) for name, plan in _named_plans(n, t)]
        for a in range(random_runs):
            cases.append((f"random two-handoff pattern {a + 1}", _random_plan(n, t, rng), p_loss))
        for idx, (name, plan, pl) in enumerate(cases):
            reps = two_handoffs(n, t, gamma, plan, seed + 7919 * idx + 104729 * n + t, pl)
            out.append({"n": n, "t": t, "gamma_G1": gamma, "gamma_G2": 1, "scenario": name,
                        "handoffs": [{k: v for k, v in rp.items() if k != "log"} for rp in reps],
                        "log": [rp["log"] for rp in reps],
                        "ok": all(rp["ok"] for rp in reps)})
    return out


def summary(runs):
    hs = [h for x in runs for h in x["handoffs"]]
    out = {"scenarios": len(runs), "handoffs": len(hs), "all_ok": all(x["ok"] for x in runs),
           "max_attempts": max(h["attempts"] for h in hs),
           "min_honest_dealers": min(h["honest_dealers"] for h in hs),
           "honest_parties_disqualified": sum(len(h["honest_disqualified_as_dealer"])
                                              + len(h["honest_disqualified_as_receiver"]) for h in hs),
           "honest_pairs_exposed": sum(len(h["honest_pairs_exposed"]) for h in hs),
           "secrets_correct_all": all(h["secrets_correct_both_instances"] for h in hs),
           "end_outcome_honest_tuple_all": all(h["end_outcome_ok"] for h in hs),
           "end_posts_not_counted": sum(h["end_posts"].get(w, 0) for h in hs
                                        for w in ("late", "bad_signature", "repeated"))}
    for key in ("answers", "answers_honest_pairs", "answers_not_counted", "disputes_valid",
                "disputes_invalid", "attempts_ended_at_D4", "lost_private_messages"):
        out[key] = sum(h[key] for h in hs)
    out["handoffs_with_attempt_ended_at_D4"] = sum(1 for h in hs if h["attempts_ended_at_D4"])
    out["handoffs_with_lost_messages"] = sum(1 for h in hs if h["lost_private_messages"])
    for (n, t) in sorted({(x["n"], x["t"]) for x in runs}):
        hh = [h for x in runs if (x["n"], x["t"]) == (n, t) for h in x["handoffs"]]
        out[f"max_attempts_n{n}_t{t}"] = max(h["attempts"] for h in hh)
    return out
