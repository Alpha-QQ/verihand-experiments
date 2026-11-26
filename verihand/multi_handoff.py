"""Two consecutive handoffs, with the G1 instance (user secrets) and the G2 instance
(committee key) of Algorithm 1 run jointly (Sections VI-C and VI-E).

What this adds to fault_handling.py:
  * both instances share deadlines, exclusions and disqualifications: a party excluded
    or disqualified in one instance is excluded or disqualified in both, and a restart
    restarts both;
  * faults that occur in one instance only;
  * a second handoff that starts from the state the first one left: receivers
    disqualified in the first handoff lose their role and do not deal, and their
    indices are refilled by new members, who receive in the second handoff;
  * a restored member whose share the adversary changed: it deals as specified from
    the wrong share, fails (a_j), is disqualified as a dealer and keeps its role.

Group elements are represented by their discrete logs, so every check is a linear
equation over Z_r. Each restart repeats only D4-D8 and keeps the dealing of D1 and
the outcome of D2 and D3 (Algorithm 1, end of attempt). The weights tau_j hash the
instance tag, the epoch, the attempt number, rho, the ordered set Q and all
commitments (Algorithm 1, step 5).
"""
import random

from .field import R as r, evaluate as ev, hash_to_field as H, lagrange_coeffs as lagr

INSTANCES = ("G1", "G2")

DEALER_FAULTS = ["no_digest", "refuse_open", "digest_mismatch", "bad_sub", "withhold_F",
                 "bad_F", "altered_share"]
RECEIVER_FAULTS = ["withhold_V", "wrong_V", "withhold_vec_refuse", "false_b_complaint",
                   "false_digest_complaint", "silent"]


def setup(n, t, gammas, rng):
    """Shares of epoch 0 for each instance; gammas = {"G1": Gamma, "G2": 1}."""
    X = list(range(1, n + 1))
    st = {"n": n, "t": t, "X": X, "gammas": dict(gammas), "epoch": 0,
          "active": set(range(n)), "secrets": {}, "p": {}, "V": {}}
    for inst, G in gammas.items():
        P = [[rng.randrange(r) for _ in range(t)] for _ in range(G)]
        st["secrets"][inst] = [P[i][0] for i in range(G)]
        st["p"][inst] = {k: [ev(P[i], X[k]) for i in range(G)] for k in range(n)}
        st["V"][inst] = {k: list(st["p"][inst][k]) for k in range(n)}   # public share keys
    return st


def _fault(spec, idx, inst):
    """Behaviour of party idx in instance inst; spec[idx] = (behaviour, "G1"|"G2"|"both")."""
    if idx not in spec:
        return None
    b, where = spec[idx]
    return b if where in ("both", inst) else None


def handoff(st, dealer_faults, receiver_faults, corrupt_old, corrupt_new, rng):
    """One handoff from the committee in st to the next. dealer_faults and
    receiver_faults map an index to (behaviour, instance). corrupt_old is B^{e-1} and
    corrupt_new is B^e (they include the faulty parties and possibly silent ones).
    Returns (new_state, report)."""
    n, t, X = st["n"], st["t"], st["X"]
    e = st["epoch"] + 1
    dealers = sorted(st["active"])
    gam = st["gammas"]
    log = []
    # ---- D1: dealing, digests (both instances) ----
    Qp = {i: {} for i in INSTANCES}
    sent = {i: {} for i in INSTANCES}
    dig = {i: {} for i in INSTANCES}
    salt = {i: {} for i in INSTANCES}
    excluded = set()
    for j in dealers:
        for inst in INSTANCES:
            if _fault(dealer_faults, j, inst) == "no_digest":
                excluded.add(j)
    for j in dealers:
        if j in excluded:
            log.append(f"dealer {j} missed D1 in one instance: excluded in both")
            continue
        for inst in INSTANCES:
            G = gam[inst]
            b = _fault(dealer_faults, j, inst)
            share = list(st["p"][inst][j])
            if b == "altered_share":                         # restored member, changed share
                share = [(s + 11) % r for s in share]
            Qp[inst][j] = [[share[i]] + [rng.randrange(r) for _ in range(t - 1)] for i in range(G)]
            target = next(k for k in range(n) if k not in corrupt_new)
            for k in range(n):
                salt[inst][(j, k)] = rng.getrandbits(256)
                vec = [ev(Qp[inst][j][i], X[k]) for i in range(G)]
                if b == "bad_sub" and k == target:
                    vec[0] = (vec[0] + 1) % r                   # inconsistent, digest matches
                    dig[inst][(j, k)] = H(salt[inst][(j, k)], tuple(vec))
                elif b in ("digest_mismatch", "refuse_open") and k == target:
                    dig[inst][(j, k)] = H(salt[inst][(j, k)], tuple(vec))
                    vec = vec[:]
                    vec[0] = (vec[0] + 1) % r                   # delivered != digest
                else:
                    dig[inst][(j, k)] = H(salt[inst][(j, k)], tuple(vec))
                sent[inst][(j, k)] = vec
    disq_d, disq_r = set(), set()
    # ---- D2-D3: digest complaints and answers (once per handoff) ----
    for inst in INSTANCES:
        for (j, k), vec in list(sent[inst].items()):
            if k in corrupt_new or H(salt[inst][(j, k)], tuple(vec)) == dig[inst][(j, k)]:
                continue
            if _fault(dealer_faults, j, inst) == "refuse_open":
                disq_d.add(j)
                log.append(f"{inst}: dealer {j} did not answer a digest complaint: disqualified in both")
            else:
                true = [ev(Qp[inst][j][i], X[k]) for i in range(gam[inst])]
                if H(salt[inst][(j, k)], tuple(true)) == dig[inst][(j, k)]:
                    sent[inst][(j, k)] = true
                else:
                    disq_d.add(j)
    first_dealer = next((j for j in dealers if j not in excluded), None)
    for k in range(n):
        for inst in INSTANCES:
            if _fault(receiver_faults, k, inst) == "false_digest_complaint" and first_dealer is not None:
                j = first_dealer
                opened = [ev(Qp[inst][j][i], X[k]) for i in range(gam[inst])]
                if H(salt[inst][(j, k)], tuple(opened)) == dig[inst][(j, k)]:
                    sent[inst][(j, k)] = opened                 # dealer kept, receiver uses it
                elif _fault(dealer_faults, j, inst) == "refuse_open":
                    disq_d.add(j)
    # ---- attempts: D4-D8 ----
    att = 0
    while True:
        att += 1
        if att > t:
            raise AssertionError("more than t attempts")
        eligible = [j for j in dealers if j not in excluded and j not in disq_d]
        if len(eligible) < t:
            raise AssertionError("fewer than t qualified dealers")
        Q = eligible[:t]
        lam = lagr([X[j] for j in Q])
        newp = {i: {} for i in INSTANCES}
        Vn = {i: {} for i in INSTANCES}
        # D4: combine, post share-key hashes; D5-D6 availability
        for k in range(n):
            if k in disq_r:
                continue
            for inst in INSTANCES:
                G = gam[inst]
                newp[inst][k] = [sum(lam[a] * sent[inst][(j, k)][i] for a, j in enumerate(Q)) % r
                                 for i in range(G)]
                b = _fault(receiver_faults, k, inst)
                if b in ("withhold_V", "withhold_vec_refuse"):
                    continue
                Vn[inst][k] = newp[inst][k][:]
                if b == "wrong_V":
                    Vn[inst][k][0] = (Vn[inst][k][0] + 5) % r
        for k in range(n):
            if k in disq_r:
                continue
            if any(k not in Vn[inst] for inst in INSTANCES):
                disq_r.add(k)
                log.append(f"attempt {att}: receiver {k} missed D4 or D6 in one instance: disqualified in both")
                for inst in INSTANCES:
                    Vn[inst].pop(k, None)
        # Challenge 1 and D7 commitments
        rho, rp, F = {}, {}, {}
        missing = set()
        for inst in INSTANCES:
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
            log.append(f"attempt {att}: dealers {sorted(missing)} missed D7 in one instance: "
                       "disqualified in both, steps 5-7 skipped, restart")
            continue
        # Challenge 2, aggregate checks, attribution (per instance), union of outcomes
        new_dq, fail_c = set(), set()
        all_pass = True
        for inst in INSTANCES:
            G = gam[inst]
            Fi, rpi = F[inst], rp[inst]
            Vold = st["V"][inst]
            tau = {j: H(inst, e, att, rho[inst], tuple(Q),
                        tuple(tuple(Fi[x]) for x in Q), j) for j in Q}
            Fx = lambda j, x: ev(Fi[j], x)
            ca = sum(tau[j] * (sum(rpi[i] * Vold[j][i] for i in range(G)) - Fi[j][0])
                     for j in Q) % r == 0
            cb = {k: sum(tau[j] * (sum(rpi[i] * sent[inst][(j, k)][i] for i in range(G)) - Fx(j, X[k]))
                         for j in Q) % r == 0 for k in Vn[inst]}
            cc = {k: (sum(rpi[i] * Vn[inst][k][i] for i in range(G))
                      - sum(lam[a] * Fx(j, X[k]) for a, j in enumerate(Q))) % r == 0
                  for k in Vn[inst]}
            for k in list(cb):
                if _fault(receiver_faults, k, inst) == "false_b_complaint":
                    cb[k] = False
            if ca and all(cb.values()) and all(cc.values()):
                continue
            all_pass = False
            for j in Q:                                          # (a_j)
                if (sum(rpi[i] * Vold[j][i] for i in range(G)) - Fi[j][0]) % r:
                    new_dq.add(j)
                    log.append(f"attempt {att}: {inst}: dealer {j} fails (a_j): disqualified in both")
            for k in Vn[inst]:                                   # (b_jk) with openings
                if cb[k]:
                    continue
                for j in Q:
                    ok = (sum(rpi[i] * sent[inst][(j, k)][i] for i in range(G)) - Fx(j, X[k])) % r == 0
                    false_claim = _fault(receiver_faults, k, inst) == "false_b_complaint" and j == Q[0]
                    if ok and not false_claim:
                        continue
                    opened = sent[inst][(j, k)]
                    if H(salt[inst][(j, k)], tuple(opened)) != dig[inst][(j, k)] or ok:
                        disq_r.add(k)
                        log.append(f"attempt {att}: {inst}: receiver {k} complained against {j}, "
                                   "opening passes (b_jk): receiver disqualified in both")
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
    # ---- end of handoff: next state ----
    honest_recv = [k for k in range(n) if k not in disq_r and k not in corrupt_new]
    correct = len(honest_recv) >= t
    for inst in INSTANCES:
        for rec in (honest_recv[:t], honest_recv[-t:]):
            if not correct:
                break
            lr = lagr([X[k] for k in rec])
            correct = all(sum(lr[a] * newp[inst][k][i] for a, k in enumerate(rec)) % r
                          == st["secrets"][inst][i] for i in range(gam[inst]))
    nxt = {"n": n, "t": t, "X": X, "gammas": gam, "epoch": e,
           "active": set(range(n)) - disq_r, "secrets": st["secrets"],
           "p": {inst: {k: newp[inst][k] for k in range(n) if k not in disq_r} for inst in INSTANCES},
           "V": {inst: {k: Vn[inst][k] for k in range(n) if k not in disq_r} for inst in INSTANCES}}
    honest_dq_dealers = sorted(disq_d - set(corrupt_old))
    honest_dq_receivers = sorted(disq_r - set(corrupt_new))
    report = {"epoch": e, "attempts": att, "dealers": len(dealers),
              "honest_dealers": len([j for j in dealers if j not in corrupt_old]),
              "excluded": sorted(excluded), "disqualified_dealers": sorted(disq_d),
              "disqualified_receivers": sorted(disq_r),
              "honest_disqualified_as_dealer": honest_dq_dealers,
              "honest_disqualified_as_receiver": honest_dq_receivers,
              "secrets_correct_both_instances": correct,
              "ok": correct and not honest_dq_dealers and not honest_dq_receivers and att <= t,
              "log": log}
    return nxt, report


def two_handoffs(n, t, gamma, plan, seed):
    """plan = [(dealer_faults, receiver_faults, corrupt_old, corrupt_new)] * 2."""
    rng = random.Random(seed)
    st = setup(n, t, {"G1": gamma, "G2": 1}, rng)
    reps = []
    for dealer_f, recv_f, b_old, b_new in plan:
        dealer_f = {j: v for j, v in dealer_f.items() if j in st["active"]}
        st, rep = handoff(st, dealer_f, recv_f, set(b_old), set(b_new), rng)
        reps.append(rep)
    return reps


def _named_plans(n, t):
    """Fixed scenarios: (name, plan)."""
    m = t - 1
    tail = list(range(n - m, n))                     # indices n-m..n-1
    plans = []
    # 1. t-1 receivers disqualified in handoff 1; their indices refilled in handoff 2
    plans.append(("refill: t-1 receivers disqualified, honest second handoff", [
        ({}, {k: ("wrong_V", "G1") for k in tail}, set(), set(tail)),
        ({}, {}, set(tail), set()),
    ]))
    # 2. some receivers disqualified, the other corrupted receivers misbehave as dealers next
    # corrupted new members at the lowest indices, so that they are in Q next time
    head = list(range(m))
    h = max(1, m // 2)
    dq, silent = head[:h], head[h:]
    kinds = ["withhold_F", "bad_F", "bad_sub", "refuse_open"]
    plans.append(("refill plus faulty dealers in the second handoff", [
        ({}, {**{k: ("wrong_V", "G2") for k in dq}, **{k: ("silent", "both") for k in silent}},
         set(), set(head)),
        ({j: (kinds[a % len(kinds)], "both" if a % 2 == 0 else "G2") for a, j in enumerate(silent)},
         {}, set(head), set()),
    ]))
    # 3. restored member with a changed share deals as specified
    v = 0                                            # in Q of the second handoff
    plans.append(("restored member deals from a changed share", [
        ({}, {v: ("silent", "both")}, set(), {v}),
        ({v: ("altered_share", "G1")}, {}, {v}, set()),
    ]))
    # 4. faults in the G2 instance only (first handoff), second handoff honest
    for b in ["no_digest", "refuse_open", "bad_sub", "withhold_F", "bad_F"]:
        plans.append((f"dealer fault {b} in G2 only", [
            ({1: (b, "G2")}, {}, {1}, set()), ({}, {}, set(), set())]))
    for b in ["withhold_V", "wrong_V", "withhold_vec_refuse", "false_b_complaint",
              "false_digest_complaint"]:
        plans.append((f"receiver fault {b} in G2 only", [
            ({}, {n - 1: (b, "G2")}, set(), {n - 1}), ({}, {}, {n - 1}, set())]))
    # 5. t-1 faulty dealers, faults split over the two instances, and refill
    plans.append(("t-1 faulty dealers split over instances, then refill", [
        ({j: (kinds[j % len(kinds)], INSTANCES[j % 2]) for j in range(m)},
         {k: ("withhold_V", INSTANCES[k % 2]) for k in tail}, set(range(m)), set(tail)),
        ({}, {}, set(tail), set()),
    ]))
    return plans


def _random_plan(n, t, rng):
    m = t - 1
    b1 = set(rng.sample(range(n), rng.randint(0, m)))              # B^0
    b2 = set(rng.sample(range(n), rng.randint(0, m)))              # B^1
    b3 = set(rng.sample(range(n), rng.randint(0, m)))              # B^2
    where = lambda: rng.choice(["both", "G1", "G2"])
    d1 = {j: (rng.choice(DEALER_FAULTS), where()) for j in b1}
    r1 = {k: (rng.choice(RECEIVER_FAULTS), where()) for k in b2}
    d2 = {j: (rng.choice(DEALER_FAULTS), where()) for j in b2}     # B^1 deals in handoff 2
    r2 = {k: (rng.choice(RECEIVER_FAULTS), where()) for k in b3}
    return [(d1, r1, b1, b2), (d2, r2, b2, b3)]


def run(configs, gamma, random_runs, seed):
    """All fixed scenarios for each (n, t), then seeded random two-handoff patterns."""
    out = []
    rng = random.Random(seed)
    for (n, t) in configs:
        cases = _named_plans(n, t)
        for a in range(random_runs):
            cases.append((f"random two-handoff pattern {a + 1}", _random_plan(n, t, rng)))
        for idx, (name, plan) in enumerate(cases):
            reps = two_handoffs(n, t, gamma, plan, seed + 7919 * idx + 104729 * n + t)
            out.append({"n": n, "t": t, "gamma_G1": gamma, "gamma_G2": 1, "scenario": name,
                        "handoffs": [{k: v for k, v in rp.items() if k != "log"} for rp in reps],
                        "log": [rp["log"] for rp in reps],
                        "ok": all(rp["ok"] for rp in reps)})
    return out


def summary(runs):
    hs = [h for x in runs for h in x["handoffs"]]
    return {"scenarios": len(runs), "handoffs": len(hs), "all_ok": all(x["ok"] for x in runs),
            "max_attempts": max(h["attempts"] for h in hs),
            "min_honest_dealers": min(h["honest_dealers"] for h in hs),
            "honest_parties_disqualified": sum(len(h["honest_disqualified_as_dealer"])
                                               + len(h["honest_disqualified_as_receiver"])
                                               for h in hs),
            "secrets_correct_all": all(h["secrets_correct_both_instances"] for h in hs)}
