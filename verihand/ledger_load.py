"""Worst-case ledger load per deadline and the resulting deadline spacing and latency
(supplementary Table VIII and Section S-IV, latency).

The bounds count payload only (32-byte scalars and salts, 48-byte G1 points) and
exclude transaction envelopes, signatures, encoding and consensus replication.
Everything here is machine-independent.
"""
SCALAR, POINT, HASH = 32, 48, 32


def forced_bytes(n, t, gamma):
    """Upper bounds per deadline of Algorithm 1 (bytes)."""
    vec = SCALAR * (gamma + 1)                         # sub-share vector with its salt
    digest_pairs = (t - 1) * (2 * n - t + 1)           # pairs with a corrupted dealer or receiver
    openings = (t - 1) * (n + t)                       # n per corrupted dealer, t per corrupted receiver
    return {
        "D1_digests_once": HASH * n * n,
        "D3_digest_answers_once": vec * digest_pairs,
        "D4_share_key_hashes_per_attempt": HASH * n,
        "D6_availability_answers_per_attempt": POINT * n * gamma,
        "D7_commitments_per_attempt": POINT * t * t,
        "D8_openings_whole_handoff": vec * openings,
        "D9_outcome_tuples_once": HASH * n * n,
        # per registration batch of gamma counted posts and per epoch (gamma = Gamma_max)
        "registration_posts_per_batch": 168 * gamma,          # DID, pk_i, rk_i, hash and batch fields
        "registration_complaints_per_batch": 34 * n * gamma,  # second-round complaints
        "registration_answers_per_batch": gamma * (POINT * (n + 1) + SCALAR * n),
        "acc_posts_per_batch": SCALAR * n,
        "renewal_posts_per_epoch": 40 * gamma,
        "recovery_requests_and_cancellations_per_epoch": 152 * gamma,
        "digest_complaint_pairs": digest_pairs,
        "openings": openings,
    }


def brute_force_pairs(n, t):
    """Count by enumeration the dealer-receiver pairs with at least one corrupted party,
    for t-1 corrupted old members and t-1 corrupted new members (cross-check)."""
    bad_d = set(range(t - 1))
    bad_r = set(range(t - 1))
    return sum(1 for j in range(n) for k in range(n) if j in bad_d or k in bad_r)


def handoff_total(n, t, gamma):
    b = forced_bytes(n, t, gamma)
    per_attempt = (b["D4_share_key_hashes_per_attempt"] + b["D6_availability_answers_per_attempt"]
                   + b["D7_commitments_per_attempt"])
    return b["D1_digests_once"] + b["D3_digest_answers_once"] + t * per_attempt \
        + b["D8_openings_whole_handoff"] + b["D9_outcome_tuples_once"]


def scenarios(n, t, gamma, throughputs_MBps, extra_deadline_s):
    """For each ledger throughput theta (MB/s): the deadline spacing D needed to confirm the
    largest forced load at one deadline, and the fault-free and worst-case waits."""
    b = forced_bytes(n, t, gamma)
    per_deadline = {k: v for k, v in b.items() if k.startswith("D")}
    worst_key = max((k for k in per_deadline if k.startswith("D")), key=lambda k: per_deadline[k])
    worst = per_deadline[worst_key]
    rows = []
    for th in throughputs_MBps:
        D = worst / (th * 1e6) + extra_deadline_s
        rows.append({"theta_MB_per_s": th, "deadline_spacing_s": D,
                     # a window lasts 9D (one attempt) to (5t+4)D (t attempts), plus
                     # the time to confirm D9 (Section S-IV)
                     "fault_free_deadlines": 9,
                     "fault_free_window_min": 9 * D / 60,
                     "worst_case_deadlines": 5 * t + 4,
                     "worst_case_window_min": (5 * t + 4) * D / 60})
    return {"n": n, "t": t, "gamma": gamma, "bytes": b,
            "largest_single_deadline": worst_key, "largest_single_deadline_MB": worst / 1e6,
            "handoff_total_GB": handoff_total(n, t, gamma) / 1e9,
            "digest_pairs_formula_equals_enumeration": b["digest_complaint_pairs"] == brute_force_pairs(n, t),
            "fault_free_ledger_bytes": b["D1_digests_once"] + b["D4_share_key_hashes_per_attempt"]
                                       + b["D7_commitments_per_attempt"] + b["D9_outcome_tuples_once"],
            "deadline_options": rows}


def run(cases, throughputs_MBps, extra_deadline_s=0.0):
    return [scenarios(n, t, g, throughputs_MBps, extra_deadline_s) for n, t, g in cases]

