"""Worst-case ledger load per deadline and the resulting deadline spacing and latency
(supplementary Table VIII and Section S-IV, latency).

The bounds count payload only (32-byte scalars and salts, 48-byte G1 points) and
exclude transaction envelopes, signatures, encoding and consensus replication.
Everything here is machine-independent.
"""
SCALAR, POINT, HASH = 32, 48, 32
TDH2_OVERHEAD = 160   # u, u_bar (48-byte G1 points) and e, f (32-byte scalars) of a TDH2 ciphertext
DISPUTE = 112         # decryption share u_i (48 bytes) with its proof e_i, f_i (32 + 32 bytes)


def forced_bytes(n, t, gamma):
    """Upper bounds per deadline of Algorithm 1 (bytes; records where the key says so).
    Complaint answers are TDH2 ciphertexts of the requested values and disputes publish a
    decryption share with its proof. Private messages between honest parties arrive in time,
    except for the key D3_digest_answers_if_honest_messages_lost."""
    vec = SCALAR * (gamma + 1)                         # sub-share vector with its salt
    answer = vec + TDH2_OVERHEAD                       # encrypted opening posted as an answer
    digest_pairs = (t - 1) * (2 * n - t + 1)           # pairs with a corrupted dealer or receiver
    openings = (t - 1) * (n + t)                       # n per corrupted dealer, t per corrupted receiver
    return {
        "D1_digests_once": HASH * n * n,
        "D2_digest_complaints_once_records": n * n,
        "D3_digest_answers_once": answer * digest_pairs,
        "D3_digest_answers_if_honest_messages_lost": answer * n * n,
        "D4_share_key_hashes_per_attempt": HASH * n,
        "D4_disputes_once": DISPUTE * digest_pairs,
        "D5_availability_complaints_per_attempt_records": 2 * n * n,
        "D6_availability_answers_per_attempt": POINT * n * gamma,
        "D7_commitments_per_attempt": POINT * t * t,
        "D8_openings_whole_handoff": vec * openings,
        "D9_outcome_tuples_once": HASH * n * n,
        # per registration batch of gamma counted posts and per epoch (gamma = Gamma_max)
        "registration_posts_per_batch": 168 * gamma,          # DID, pk_i, rk_i, hash and batch fields
        "registration_complaints_per_batch": 34 * n * gamma,  # second-round complaints
        "registration_answers_per_batch": gamma * (POINT * (n + 1) + (SCALAR + TDH2_OVERHEAD) * n),
        "registration_disputes_per_batch": DISPUTE * n * gamma,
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
    return b["D1_digests_once"] + b["D3_digest_answers_once"] + b["D4_disputes_once"] \
        + t * per_attempt + b["D8_openings_whole_handoff"] + b["D9_outcome_tuples_once"]


def scenarios(n, t, gamma, throughputs_MBps, extra_deadline_s):
    """For each ledger throughput theta (MB/s): the deadline spacing D needed to confirm the
    largest forced load at one deadline, and the fault-free and worst-case waits."""
    b = forced_bytes(n, t, gamma)
    # bytes posted at one deadline when private messages between honest parties arrive
    per_deadline = {k: v for k, v in b.items() if k.startswith("D")
                    and not k.endswith("_records") and not k.endswith("_if_honest_messages_lost")}
    worst_key = max(per_deadline, key=lambda k: per_deadline[k])
    worst = per_deadline[worst_key]
    lost = b["D3_digest_answers_if_honest_messages_lost"]
    rows = []
    for th in throughputs_MBps:
        D = worst / (th * 1e6) + extra_deadline_s
        rows.append({"theta_MB_per_s": th, "deadline_spacing_s": D,
                     "deadline_spacing_if_honest_messages_lost_s":
                         max(worst, lost) / (th * 1e6) + extra_deadline_s,
                     # a window lasts 9D (one attempt) to (5t+4)D (t attempts), plus
                     # the time to confirm D9 (Section S-IV)
                     "fault_free_deadlines": 9,
                     "fault_free_window_min": 9 * D / 60,
                     "worst_case_deadlines": 5 * t + 4,
                     "worst_case_window_min": (5 * t + 4) * D / 60})
    return {"n": n, "t": t, "gamma": gamma, "bytes": b,
            "largest_single_deadline": worst_key, "largest_single_deadline_MB": worst / 1e6,
            "D3_if_honest_messages_lost_GB": lost / 1e9,
            "handoff_total_GB": handoff_total(n, t, gamma) / 1e9,
            "digest_pairs_formula_equals_enumeration": b["digest_complaint_pairs"] == brute_force_pairs(n, t),
            "fault_free_ledger_bytes": b["D1_digests_once"] + b["D4_share_key_hashes_per_attempt"]
                                       + b["D7_commitments_per_attempt"] + b["D9_outcome_tuples_once"],
            "deadline_options": rows}


def run(cases, throughputs_MBps, extra_deadline_s=0.0):
    return [scenarios(n, t, g, throughputs_MBps, extra_deadline_s) for n, t, g in cases]

