"""VeriHand / DP-DID experiments: one entry point for every result in the paper.

Edit only the CONFIG block below (or pass --profile quick|paper), then run
    python3 main.py
All parameters and results (means, standard deviations, pass/fail flags, and the
derived numbers quoted in the paper) are written to one JSON file, results.json.
Timings depend on the machine; they are stored with the machine description.
"""
import argparse
import datetime
import json
import os
import platform
import random
import sys
import time

from verihand import (a1_dynamic, answers, attacks, fault_handling, fault_handling_enc, grid,
                      ledger_load, multi_handoff, multi_handoff_enc, outcome, rust_bench, stats,
                      tdh2, weights)

# ----------------------------------------------------------------------------------
# CONFIG: the only part you need to change.
# ----------------------------------------------------------------------------------
PROFILE = "faults_costs"   # "faults_costs": the v1.8 run, i.e. the fault simulations with
                           # encrypted complaint answers, disputes and the D9 tally, and the
                           # Rust timings of everything the earlier timings left out;
                           # "faults": only the fault simulations (untimed, no Rust);
                           # "weights128": only the v1.6 comparison with 128-bit baseline
                           # weights and a faster fixed-base routine;
                           # "decode": only the point-decoding measurement added in v1.4;
                           # "ledger": only the machine-independent ledger-load bounds (v1.5);
                           # "extra": the experiments added in v1.3;
                           # "paper": all experiments of the paper; "table4": only the
                           # single-threaded comparison of Table II; "python": only the
                           # untimed simulations; "quick": smoke test
MACHINE_LABEL = "laptop i7-12700H"   # written into the JSON; change if you use another machine

EXTRA = {   # experiments added in v1.3 (reviewer requests); used by "extra", "paper", "quick"
    "two_handoffs": {"configs": [[5, 3], [20, 7]], "gamma": 8, "random_runs": 50,
                     "seed": 20261120},
    "ledger_load": {"cases": [[20, 7, 1000], [20, 7, 10000], [20, 7, 100000]],
                    "throughputs_MBps": [1, 10, 100]},
    "rust_g2_handoff": {"n": 20, "t": 7, "gammas": [1], "reps": 10},
    "rust_forced_load": {"n": 20, "t": 7, "gammas": [1000, 10000, 100000], "samples": 20},
}
EXTRA_QUICK = {
    "two_handoffs": {"configs": [[5, 3]], "gamma": 3, "random_runs": 5, "seed": 20261120},
    "ledger_load": {"cases": [[20, 7, 100000]], "throughputs_MBps": [10]},
    "rust_g2_handoff": {"n": 20, "t": 7, "gammas": [1], "reps": 2},
    "rust_forced_load": {"n": 20, "t": 7, "gammas": [1000], "samples": 2},
}
DECODE = {"rust_decode": {"n": 20, "t": 7, "gamma": 100000, "points": 100000, "reps": 10}}
DECODE_QUICK = {"rust_decode": {"n": 20, "t": 7, "gamma": 100000, "points": 2000, "reps": 2}}
EXTRA_RUN = {"two_handoffs": True, "ledger_load": True, "rust_g2_handoff": True,
             "rust_forced_load": True}
EXTRA_OFF = {k: False for k in EXTRA_RUN}

# v1.6: per-secret baseline with 128-bit weights and a faster fixed-base routine, timed in
# the same run as VeriHand (single-threaded). windows: 0 = the original 8-bit routine of all
# earlier results, 16 = the affine 16-bit routine of rust/src/fixed_base.rs. receiver_x = n
# is the receiver with the largest exponents in the one-multi-exponentiation version.
WEIGHTS128 = {"rust_w128": {"n": 20, "t": 7, "gamma": 100000, "weight_bits": 128,
                            "windows": [0, 16], "receiver_x": 20, "fb_samples": 20000,
                            "reps_handoff": 3, "reps_baseline": 3},
              "rust_decode": {"n": 20, "t": 7, "gamma": 100000, "points": 100000, "reps": 3}}
WEIGHTS128_QUICK = {"rust_w128": {"n": 20, "t": 7, "gamma": 200, "weight_bits": 128,
                                  "windows": [0, 12], "receiver_x": 20, "fb_samples": 2000,
                                  "reps_handoff": 1, "reps_baseline": 1},
                    "rust_decode": {"n": 20, "t": 7, "gamma": 200, "points": 2000, "reps": 1}}

# v1.9: complaint answers are TDH2 ciphertexts, disputes are counted at D4 and in registration,
# and D3 is also bounded for lost private messages between honest parties.
LEDGER = {"ledger_load": {"cases": [[20, 7, 1000], [20, 7, 10000], [20, 7, 100000]],
                          "throughputs_MBps": [1, 10, 100]}}

# v1.7: fault handling of Algorithm 1 with encrypted complaint answers (TDH2, one decryption
# server) and disputes at D4, in one handoff (fault_handling_enc.py) and in two consecutive
# handoffs of both instances (multi_handoff_enc.py). p_loss: probability that a private
# message between honest parties is lost in the random patterns. Untimed and seeded, so the
# results do not depend on the machine.
FAULTS = {"answer_rules": {"seed": 20270101},
          "fault_handling_enc": {"configs": [[5, 3], [20, 7]], "gamma": 8,
                                 "combined_random_runs": 50, "p_loss": 0.05, "seed": 20270102},
          "two_handoffs_enc": {"configs": [[5, 3], [20, 7]], "gamma": 8, "random_runs": 50,
                               "p_loss": 0.02, "seed": 20270103}}
FAULTS_QUICK = {"answer_rules": {"seed": 20270101},
                "fault_handling_enc": {"configs": [[5, 3]], "gamma": 3,
                                       "combined_random_runs": 5, "p_loss": 0.05, "seed": 20270102},
                "two_handoffs_enc": {"configs": [[5, 3]], "gamma": 3, "random_runs": 5,
                                     "p_loss": 0.02, "seed": 20270103}}
FAULTS_RUN = {"answer_rules": True, "fault_handling_enc": True, "two_handoffs_enc": True}

# v1.8: the work that the earlier timings left out, single-threaded on BLS12-381 (Rust):
# message signatures, encryption of private messages, complaint answers and disputes (TDH2),
# openings at D8, recovery and tau_j with all inputs (crypto_costs: per-item means over
# samples_* distinct items, repeated reps times, and per-role totals); one member's work in
# a registration batch at full size (registration: its private shares, decoding, post
# checks, batched checks, individual checks); and decoding timed for the full number of
# points instead of scaled from a sample (decode_full: the counts follow from n, t, gamma
# and gamma_b, see decode_counts below).
COSTS = {"rust_crypto_costs": {"n": 20, "t": 7, "gamma": 100000, "samples_small": 10000,
                               "samples_large": 20, "reps": 5},
         "rust_registration": {"n": 20, "t": 7, "gamma_b": 100000, "reps": 2},
         "rust_decode_full": {"n": 20, "t": 7, "gamma": 100000, "gamma_b": 100000, "reps": 3}}
COSTS_QUICK = {"rust_crypto_costs": {"n": 20, "t": 7, "gamma": 1000, "samples_small": 200,
                                     "samples_large": 3, "reps": 2},
               "rust_registration": {"n": 20, "t": 7, "gamma_b": 300, "reps": 1},
               "rust_decode_full": {"n": 20, "t": 7, "gamma": 200, "gamma_b": 200, "reps": 1}}
COSTS_RUN = {"rust_crypto_costs": True, "rust_registration": True, "rust_decode_full": True}
RUST_OFF = {"rust_handoff": False, "rust_sweep": False, "rust_baseline": False,
            "rust_issuance": False, "rust_revocation": False}

PROFILES = {
    "faults_costs": {                        # v1.8: everything the paper did not measure
        "output": "results-faults-costs.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, **RUST_OFF, **EXTRA_OFF,
                **FAULTS_RUN, **COSTS_RUN},
        **FAULTS, **COSTS,
        "cargo_target_dir": None,
    },
    "faults_costs_quick": {                  # smoke test of the profile above (about a minute)
        "output": "results-faults-costs-quick.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, **RUST_OFF, **EXTRA_OFF,
                **FAULTS_RUN, **COSTS_RUN},
        **FAULTS_QUICK, **COSTS_QUICK,
        "cargo_target_dir": None,
    },
    "faults": {                              # v1.7, no Rust needed
        "output": "results-faults.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_OFF, **FAULTS_RUN},
        **FAULTS,
        "cargo_target_dir": None,
    },
    "faults_quick": {                        # smoke test of the profile above
        "output": "results-faults-quick.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_OFF, **FAULTS_RUN},
        **FAULTS_QUICK,
        "cargo_target_dir": None,
    },
    "weights128": {
        "output": "results-weights128.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_OFF, "rust_w128": True, "rust_decode": True},
        **WEIGHTS128,
        "cargo_target_dir": None,
    },
    "weights128_quick": {                    # smoke test of the profile above (seconds)
        "output": "results-weights128-quick.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_OFF, "rust_w128": True, "rust_decode": True},
        **WEIGHTS128_QUICK,
        "cargo_target_dir": None,
    },
    "ledger": {                              # machine-independent ledger-load bounds (Table VIII)
        "output": "results-ledger.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_OFF, "ledger_load": True},
        **LEDGER,
        "cargo_target_dir": None,
    },
    "decode": {
        "output": "results-decode.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_OFF, "rust_decode": True},
        **DECODE,
        "cargo_target_dir": None,
    },
    "extra": {
        "output": "results-extra.json",
        "run": {"attacks": False, "a1_dynamic": False, "corruption_grid": False,
                "weight_timing": False, "fault_handling": False, "rust_handoff": False,
                "rust_sweep": False, "rust_baseline": False, "rust_issuance": False,
                "rust_revocation": False, **EXTRA_RUN},
        **EXTRA,
        "cargo_target_dir": None,
    },
    "paper": {
        "output": "results.json",
        "run": {                            # switch individual experiments on or off
            "attacks": True, "a1_dynamic": True, "corruption_grid": True, "weight_timing": True,
            "fault_handling": True, "rust_handoff": True, "rust_sweep": True,
            "rust_baseline": True, "rust_issuance": True, "rust_revocation": True,
            **EXTRA_RUN, "rust_decode": True, **FAULTS_RUN,
        },
        **EXTRA, **DECODE, **FAULTS,
        "attacks": {"a1_num_revoked": 3, "n": 20, "t": 7, "gamma": 1000},
        "a1_dynamic": {"n": 20, "t": 7, "gamma": 1000, "joining": 8},
        "corruption_grid": {"n": 20, "t": 7, "gamma": 200},
        "weight_timing": {"configs": [[5, 3], [20, 7]], "gamma": 30},
        "fault_handling": {"configs": [[5, 3], [20, 7]], "gamma": 8,
                           "combined_random_runs": 50, "seed": 20261117},
        "rust_handoff": {"n": 20, "t": 7, "gammas": [1000, 10000, 100000],
                         "reps_multithreaded": 10, "reps_single_threaded": 10,
                         "threads": None,         # None = all cores
                         "multithreaded": True},  # False = only the single-threaded runs
        "rust_sweep": {"gamma": 20000, "reps": 10,
                       "configs": [[10, 7], [20, 7], [30, 7], [40, 7], [50, 7],
                                   [30, 3], [30, 9], [30, 15]]},
        "rust_baseline": {"n": 20, "t": 7, "gammas": [1000, 10000, 100000], "reps": 10},
        "rust_issuance": {"n": 20, "t": 7, "credentials": 100},
        "rust_revocation": {"revoked": [1000, 10000, 100000, 1000000]},
        "cargo_target_dir": None,              # None = rust/target
    },
    "table4": {
        "output": "results-table4.json",
        "run": {
            "attacks": False, "a1_dynamic": False, "corruption_grid": False, "weight_timing": False,
            "fault_handling": False, "rust_handoff": True, "rust_sweep": False,
            "rust_baseline": True, "rust_issuance": False, "rust_revocation": False,
            **EXTRA_OFF,
        },
        "rust_handoff": {"n": 20, "t": 7, "gammas": [1000, 10000, 100000],
                         "reps_multithreaded": 0, "reps_single_threaded": 10,
                         "threads": None, "multithreaded": False},
        "rust_baseline": {"n": 20, "t": 7, "gammas": [1000, 10000, 100000], "reps": 10},
        "cargo_target_dir": None,
    },
    "python": {                              # only the untimed Python simulations (no Rust)
        "output": "results-python.json",
        "run": {
            "attacks": True, "a1_dynamic": True, "corruption_grid": True, "weight_timing": True,
            "fault_handling": True, "rust_handoff": False, "rust_sweep": False,
            "rust_baseline": False, "rust_issuance": False, "rust_revocation": False,
            **EXTRA_OFF,
        },
        "attacks": {"a1_num_revoked": 3, "n": 20, "t": 7, "gamma": 1000},
        "a1_dynamic": {"n": 20, "t": 7, "gamma": 1000, "joining": 8},
        "corruption_grid": {"n": 20, "t": 7, "gamma": 200},
        "weight_timing": {"configs": [[5, 3], [20, 7]], "gamma": 30},
        "fault_handling": {"configs": [[5, 3], [20, 7]], "gamma": 8,
                           "combined_random_runs": 50, "seed": 20261117},
        "cargo_target_dir": None,
    },
    "quick": {
        "output": "results-quick.json",
        "run": {
            "attacks": True, "a1_dynamic": True, "corruption_grid": True, "weight_timing": True,
            "fault_handling": True, "rust_handoff": True, "rust_sweep": True,
            "rust_baseline": True, "rust_issuance": True, "rust_revocation": True,
            **EXTRA_RUN, "rust_decode": True, **FAULTS_RUN,
        },
        "attacks": {"a1_num_revoked": 3, "n": 20, "t": 7, "gamma": 20},
        "a1_dynamic": {"n": 20, "t": 7, "gamma": 20, "joining": 8},
        "corruption_grid": {"n": 20, "t": 7, "gamma": 5},
        "weight_timing": {"configs": [[5, 3]], "gamma": 4},
        "fault_handling": {"configs": [[5, 3]], "gamma": 4,
                           "combined_random_runs": 5, "seed": 20261117},
        "rust_handoff": {"n": 20, "t": 7, "gammas": [100], "reps_multithreaded": 2,
                         "reps_single_threaded": 2, "threads": None, "multithreaded": True},
        "rust_sweep": {"gamma": 100, "reps": 1, "configs": [[10, 3]]},
        "rust_baseline": {"n": 20, "t": 7, "gammas": [100], "reps": 2},
        "rust_issuance": {"n": 5, "t": 3, "credentials": 5},
        "rust_revocation": {"revoked": [1000]},
        **EXTRA_QUICK, **DECODE_QUICK, **FAULTS_QUICK,
        "cargo_target_dir": None,
    },
}
# ----------------------------------------------------------------------------------

HANDOFF_KEYS = ["orig_offline_member_ms", "orig_handoff_recv_ms", "plus_deal_member_ms",
                "plus_recv_member_ms", "plus_public_ms", "per_dealer_fallback_ms", "digests_ok",
                "retry_commit_ms", "retry_recv_ms", "retry_public_ms", "a2_success_of_50",
                "const_ok", "recv_ok", "newv_ok", "correct", "tamper_caught",
                "cancel_attack_caught", "retry_ok", "audit_ok", "audit_all_ms",
                "worst_ok", "worst_attempts", "worst_commit_ms_total", "worst_recv_ms_total",
                "worst_public_ms_total"]
BASELINE_KEYS = ["deal_member_ms", "recv_member_ms", "derive_member_ms",
                 "derive_agg_setup_ms", "derive_agg_member_ms", "derive_agg_matches",
                 "bcast_bytes_total", "bcast_bytes_derived", "p2p_bytes_per_receiver",
                 "derive_matches_newv", "digests_ok", "ok"]
ISSUANCE_KEYS = ["dkg_ms_total_sim", "partial_sign_ms_per_cred_all_t",
                 "partial_verify_ms_per_cred", "verify_cred_ms"]
REVOCATION_KEYS = ["build_ms", "prove_us", "verify_us", "avg_siblings", "avg_proof_bytes"]
G2_KEYS = ["g2_deal_member_ms", "g2_commit_ms", "g2_recv_member_ms", "g2_public_ms",
           "g2_audit_all_ms"]
W128_KEYS = ["fb_window", "weight_bits", "receiver_x", "nbits_single", "fb_table_ms",
             "fb_us_per_exp", "fb8_us_per_exp", "fb_matches", "deal_member_ms",
             "recv_digests_ms", "recv_newkeys_ms", "check_full_ms", "check_w_single_ms",
             "check_w_grouped_ms", "recv_full_ms", "recv_w_single_ms", "recv_w_grouped_ms",
             "digests_ok", "ok_full", "ok_w_single", "ok_w_grouped", "tamper_caught_full",
             "tamper_caught_w_single", "tamper_caught_w_grouped"]
FORCED_KEYS = ["d3_check_each_ms", "d3_total_s", "d6_check_each_ms", "d6_total_s",
               "d8_check_each_ms", "d8_total_s"]


def log(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


def repeated(bin_dir, name, args, reps, keys):
    runs = [rust_bench.run(bin_dir, name, *args) for _ in range(reps)]
    return {"args": list(args), "reps": reps, "summary": stats.summarize(runs, keys),
            "all_checks_pass": stats.all_flags(runs), "runs": runs}


def verihand_public_bytes(n, t, gamma):
    """Public data of a VeriHand handoff: share keys, their hashes, digests and
    commitments (Sec. VIII)."""
    return 48 * n * gamma + 32 * n + 32 * n * n + 48 * t * t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=sorted(PROFILES), default=PROFILE)
    cfg = PROFILES[ap.parse_args().profile]
    started = time.time()
    res = {"meta": {"profile": ap.parse_args().profile,
                    "started": datetime.datetime.now().isoformat(timespec="seconds"),
                    "note": "Timings are machine-dependent; all other values are not."},
           "machine": {"label": MACHINE_LABEL,
                       "platform": platform.platform(), "processor": platform.processor(),
                       "cpu_count": os.cpu_count(), "python": sys.version.split()[0]},
           "config": cfg}
    run = cfg["run"]

    # ---- algebraic attacks on DP-DID (Section IV, supplement Table VI) ----
    if run["attacks"]:
        c = cfg["attacks"]
        log("attacks A1, A2, Q3, A3")
        res["attacks"] = {"A1": attacks.attack_a1(c["a1_num_revoked"]),
                          "A2": attacks.attack_a2(c["n"], c["t"], c["gamma"]),
                          "Q3": attacks.attack_q3(c["n"], c["t"], c["gamma"]),
                          "A3": attacks.attack_a3(c["n"], c["t"])}

    # ---- A1 with a membership change and corruption accounting (Section IV-B) ----
    if run.get("a1_dynamic"):
        c = cfg["a1_dynamic"]
        log("A1 with membership change")
        res["a1_dynamic"] = a1_dynamic.a1_dynamic(c["n"], c["t"], c["gamma"], c["joining"])

    # ---- corruption grid (Fig. 2) ----
    if run["corruption_grid"]:
        c = cfg["corruption_grid"]
        log("corruption grid")
        res["corruption_grid"] = grid.corruption_grid(c["n"], c["t"], c["gamma"])

    # ---- weight timing (Remark 1) and Theorem 1 check ----
    if run["weight_timing"]:
        c = cfg["weight_timing"]
        log("weight timing (Remark 1)")
        res["weight_timing"] = {
            "shift_fixed_weights": [weights.shift_attack(n, t, c["gamma"], "fixed") for n, t in c["configs"]],
            "shift_weights_after_F": [weights.shift_attack(n, t, c["gamma"], "after_F") for n, t in c["configs"]],
            "cancel_weights_rho_only": [weights.cancellation_attack(n, t, c["gamma"], "rho_only") for n, t in c["configs"]],
            "cancel_weights_after_F": [weights.cancellation_attack(n, t, c["gamma"], "after_F") for n, t in c["configs"]],
            "theorem1_rejected_dealing": [weights.rejected_dealing_share_keys(n, t) for n, t in c["configs"]],
        }

    # ---- fault handling of Algorithm 1 (Section VIII-D) ----
    if run["fault_handling"]:
        c = cfg["fault_handling"]
        log("fault handling")
        runs = fault_handling.run_scenarios([tuple(x) for x in c["configs"]], c["gamma"])
        res["fault_handling"] = {"scenarios": len(runs), "all_ok": all(r["ok"] for r in runs),
                                 "max_attempts": max(r["attempts"] for r in runs), "runs": runs}
        if c.get("combined_random_runs") is not None:
            log("fault handling: faulty dealers and receivers together")
            comb = fault_handling.run_combined([tuple(x) for x in c["configs"]], c["gamma"],
                                               c["combined_random_runs"], c["seed"])
            res["fault_handling_combined"] = {
                "scenarios": len(comb), "all_ok": all(r["ok"] for r in comb),
                "max_attempts": max(r["attempts"] for r in comb), "runs": comb}

    # ---- v1.3: two consecutive handoffs, both instances jointly (Section VIII-D) ----
    if run.get("two_handoffs"):
        c = cfg["two_handoffs"]
        log("two consecutive handoffs, G1 and G2 instances jointly")
        runs = multi_handoff.run([tuple(x) for x in c["configs"]], c["gamma"],
                                 c["random_runs"], c["seed"])
        res["two_handoffs"] = {"summary": multi_handoff.summary(runs), "runs": runs}

    # ---- v1.7: encrypted complaint answers and disputes (Section III; Algorithm 1) ----
    if run.get("answer_rules"):
        c = cfg["answer_rules"]
        log("rules of encrypted complaint answers and disputes (TDH2, one decryption server)")
        rules = answers.check_rules(random.Random(c["seed"]))
        rules["group_parameters_verified"] = tdh2.check_group(regenerate=True)
        rules["all_pass"] = all(v for k, v in rules.items() if k != "all_pass")
        res["answer_rules"] = rules
        log("v1.8: rules of the END tally at D9")
        cfgs = cfg.get("fault_handling_enc", {}).get("configs", [[5, 3], [20, 7]])
        res["end_rules"] = {f"n{n}_t{t}": outcome.check_tally_rules(n, t) for n, t in cfgs}
    if run.get("fault_handling_enc"):
        c = cfg["fault_handling_enc"]
        configs = [tuple(x) for x in c["configs"]]
        log("fault handling with encrypted answers: each fault in turn")
        runs = fault_handling_enc.run_scenarios(configs, c["gamma"], c["seed"])
        res["fault_handling_enc"] = {"summary": fault_handling_enc.summary(runs), "runs": runs}
        log("fault handling with encrypted answers: faulty dealers and receivers together")
        comb = fault_handling_enc.run_combined(configs, c["gamma"], c["combined_random_runs"],
                                               c["seed"], c["p_loss"])
        res["fault_handling_enc_combined"] = {"summary": fault_handling_enc.summary(comb),
                                              "runs": comb}
        log("fault handling with encrypted answers: each counting rule switched off in turn")
        res["rule_ablation"] = {f"n{n}_t{t}": fault_handling_enc.rule_ablation(n, t, c["gamma"], c["seed"])
                                for (n, t) in configs}
    if run.get("two_handoffs_enc"):
        c = cfg["two_handoffs_enc"]
        log("two consecutive handoffs of both instances with encrypted answers")
        runs = multi_handoff_enc.run([tuple(x) for x in c["configs"]], c["gamma"],
                                     c["random_runs"], c["seed"], c["p_loss"])
        res["two_handoffs_enc"] = {"summary": multi_handoff_enc.summary(runs), "runs": runs}

    # ---- worst-case ledger load per deadline (supplementary Table VIII) ----
    if run.get("ledger_load"):
        c = cfg["ledger_load"]
        log("worst-case ledger load per deadline")
        res["ledger_load"] = ledger_load.run([tuple(x) for x in c["cases"]], c["throughputs_MBps"])

    # ---- Rust measurements ----
    if any(run[k] for k in run if k.startswith("rust_")):
        bin_dir = None
        if run["rust_handoff"] or run["rust_sweep"] or run["rust_issuance"] or run["rust_revocation"]:
            log("building Rust prototype (cargo build --release)")
            bin_dir = rust_bench.build(cfg["cargo_target_dir"])
        # single-threaded binaries: rayon with one thread AND blst's multi-scalar
        # multiplication without its thread pool (crate feature single-thread-msm)
        st_dir = None
        if run["rust_handoff"] or run["rust_baseline"] or run.get("rust_g2_handoff") \
                or run.get("rust_forced_load") or run.get("rust_decode") or run.get("rust_w128") \
                or any(run.get(k) for k in COSTS_RUN):
            log("building single-threaded Rust binaries (--features single-thread-msm)")
            st_dir = rust_bench.build(cfg["cargo_target_dir"], single_thread_msm=True)
        res["machine"]["single_threaded_build"] = "rayon 1 thread + blst feature no-threads"
        if run["rust_handoff"]:
            c = cfg["rust_handoff"]
            mt, st1 = [], []
            for g in c["gammas"]:
                if c.get("multithreaded", True):
                    log(f"handoff Gamma={g} (multi-threaded)")
                    args = [c["n"], c["t"], g] + ([c["threads"]] if c["threads"] else [])
                    mt.append(repeated(bin_dir, "dpdid_plus", args, c["reps_multithreaded"], HANDOFF_KEYS))
                log(f"handoff Gamma={g} (single-threaded)")
                st1.append(repeated(st_dir, "dpdid_plus", [c["n"], c["t"], g, 1],
                                    c["reps_single_threaded"], HANDOFF_KEYS))
            if mt:
                res["handoff_multithreaded"] = mt
            res["handoff_single_threaded"] = st1
        if run["rust_sweep"]:
            c = cfg["rust_sweep"]
            res["sweep"] = []
            for n, t in c["configs"]:
                log(f"sweep n={n} t={t}")
                res["sweep"].append(repeated(bin_dir, "dpdid_plus", [n, t, c["gamma"]], c["reps"], HANDOFF_KEYS))
        if run["rust_baseline"]:
            c = cfg["rust_baseline"]
            res["per_secret_baseline"] = []
            for g in c["gammas"]:
                log(f"per-secret baseline Gamma={g}")
                res["per_secret_baseline"].append(
                    repeated(st_dir, "baseline", [c["n"], c["t"], g], c["reps"], BASELINE_KEYS))
        if run.get("rust_w128"):
            c = cfg["rust_w128"]
            res["w128"] = {"handoff": [], "baseline": []}
            for w in c["windows"]:
                log(f"v1.6 VeriHand handoff Gamma={c['gamma']}, fixed-base window {w} (single-threaded)")
                res["w128"]["handoff"].append(repeated(
                    st_dir, "dpdid_plus", [c["n"], c["t"], c["gamma"], 1, w],
                    c["reps_handoff"], HANDOFF_KEYS + ["fb_window"]))
                log(f"v1.6 per-secret baseline, {c['weight_bits']}-bit weights, window {w} (single-threaded)")
                res["w128"]["baseline"].append(repeated(
                    st_dir, "baseline_w128", [c["n"], c["t"], c["gamma"], c["weight_bits"], w,
                                              c["receiver_x"], c["fb_samples"]],
                    c["reps_baseline"], W128_KEYS))
        if run.get("rust_g2_handoff"):
            c = cfg["rust_g2_handoff"]
            res["g2_handoff"] = []
            for g in c["gammas"]:
                log(f"G2 handoff of sk_C, Gamma={g} (single-threaded)")
                res["g2_handoff"].append(repeated(st_dir, "g2_handoff", [c["n"], c["t"], g, 1],
                                                  c["reps"], G2_KEYS))
        if run.get("rust_forced_load"):
            c = cfg["rust_forced_load"]
            res["forced_load"] = []
            for g in c["gammas"]:
                log(f"worst-case forced publications, Gamma={g} (single-threaded)")
                r_ = rust_bench.run(st_dir, "forced_load", c["n"], c["t"], g, c["samples"])
                res["forced_load"].append({"args": [c["n"], c["t"], g, c["samples"]], "result": r_,
                                           "all_checks_pass": stats.all_flags([r_])})
        if run.get("rust_decode"):
            c = cfg["rust_decode"]
            log(f"decoding and subgroup checks of {c['points']} G1 points (single-threaded)")
            r_ = rust_bench.run(st_dir, "decode_bench", c["n"], c["t"], c["gamma"], c["points"], c["reps"])
            res["decode"] = {"args": [c["n"], c["t"], c["gamma"], c["points"], c["reps"]],
                             "result": r_, "all_checks_pass": stats.all_flags([r_])}
        if run.get("rust_crypto_costs"):
            c = cfg["rust_crypto_costs"]
            log(f"v1.8 signatures, encryption, answers, disputes, openings, recovery, tau_j "
                f"(Gamma={c['gamma']}, single-threaded)")
            a_ = [c["n"], c["t"], c["gamma"], c["samples_small"], c["samples_large"], c["reps"]]
            r_ = rust_bench.run(st_dir, "crypto_costs", *a_)
            res["crypto_costs"] = {"args": a_, "result": r_, "all_checks_pass": stats.all_flags([r_])}
        if run.get("rust_registration"):
            c = cfg["rust_registration"]
            log(f"v1.8 one member's computation in a registration batch of {c['gamma_b']} posts "
                f"(single-threaded, full size)")
            a_ = [c["n"], c["t"], c["gamma_b"], c["reps"]]
            r_ = rust_bench.run(st_dir, "registration", *a_)
            res["registration"] = {"args": a_, "result": r_, "all_checks_pass": stats.all_flags([r_])}
        if run.get("rust_decode_full"):
            c = cfg["rust_decode_full"]
            counts = decode_counts(c)
            log(f"v1.8 decoding and subgroup checks of up to {max(counts.values())} G1 points, "
                f"timed in full (single-threaded)")
            r_ = rust_bench.run(st_dir, "decode_full", c["reps"], *sorted(set(counts.values())))
            res["decode_full"] = {"counts": counts, "result": r_,
                                  "all_checks_pass": stats.all_flags([r_])}
        if run["rust_issuance"]:
            c = cfg["rust_issuance"]
            log("issuance, LA-FS")
            r = rust_bench.run(bin_dir, "issuance", c["n"], c["t"], c["credentials"])
            res["issuance"] = {"args": [c["n"], c["t"], c["credentials"]], "result": r,
                               "all_checks_pass": stats.all_flags([r])}
        if run["rust_revocation"]:
            c = cfg["rust_revocation"]
            res["revocation"] = []
            for s in c["revoked"]:
                log(f"revocation |S_D|={s}")
                r = rust_bench.run(bin_dir, "revocation", s)
                res["revocation"].append({"revoked": s, "result": r, "all_checks_pass": stats.all_flags([r])})

    res["paper_numbers"] = derived_numbers(res)
    pn = res["paper_numbers"]
    if "costs_v18" in pn or "faults_v17" in pn:
        res["all_checks_pass"] = (pn.get("costs_v18", {}).get("all_checks_pass", True)
                                  and pn.get("faults_v17", {}).get("all_ok", True))
        log(f"all_checks_pass: {res['all_checks_pass']}")
    res["meta"]["runtime_s"] = round(time.time() - started, 1)
    with open(cfg["output"], "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    log(f"wrote {cfg['output']}")
    print(json.dumps(res["paper_numbers"], indent=2))


def derived_numbers(res):
    """Numbers quoted in the paper's text, computed from the results above."""
    out = {}
    if "corruption_grid" in res:
        g = res["corruption_grid"]
        out["grid_dpdid_pairs_all_lost"] = f"{g['dpdid_pairs_all_lost']} of {g['admissible_pairs']}"
        out["grid_verihand_pairs_any_lost"] = g["verihand_pairs_any_lost"]
    if "a1_dynamic" in res:
        out["a1_dynamic"] = {k: v["a1_applies"] for k, v in res["a1_dynamic"]["summary"].items()}
    if "fault_handling" in res:
        f = res["fault_handling"]
        out["fault_handling"] = f"{f['scenarios']} runs, all ok: {f['all_ok']}, max attempts {f['max_attempts']}"
    if "fault_handling_combined" in res:
        f = res["fault_handling_combined"]
        out["fault_handling_combined"] = f"{f['scenarios']} runs, all ok: {f['all_ok']}, max attempts {f['max_attempts']}"
    mt = {e["args"][2]: e["summary"] for e in res.get("handoff_multithreaded", [])}
    for g, m in sorted(mt.items()):
        if "audit_all_ms" in m:
            out[f"gamma_{g}_roles_multithreaded"] = {
                "dealer_s": m["plus_deal_member_ms"]["mean"] / 1e3,
                "receiver_s": m["plus_recv_member_ms"]["mean"] / 1e3,
                "auditor_all_members_s": m["audit_all_ms"]["mean"] / 1e3,
                "worst_case_attempts": m["worst_attempts"]["mean"],
                "worst_case_receiver_total_s": m["worst_recv_ms_total"]["mean"] / 1e3,
                "worst_case_public_total_s": m["worst_public_ms_total"]["mean"] / 1e3,
            }
    if "two_handoffs" in res:
        out["two_handoffs"] = res["two_handoffs"]["summary"]
    if any(k in res for k in ("answer_rules", "fault_handling_enc", "two_handoffs_enc")):
        out["faults_v17"] = faults_v17_numbers(res)
    if any(k in res for k in ("crypto_costs", "registration", "decode_full")):
        out["costs_v18"] = costs_v18_numbers(res)
    for e in res.get("g2_handoff", []):
        m = e["summary"]
        out[f"g2_handoff_gamma_{e['args'][2]}_single_threaded_ms"] = {
            k: m[k]["mean"] for k in G2_KEYS}
    for e in res.get("forced_load", []):
        out[f"forced_load_gamma_{e['args'][2]}_s"] = {
            k: e["result"][k] for k in ("d3_total_s", "d6_total_s", "d8_total_s")}
    if "decode" in res:
        r_ = res["decode"]["result"]
        out["decode_single_threaded"] = {k: r_[k] for k in (
            "checked_us_per_point", "unchecked_us_per_point", "member_audit_checked_s",
            "joining_old_keys_checked_s", "forced_availability_checked_s",
            "baseline_receiver_checked_s")}
    for c in res.get("ledger_load", []):
        out[f"ledger_load_gamma_{c['gamma']}"] = {
            "largest_single_deadline": c["largest_single_deadline"],
            "largest_single_deadline_MB": c["largest_single_deadline_MB"],
            "D3_if_honest_messages_lost_GB": c["D3_if_honest_messages_lost_GB"],
            "handoff_total_GB": c["handoff_total_GB"],
            "bytes_or_records": c["bytes"],
            "fault_free_ledger_KB": c["fault_free_ledger_bytes"] / 1e3,
            "deadline_options": c["deadline_options"]}
    if "w128" in res:
        out["weights128"] = w128_numbers(res)
    st1 = {e["args"][2]: e["summary"] for e in res.get("handoff_single_threaded", [])}
    base = {e["args"][2]: e for e in res.get("per_secret_baseline", [])}
    for g in sorted(set(st1) & set(base)):
        b, v = base[g]["summary"], st1[g]
        n, t = base[g]["args"][0], base[g]["args"][1]
        vb = verihand_public_bytes(n, t, g)
        out[f"gamma_{g}"] = {
            "verihand_deal_ms_single_threaded": v["plus_deal_member_ms"]["mean"],
            "deal_speedup_vs_per_secret": b["deal_member_ms"]["mean"] / v["plus_deal_member_ms"]["mean"],
            "receive_speedup_vs_per_secret": b["recv_member_ms"]["mean"] / v["plus_recv_member_ms"]["mean"],
            "verihand_public_MB": vb / 1e6,
            "per_secret_public_MB_published_keys": b["bcast_bytes_total"]["mean"] / 1e6,
            "per_secret_public_MB_derived_keys": b["bcast_bytes_derived"]["mean"] / 1e6,
            "public_data_ratio_published_keys": b["bcast_bytes_total"]["mean"] / vb,
            "public_data_ratio_derived_keys": b["bcast_bytes_derived"]["mean"] / vb,
            "per_secret_key_derivation_s_per_member": b["derive_member_ms"]["mean"] / 1e3,
            # coefficient aggregation C_il = prod_j A_ijl^{lambda_j}, computed once and reused
            "per_secret_key_aggregation_setup_s": b["derive_agg_setup_ms"]["mean"] / 1e3,
            "per_secret_key_derivation_s_per_member_reused": b["derive_agg_member_ms"]["mean"] / 1e3,
        }
    return out


def faults_v17_numbers(res):
    """v1.7: runs, attempts and the complaint path of the simulations with encrypted
    answers; every run must disqualify no honest party, publish no opening of a pair of
    honest parties and reconstruct every secret."""
    out = {}
    if "answer_rules" in res:
        out["answer_rules_all_pass"] = res["answer_rules"]["all_pass"]
    one = [r for k in ("fault_handling_enc", "fault_handling_enc_combined") if k in res
           for r in res[k]["runs"]]
    if one:
        out["single_handoff_runs"] = {
            "each_fault": len(res.get("fault_handling_enc", {}).get("runs", [])),
            "combined": len(res.get("fault_handling_enc_combined", {}).get("runs", [])),
            "all_ok": all(r["ok"] for r in one)}
        for key in sorted({(r["n"], r["t"]) for r in one}):
            rs = [r for r in one if (r["n"], r["t"]) == key]
            out["single_handoff_runs"][f"n{key[0]}_t{key[1]}_max_attempts"] = max(r["attempts"] for r in rs)
        for f in ("answers", "answers_honest_pairs", "disputes_valid", "disputes_invalid",
                  "attempts_ended_at_D4", "lost_private_messages"):
            out["single_handoff_runs"][f] = sum(r[f] for r in one)
        out["single_handoff_runs"]["answers_not_counted"] = sum(
            sum(r["answers_not_counted"].values()) for r in one)
        out["single_handoff_runs"]["runs_with_lost_messages"] = sum(
            1 for r in one if r["lost_private_messages"])
        out["single_handoff_runs"]["honest_parties_disqualified"] = sum(
            len(r["honest_disqualified"]) for r in one)
        out["single_handoff_runs"]["honest_pairs_exposed"] = sum(
            len(r["honest_pairs_exposed"]) for r in one)
    if "two_handoffs_enc" in res:
        out["two_handoffs"] = res["two_handoffs_enc"]["summary"]
    if "rule_ablation" in res:
        out["counting_rule_ablation"] = {
            key: {"replay_without_context_check_exposes": v["replay"]["without_context_check"]["honest_pairs_exposed"],
                  "forgery_without_signature_check_disqualifies": v["forgery"]["without_signature_check"]["honest_disqualified"],
                  "full_rule_prevents_both": v["rules_prevent_both"]}
            for key, v in res["rule_ablation"].items()}
    if one:                                   # v1.8: D9 tally in every run
        out["single_handoff_runs"]["end_outcome_honest_tuple_all"] = all(
            r.get("end_outcome_ok", False) for r in one)
    if "end_rules" in res:
        out["end_tally_rules"] = {k: v["rules_needed"] for k, v in res["end_rules"].items()}
    total = len(one) + len(res.get("two_handoffs_enc", {}).get("runs", []))
    out["total_runs"] = total
    out["all_ok"] = (out.get("answer_rules_all_pass", True)
                     and out.get("single_handoff_runs", {}).get("all_ok", True)
                     and out.get("two_handoffs", {}).get("all_ok", True)
                     and all(v["full_rule_prevents_both"]
                             for v in out.get("counting_rule_ablation", {}).values())
                     and out.get("single_handoff_runs", {}).get("end_outcome_honest_tuple_all", True)
                     and all(out.get("end_tally_rules", {}).values()))
    return out


def decode_counts(c):
    """v1.8: numbers of received G1 points whose decoding the paper counts (n members,
    threshold t, gamma user secrets, registration batches of gamma_b posts)."""
    n, t, g, gb = c["n"], c["t"], c["gamma"], c["gamma_b"]
    return {"verihand_commitments_of_Q": t * t,
            "baseline_joining_member_old_keys_of_Q": t * g,
            "member_share_keys_of_others": (n - 1) * g,
            "all_share_keys_of_one_epoch": n * g,
            "registration_vectors_and_keys": (n + 1) * gb,
            "baseline_dealer_of_Q_commitments": (t - 1) ** 2 * g,
            "baseline_other_member_commitments": t * (t - 1) * g}


def costs_v18_numbers(res):
    """v1.8: the work that the earlier timings left out, single-threaded. Measured in full:
    decoding (decode_full), one member's registration steps (registration), the channel
    work of each role in each instance and the G2 decodings for their exact counts
    (crypto_costs). Measured per item (crypto_costs): signatures, answers, disputes,
    openings; worst-case totals multiply the per-item time by the count that corrupted
    parties can force."""
    out = {}
    if "decode_full" in res:
        cp = {x["points"]: x for x in res["decode_full"]["result"]["checkpoints"]}
        out["decode_full_s"] = {name: cp[cnt]["seconds"] for name, cnt in res["decode_full"]["counts"].items()}
        out["decode_full_us_per_point"] = cp[max(cp)]["us_per_point"]
    cc = res.get("crypto_costs", {}).get("result")
    rg = res.get("registration", {}).get("result")
    if cc:
        n, t = cc["N"], cc["t"]
        out["per_item_us"] = {k: cc[k] for k in (
            "sig_sign_us", "reg_post_sig_us", "reg_complaint_sig_us", "tdh2_encrypt_us",
            "tdh2_valid_us", "tdh2_decrypt_us", "tdh2_share_us", "tdh2_verify_share_us",
            "reg_answer_make_us", "reg_answer_check_us", "reg_answer_decrypt_us",
            "reg_dispute_make_us", "reg_dispute_check_us", "decode_us", "decode_g2_us",
            "fixed_base_us", "var_base_us", "rec_request_check_us")}
        out["handoff_per_item_ms"] = {k: cc[k] for k in (
            "ho_message_make_ms", "ho_message_receive_ms", "ho_answer_check_ms",
            "ho_dispute_make_ms", "ho_dispute_check_ms", "ho_opening_check_ms", "vector_hash_ms")}
        out["channel_per_role_s"] = {
            "g1_dealer": cc["role_dealer_ms"] / 1e3, "g1_receiver": cc["role_receiver_ms"] / 1e3,
            "g2_dealer": cc["role_dealer_g2_ms"] / 1e3, "g2_receiver": cc["role_receiver_g2_ms"] / 1e3,
            "keygen_dealer": cc["role_dealer_keygen_ms"] / 1e3,
            "keygen_receiver": cc["role_receiver_keygen_ms"] / 1e3}
        out["g2_decode_s"] = {"staying": cc["g2_decode_staying_ms"] / 1e3,
                              "departing": cc["g2_decode_departing_ms"] / 1e3,
                              "joining": cc["g2_decode_joining_ms"] / 1e3,
                              "keygen": cc["keygen_decode_ms"] / 1e3}
        a3, o8 = (t - 1) * (2 * n - t + 1), (t - 1) * (n + t)
        ms = lambda key: cc[key] / 1e3
        out["handoff_worst_case_s"] = {
            "answers_forced": a3, "answers_all_pairs": n * n, "openings_forced": o8,
            "D2_check_complaints_all_pairs": n * n * cc["reg_complaint_sig_us"] * 1e-6,
            "D3_check_forced_answers": a3 * ms("ho_answer_check_ms"),
            "D3_check_answers_all_pairs": n * n * ms("ho_answer_check_ms"),
            "D4_check_forced_disputes": a3 * ms("ho_dispute_check_ms"),
            "D4_check_disputes_all_pairs": n * n * ms("ho_dispute_check_ms"),
            "D5_check_availability_complaints_all_pairs": n * n * cc["reg_complaint_sig_us"] * 1e-6,
            "D8_check_forced_openings": o8 * ms("ho_opening_check_ms")}
        out["recovery"] = {"member_answer_ms": cc["rec_member_answer_ms"],
                           "holder_ms_for_n_answers": cc["rec_holder_ms"],
                           "request_check_us": cc["rec_request_check_us"]}
        out["tau_all_t_us"] = {"prototype_inputs": cc["tau_prototype_us"],
                               "all_inputs": cc["tau_full_us"]}
        out["sizes_bytes"] = {k: cc[k] for k in ("reg_answer_bytes", "ho_answer_bytes",
                                                "dispute_bytes", "signature_bytes")}
        out["keygen_channel_and_decoding_per_member_s"] = (
            cc["role_dealer_keygen_ms"] + cc["role_receiver_keygen_ms"] + cc["keygen_decode_ms"]) / 1e3
    if rg:
        gb, nr = rg["Gamma_b"], rg["N"]
        out["registration_measured_s"] = {k: rg[k] for k in (
            "shares_s", "decode_s", "post_hashes_s", "post_signatures_s", "batched_s",
            "batched_altered_s", "individual_vectors_s", "individual_shares_s")}
        if cc:
            us = lambda key: cc[key] * 1e-6
            w = {"complaint_signatures_n_gamma_b": nr * gb * us("reg_complaint_sig_us"),
                 "answers_checked_n_gamma_b": nr * gb * us("reg_answer_check_us"),
                 "own_answers_decrypted_gamma_b": gb * us("reg_answer_decrypt_us"),
                 "own_disputes_made_gamma_b": gb * us("reg_dispute_make_us"),
                 "disputes_checked_n_gamma_b": nr * gb * us("reg_dispute_check_us"),
                 "own_complaints_signed_gamma_b": gb * us("sig_sign_us"),
                 "acc_posts_checked_n": nr * us("reg_complaint_sig_us")}
            out["registration_worst_case_s"] = w
            before = rg["shares_s"] + rg["decode_s"] + rg["post_hashes_s"] + rg["post_signatures_s"]
            out["registration_worst_case_by_deadline_s"] = {
                "before_beacon": before,
                "first_to_second_if_vectors_arrive_at_first_deadline":
                    before + rg["batched_s"] + rg["individual_vectors_s"] + rg["individual_shares_s"]
                    + w["own_complaints_signed_gamma_b"],
                "second_to_third": w["complaint_signatures_n_gamma_b"],
                "third_to_fourth":
                    rg["decode_s"] + rg["post_hashes_s"] + rg["individual_vectors_s"]
                    + w["answers_checked_n_gamma_b"] + w["own_answers_decrypted_gamma_b"]
                    + w["own_disputes_made_gamma_b"],
                "fourth_to_fifth": w["disputes_checked_n_gamma_b"] + us("sig_sign_us"),
                "after_fifth": w["acc_posts_checked_n"]}
    base = os.path.dirname(os.path.abspath(__file__))
    main_run = os.path.join(base, "results", "results-laptop-2026-11-12.json")
    extra_run = os.path.join(base, "results", "results-extra-laptop-2026-11-23.json")
    if cc and "decode_full" in res and os.path.exists(main_run) and os.path.exists(extra_run):
        with open(main_run, encoding="utf-8") as f:
            st1 = {e["args"][2]: e["summary"] for e in json.load(f).get("handoff_single_threaded", [])}
        with open(extra_run, encoding="utf-8") as f:
            g2r = json.load(f)["g2_handoff"][0]["summary"]
        g = res["crypto_costs"]["args"][2]
        if g in st1:
            m = st1[g]
            deal, recv, audit = (m[k]["mean"] / 1e3 for k in
                                 ("plus_deal_member_ms", "plus_recv_member_ms", "audit_all_ms"))
            g2_deal, g2_recv, g2_audit = (g2r[k]["mean"] / 1e3 for k in
                                          ("g2_deal_member_ms", "g2_recv_member_ms", "g2_audit_all_ms"))
            dec = out["decode_full_s"]
            ch, g2d = out["channel_per_role_s"], out["g2_decode_s"]
            vh = cc["vector_hash_ms"] / 1e3
            com = dec["verihand_commitments_of_Q"]
            g2_staying = g2_deal + g2_recv + g2_audit + ch["g2_dealer"] + ch["g2_receiver"] + g2d["staying"]
            g2_departing = g2_deal + g2_audit + ch["g2_dealer"] + g2d["departing"]
            g2_joining = g2_recv + g2_audit + ch["g2_receiver"] + g2d["joining"]
            out["handoff_roles_with_all_parts_s"] = {
                "sources_of_deal_receive_checks": ["results/results-laptop-2026-11-12.json (G1)",
                                                   "results/results-extra-laptop-2026-11-23.json (G2)"],
                "staying_member": deal + recv + audit + dec["member_share_keys_of_others"] + com
                                  + (n - 1) * vh + ch["g1_dealer"] + ch["g1_receiver"] + g2_staying,
                "departing_member": deal + audit + dec["all_share_keys_of_one_epoch"] + com
                                    + n * vh + ch["g1_dealer"] + g2_departing,
                "joining_member": recv + audit + dec["member_share_keys_of_others"]
                                  + dec["all_share_keys_of_one_epoch"] + com + (2 * n - 1) * vh
                                  + ch["g1_receiver"] + g2_joining,
                "parts": {"deal": deal, "receive": recv, "checks_a_c_all_members": audit,
                          "decode_others_new_keys": dec["member_share_keys_of_others"],
                          "decode_all_keys_of_one_epoch": dec["all_share_keys_of_one_epoch"],
                          "decode_commitments_of_Q": com, "vector_hash_each": vh,
                          "channel_g1_dealer": ch["g1_dealer"], "channel_g1_receiver": ch["g1_receiver"],
                          "g2_instance_staying": g2_staying, "g2_instance_departing": g2_departing,
                          "g2_instance_joining": g2_joining}}
    out["all_checks_pass"] = all(res[k]["all_checks_pass"] for k in
                                 ("crypto_costs", "registration", "decode_full") if k in res)
    return out


def w128_numbers(res):
    """v1.6: per-member and per-receiver ratios of the per-secret baseline to VeriHand,
    all from the same run. VeriHand per member = dealing + receiving + checks (a) and (c)
    for all members (audit_all_ms); a receiver with public checks = receiving + (a) and (c)
    for one member (plus_public_ms). With decoding: a staying VeriHand member also decodes
    the other members' share keys; a baseline receiver decodes the commitments of Q
    (lower bound, as in the paper)."""
    m = lambda s, k: s[k]["mean"]
    dec = res.get("decode", {}).get("result", {})
    vh = {e["args"][4]: e["summary"] for e in res["w128"]["handoff"]}
    bl = {e["args"][4]: e["summary"] for e in res["w128"]["baseline"]}
    out = {"windows": sorted(vh)}
    for w in sorted(vh):
        v, b = vh[w], bl[w]
        vh_member = (m(v, "plus_deal_member_ms") + m(v, "plus_recv_member_ms") + m(v, "audit_all_ms")) / 1e3
        vh_recv = m(v, "plus_recv_member_ms") / 1e3
        vh_recv_public = (m(v, "plus_recv_member_ms") + m(v, "plus_public_ms")) / 1e3
        recv_w = min(m(b, "recv_w_single_ms"), m(b, "recv_w_grouped_ms")) / 1e3
        recv_full = m(b, "recv_full_ms") / 1e3
        deal = m(b, "deal_member_ms") / 1e3
        d = {
            "fb_us_per_exp": m(b, "fb_us_per_exp"),
            "fb8_us_per_exp_same_run": m(b, "fb8_us_per_exp"),
            "verihand_deal_s": m(v, "plus_deal_member_ms") / 1e3,
            "verihand_recv_s": vh_recv,
            "verihand_public_one_member_s": m(v, "plus_public_ms") / 1e3,
            "verihand_checks_all_members_s": m(v, "audit_all_ms") / 1e3,
            "verihand_member_s": vh_member,
            "baseline_deal_s": deal,
            "baseline_recv_full_weights_s": recv_full,
            "baseline_recv_w_single_s": m(b, "recv_w_single_ms") / 1e3,
            "baseline_recv_w_grouped_s": m(b, "recv_w_grouped_ms") / 1e3,
            "baseline_recv_short_weights_s": recv_w,
            "baseline_member_full_weights_s": deal + recv_full,
            "baseline_member_short_weights_s": deal + recv_w,
            "ratio_member_full_weights": (deal + recv_full) / vh_member,
            "ratio_member_short_weights": (deal + recv_w) / vh_member,
            "ratio_receiver_full_weights": recv_full / vh_recv,
            "ratio_receiver_short_weights": recv_w / vh_recv,
            "ratio_receiver_with_public_full_weights": recv_full / vh_recv_public,
            "ratio_receiver_with_public_short_weights": recv_w / vh_recv_public,
        }
        if dec:
            vh_staying = vh_member + dec["member_audit_checked_s"]
            d["verihand_staying_with_decoding_s"] = vh_staying
            d["baseline_recv_with_decoding_full_weights_s"] = recv_full + dec["baseline_receiver_checked_s"]
            d["baseline_recv_with_decoding_short_weights_s"] = recv_w + dec["baseline_receiver_checked_s"]
            d["ratio_with_decoding_full_weights"] = d["baseline_recv_with_decoding_full_weights_s"] / vh_staying
            d["ratio_with_decoding_short_weights"] = d["baseline_recv_with_decoding_short_weights_s"] / vh_staying
        out[f"window_{w}"] = d
    ws = sorted(vh)
    if 0 in vh and len(ws) > 1:
        f = max(ws)
        vh0 = out["window_0"]["verihand_member_s"]
        out[f"ratio_member_short_weights_baseline_window_{f}_verihand_window_0"] = \
            out[f"window_{f}"]["baseline_member_short_weights_s"] / vh0
    return out


if __name__ == "__main__":
    main()
