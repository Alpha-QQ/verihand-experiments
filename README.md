# VeriHand experiments

## Version 1.9: ledger load with encrypted answers and disputes

`verihand/ledger_load.py` now counts each complaint answer as a TDH2 ciphertext, 160 bytes
longer than the value it encrypts, and each dispute, a decryption share with its proof, as
112 bytes, at D4 and in registration. It lists digest and availability complaints as
records, and it adds the load of D3 when private messages between honest parties can be
lost: up to n^2 answers, 1.28 GB for n = 20 and Gamma = 100000. The profile needs only
Python and times nothing:

    python main.py --profile ledger

It writes `results-ledger.json`, stored as `results/results-ledger-2027-01-02.json`. Its
`paper_numbers` give every ledger-load bound used in the paper. The earlier
`results/results-ledger-2026-12-30.json` counts complaint answers in the clear and is kept.
The rest of the code is unchanged.

## Version 1.8: every remaining cost measured, and the D9 tally simulated

`python main.py` now runs the profile `faults_costs`. It runs the fault simulations of version
1.7 and times, on one thread and on BLS12-381 with `blstrs`, the work that the earlier timings
left out. It needs Rust and the C++ build tools (see Requirements and Windows below) and
Python 3.8 or later. Run it pinned to the performance cores, from the unpacked folder:

    cmd /c start /affinity 0xFFF /wait /b python main.py

It takes about half an hour and writes `results-faults-costs.json`. A smoke test that finishes
in about a minute (after the first Rust build):

    python main.py --profile faults_costs_quick

What is new:

| File | Content |
|---|---|
| `rust/src/vhcrypto.rs` | Schnorr signatures and TDH2 with one decryption server in G1 (encryption of private messages and complaint answers, validity check, decryption, decryption share with its proof, proof check) |
| `rust/src/bin/crypto_costs.rs` | per item: signature, answer, dispute and their checks for a registration share and for a handoff opening of Gamma sub-shares; opening check at D8; per role, for the G1 instance, the G2 instance and key generation: a dealer's n encrypted and signed private messages and its posts, a receiver's n private messages and the signed posts it reads and signs; a received vector of share keys checked against its hash; decoding of G2 points for the exact counts of the G2 instance and of key generation; recovery (a member's answer, the holder's work for n answers); tau_j with the prototype's inputs and with all inputs of Algorithm 1 |
| `rust/src/bin/registration.rs` | one member's computation in a registration batch at full size: its private shares, decoding of the (n+1) Gamma_b points, post hashes and signatures, the batched checks after the beacon, and on a batch with one altered share key the individual checks of the vectors, which must find exactly that post, and of the shares |
| `rust/src/bin/decode_full.rs` | decoding and subgroup checks timed for the full number of points (one pass with a time stamp at each count) instead of scaled from a sample |
| `verihand/outcome.py` | D9: each member that kept its role posts END for each instance; the outcome is the tuple posted by at least t members; forged, repeated and late END posts must not count; `check_tally_rules` shows that without the signature check or when counting posts instead of members the wrong tuple also reaches t |

The fault simulations (`fault_handling_enc.py`, `multi_handoff_enc.py`) now end each handoff
with the END posts and their tally, and the second handoff takes its dealers and old share keys
from the tallied tuples. A run is ok only if the tally yields the honest tuple.

Every binary checks its own results (round trips, a relabeled or altered ciphertext rejected, a
proof under another key rejected, disputes decided correctly, recovered secret equal to the
original, the altered registration post found), and the fault simulations check every run; the
top-level `all_checks_pass` must be true. `paper_numbers.costs_v18` collects the numbers:
totals measured in full for decoding, for the registration steps and for the channel work of
each role, per-item times, and worst-case totals that multiply a per-item time by the number of
items that corrupted parties can force. Its `handoff_roles_with_all_parts_s` adds these to the
dealing, receiving and checks of `results/results-laptop-2026-11-12.json` (G1 instance) and
`results/results-extra-laptop-2026-11-23.json` (G2 instance). `paper_numbers.faults_v17` covers
the fault simulations. Apart from these two simulations, the earlier code is unchanged.

`results/results-faults-costs-laptop-2027-01-02.json` is the run of this profile used in the paper,
on the same laptop and cores as the other laptop runs (Windows 11 build 26300, 27 minutes).

## Version 1.7: encrypted complaint answers and disputes in the fault simulation

The profile `faults` runs only the fault simulations. It needs only Python 3.8 or later
(standard library); it builds no Rust code and times nothing.

The fault simulations follow the current Algorithm 1. A receiver complains at D2 against
every dealer whose private message did not arrive or does not match its digest. The dealer
answers at D3 with a TDH2 ciphertext (one decryption server) of the requested opening, labeled
with the context of that opening (protocol tag, instance, epoch, dealer, receiver) and signed
with the dealer's key. An answer counts only if its label equals that context, it passes the
TDH2 validity check and the signature verifies under the key of the dealer that owes the
opening; a dealer with a complaint and no answer that counts is disqualified at D3. At D4 of the
first attempt, a receiver disputes an answer that counts but does not decrypt to a matching
opening, by publishing its decryption share with a proof. A valid dispute disqualifies the
dealer if the decrypted value does not match the digest and the receiver otherwise, and a
dispute that disqualifies a dealer of Q ends the attempt at D4. Private messages between honest
parties may be lost.

| File | Content |
|---|---|
| `verihand/tdh2.py` | TDH2 with one decryption server and Schnorr signatures, in the subgroup of 256-bit prime order of a 2048-bit prime field, derived from a fixed seed and checked at start |
| `verihand/answers.py` | counting rule, faulty answers, disputes; `check_rules` tests each rule on its own |
| `verihand/fault_handling_enc.py` | one handoff: each fault in turn; faulty dealers and receivers together, with random lost messages; `rule_ablation`, which replays an answer without the context check and forges one without the signature check |
| `verihand/multi_handoff_enc.py` | two consecutive handoffs of both instances (G1, G2) with the same complaint path, including an answer replayed from the other instance |

`verihand/fault_handling.py` and `verihand/multi_handoff.py`, which answer complaints in the
clear, are unchanged, so the earlier result files stay reproducible with their profiles.

A run is ok if no honest dealer or receiver is disqualified in its role, no opening of a pair
of an honest dealer and an honest receiver is published (by a dispute or a D8 opening; the
published value is compared with every opening), every secret of every instance is
reconstructed, and at most t attempts run. `paper_numbers.faults_v17` summarizes all runs.

Run with `python main.py --profile faults`. It takes a few minutes and writes
`results-faults.json`. The runs are seeded and untimed, so the results do not depend on the
machine. A smoke test that finishes in under a minute: `python main.py --profile faults_quick`.

## Version 1.6: 128-bit baseline weights and a faster fixed-base routine

`python main.py` now runs the profile `weights128`. It times, in one run and on one thread:

- the VeriHand handoff (`dpdid_plus`) with the original fixed-base routine and with a faster one;
- the per-secret baseline (`rust/src/bin/baseline_w128.rs`) with the same two routines. Its
  receiver's random-weight test is timed with full-length weights, as before, and with
  128-bit weights in two evaluation orders: one multi-exponentiation of size t^2*Gamma, or
  t multi-exponentiations of size t*Gamma grouped by coefficient index. The faster order is
  used for the ratios. Every version is checked to accept the honest dealings and to reject
  a sub-share changed by one;
- the point decoding of version 1.4, for the ratios that include decoding.

The faster routine (`rust/src/fixed_base.rs`) uses 16-bit windows in affine coordinates with
mixed additions, with a table of about 100 MB. Window 0 keeps the original 8-bit routine, so
all earlier results stay valid and nothing else needs to be rerun.

All runs go to `results-weights128.json`. Its block `paper_numbers.weights128` gives, for
each routine, the per-member and per-receiver times and ratios of the baseline to VeriHand,
with and without decoding.

`results/results-weights128-laptop-2027-01-01.json` is the run of this profile used in the paper,
on the same laptop and cores as the other laptop runs (Windows 11 build 26300). Its absolute times
are up to 24% above those of `results/results-laptop-2026-11-12.json`, so the paper gives ratios
taken within this run and also applies this run's relative changes to the main run's times.

Run on Windows (PowerShell), from the unpacked folder:

    cmd /c start /affinity 0xFFF /wait /b python main.py

It takes about 1 to 1.5 hours after the Rust build (3 runs of each binary per routine at
Gamma = 100000). A smoke test that finishes in under a minute:

    python main.py --profile weights128_quick

## Version 1.5: ledger load updated

`verihand/ledger_load.py` now counts the outcome tuples of the last deadline D9, the
registration answers with the recovery key (48(n+1)+32n bytes per counted post), the
registration posts, second-round complaints and ACC posts, the renewal posts and the
recovery requests and cancellations per epoch. A window lasts 9 deadline spacings without
faults and 5t+4 after t attempts, plus the time to confirm D9. These bounds are
machine-independent, so they were computed once:

    python main.py --profile ledger

which writes `results-ledger.json`, stored as `results/results-ledger-2026-12-30.json`.
It replaces the `ledger_load` block of `results/results-extra-laptop-2026-11-23.json`,
which predates these changes. No timing needs to be rerun.

## Version 1.4: point decoding

`python main.py` now runs the profile `decode`, which only measures the cost of receiving
compressed G1 points (decompression with and without the prime-order subgroup check,
`rust/src/bin/decode_bench.rs`, single-threaded) and writes `results-decode.json`. The
totals scale the per-point cost to the points a member receives per handoff: the other
members' share-key vectors, the old share keys of a joining member, the worst-case
availability answers, and the commitments a per-secret baseline receiver gets. Earlier
results stay valid; nothing else needs to be rerun.

Run on Windows (PowerShell), from the unpacked folder:

    cmd /c start /affinity 0xFFF /wait /b python main.py

It takes about one to two minutes after the Rust build.

## Version 1.3: experiments added

`python main.py --profile extra` runs the profile `extra`, which contains only the experiments added in
version 1.3 and writes `results-extra.json`. The earlier results stay valid; nothing else
needs to be rerun.

| Experiment | File | What it reports |
|---|---|---|
| two consecutive handoffs | `verihand/multi_handoff.py` | both instances (G1 user secrets, G2 committee key) run jointly with shared deadlines and disqualifications; faults in one instance only; receivers disqualified in the first handoff lose their role and their indices are refilled in the second; a restored member deals from a changed share. Checks per handoff: no honest dealer or receiver disqualified in that role, all secrets of both instances reconstruct, at most t attempts |
| G2 handoff of sk_C | `rust/src/bin/g2_handoff.rs` | single-threaded times of dealer, receiver, public checks and full audit for the G2 instance (Gamma = 1) |
| worst-case forced publications | `rust/src/bin/forced_load.rs` | single-threaded time for one party to check all D3 answers, D6 vectors and D8 openings of a worst-case handoff |
| ledger load per deadline | `verihand/ledger_load.py` | bytes per deadline, deadline spacing and waits for ledger throughputs of 1, 10 and 100 MB/s (machine-independent) |

Run on Windows (PowerShell), from the unpacked folder:

    cmd /c start /affinity 0xFFF /wait /b python main.py

It takes about one minute after the first Rust build. Set `MACHINE_LABEL` at the top of
`main.py` if you use a machine other than the laptop.


All experiments of the paper run from one file, `main.py`. Edit only its CONFIG block
(or choose a profile on the command line); every parameter and result goes to one JSON file.

## Layout

| Path | Content |
|---|---|
| `main.py` | CONFIG (all parameters and profiles; the default profile is `faults_costs`), runs everything, writes the JSON |
| `verihand/field.py` | BLS12-381 scalar-field arithmetic, Lagrange interpolation, hash |
| `verihand/attacks.py` | attacks on DP-DID: A1 witness forgery, A2 cross-epoch shares, Q3 refresh, A3 DKG key |
| `verihand/a1_dynamic.py` | cross-epoch share combination (paper's A1) with a membership change: two handoff completions of DP-DID and VeriHand, five corruption schedules, three accounting rules |
| `verihand/grid.py` | corruption-pattern grid (Fig. 2) |
| `verihand/weights.py` | timing of the aggregation weights (Remark 1); share keys of a rejected dealing (Theorem 1) |
| `verihand/fault_handling.py` | deadlines, complaints, disqualification and restarts of Algorithm 1; faulty dealers and receivers alone and together (complaint answers in the clear) |
| `verihand/fault_handling_enc.py`, `verihand/multi_handoff_enc.py` | the same with encrypted complaint answers and disputes (v1.7) |
| `verihand/tdh2.py`, `verihand/answers.py` | TDH2 and Schnorr signatures; counting rule and disputes of complaint answers (v1.7) |
| `verihand/outcome.py` | END posts at D9 and their tally (v1.8) |
| `rust/src/vhcrypto.rs`, `rust/src/bin/crypto_costs.rs`, `rust/src/bin/registration.rs`, `rust/src/bin/decode_full.rs` | signatures, TDH2, answers, disputes, openings, recovery, registration checks and decoding, timed (v1.8) |
| `verihand/rust_bench.py` | builds the Rust prototype and runs its binaries |
| `verihand/stats.py` | mean, standard deviation, relative standard deviation |
| `rust/` | Rust prototype on BLS12-381 (`blstrs`): handoff, per-secret baseline, issuance, revocation |

## Requirements

- Python 3.8 or later (standard library only).
- Rust 1.85 or later with Cargo, for the timing experiments. Install once:

      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
      source "$HOME/.cargo/env"

  (Windows: download `rustup-init.exe` from https://rustup.rs.) The first run downloads the
  Rust dependencies, so it needs internet access.

## Windows (step by step, PowerShell)

1. Python: install Python 3.12 from https://www.python.org/downloads/windows/ and tick
   "Add python.exe to PATH" on the first screen (or run `winget install Python.Python.3.12`).
2. C++ build tools (needed by the BLS12-381 library `blst`): install "Build Tools for Visual
   Studio 2022" with the workload "Desktop development with C++":

       winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

   (or download it from https://visualstudio.microsoft.com/visual-cpp-build-tools/).
3. Rust: download and run `rustup-init.exe` from https://rustup.rs and accept the default
   (`1) Proceed with standard installation`), or run `winget install Rustlang.Rustup`.
4. Close and reopen PowerShell, then check: `python --version`, `cargo --version`.
5. Unpack and run:

       Expand-Archive verihand-experiments.zip -DestinationPath .
       cd verihand-experiments
       python main.py --profile quick
       cmd /c start /affinity 0xFFF /wait /b python main.py

   The second command is the full run of the paper, restricted to the logical processors
   0-11 (the 6 performance cores of the paper's Intel Core i7-12700H); the restriction is
   inherited by the Rust binaries. On other processors, choose the mask of the cores to use,
   or run `python main.py` without it. `python main.py --profile table4` reruns only the single-threaded comparison of Table IV (VeriHand handoff and
   per-secret baseline, Gamma = 10^3, 10^4, 10^5, ten repetitions each) and writes
   `results-table4.json`. Close other programs while it runs.

## Run (macOS / Linux)

    cd verihand-experiments
    python3 main.py --profile quick     # smoke test, about 1 minute; writes results-quick.json
    python3 main.py                     # all paper experiments; writes results.json

The full run took 267 minutes on the machine of the paper (see below), most of it in the
Gamma = 10^5 handoff and per-secret baseline runs. To run only some experiments, set the
corresponding entries of `"run"` in CONFIG to `False`.

## Single-threaded measurements

The single-threaded runs (Table IV and the per-secret baseline) use binaries built with
`cargo build --release --features single-thread-msm` into `rust/target-st`. That feature
turns off the thread pool of blst's multi-scalar multiplication, and the handoff binary is
called with one rayon thread, so every timed operation runs on one core. `main.py` builds
both variants automatically.

Timing boundaries (identical for VeriHand and the baseline):
- dealer: sub-shares for all n receivers, the n salted digests h_jk = H(r_jk || s_jk), and the
  dealer's commitments (VeriHand: t points of F_j; baseline: Gamma(t-1) Feldman points);
- receiver: checking the n received vectors against their digests, the verification of the
  dealings of Q (VeriHand: check (b); baseline: one random-weight multi-exponentiation of size
  t^2 Gamma over all dealings of Q), the new shares, their share keys V'_k and the hash h'_k.

## Output (`results.json`)

- `meta`, `machine`, `config`: profile, runtime, machine description, every parameter.
- `attacks`, `corruption_grid`, `weight_timing`, `fault_handling`: machine-independent outcomes.
- `handoff_multithreaded`, `handoff_single_threaded`, `sweep`, `per_secret_baseline`,
  `issuance`, `revocation`: for each configuration the arguments, `summary` (mean, std,
  rsd_pct, n per metric), `all_checks_pass`, and every raw run.
- `paper_numbers`: the numbers quoted in the text (21 of 49 pairs, speedups, public-data
  ratios with published and with derived share keys, key-derivation cost).
- Per-role costs (`paper_numbers.gamma_*_roles_multithreaded`): dealer, receiver, and an
  auditor that checks (a) and check (c) for all n incoming members (`audit_all_ms`), plus a
  worst-case handoff in which t-1 dealers of Q are disqualified one per attempt
  (`worst_attempts` = t, summed times `worst_*_ms_total`).
- `fault_handling` includes the availability rule of Algorithm 1 (a receiver that posts the
  hash of its share-key vector but withholds the vector). `fault_handling_combined` runs
  faulty dealers and faulty receivers in the same handoff: fixed pairs, one case with t-1 of
  each, and seeded random patterns with t-1 faulty members in each committee.
- `a1_dynamic`: for each handoff variant (`incoming`, `forwarding`, `verihand`), accounting
  rule (`I`, `II`, `III`) and schedule (`A`-`E`), the corruption events, the state each
  reveals, the budgets charged, whether the schedule is admissible, and how many secrets the
  adversary recovers; `summary` says whether A1 applies under each rule.

Every Rust run also reports pass/fail flags; `all_checks_pass` must be `true` everywhere.
Timings depend on the machine; all other values do not.

## Results reported in the paper

Version 1.2 (2026-11-17) adds `a1_dynamic.py`, the combined-fault runs and the `python`
profile; the timed code is unchanged. Labels: in `attacks.py`, `A1` is the witness forgery
and `A2` the cross-epoch combination (the paper calls them A2 and A1), and `Q3` is the
paper's A6. `results/results-python-laptop-2026-11-18.json` is the `results-python.json`
written by `python main.py --profile python` on the same laptop (Windows 11, Python 3.12);
these simulations are untimed and seeded, so every value except the machine block and the
runtime is the same on any machine.


Version 1.1 (2026-11-11) adds the salted digests, the single-threaded blst build, the aligned
timing boundaries above and the `table4` profile; the fault-handling simulation now keeps a
dealer whose published vector matches its digest without disqualifying the complaining
receiver (Algorithm 1, round 2). All tables of the paper come from one full run of version 1.1.

`results/results-laptop-2026-11-12.json` is the `results.json` of the run whose numbers appear
in the paper: Intel Core i7-12700H laptop (6 performance and 8 efficiency cores), 16 GB RAM,
Windows 11 (build 26200), run restricted by processor affinity to the 6 performance cores
(12 logical processors, mask 0xFFF), stable Rust with `blstrs` 0.7, Python 3.12,
`python main.py` with the `paper` profile (ten repetitions of every handoff timing;
key generation, issuance and revocation are single runs). In the multi-threaded binary the
public checks, the auditor and attribution run alone and use blst's multi-threaded
multi-scalar multiplication. `results/results-paper-2026-11-08.json` is an earlier run of
version 1.0 on another machine, kept for reference. It contains every parameter, every raw run, the means and
standard deviations, all pass/fail flags, and the derived numbers quoted in the paper.
Timings and their ratios depend on the machine and on its thread pools; the pass/fail flags and the byte counts reproduce exactly.

