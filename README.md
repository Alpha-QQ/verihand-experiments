# VeriHand experiments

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
| `main.py` | CONFIG (all parameters, four profiles: `paper`, `table4`, `python`, `quick`), runs everything, writes the JSON |
| `verihand/field.py` | BLS12-381 scalar-field arithmetic, Lagrange interpolation, hash |
| `verihand/attacks.py` | attacks on DP-DID: A1 witness forgery, A2 cross-epoch shares, Q3 refresh, A3 DKG key |
| `verihand/a1_dynamic.py` | cross-epoch share combination (paper's A1) with a membership change: two handoff completions of DP-DID and VeriHand, five corruption schedules, three accounting rules |
| `verihand/grid.py` | corruption-pattern grid (Fig. 2) |
| `verihand/weights.py` | timing of the aggregation weights (Remark 1); share keys of a rejected dealing (Theorem 1) |
| `verihand/fault_handling.py` | deadlines, complaints, disqualification and restarts of Algorithm 1; faulty dealers and receivers alone and together |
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

