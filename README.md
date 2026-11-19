# zkcontract

An exact compiler from bounded network-service contracts to R1CS (Rank-1 Constraint Systems) over a prime field. It implements Section V of *"Proving Network-Service Contracts in Zero Knowledge"* (IEEE TDSC (Transactions on Dependable and Secure Computing) draft). Every compilation rule, interval rule and constraint count matches the paper.

The output can be proved with **snarkjs** (Groth16 or PLONK) through the standard `.r1cs` / `.wtns` files, without circom.

## Mapping to the paper

| Paper | Code |
|---|---|
| Language L (Sec. V-A grammar) | `zkcontract/lang.py` |
| Semantics ⟦·⟧, interval analysis I(·), width K (eq. 9), well-rangedness (Def. 7) | `zkcontract/semantics.py` |
| Compiler Comp_p (Sec. V-B rules), witness Z\*(x) (Thm. 5b) | `zkcontract/compiler.py` |
| Constraint count (Prop. 3, eq. 11) | `predicted_constraints()` in `compiler.py` |
| Forwarding, percentile (eq. 13), availability contracts | `zkcontract/contracts.py` |
| Closed-form counts (Sec. VIII, eq. 14) | `paper_count_*()` in `contracts.py` |
| iden3 `.r1cs` / `.wtns` export for snarkjs | `zkcontract/export.py` |
| Traces, WF_T, Sat_C = WF ∧ (A ⇒ G), measurement M_T (Secs. III–IV) for the three contracts | `zkcontract/services.py` |
| Probe-model simulation (Theorems 3–4, Experiment 5) | `experiments/probe_error.py` |
| Trace CSV → `.r1cs` + `.wtns` | `experiments/trace_to_snarkjs.py` |
| General R1CS builder (wires, hints, bit decomposition, alias-free decomposition, comparison with a constant) | `zkcontract/builder.py` |
| Poseidon hash (circomlib-compatible), evidence packing and hashing | `zkcontract/poseidon.py` |
| Baby Jubjub curve and EdDSA-Poseidon signatures (native and in-circuit) | `zkcontract/babyjub.py` |
| Relation R_C of eq. (15): contract + evidence hash + t-of-k monitor signatures | `zkcontract/relation.py` |
| Batcher sorting-network percentile baseline (Table I) | `zkcontract/baseline.py` |
| Counting vs sorting benchmark (Experiment 4) | `experiments/bench_percentile.py` |

Compilation rules, exactly as in Section V-B:

| Rule | Constraints |
|---|---|
| Input of width B_j | B_j booleanity + 1 recomposition (1 if B_j = 1) |
| `+`, `c*t`, Σ, # | none (affine forms) |
| Product t₁·t₂ | 1 |
| Comparison t₁ ≤ t₂ | K+1 booleanity + 1 recomposition = K+2, output bit z_K |
| ¬ | none (1 − β) |
| ∧ | 1 |
| ⇒ | 1 (β = 1 − β₁ + β₁β₂) |
| ∀ over n | max(n−1, 0) |
| Root | 1 |

A node object that occurs several times is one node of the program DAG (Directed Acyclic Graph) and is compiled once; Proposition 3 counts distinct nodes.

## Install

Python 3.10 or later; the compiler itself has no dependencies.

```bash
pip install -e .            # or just add this folder to PYTHONPATH
pip install pytest numpy    # for the tests
npm install snarkjs         # optional, for proving
```

## Usage

Python API:

```python
from zkcontract import compile_program, inp, COUNT, Atom
from zkcontract.contracts import forwarding

prog = forwarding(B=32, rho=1000, a=1, b=100)   # loss <= 1% if s <= 1000
circ = compile_program(prog.formula)            # BN254 field by default
print(circ.num_constraints)                     # 143, as in Section VIII-A
print(circ.accepts({"s": 1000, "r": 995}))      # True: 0.5% loss

# Your own contract:
s, r = inp("s", 32), inp("r", 32)
phi = (s <= 5000).implies(95 * s <= 100 * r)    # loss <= 5%
circ = compile_program(phi)
```

Command line, which prints statistics as JSON and optionally writes files for snarkjs:

```bash
python -m zkcontract forwarding   --B 32 --rho 1000 --a 1 --b 100
python -m zkcontract percentile   --N 1024 --B 32 --L 1000 --a 19 --b 20
python -m zkcontract availability --k 7373 --out build/ --example --public y0
```

## The three contracts at trace level

`zkcontract/services.py` connects network traces to the circuits. Each service has `wf(trace)` (WF_T), `sat(trace)` (Sat_C computed directly from events), `measure(trace)` (M_T, the evidence), `circuit` (the compiled evidence predicate) and `witness(trace)`.

| Service | Trace events | Evidence M_T(τ) | Contract |
|---|---|---|---|
| `ForwardingService` | `SEND(id,t)`, `RECV(id,t)` | counters (s, r) in window W | s ≤ ρ ⇒ b·r ≥ (b−a)·s (loss ≤ a/b) |
| `LatencyService` | `SEND`, `RECV` | `slots` × (v_i, ℓ_i); lost packet → ℓ = 2^B − 1 | n ≥ 1 and (a/b)-percentile of delays ≤ L; losses count as infinite delay |
| `AvailabilityService` | k × `PROBE(i,t,ok)` | probe bits y_i | b·Σy_i ≥ a·k |

```python
import random
from zkcontract.services import LatencyService, packet_trace
svc = LatencyService(B=32, slots=512, L=5000, a=19, b=20)
tr = packet_trace(random.Random(1), 500, loss=0.005)   # or load_events_csv("ns3.csv")
svc.sat(tr), svc.accepts(tr)                            # always equal (Theorem 1)
z = svc.witness(tr)                                     # unique witness for proving
```

Traces can come from ns-3 (network simulator 3) or real captures as CSV with header `kind,id,t[,ok]`:

```bash
python experiments/trace_to_snarkjs.py latency trace.csv --slots 512 --L 5000 --a 19 --b 20 --out build --public l0
snarkjs wtns check build/latency.r1cs build/latency.wtns
```

Generators for tests and experiments: `packet_trace` (losses, delays), `downtime_intervals` (exponential up/down periods) and `probe_trace` (k probes at independent uniform times, the probe model of Section IV-B).

### Probe-model simulation (Experiment 5)

`python experiments/probe_error.py` (about 20 s) gives, for θ = 0.95, the error of the threshold rule at the upper bound k_U of Theorem 3 and at the lower bound k_L of Theorem 4, at μ = θ ± γ:

| γ | δ | k_L | k_U | trials | error at k_U (reject, accept) | error at k_L (reject, accept) |
|---|---|---|---|---|---|---|
| 0.04 | 1e-3 | 90 | 602 | 2·10⁵ | 0, 1.8e-4 | 2.1e-3, 8.3e-2 |
| 0.04 | 1e-6 | 203 | 1,204 | 2·10⁷ | 0, 1.0e-7 | 8.0e-6, 2.2e-2 |
| 0.02 | 1e-3 | 358 | 2,038 | 2·10⁵ | 0, 7.5e-5 | 2.5e-2, 5.3e-2 |
| 0.02 | 1e-6 | 806 | 4,076 | 2·10⁷ | 0, 0 | 9.4e-4, 1.1e-2 |
| 0.01 | 1e-3 | 1,383 | 7,373 | 2·10⁵ | 2.0e-5, 7.5e-5 | 2.9e-2, 6.1e-2 |
| 0.01 | 1e-6 | 3,114 | 14,746 | 2·10⁷ | 0, 5.0e-8 | 3.1e-3, 7.8e-3 |
| 0.005 | 1e-3 | 5,400 | 27,889 | 2·10⁵ | 4.5e-5, 9.0e-5 | 3.7e-2, 5.5e-2 |
| 0.005 | 1e-6 | 12,156 | 55,777 | 2·10⁷ | 5.0e-8, 0 | 4.6e-3, 7.0e-3 |

At k_U the error stays below δ in every row, as Theorem 3 guarantees. At k_L the threshold rule exceeds δ in every row. Theorem 4 only says no rule can do better than δ with fewer than k_L probes; it does not say this particular rule must fail at k_L.

## The full relation R_C (eq. 15)

`build_relation(program, k, t)` builds one circuit that checks, for public inputs (ctx, pk₀, …, pk_{k−1}):

1. **The contract:** the Section V circuit Q_φ on the evidence m, with exactly the same constraints as the standalone compiler.
2. **The evidence digest:** the evidence values (already range-checked) are packed into field elements and hashed with a fixed-length Poseidon chain, giving h_m.
3. **The signed message:** M = Poseidon(ctx, h_m), which binds every signature to both the statement and the evidence.
4. **The t-of-k monitor signatures:** each slot j verifies an EdDSA-Poseidon signature under pk_j whenever its selection bit e_j = 1. For t < k the circuit enforces Σ e_j ≥ t; for t = k all slots are enforced.

The verifier computes ctx = H(stmt) off-circuit (`statement_ctx`) and validates monitor keys with `babyjub.validate_public_key`.

**Compatibility.** Poseidon follows circomlib exactly. The round constants and MDS (Maximum Distance Separable) matrices are regenerated with the Grain procedure from the Poseidon paper, not copied, and they match circomlibjs for every width tested. Signatures follow circomlibjs `verifyPoseidon`: S·B8 = R8 + 8·h·A with h = Poseidon(R8, A, M). Our signatures verify in circomlibjs, and circomlibjs signatures verify in our native and in-circuit verifiers.

**In-circuit signature verification: 6,407 constraints per signature.**

| Part | Constraints |
|---|---|
| R8 on the curve | 4 |
| S < L (251-bit decomposition + comparison) | 503 |
| h = Poseidon(R8, A, M) | 321 |
| Alias-free 254-bit decomposition of h | 509 |
| Cofactor: 8·A | 18 |
| (8h)·A, variable base | 3,550 |
| S·B8, fixed base | 1,500 |
| Final equality | 2 |

**Constraint breakdown for the paper's three contracts (t = k = 1):**

| Contract | Contract | Evidence hash | Message hash | Signature | Total |
|---|---|---|---|---|---|
| Forwarding | 143 | 237 | 240 | 6,407 | 7,027 |
| Percentile, N = 2^14 | 1,130,535 | 95,568 | 240 | 6,407 | 1,232,750 |
| Availability, k = 7,373 | 7,394 | 1,215 | 240 | 6,407 | 15,256 |

Each additional monitor adds 6,407 constraints; for t < k, also k + ⌈log₂(k−t+1)⌉ + 1 constraints for the selection bits and the threshold check. For example, forwarding with 2-of-3 monitors totals 19,846.

```bash
python -m zkcontract forwarding --monitors 3 --threshold 2 --out build --example
# writes build/forwarding_relation.r1cs, .wtns and _public.json (ctx and keys)
```

```python
from zkcontract import babyjub
from zkcontract.contracts import forwarding
from zkcontract.relation import build_relation, statement_ctx

rel = build_relation(forwarding(32, 1000, 1, 100), k=3, t=2)
keys = [babyjub.keygen(bytes([j])) for j in range(3)]
ctx = statement_ctx([service, contract_id, rho, a, b, provider, session, epoch])
env = {"s": 1000, "r": 995}
M = rel.message(ctx, env)                       # what each monitor signs
sigs = {0: babyjub.sign(keys[0][0], M), 2: babyjub.sign(keys[2][0], M)}
z = rel.circuit.witness(rel.full_env(env, ctx, [A for _, A in keys], sigs))
```

## Sorting-network baseline (Experiment 4)

`zkcontract/baseline.py` implements the comparison encoding from Section V-C. It sorts the N latencies with Batcher's odd–even merge sort and checks the order statistic at position ⌈qN⌉. It uses the paper's costing: one comparison with K = B plus one multiplexer per comparator, the maximum computed as a + b − min at no cost, and n = N public. That is, N(B+1) + S(N)(B+3) + B + 3 constraints.

Measured on circuits actually built (B = 32, q = 19/20):

| N | Counting (eq. 14) | Sorting | Comparators S(N) | Ratio |
|---|---|---|---|---|
| 32 | 2,229 | 7,776 | 191 | 3.5× |
| 64 | 4,439 | 21,152 | 543 | 4.8× |
| 256 | 17,691 | 142,848 | 3,839 | 8.1× |
| 1,024 | 70,687 | 876,032 | 24,063 | 12.4× |
| 2,048 | 141,345 | 2,110,464 | 58,367 | 14.9× |

The N = 1,024 row equals Table I exactly. The network matches the closed form S(N) for every N up to 4,096, and sorts all 0/1 inputs for n ≤ 16, so by the 0–1 principle it sorts every input. On random data the sorting circuit, the counting circuit and a direct sort always agree.

```bash
python experiments/bench_percentile.py --sizes 64 256 1024                  # constraint counts
python experiments/bench_percentile.py --sizes 32 64 128 256 --ptau pot18.ptau \
       --snarkjs $(which snarkjs) --repeat 5 --csv percentile.csv           # + Groth16 timings
```

With `--ptau`, the script runs Groth16 setup, prove (median of `--repeat` runs) and verify on the same satisfying data for both encodings, and records proof sizes. The powers of tau must cover the larger (sorting) circuit, for example a public `powersOfTau28_hez_final_18.ptau` for N ≤ 256 with B = 32.

## Proving with snarkjs

```bash
python -m zkcontract forwarding --out build --example --public s
cd build
snarkjs powersoftau new bn128 12 p0.ptau
snarkjs powersoftau contribute p0.ptau p1.ptau --name=c -e=random
snarkjs powersoftau prepare phase2 p1.ptau final.ptau
snarkjs groth16 setup forwarding.r1cs final.ptau k0.zkey
snarkjs zkey contribute k0.zkey k.zkey --name=c -e=random
snarkjs zkey export verificationkey k.zkey vk.json
snarkjs groth16 prove k.zkey forwarding.wtns proof.json public.json
snarkjs groth16 verify vk.json public.json proof.json          # OK!
```

For PLONK, replace `groth16 setup/prove/verify` with `plonk setup/prove/verify`. **snarkjs PLONK needs at least one public input**: it crashes in `computeT` otherwise. In the full protocol the context hash `ctx` is public; for standalone tests, pass `--public <name>`.

The power of tau must satisfy 2^power ≥ the number of constraints (more for PLONK, which also counts additions).

## Tests (81, all passing)

```bash
python -m pytest -q                                          # 76 tests, ~1.5 min
SNARKJS=$(which snarkjs) python -m pytest -q                 # + 3 snarkjs tests
CIRCOMLIBJS_NODE_DIR=<dir with node_modules/circomlibjs> ...  # + live circomlibjs check
RUN_SLOW=1 SNARKJS=... python -m pytest -q                   # + Groth16 proof of the full relation (~3 min)
```

What they check:

| Test | Paper result |
|---|---|
| Forwarding = 143; availability = Table II (8 values); percentile N = 2^10, 2^14 = Table I | Sec. VIII, eq. (14) |
| Compiled count = eq. (11) on 400 random programs | Proposition 3 |
| On 1,500 random program/input pairs over BN254 and 1,500 over p = 8191: every subterm wire equals ι(⟦t⟧), every formula wire equals ⟦φ⟧ ∈ {0,1}, Q⁻ holds, and Q holds iff ⟦φ⟧ = 1 | Theorem 5(b), (c) |
| Exhaustive check over F₁₃: all 169 input pairs × all 13⁵ auxiliary assignments (about 63 million points) | Theorem 5(a)–(c), including witness uniqueness |
| Out-of-range inputs have no witness | Theorem 5(a) |
| Non-well-ranged programs are refused | Definition 7 |
| Percentile: Lemma 3 against sorting; n = 0 rejected | Lemma 3, eq. (13) |
| Trace level: Sat_C(τ) = circuit verdict on M_T(τ) for random traces of all three contracts (about 2,000 traces) | Theorem 1 (adequacy) |
| Example 1 of the paper (s = 4, r = 3) for θ = 1/4, 1/10 and a violated assumption; r alone is inadequate | Example 1, text after Theorem 1 |
| Malformed traces (receive without send, duplicates, time going backwards, out of range, wrong kind, incomplete probe schedule) are rejected | Definition 2 |
| Probe model at k = 602: error ≤ δ on both sides | Theorem 3 |
| Poseidon constants and outputs equal circomlibjs (widths 2, 3, 6, 17; five vectors); circuit equals native | Hash |
| Baby Jubjub: Base8 on the curve, order L prime; in-circuit point addition and scalar multiplication equal native | Curve |
| Alias check: bits of x + p are rejected; bits of p − 1 accepted, bits of p rejected | Strict decomposition |
| EdDSA: valid signature accepted; wrong message, wrong key, S + L, S + 1 and off-curve R8 rejected; disabled slot accepted with dummy; circomlibjs signatures accepted; ours accepted by circomlibjs (live) | Signatures |
| R_C: every 2-of-3 subset accepted, fewer rejected; violated contract, evidence altered after signing, wrong ctx, signature replayed in another monitor's slot, substituted keys all rejected | Theorem 6 events |
| Groth16 proof of the full forwarding relation (7,027 constraints) verifies; a proof from forged evidence is rejected | End to end |
| Batcher network: comparator count = S(N) for N ≤ 2^10; 0–1 principle for n ≤ 16; circuit size = formula, including 876,032 at N = 2^10; sorting circuit = counting circuit = direct sort on random data | Table I baseline |
| snarkjs reads the `.r1cs` header, accepts honest witnesses and rejects violating ones; Groth16 and PLONK prove and verify, and a violating witness never verifies | Interoperability |

## Compile time (this machine)

| Contract | Constraints | Compile time |
|---|---|---|
| Percentile, N = 2^10 | 70,687 | 0.5 s |
| Percentile, N = 2^14 | 1,130,535 | 10 s |
| Availability, k = 7,373 | 7,394 | 1.6 s |

## Next steps (Section VIII)

- Timings for Table V on the target hardware: `bench_percentile.py` covers Experiment 4; the same pattern applies to the R_C circuits (`python -m zkcontract <contract> --monitors t --out build --example`, then snarkjs).
- A faster backend (e.g. gnark) for N ≥ 2^17.
