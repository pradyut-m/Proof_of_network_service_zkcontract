"""Turn a trace CSV into snarkjs inputs for one of the three contracts.

The CSV has header `kind,id,t[,ok]` with kind in SEND/RECV (forwarding,
latency) or PROBE (availability, ok in {0,1}); e.g. exported from ns-3.

Examples
--------
python experiments/trace_to_snarkjs.py forwarding trace.csv --rho 100000 --a 1 --b 100 --out build
python experiments/trace_to_snarkjs.py latency trace.csv --slots 1024 --L 5000 --a 19 --b 20 --out build
python experiments/trace_to_snarkjs.py availability probes.csv --k 602 --a 19 --b 20 --out build

Writes <out>/<contract>.r1cs and <out>/<contract>.wtns, and prints whether the
contract holds (Sat_C on the trace) and whether the circuit accepts. When the
contract is violated the witness file is still written (it fails the root
constraint), so `snarkjs wtns check` reports it as incorrect.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from zkcontract.export import write_r1cs, write_wtns  # noqa: E402
from zkcontract.services import (AvailabilityService, ForwardingService,  # noqa: E402
                                 LatencyService, load_events_csv)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("contract", choices=["forwarding", "latency", "availability"])
    ap.add_argument("csv")
    ap.add_argument("--B", type=int, default=32)
    ap.add_argument("--N", type=int, default=100_000)
    ap.add_argument("--t0", type=int, default=0)
    ap.add_argument("--t1", type=int, default=2**32 - 1)
    ap.add_argument("--rho", type=int, default=100_000)
    ap.add_argument("--slots", type=int, default=1024)
    ap.add_argument("--L", type=int, default=10_000)
    ap.add_argument("--k", type=int, default=602)
    ap.add_argument("--a", type=int, required=True)
    ap.add_argument("--b", type=int, required=True)
    ap.add_argument("--public", nargs="*", default=[],
                    help="input names to make public (snarkjs PLONK needs >= 1)")
    ap.add_argument("--out", default="build")
    args = ap.parse_args()

    common = dict(B=args.B, N=args.N, window=(args.t0, args.t1))
    if args.contract == "forwarding":
        svc = ForwardingService(rho=args.rho, a=args.a, b=args.b, **common)
    elif args.contract == "latency":
        svc = LatencyService(slots=args.slots, L=args.L, a=args.a, b=args.b, **common)
    else:
        svc = AvailabilityService(k=args.k, a=args.a, b=args.b, **common)

    trace = load_events_csv(args.csv)
    errs = svc.wf_errors(trace)
    if errs:
        print(json.dumps({"admissible": False, "errors": errs[:10]}, indent=2))
        sys.exit(1)

    from zkcontract.compiler import compile_program
    circ = compile_program(svc.program.formula, svc.p, public=args.public)
    env = svc.evidence(trace)
    z = circ.witness(env)
    os.makedirs(args.out, exist_ok=True)
    base = os.path.join(args.out, args.contract)
    write_r1cs(circ, base + ".r1cs")
    write_wtns(circ, z, base + ".wtns")
    print(json.dumps({
        "admissible": True,
        "sat_on_trace": svc.sat(trace),
        "circuit_accepts": circ.is_satisfied(z),
        "constraints": circ.num_constraints,
        "r1cs": base + ".r1cs",
        "wtns": base + ".wtns",
    }, indent=2))


if __name__ == "__main__":
    main()
