"""Command-line interface.

Examples
--------
python -m zkcontract forwarding --B 32 --rho 1000 --a 1 --b 100
python -m zkcontract percentile --N 1024 --B 32 --L 1000 --a 19 --b 20
python -m zkcontract availability --k 7373 --a 19 --b 20 --out build/ --public y0

With --out, writes <name>.r1cs and, if an example witness is requested with
--example, <name>.wtns for use with snarkjs.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time

from . import compile_program, predicted_constraints
from .contracts import availability, forwarding, percentile
from .export import write_r1cs, write_wtns


def _example_env(name, prog, args, rng):
    if name == "forwarding":
        s = min(args.rho, 1000)
        return {"s": s, "r": s}  # no loss: contract holds
    if name == "percentile":
        env = {}
        for i in range(args.N):
            env[f"v{i}"] = 1
            env[f"l{i}"] = rng.randrange(min(args.L + 1, 1 << args.B))
        return env
    return {f"y{i}": 1 for i in range(args.k)}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="zkcontract")
    ap.add_argument("contract", choices=["forwarding", "percentile", "availability"])
    ap.add_argument("--B", type=int, default=32)
    ap.add_argument("--rho", type=int, default=1000)
    ap.add_argument("--N", type=int, default=1024)
    ap.add_argument("--L", type=int, default=1000)
    ap.add_argument("--k", type=int, default=602)
    ap.add_argument("--a", type=int, default=None)
    ap.add_argument("--b", type=int, default=None)
    ap.add_argument("--public", nargs="*", default=[],
                    help="input names to make public (snarkjs PLONK needs >= 1)")
    ap.add_argument("--out", default=None, help="directory for .r1cs/.wtns")
    ap.add_argument("--example", action="store_true",
                    help="also write a satisfying example witness")
    ap.add_argument("--monitors", type=int, default=0,
                    help="build the full relation R_C with this many monitors (k)")
    ap.add_argument("--threshold", type=int, default=None,
                    help="signatures required (t, default k)")
    args = ap.parse_args(argv)

    if args.contract == "forwarding":
        prog = forwarding(args.B, args.rho, args.a or 1, args.b or 100)
    elif args.contract == "percentile":
        prog = percentile(args.N, args.B, args.L, args.a or 19, args.b or 20)
    else:
        prog = availability(args.k, args.a or 19, args.b or 20)

    if args.monitors:
        return _relation(args, prog)
    t0 = time.perf_counter()
    circ = compile_program(prog.formula, public=args.public)
    t1 = time.perf_counter()
    report = {
        "contract": prog.name,
        "constraints": circ.num_constraints,
        "predicted_eq11": predicted_constraints(prog.formula),
        "wires": circ.n_wires,
        "public_inputs": len(circ.public),
        "private_inputs": circ.num_private_inputs,
        "by_rule": dict(circ.stats),
        "compile_seconds": round(t1 - t0, 3),
    }
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        base = os.path.join(args.out, prog.name)
        write_r1cs(circ, base + ".r1cs")
        report["r1cs"] = base + ".r1cs"
        if args.example:
            env = _example_env(args.contract, prog, args, random.Random(0))
            z = circ.witness(env)
            assert circ.is_satisfied(z)
            write_wtns(circ, z, base + ".wtns")
            report["wtns"] = base + ".wtns"
    print(json.dumps(report, indent=2))


def _relation(args, prog) -> None:
    from . import babyjub
    from .relation import build_relation, statement_ctx
    k = args.monitors
    t = args.threshold or k
    t0 = time.perf_counter()
    rel = build_relation(prog, k=k, t=t)
    t1 = time.perf_counter()
    report = {"contract": prog.name, "monitors": k, "threshold": t,
              "constraints": rel.breakdown, "public_inputs": rel.circuit.public,
              "compile_seconds": round(t1 - t0, 3)}
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        base = os.path.join(args.out, prog.name + "_relation")
        write_r1cs(rel.circuit, base + ".r1cs")
        report["r1cs"] = base + ".r1cs"
        if args.example:
            env = _example_env(args.contract, prog, args, random.Random(0))
            keys = [babyjub.keygen(f"monitor-{j}".encode()) for j in range(k)]
            ctx = statement_ctx([1, 2, 3, 4, 5])
            M = rel.message(ctx, env)
            sigs = {j: babyjub.sign(keys[j][0], M) for j in range(t)}
            full = rel.full_env(env, ctx, [A for _, A in keys], sigs)
            z = rel.circuit.witness(full)
            assert rel.circuit.is_satisfied(z)
            write_wtns(rel.circuit, z, base + ".wtns")
            with open(base + "_public.json", "w") as fh:
                json.dump([str(full[n]) for n in rel.circuit.public], fh, indent=1)
            report["wtns"] = base + ".wtns"
            report["public_json"] = base + "_public.json"
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
