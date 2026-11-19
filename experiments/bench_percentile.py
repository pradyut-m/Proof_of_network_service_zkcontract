"""Experiment 4: counting encoding vs Batcher sorting network for percentiles.

For each N, builds both circuits for "the 95th percentile of N B-bit
latencies is at most L" on the same satisfying data, reports constraint
counts and compile times and, if a powers-of-tau file and snarkjs are
given, measures Groth16 setup, proving and verification times and the
proof size.

Usage
-----
python experiments/bench_percentile.py --sizes 64 256 1024                 # counts only
python experiments/bench_percentile.py --sizes 32 64 128 --ptau pot18.ptau \
       --snarkjs $(which snarkjs) --repeat 5 --csv results.csv

The powers-of-tau power must satisfy 2^power >= constraints of the larger
(sorting) circuit; e.g. the public Hermez/Polygon `powersOfTau28_hez_final_XX.ptau`
files. Timings are wall-clock medians over --repeat runs, including snarkjs
start-up; report the hardware with the numbers.
"""
from __future__ import annotations

import argparse
import csv
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from zkcontract import compile_program  # noqa: E402
from zkcontract.baseline import percentile_sorting  # noqa: E402
from zkcontract.contracts import percentile  # noqa: E402
from zkcontract.export import write_r1cs, write_wtns  # noqa: E402


def timed(cmd: list[str], cwd: str) -> float:
    t = time.perf_counter()
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    dt = time.perf_counter() - t
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{r.stdout}\n{r.stderr}")
    return dt


def groth16(snarkjs: str, ptau: str, circ, z, workdir: str, repeat: int,
            node_dir: str | None = None) -> dict:
    write_r1cs(circ, os.path.join(workdir, "c.r1cs"))
    write_wtns(circ, z, os.path.join(workdir, "w.wtns"))
    setup = timed([snarkjs, "groth16", "setup", "c.r1cs", ptau, "k.zkey"], workdir)
    timed([snarkjs, "zkey", "export", "verificationkey", "k.zkey", "vk.json"], workdir)
    if node_dir:  # in-process timing with the snarkjs API (no Node start-up)
        import json
        import shutil
        shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "groth16_bench.mjs"), os.path.join(node_dir, "groth16_bench.mjs"))
        out = subprocess.run(["node", "groth16_bench.mjs", os.path.join(workdir, "k.zkey"),
                              os.path.join(workdir, "w.wtns"), os.path.join(workdir, "vk.json"),
                              str(repeat)], cwd=node_dir, capture_output=True, text=True,
                             check=True)
        res = json.loads(out.stdout.strip().splitlines()[-1])
        return {"setup_s": round(setup, 2), "prove_s": round(res["prove_ms_median"] / 1000, 3),
                "verify_ms": round(res["verify_ms_median"], 1), "peak_rss_mb": res["peak_rss_mb"],
                "proof_bytes": res["proof_bytes"]}
    prove = [timed([snarkjs, "groth16", "prove", "k.zkey", "w.wtns", "proof.json",
                    "pub.json"], workdir) for _ in range(repeat)]
    verify = [timed([snarkjs, "groth16", "verify", "vk.json", "pub.json", "proof.json"],
                    workdir) for _ in range(repeat)]
    return {"setup_s": round(setup, 2), "prove_s": round(statistics.median(prove), 3),
            "verify_s": round(statistics.median(verify), 3),
            "proof_json_bytes": os.path.getsize(os.path.join(workdir, "proof.json"))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[64, 256, 1024])
    ap.add_argument("--B", type=int, default=32)
    ap.add_argument("--L", type=int, default=10_000)
    ap.add_argument("--a", type=int, default=19)
    ap.add_argument("--b", type=int, default=20)
    ap.add_argument("--ptau", default=None)
    ap.add_argument("--snarkjs", default=None)
    ap.add_argument("--node-dir", default=None,
                    help="dir with node_modules/snarkjs: time prove/verify in-process")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--csv", default=None)
    args = ap.parse_args()

    rng = random.Random(0)
    rows = []
    for N in args.sizes:
        lat = [rng.randrange(args.L + 1) for _ in range(N)]  # all <= L: holds
        t0 = time.perf_counter()
        cnt = compile_program(percentile(N, args.B, args.L, args.a, args.b).formula,
                              public=["v0"])  # one public input (snarkjs PLONK needs >= 1)
        t1 = time.perf_counter()
        srt = percentile_sorting(N, args.B, args.L, args.a, args.b)
        t2 = time.perf_counter()
        env_c = {}
        for i, x in enumerate(lat):
            env_c[f"v{i}"], env_c[f"l{i}"] = 1, x
        env_s = {f"l{i}": x for i, x in enumerate(lat)}
        zc, zs = cnt.witness(env_c), srt.witness(env_s)
        assert cnt.is_satisfied(zc) and srt.is_satisfied(zs)
        for name, circ, z, ct in [("counting", cnt, zc, t1 - t0), ("sorting", srt, zs, t2 - t1)]:
            row = {"N": N, "encoding": name, "constraints": circ.num_constraints,
                   "compile_s": round(ct, 2)}
            if args.ptau and args.snarkjs:
                with tempfile.TemporaryDirectory() as d:
                    row |= groth16(args.snarkjs, os.path.abspath(args.ptau), circ, z, d,
                                   args.repeat, args.node_dir)
            rows.append(row)
            print(row, flush=True)
        ratio = rows[-1]["constraints"] / rows[-2]["constraints"]
        print(f"N={N}: sorting/counting constraint ratio = {ratio:.1f}x", flush=True)

    if args.csv:
        keys = sorted({k for r in rows for k in r}, key=lambda k: list(rows[0]).index(k)
                      if k in rows[0] else 99)
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    main()
