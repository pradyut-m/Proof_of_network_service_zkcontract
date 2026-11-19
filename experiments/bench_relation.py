"""Table V benchmark: Groth16 setup, proving and verification of the relation R_C.

For each configuration, builds R_C (contract + evidence hash + t monitor
signatures), writes .r1cs/.wtns, runs `snarkjs groth16 setup` (timed, CLI)
and then times proving and verification in-process with the snarkjs API
(experiments/groth16_bench.mjs; median of --repeat runs after one warm-up,
excluding Node start-up). Also records the in-process peak resident memory.

Usage
-----
python experiments/bench_relation.py --ptau pot.ptau --node-dir <dir with node_modules/snarkjs> \
    --configs forwarding:1 forwarding:2 forwarding:3 availability:7373:1 percentile:1024:1 \
    --repeat 5 --csv table5.csv

Config syntax: forwarding:<t> | availability:<k>:<t> | percentile:<N>:<t>
(t monitors, all of which sign, i.e. k_monitors = t).
The powers-of-tau power must satisfy 2^power > constraints + public inputs.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from zkcontract import babyjub  # noqa: E402
from zkcontract.contracts import availability, forwarding, percentile  # noqa: E402
from zkcontract.export import write_r1cs, write_wtns  # noqa: E402
from zkcontract.relation import build_relation, statement_ctx  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def parse(cfg: str):
    parts = cfg.split(":")
    rng = random.Random(0)
    if parts[0] == "forwarding":
        t = int(parts[1])
        return f"forwarding_t{t}", forwarding(32, 1000, 1, 100), t, {"s": 1000, "r": 995}
    if parts[0] == "availability":
        k, t = int(parts[1]), int(parts[2])
        env = {f"y{i}": 1 for i in range(k)}
        return f"availability_k{k}_t{t}", availability(k, 19, 20), t, env
    if parts[0] == "percentile":
        N, t = int(parts[1]), int(parts[2])
        env = {}
        for i in range(N):
            env[f"v{i}"], env[f"l{i}"] = 1, rng.randrange(1001)
        return f"percentile_N{N}_t{t}", percentile(N, 32, 1000, 19, 20), t, env
    raise ValueError(cfg)


def hardware() -> dict:
    cpu = "unknown"
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    mem_gb = None
    try:
        with open("/proc/meminfo") as fh:
            mem_gb = round(int(fh.readline().split()[1]) / 2**20, 1)
    except OSError:
        pass
    node = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
    return {"cpu": cpu, "cores": os.cpu_count(), "ram_gb": mem_gb,
            "os": f"{platform.system()} {platform.release()}", "node": node,
            "python": platform.python_version()}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", nargs="+", required=True)
    ap.add_argument("--ptau", required=True)
    ap.add_argument("--node-dir", required=True, help="directory containing node_modules/snarkjs")
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--csv", default=None)
    args = ap.parse_args()

    snarkjs = os.path.join(args.node_dir, "node_modules", ".bin", "snarkjs")
    shutil.copy(os.path.join(HERE, "groth16_bench.mjs"),
                os.path.join(args.node_dir, "groth16_bench.mjs"))
    hw = hardware()
    print(json.dumps({"hardware": hw}), flush=True)
    ctx = statement_ctx([1, 2, 3, 4, 5, 6, 7, 8])
    rows = []
    for cfg in args.configs:
        name, prog, t, env = parse(cfg)
        t0 = time.perf_counter()
        rel = build_relation(prog, k=t, t=t)
        keys = [babyjub.keygen(f"monitor-{j}".encode()) for j in range(t)]
        M = rel.message(ctx, env)
        sigs = {j: babyjub.sign(keys[j][0], M) for j in range(t)}
        z = rel.circuit.witness(rel.full_env(env, ctx, [A for _, A in keys], sigs))
        assert rel.circuit.is_satisfied(z)
        build_s = time.perf_counter() - t0
        with tempfile.TemporaryDirectory() as d:
            write_r1cs(rel.circuit, os.path.join(d, "c.r1cs"))
            write_wtns(rel.circuit, z, os.path.join(d, "w.wtns"))
            t0 = time.perf_counter()
            r = subprocess.run([snarkjs, "groth16", "setup", "c.r1cs",
                                os.path.abspath(args.ptau), "k.zkey"],
                               cwd=d, capture_output=True, text=True)
            setup_s = time.perf_counter() - t0
            if r.returncode != 0:
                raise RuntimeError(r.stdout + r.stderr)
            subprocess.run([snarkjs, "zkey", "export", "verificationkey", "k.zkey", "vk.json"],
                           cwd=d, check=True, capture_output=True)
            out = subprocess.run(["node", "groth16_bench.mjs", os.path.join(d, "k.zkey"),
                                  os.path.join(d, "w.wtns"), os.path.join(d, "vk.json"),
                                  str(args.repeat)],
                                 cwd=args.node_dir, capture_output=True, text=True, check=True)
            res = json.loads(out.stdout.strip().splitlines()[-1])
        row = {"config": name, "t": t, **{k: v for k, v in rel.breakdown.items()},
               "build_witness_s": round(build_s, 2), "setup_s": round(setup_s, 2),
               **{k: round(v, 1) if isinstance(v, float) else v for k, v in res.items()}}
        rows.append(row)
        print(json.dumps(row), flush=True)
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        with open(os.path.splitext(args.csv)[0] + "_hardware.json", "w") as fh:
            json.dump(hw, fh, indent=1)


if __name__ == "__main__":
    main()
