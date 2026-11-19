"""The full relation R_C of eq. (15): contract + evidence hash + monitor signatures."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from zkcontract import babyjub
from zkcontract.compiler import predicted_constraints
from zkcontract.contracts import availability, forwarding, percentile
from zkcontract.export import write_r1cs, write_wtns
from zkcontract.relation import build_relation, statement_ctx

KEYS = [babyjub.keygen(bytes([j])) for j in range(3)]
PKS = [A for _, A in KEYS]
CTX = statement_ctx([1, 7, 1000, 1, 100, 42, 7, 2026111210])
GOOD = {"s": 1000, "r": 995}   # 0.5% loss <= 1%
BAD = {"s": 1000, "r": 900}    # 10% loss


def sign_all(rel, env, ctx, who):
    M = rel.message(ctx, env)
    return {j: babyjub.sign(KEYS[j][0], M) for j in who}


@pytest.fixture(scope="module")
def rel23():
    return build_relation(forwarding(32, 1000, 1, 100), k=3, t=2)


def test_breakdown_single_monitor():
    rel = build_relation(forwarding(32, 1000, 1, 100), k=1, t=1)
    bd = rel.breakdown
    assert bd["contract"] == 143 == predicted_constraints(rel.program.formula)
    assert bd["signatures"] == 6407
    assert bd["total"] == rel.circuit.num_constraints == sum(
        v for k, v in bd.items() if k != "total")
    assert rel.circuit.public == ["ctx", "pk0_x", "pk0_y"]


def test_threshold_two_of_three(rel23):
    c = rel23.circuit
    for who in [(0, 1), (0, 2), (1, 2), (0, 1, 2)]:
        assert c.accepts(rel23.full_env(GOOD, CTX, PKS, sign_all(rel23, GOOD, CTX, who)))
    for who in [(), (0,), (2,)]:
        assert not c.accepts(rel23.full_env(GOOD, CTX, PKS, sign_all(rel23, GOOD, CTX, who)))


def test_attacks_rejected(rel23):
    c = rel23.circuit
    sigs = sign_all(rel23, GOOD, CTX, (0, 1))
    # Contract violated although the monitors signed the (true) evidence.
    assert not c.accepts(rel23.full_env(BAD, CTX, PKS, sign_all(rel23, BAD, CTX, (0, 1))))
    # Evidence altered after signing.
    assert not c.accepts(rel23.full_env({"s": 999, "r": 995}, CTX, PKS, sigs))
    # Signatures bound to another statement / epoch.
    assert not c.accepts(rel23.full_env(GOOD, CTX + 1, PKS, sigs))
    # One monitor's signature replayed in another monitor's slot.
    assert not c.accepts(rel23.full_env(GOOD, CTX, PKS, {0: sigs[0], 1: sigs[0]}))
    # Keys substituted by the prover (verifier fixes the public keys).
    other = [babyjub.keygen(b"x")[1], PKS[1], PKS[2]]
    assert not c.accepts(rel23.full_env(GOOD, CTX, other, sigs))


def test_other_contracts_in_relation():
    av = build_relation(availability(20, 19, 20), k=1, t=1)
    env = {f"y{i}": 1 for i in range(20)}
    env["y3"] = 0                                   # 19/20 succeed: holds
    sig = sign_all(av, env, CTX, (0,))
    assert av.circuit.accepts(av.full_env(env, CTX, PKS[:1], sig))
    env2 = dict(env, y4=0)                          # 18/20: fails
    assert not av.circuit.accepts(av.full_env(env2, CTX, PKS[:1], sign_all(av, env2, CTX, (0,))))

    pc = build_relation(percentile(8, 16, 50, 3, 4), k=1, t=1)
    env = {}
    for i, d in enumerate([10, 20, 30, 40, 60, 70, 80, 90]):
        env[f"v{i}"], env[f"l{i}"] = 1, d
    # 75th percentile = 6th smallest = 70 > 50: violated
    assert not pc.circuit.accepts(pc.full_env(env, CTX, PKS[:1], sign_all(pc, env, CTX, (0,))))
    env["l4"] = env["l5"] = 45                      # now 6th smallest = 45 <= 50
    assert pc.circuit.accepts(pc.full_env(env, CTX, PKS[:1], sign_all(pc, env, CTX, (0,))))


SNARKJS = os.environ.get("SNARKJS") or shutil.which("snarkjs")


@pytest.mark.skipif(not (SNARKJS and os.environ.get("RUN_SLOW")),
                    reason="set SNARKJS and RUN_SLOW=1 (needs a 2^13 powers-of-tau, ~3 min)")
def test_groth16_full_relation(tmp_path):
    def run(*a):
        return subprocess.run([SNARKJS, *a], cwd=tmp_path, capture_output=True,
                              text=True, timeout=1200)
    rel = build_relation(forwarding(32, 1000, 1, 100), k=1, t=1)
    c = rel.circuit
    write_r1cs(c, str(tmp_path / "r.r1cs"))
    write_wtns(c, c.witness(rel.full_env(GOOD, CTX, PKS[:1], sign_all(rel, GOOD, CTX, (0,)))),
               str(tmp_path / "w.wtns"))
    for args in [("powersoftau", "new", "bn128", "13", "a.ptau"),
                 ("powersoftau", "contribute", "a.ptau", "b.ptau", "--name=x", "-e=y"),
                 ("powersoftau", "prepare", "phase2", "b.ptau", "c.ptau"),
                 ("groth16", "setup", "r.r1cs", "c.ptau", "k.zkey"),
                 ("zkey", "export", "verificationkey", "k.zkey", "vk.json"),
                 ("groth16", "prove", "k.zkey", "w.wtns", "proof.json", "pub.json")]:
        assert run(*args).returncode == 0, args
    out = run("groth16", "verify", "vk.json", "pub.json", "proof.json")
    assert "OK!" in out.stdout + out.stderr
