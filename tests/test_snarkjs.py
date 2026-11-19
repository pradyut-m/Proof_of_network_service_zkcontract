"""End-to-end interoperability with snarkjs (skipped if snarkjs is not installed).

Set SNARKJS=/path/to/snarkjs, or have `snarkjs` on PATH.
"""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from zkcontract import compile_program
from zkcontract.contracts import forwarding
from zkcontract.export import write_r1cs, write_wtns

SNARKJS = os.environ.get("SNARKJS") or shutil.which("snarkjs")
pytestmark = pytest.mark.skipif(not SNARKJS, reason="snarkjs not available")


def run(*args, cwd):
    return subprocess.run([SNARKJS, *args], cwd=cwd, capture_output=True,
                          text=True, timeout=600)


@pytest.fixture(scope="module")
def ptau(tmp_path_factory):
    d = tmp_path_factory.mktemp("ptau")
    assert run("powersoftau", "new", "bn128", "10", "p0.ptau", cwd=d).returncode == 0
    assert run("powersoftau", "contribute", "p0.ptau", "p1.ptau", "--name=t",
               "-e=entropy", cwd=d).returncode == 0
    assert run("powersoftau", "prepare", "phase2", "p1.ptau", "final.ptau",
               cwd=d).returncode == 0
    return d / "final.ptau"


def test_r1cs_header_and_witness_check(tmp_path):
    c = compile_program(forwarding(B=32, rho=1000, a=1, b=4).formula)
    write_r1cs(c, str(tmp_path / "c.r1cs"))
    write_wtns(c, c.witness({"s": 4, "r": 3}), str(tmp_path / "good.wtns"))
    write_wtns(c, c.witness({"s": 4, "r": 2}), str(tmp_path / "bad.wtns"))
    info = run("r1cs", "info", "c.r1cs", cwd=tmp_path).stdout
    assert f"# of Constraints: {c.num_constraints}" in info
    assert f"# of Wires: {c.n_wires}" in info
    assert "WITNESS IS CORRECT" in run("wtns", "check", "c.r1cs", "good.wtns",
                                       cwd=tmp_path).stdout
    assert "WITNESS IS NOT CORRECT" in run("wtns", "check", "c.r1cs", "bad.wtns",
                                           cwd=tmp_path).stdout


@pytest.mark.parametrize("system", ["groth16", "plonk"])
def test_prove_and_verify(tmp_path, ptau, system):
    # One public input: snarkjs PLONK requires at least one.
    c = compile_program(forwarding(B=32, rho=1000, a=1, b=4).formula, public=["s"])
    write_r1cs(c, str(tmp_path / "c.r1cs"))
    write_wtns(c, c.witness({"s": 4, "r": 3}), str(tmp_path / "w.wtns"))
    write_wtns(c, c.witness({"s": 4, "r": 2}), str(tmp_path / "bad.wtns"))
    if system == "groth16":
        assert run("groth16", "setup", "c.r1cs", str(ptau), "k.zkey",
                   cwd=tmp_path).returncode == 0
    else:
        assert run("plonk", "setup", "c.r1cs", str(ptau), "k.zkey",
                   cwd=tmp_path).returncode == 0
    assert run("zkey", "export", "verificationkey", "k.zkey", "vk.json",
               cwd=tmp_path).returncode == 0
    assert run(system, "prove", "k.zkey", "w.wtns", "proof.json", "pub.json",
               cwd=tmp_path).returncode == 0
    out = run(system, "verify", "vk.json", "pub.json", "proof.json", cwd=tmp_path)
    assert "OK!" in out.stdout + out.stderr
    # A witness for a violated contract must not yield an accepted proof.
    r = run(system, "prove", "k.zkey", "bad.wtns", "pb.json", "pubb.json", cwd=tmp_path)
    if r.returncode == 0:
        out = run(system, "verify", "vk.json", "pubb.json", "pb.json", cwd=tmp_path)
        assert "OK!" not in out.stdout + out.stderr
