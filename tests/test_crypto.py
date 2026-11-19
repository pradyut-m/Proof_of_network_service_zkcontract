"""Poseidon, Baby Jubjub and EdDSA-Poseidon, native and in-circuit.

Reference vectors were produced with circomlibjs (buildPoseidonReference,
buildEddsa). Set CIRCOMLIBJS_NODE_DIR to a directory containing
node_modules/circomlibjs to also run the live cross-check.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import subprocess

import pytest

from zkcontract import babyjub
from zkcontract.builder import BN254_R, Builder
from zkcontract.poseidon import (hash_circuit, hash_many_circuit,
                                 hash_many_native, hash_native, pack_circuit,
                                 pack_native, parameters)

P = BN254_R

# circomlibjs poseidon(...) outputs
PVEC = [
    ([1, 2], 7853200120776062878684798364095072458815029376092732009249414926327459813530),
    ([0], 19014214495641488759237505126948346942972912379615652741039992445865937985820),
    ([1, 2, 3, 4, 5], 6183221330272524995739186171720101788151706631170188140075976616310159254464),
    (list(range(1, 17)), 9989051620750914585850546081941653841776809718687451684622678807385399211877),
    ([P - 1, 7], 21328391052510428911943117784894343167259213197724975655497158963443017780476),
]

# circomlibjs poseidon_constants.json entries (t = 3: C[0], C[-1], M[0][0]; t = 17: C[0])
C3_0 = 6745197990210204598374042828761989596302876299545964402857411729872131034734
C3_LAST = 13409242754315411433193860530743374419854094495153957441316635981078068351329
M3_00 = 7511745149465107256748700652201246547602992235352608707588321460060273774987
C17_0 = 21579410516734741630578831791708254656585702717204712919233299001262271512412

# Signatures produced by circomlibjs eddsa.signPoseidon
THEIRS = [
    {"A": ["15944627324083773346390189001500210680939402028015651549526524193195473201952",
           "17251889856797524237981285661279357764562574766148660962999867467495459148286"],
     "M": "1000",
     "R8": ["15313219544685672308946812429696291155828558322711454263750349958541811522550",
            "16618267529609758843227500779192171482100289439360114107227754431053804235099"],
     "S": "1953360930236018319714364591036743908035786310821812190833248622140069292336"},
    {"A": ["4044393282578688582896187440332443375392492214705434598936990660961068722040",
           "4862644268749425810567793658630502670008545397818408317392674122665460786971"],
     "M": "1001",
     "R8": ["1026413464846576450633624770442314339824622933443631783784331671780139770095",
            "12167053665405064828077880408210425821737542739819550828548765057927185618837"],
     "S": "877706176765894800492292900760054346355717182127835688054407718226265291687"},
]


# --------------------------------------------------------------- Poseidon
def test_constants_match_circomlib():
    C3, M3 = parameters(3)
    assert C3[0] == C3_0 and C3[-1] == C3_LAST and M3[0][0] == M3_00
    assert parameters(17)[0][0] == C17_0


@pytest.mark.parametrize("inputs,expected", PVEC)
def test_poseidon_vectors(inputs, expected):
    assert hash_native(inputs) == expected


@pytest.mark.parametrize("n", [1, 2, 5, 16])
def test_poseidon_circuit_matches_native(n):
    rng = random.Random(n)
    b = Builder()
    xs = [b.input(f"x{i}") for i in range(n)]
    out = hash_circuit(b, xs)
    c = b.finish()
    out = out.remap(c.perm)  # provisional -> final wire indices
    for _ in range(3):
        vals = [rng.randrange(P) for _ in range(n)]
        z = c.witness({f"x{i}": v for i, v in enumerate(vals)})
        assert c.is_satisfied(z)
        assert out.evaluate(z) == hash_native(vals)


def test_hash_many_and_packing():
    rng = random.Random(5)
    widths = [1, 32] * 20 + [7, 200, 3]
    vals = [rng.randrange(1 << w) for w in widths]
    b = Builder()
    xs = [b.input(f"x{i}", w) for i, w in enumerate(widths)]
    out = hash_many_circuit(b, pack_circuit(b, xs, widths))
    expected = hash_many_native(pack_native(vals, widths))
    b.assert_equal(out, b.const(expected), "check")
    c = b.finish()
    assert c.accepts({f"x{i}": v for i, v in enumerate(vals)})
    vals2 = list(vals)
    vals2[3] ^= 1
    assert not c.accepts({f"x{i}": v for i, v in enumerate(vals2)})


# ------------------------------------------------------------ Baby Jubjub
def test_curve_parameters():
    assert babyjub.on_curve(babyjub.BASE8)
    assert babyjub.mul(babyjub.BASE8, babyjub.L_ORDER) == babyjub.IDENTITY
    assert babyjub.L_ORDER.bit_length() == 251


def test_point_gadgets_match_native():
    rng = random.Random(7)
    b = Builder()
    px, py = b.input("px"), b.input("py")
    kbits = [b.input(f"k{i}", 1) for i in range(40)]
    var = babyjub.c_mul_var(b, kbits, (px, py), "mv")
    fix = babyjub.c_mul_fixed(b, kbits, babyjub.BASE8, "mf")
    s = babyjub.c_add(b, var, fix, "add")
    c = b.finish()
    for _ in range(3):
        Pt = babyjub.mul(babyjub.BASE8, rng.randrange(1, babyjub.L_ORDER))
        k = rng.randrange(1 << 40)
        env = {"px": Pt[0], "py": Pt[1]} | {f"k{i}": (k >> i) & 1 for i in range(40)}
        z = c.witness(env)
        assert c.is_satisfied(z)
        expect = babyjub.add(babyjub.mul(Pt, k), babyjub.mul(babyjub.BASE8, k))
        sx, sy = s[0].remap(c.perm), s[1].remap(c.perm)
        assert (sx.evaluate(z), sy.evaluate(z)) == expect


def test_alias_check_in_strict_decomposition():
    """Bits of x + p recompose to x mod p but must be rejected (no aliasing)."""
    n = P.bit_length()
    b = Builder()
    bits = [b.input(f"b{i}", 1) for i in range(n)]
    gt = b.bits_greater_than_const(bits, P - 1, "alias")
    b.assert_zero(gt, "alias")
    c = b.finish()
    x = 5
    assert c.accepts({f"b{i}": (x >> i) & 1 for i in range(n)})
    assert not c.accepts({f"b{i}": ((x + P) >> i) & 1 for i in range(n)})
    assert c.accepts({f"b{i}": ((P - 1) >> i) & 1 for i in range(n)})
    assert not c.accepts({f"b{i}": (P >> i) & 1 for i in range(n)})


# ----------------------------------------------------------------- EdDSA
def _verifier_circuit():
    b = Builder()
    A = (b.input("Ax", public=True), b.input("Ay", public=True))
    R8 = (b.input("R8x"), b.input("R8y"))
    S, M, e = b.input("S"), b.input("M"), b.input("e", 1)
    babyjub.c_verify(b, A, R8, S, M, e)
    return b.finish()


@pytest.fixture(scope="module")
def verifier():
    return _verifier_circuit()


def _env(A, M, sig, e=1):
    (rx, ry), s = sig
    return {"Ax": A[0], "Ay": A[1], "R8x": rx, "R8y": ry, "S": s, "M": M, "e": e}


def test_eddsa_native_roundtrip():
    a, A = babyjub.keygen(b"k")
    babyjub.validate_public_key(A)
    sig = babyjub.sign(a, 42)
    assert babyjub.verify(A, 42, sig)
    assert not babyjub.verify(A, 43, sig)
    assert not babyjub.verify(babyjub.keygen(b"other")[1], 42, sig)


def test_eddsa_circuit(verifier):
    a, A = babyjub.keygen(b"k")
    sig = babyjub.sign(a, 42)
    (rx, ry), s = sig
    assert verifier.accepts(_env(A, 42, sig))
    assert not verifier.accepts(_env(A, 43, sig))                        # wrong message
    assert not verifier.accepts(_env(babyjub.keygen(b"x")[1], 42, sig))  # wrong key
    assert not verifier.accepts(_env(A, 42, ((rx, ry), s + babyjub.L_ORDER)))  # malleability
    assert not verifier.accepts(_env(A, 42, ((rx, ry), (s + 1) % babyjub.L_ORDER)))
    assert not verifier.accepts(_env(A, 42, ((rx, (ry + 1) % P), s)))   # R8 off curve
    # Disabled slot with the dummy signature is satisfiable.
    assert verifier.accepts(_env(A, 42, (babyjub.IDENTITY, 0), e=0))


@pytest.mark.parametrize("v", THEIRS)
def test_circomlibjs_signatures_verify(verifier, v):
    A = (int(v["A"][0]), int(v["A"][1]))
    sig = ((int(v["R8"][0]), int(v["R8"][1])), int(v["S"]))
    M = int(v["M"])
    assert babyjub.verify(A, M, sig)
    assert verifier.accepts(_env(A, M, sig))
    assert not verifier.accepts(_env(A, M + 1, sig))


NODE_DIR = os.environ.get("CIRCOMLIBJS_NODE_DIR")


@pytest.mark.skipif(not (NODE_DIR and shutil.which("node")),
                    reason="set CIRCOMLIBJS_NODE_DIR for the live circomlibjs check")
def test_live_circomlibjs_accepts_our_signatures(tmp_path):
    sigs = []
    for i, M in enumerate([1, 2**200 + 7, P - 1]):
        a, A = babyjub.keygen(bytes([i]))
        (rx, ry), s = babyjub.sign(a, M)
        sigs.append({"A": [str(A[0]), str(A[1])], "M": str(M),
                     "R8": [str(rx), str(ry)], "S": str(s)})
    src = tmp_path / "sigs.json"
    src.write_text(json.dumps(sigs))
    script = tmp_path / "check.mjs"
    script.write_text(f"""
import {{ buildEddsa }} from "circomlibjs";
import fs from "fs";
const e = await buildEddsa(); const F = e.babyJub.F;
const s = JSON.parse(fs.readFileSync({json.dumps(str(src))}));
console.log(JSON.stringify(s.map(v => e.verifyPoseidon(F.e(v.M),
  {{R8: [F.e(v.R8[0]), F.e(v.R8[1])], S: BigInt(v.S)}}, [F.e(v.A[0]), F.e(v.A[1])]))));
""")
    shutil.copy(script, os.path.join(NODE_DIR, "zk_check.mjs"))
    out = subprocess.run(["node", "zk_check.mjs"], cwd=NODE_DIR, capture_output=True,
                         text=True, timeout=120)
    assert json.loads(out.stdout.strip()) == [True, True, True]
