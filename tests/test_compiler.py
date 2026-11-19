"""Tests of the compiler against Section V and the paper's tables."""
from __future__ import annotations

import itertools
import random

import numpy as np
import pytest

from zkcontract import (BN254_R, COUNT, FORALL, NOT, SUM, TRUE, Atom,
                        InadmissibleInput, NotWellRanged, compile_program,
                        evaluate, inp, predicted_constraints)
from zkcontract.contracts import (availability, forwarding,
                                  paper_count_availability,
                                  paper_count_forwarding,
                                  paper_count_percentile, percentile)
from zkcontract.lang import (Add, And, Formula, Implies, Le, Mul, Scale, Sum,
                             Term, postorder)


# ------------------------------------------------------------ helpers
def random_program(rng: random.Random, n_inputs: int = 4, max_width: int = 3,
                   depth: int = 3):
    xs = [inp(f"x{i}", rng.randint(1, max_width)) for i in range(n_inputs)]
    bools = [x for x in xs if x.width == 1]

    def term(d: int) -> Term:
        choices = ["const", "input"]
        if d > 0:
            choices += ["add", "scale", "mul", "sum", "count"]
        c = rng.choice(choices)
        if c == "const":
            return rng.randint(-3, 3) * TRUE_TERM
        if c == "input":
            return rng.choice(xs) + 0 if rng.random() < 0.2 else rng.choice(xs)
        if c == "add":
            return term(d - 1) + term(d - 1)
        if c == "scale":
            return rng.choice([-2, -1, 2, 3]) * term(d - 1)
        if c == "mul":
            a, b = term(d - 1), term(d - 1)
            return Mul(a, b)
        if c == "sum":
            return SUM([term(d - 1) for _ in range(rng.randint(0, 3))])
        return COUNT([formula(d - 1) for _ in range(rng.randint(0, 3))])

    def formula(d: int) -> Formula:
        choices = ["le", "top"] + (["atom"] if bools else [])
        if d > 0:
            choices += ["not", "and", "implies", "forall", "le"]
        c = rng.choice(choices)
        if c == "top":
            return TRUE
        if c == "atom":
            return Atom(rng.choice(bools))
        if c == "le":
            return term(max(d - 1, 0)) <= term(max(d - 1, 0))
        if c == "not":
            return NOT(formula(d - 1))
        if c == "and":
            return formula(d - 1) & formula(d - 1)
        if c == "implies":
            return formula(d - 1).implies(formula(d - 1))
        return FORALL([formula(d - 1) for _ in range(rng.randint(0, 3))])

    return formula(depth), xs


# A constant term "1" usable as c*1 inside random programs.
from zkcontract.lang import Const  # noqa: E402

TRUE_TERM = Const(1)


def random_env(rng: random.Random, xs) -> dict[str, int]:
    return {x.name: rng.randrange(1 << x.width) for x in xs}


# -------------------------------------------- counts vs the paper's numbers
def test_forwarding_count_is_143():
    phi = forwarding(B=32, rho=1000, a=1, b=100).formula
    c = compile_program(phi)
    assert c.num_constraints == 143
    assert c.num_constraints == predicted_constraints(phi)
    assert c.num_constraints == paper_count_forwarding(32, 1000, 1, 100)


@pytest.mark.parametrize("k,expected", [
    (602, 619), (1204, 1222), (2038, 2057), (4076, 4096),
    (7373, 7394), (14746, 14768), (27889, 27912), (55777, 55801),
])
def test_availability_counts_match_table_II(k, expected):
    phi = availability(k).formula
    c = compile_program(phi)
    assert c.num_constraints == expected
    assert expected == paper_count_availability(k, 19, 20)
    assert c.num_constraints == predicted_constraints(phi)


@pytest.mark.parametrize("N,expected", [(2**10, 70_687), (2**14, 1_130_535)])
def test_percentile_counts_match_table_I(N, expected):
    phi = percentile(N).formula
    c = compile_program(phi)
    assert c.num_constraints == expected
    assert expected == paper_count_percentile(N, 32, 19, 20)
    assert c.num_constraints == predicted_constraints(phi)


def test_table_I_large_N_closed_form():
    # N = 2^17 and 2^20 are checked via the closed form (14) only.
    assert paper_count_percentile(2**17, 32, 19, 20) == 9_044_013
    assert paper_count_percentile(2**20, 32, 19, 20) == 72_351_795


# ------------------------------------------- Proposition 3 on random programs
def test_proposition_3_random_programs():
    rng = random.Random(1)
    for _ in range(400):
        phi, _ = random_program(rng)
        c = compile_program(phi)
        assert c.num_constraints == predicted_constraints(phi)


# ----------------------------------------------- Theorem 5 (b) and (c)
def _check_theorem5(phi, xs, env, p):
    c = compile_program(phi, p)
    z = c.witness(env)
    # (b): Q^- holds, and every wire form equals the image of the semantics.
    for i, k in enumerate(c.constraints[:-1]):
        assert k.a.evaluate(z) * k.b.evaluate(z) % p == k.c.evaluate(z), (i, k.rule)
    for node in postorder(phi):
        sem = evaluate(node, env)
        if isinstance(node, Term):
            assert c.term_forms[id(node)].evaluate(z) == sem % p
        else:
            v = c.formula_forms[id(node)].evaluate(z)
            assert v in (0, 1) and v == sem
    # (c): the full system (with root) is satisfied iff [[phi]] = 1.
    assert c.is_satisfied(z) == bool(evaluate(phi, env))
    assert c.accepts(env) == bool(evaluate(phi, env))


def test_theorem5_random_programs_bn254():
    rng = random.Random(2)
    checked = 0
    for _ in range(300):
        phi, xs = random_program(rng)
        for _ in range(5):
            _check_theorem5(phi, xs, random_env(rng, xs), BN254_R)
            checked += 1
    assert checked == 1500


def test_theorem5_random_programs_small_prime():
    """Small field: wraparound happens inside ring operations and must be harmless."""
    rng = random.Random(3)
    p = 2**13 - 1  # 8191, prime
    done = 0
    while done < 300:
        phi, xs = random_program(rng, max_width=2)
        try:
            compile_program(phi, p)
        except NotWellRanged:
            continue
        for _ in range(5):
            _check_theorem5(phi, xs, random_env(rng, xs), p)
        done += 1


def test_contracts_semantics():
    rng = random.Random(4)
    fwd = forwarding(B=16, rho=50, a=1, b=4)
    cf = compile_program(fwd.formula)
    for _ in range(300):
        env = {"s": rng.randrange(80), "r": rng.randrange(80)}
        assert cf.accepts(env) == bool(evaluate(fwd.formula, env))
    # Example 1: s=4, r=3, loss 1/4 -> holds for theta = 1/4, fails for 1/10.
    assert compile_program(forwarding(16, 10, 1, 4).formula).accepts({"s": 4, "r": 3})
    assert not compile_program(forwarding(16, 10, 1, 10).formula).accepts({"s": 4, "r": 3})

    pct = percentile(N=10, B=8, L=20, a=9, b=10)
    cp = compile_program(pct.formula)
    # Paper example (Section 7.3 of the proposal): 90th percentile = 40 > 20.
    lat = [12, 13, 15, 40, 9, 11, 14, 60, 10, 12]
    env = {}
    for i, x in enumerate(lat):
        env[f"v{i}"], env[f"l{i}"] = 1, x
    assert not cp.accepts(env)
    assert compile_program(percentile(10, 8, 45, 9, 10).formula).accepts(env)
    # n = 0 must be rejected (non-emptiness conjunct of eq. (13)).
    empty = {k: 0 for k in env}
    assert not cp.accepts(empty)
    for _ in range(300):
        env = {}
        for i in range(10):
            env[f"v{i}"], env[f"l{i}"] = rng.randrange(2), rng.randrange(40)
        assert cp.accepts(env) == bool(evaluate(pct.formula, env))
        n = sum(env[f"v{i}"] for i in range(10))
        valid = sorted(env[f"l{i}"] for i in range(10) if env[f"v{i}"])
        if n:
            k = -(-9 * n // 10)  # ceil(qn)
            assert cp.accepts(env) == (valid[k - 1] <= 20)  # Lemma 3


# ---------------------------------------- Theorem 5(a): inadmissible inputs
def test_inadmissible_inputs_rejected():
    c = compile_program(forwarding(B=8, rho=10, a=1, b=4).formula)
    with pytest.raises(InadmissibleInput):
        c.witness({"s": 256, "r": 0})
    assert not c.accepts({"s": -1, "r": 0})


# --------------------------------------------------- Definition 7
def test_not_well_ranged_is_refused():
    x = inp("x", 4)
    with pytest.raises(NotWellRanged):
        compile_program(x <= 3, p=31)  # K = 4 needs 2^5 = 32 <= p
    compile_program(x <= 3, p=37)


# ------------------------------- exhaustive check over a tiny field (p = 13)
_GRIDS: dict = {}


def _grid(p, m):
    if (p, m) not in _GRIDS:
        _GRIDS[(p, m)] = np.array(list(itertools.product(range(p), repeat=m)),
                                  dtype=np.int64)
    return _GRIDS[(p, m)]


def _solutions(circ, input_vals):
    """Count all z in F_p^{n_wires-1-|inputs|} satisfying Q^- and Q (vectorised)."""
    p = circ.p
    in_wires = [w for (w, _) in circ.inputs.values()]
    aux = [w for w in range(1, circ.n_wires) if w not in in_wires]
    grid = _grid(p, len(aux))
    Z = np.zeros((len(grid), circ.n_wires), dtype=np.int64)
    Z[:, 0] = 1
    for w, v in zip(in_wires, input_vals):
        Z[:, w] = v
    Z[:, aux] = grid

    def ev(lc):
        acc = np.zeros(len(Z), dtype=np.int64)
        for w, cf in lc.terms.items():
            acc = (acc + cf * Z[:, w]) % p
        return acc

    ok = np.ones(len(Z), dtype=bool)
    for k in circ.constraints[:-1]:
        ok &= (ev(k.a) * ev(k.b)) % p == ev(k.c)
    root = circ.constraints[-1]
    ok_full = ok & ((ev(root.a) * ev(root.b)) % p == ev(root.c))
    return int(ok.sum()), int(ok_full.sum())


def test_exhaustive_uniqueness_tiny_field():
    """Every input in F_13^2 and every aux assignment in F_13^5 (24M points).

    Verifies Theorem 5 completely for this program: inadmissible inputs have
    no solution, admissible inputs have exactly one solution of Q^-, and Q is
    satisfiable iff [[phi]] = 1.
    """
    p = 13
    x, y = inp("x", 1), inp("y", 1)
    phi = (x <= y).implies(x + y <= 1)
    circ = compile_program(phi, p)
    n_aux = circ.n_wires - 1 - 2
    assert n_aux == 5
    for vx in range(p):
        for vy in range(p):
            minus, full = _solutions(circ, (vx, vy))
            if vx in (0, 1) and vy in (0, 1):
                assert minus == 1
                assert full == evaluate(phi, {"x": vx, "y": vy})
            else:
                assert minus == 0 and full == 0


# -------------------------------------------------------------- sharing
def test_shared_subterm_compiled_once():
    x = inp("x", 3)
    t = Mul(x, x)              # one product node used twice
    phi = (t <= 20) & (1 <= t)
    c = compile_program(phi)
    assert c.stats["product"] == 1
    assert c.num_constraints == predicted_constraints(phi)
