"""The three case-study contracts of the paper (Sections III and VIII).

Parameters (rho, theta = a/b, L, q = a/b) are compile-time constants, as in
Section V-A; rational parameters are handled by cross-multiplication.
"""
from __future__ import annotations

from dataclasses import dataclass

from .lang import (COUNT, SUM, Atom, Formula, Input, inp)


@dataclass
class Program:
    """A compiled-ready contract program together with its evidence inputs."""

    name: str
    formula: Formula
    inputs: list[Input]


def forwarding(B: int = 32, rho: int = 1000, a: int = 1, b: int = 100) -> Program:
    """Example 1 / Section VIII-A: [s <= rho] => [(b-a) s <= b r].

    Evidence: counters s (packets sent) and r (packets received), B bits each.
    Contract: if the customer sent at most rho packets, at most a/b of them
    are lost, i.e. r >= (1 - a/b) s.
    """
    if not (0 < b and 0 <= a <= b):
        raise ValueError("need 0 <= a <= b, b > 0")
    s, r = inp("s", B), inp("r", B)
    assumption = s <= rho
    guarantee = (b - a) * s <= b * r
    return Program("forwarding", assumption.implies(guarantee), [s, r])


def percentile(N: int, B: int = 32, L: int = 1000, a: int = 19, b: int = 20) -> Program:
    """Eq. (13): (1 <= sum v_i) and (a * sum v_i <= b * #(v_i and l_i <= L)).

    Evidence: N slots (v_i, l_i) with validity bit v_i and B-bit latency l_i.
    Holds iff n = sum v_i >= 1 and the (a/b)-percentile of the valid samples
    is at most L (Lemma 3).
    """
    if not (0 < a <= b):
        raise ValueError("need 0 < a <= b")
    if not (0 <= L < (1 << B)):
        raise ValueError("L must be a B-bit constant")
    v = [inp(f"v{i}", 1) for i in range(N)]
    l = [inp(f"l{i}", B) for i in range(N)]
    n = SUM(v)
    good = COUNT([Atom(v[i]) & (l[i] <= L) for i in range(N)])
    phi = (1 <= n) & (a * n <= b * good)
    ins: list[Input] = []
    for i in range(N):
        ins += [v[i], l[i]]
    return Program("percentile", phi, ins)


def availability(k: int, a: int = 19, b: int = 20) -> Program:
    """Section VIII-A: a * k <= b * #(y_i), i.e. success fraction >= a/b.

    Evidence: k probe outcome bits y_i.
    """
    if not (0 < a <= b):
        raise ValueError("need 0 < a <= b")
    y = [inp(f"y{i}", 1) for i in range(k)]
    phi = a * k <= b * COUNT([Atom(t) for t in y])
    # `a * k` is a Python int; make the comparison explicit as Const <= Term.
    return Program("availability", phi, y)


# ------------------------------------------- closed forms from the paper
def paper_count_forwarding(B: int, rho: int, a: int, b: int) -> int:
    """2(B+1) + (K_A+2) + (K_G+2) + 1 (implies) + 1 (root)."""
    kA = max(rho, (1 << B) - 1 - rho).bit_length()
    kG = (b * ((1 << B) - 1)).bit_length()
    return 2 * (B + 1) + (kA + 2) + (kG + 2) + 1 + 1


def paper_count_percentile(N: int, B: int, a: int, b: int) -> int:
    """Eq. (14): N(2B+5) + K_f + K' + 6."""
    k_prime = max(N - 1, 1).bit_length()
    k_f = (b * N).bit_length()
    return N * (2 * B + 5) + k_f + k_prime + 6


def paper_count_availability(k: int, a: int, b: int) -> int:
    """k + K + 3 with D = max((b-a)k, ak)."""
    K = max((b - a) * k, a * k).bit_length()
    return k + K + 3
