"""Reference integer semantics [[.]] and interval analysis I(.) (Section V-A).

This module is deliberately independent of the compiler: tests compare the
compiled circuit against these definitions.
"""
from __future__ import annotations

from math import ceil, log2
from typing import Mapping

from .lang import (Add, And, Atom, Const, Count, Forall, Formula, Implies,
                   Input, Le, Mul, Not, Scale, Sum, Term, Top, postorder)


# ------------------------------------------------------------ semantics
def evaluate(root: "Term | Formula", env: Mapping[str, int]) -> int:
    """[[t]] in Z for terms, [[phi]] in {0,1} for formulas.

    `env` maps input names to integers; each value must lie in
    [0, 2^width).
    """
    val: dict[int, int] = {}
    for node in postorder(root):
        if isinstance(node, Const):
            v = node.value
        elif isinstance(node, Input):
            v = env[node.name]
            if not (0 <= v < (1 << node.width)):
                raise ValueError(
                    f"input {node.name}={v} outside [0, 2^{node.width})")
        elif isinstance(node, Add):
            v = val[id(node.a)] + val[id(node.b)]
        elif isinstance(node, Scale):
            v = node.c * val[id(node.t)]
        elif isinstance(node, Mul):
            v = val[id(node.a)] * val[id(node.b)]
        elif isinstance(node, Sum):
            v = sum(val[id(t)] for t in node.terms)
        elif isinstance(node, Count):
            v = sum(val[id(f)] for f in node.formulas)
        elif isinstance(node, Top):
            v = 1
        elif isinstance(node, Atom):
            v = val[id(node.x)]
        elif isinstance(node, Le):
            v = int(val[id(node.a)] <= val[id(node.b)])
        elif isinstance(node, Not):
            v = 1 - val[id(node.f)]
        elif isinstance(node, And):
            v = val[id(node.a)] & val[id(node.b)]
        elif isinstance(node, Implies):
            v = int((not val[id(node.a)]) or val[id(node.b)])
        elif isinstance(node, Forall):
            v = int(all(val[id(f)] for f in node.formulas))
        else:  # pragma: no cover
            raise TypeError(type(node).__name__)
        val[id(node)] = v
    return val[id(root)]


# ------------------------------------------------------ interval analysis
def intervals(root: "Term | Formula") -> dict[int, tuple[int, int]]:
    """I(t) = [lo, hi] for every term node of the DAG (keyed by id)."""
    iv: dict[int, tuple[int, int]] = {}
    for node in postorder(root):
        if isinstance(node, Const):
            iv[id(node)] = (node.value, node.value)
        elif isinstance(node, Input):
            iv[id(node)] = (0, (1 << node.width) - 1)
        elif isinstance(node, Add):
            (a0, a1), (b0, b1) = iv[id(node.a)], iv[id(node.b)]
            iv[id(node)] = (a0 + b0, a1 + b1)
        elif isinstance(node, Scale):
            lo, hi = iv[id(node.t)]
            x, y = node.c * lo, node.c * hi
            iv[id(node)] = (min(x, y), max(x, y))  # hull{c lo, c hi}
        elif isinstance(node, Mul):
            (a0, a1), (b0, b1) = iv[id(node.a)], iv[id(node.b)]
            ps = (a0 * b0, a0 * b1, a1 * b0, a1 * b1)
            iv[id(node)] = (min(ps), max(ps))
        elif isinstance(node, Sum):
            iv[id(node)] = (sum(iv[id(t)][0] for t in node.terms),
                            sum(iv[id(t)][1] for t in node.terms))
        elif isinstance(node, Count):
            iv[id(node)] = (0, len(node.formulas))
    return iv


def comparison_width(lo1: int, hi1: int, lo2: int, hi2: int) -> int:
    """K of eq. (9) for t1 <= t2: D = max(hi2-lo1, hi1-lo2), K = ceil(log2(D+1)).

    Guarantees [[t2]] - [[t1]] in (-2^K, 2^K).
    """
    d = max(hi2 - lo1, hi1 - lo2)
    if d < 0:  # cannot happen for non-empty intervals; kept for safety
        d = 0
    k = (d).bit_length()  # == ceil(log2(d+1)) for integers d >= 0
    assert d < (1 << k) and (k == 0 or d >= (1 << (k - 1)))
    return k


def _ceil_log2(x: int) -> int:  # helper used in docs/tests
    return 0 if x <= 1 else ceil(log2(x))


class NotWellRanged(ValueError):
    """Raised when Definition 7 (well-rangedness) fails for the chosen p."""


def check_well_ranged(root: "Term | Formula", p: int) -> None:
    """Definition 7: 2^{B_j} <= p for inputs, 2^{K+1} <= p for comparisons."""
    iv = intervals(root)
    for node in postorder(root):
        if isinstance(node, Input) and (1 << node.width) > p:
            raise NotWellRanged(
                f"input {node.name}: 2^{node.width} > p")
        if isinstance(node, Le):
            lo1, hi1 = iv[id(node.a)]
            lo2, hi2 = iv[id(node.b)]
            k = comparison_width(lo1, hi1, lo2, hi2)
            if (1 << (k + 1)) > p:
                raise NotWellRanged(
                    f"comparison {node!r}: width K={k} needs 2^(K+1) <= p")
