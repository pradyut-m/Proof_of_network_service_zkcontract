"""Sorting-network baseline for percentile guarantees (Section V-C, Table I).

The baseline sorts the N latencies with Batcher's odd-even merge sort and
checks the order statistic at the public position k = ceil(q N):

    l_(k) <= L.

Costing, as in the paper (hand-optimised, n = N public, no validity bits):

* inputs        : N (B+1)            range checks
* comparator    : B+2 (comparison with K = B) + 1 (min multiplexer) = B+3;
                  max = a + b - min is affine
* final check   : B+2 (comparison of l_(k) with L) + 1 (root)

    total = N (B+1) + S(N) (B+3) + B + 3,
    S(N)  = (log2^2 N - log2 N + 4) 2^(log2 N - 2) - 1   (N a power of two).

Using K = B in every comparator is sound because minima and maxima of
values in [0, 2^B) stay in [0, 2^B); the interval analysis of eq. (9) would
widen them, so this costing favours the baseline.
"""
from __future__ import annotations

import math
from typing import Sequence

from .builder import BN254_R, LC, Builder, Circuit


# ------------------------------------------------------- the network
def batcher_pairs(n: int) -> list[tuple[int, int]]:
    """Comparator list (i, j), i < j, of Batcher's odd-even merge sort for n = 2^m.

    After applying all comparators in order (min to i, max to j) the
    sequence is sorted ascending.
    """
    if n < 1 or n & (n - 1):
        raise ValueError("n must be a power of two")
    pairs: list[tuple[int, int]] = []
    p = 1
    while p < n:
        k = p
        while k >= 1:
            for j in range(k % p, n - k, 2 * k):
                for i in range(min(k, n - j - k)):
                    if (i + j) // (2 * p) == (i + j + k) // (2 * p):
                        pairs.append((i + j, i + j + k))
            k //= 2
        p *= 2
    return pairs


def comparator_count(n: int) -> int:
    """S(N) of the paper (closed form for N = 2^m)."""
    m = int(math.log2(n))
    if 1 << m != n:
        raise ValueError("n must be a power of two")
    if n == 1:
        return 0
    return (m * m - m + 4) * (1 << (m - 2)) - 1 if m >= 2 else 1


def sort_native(xs: Sequence[int]) -> list[int]:
    a = list(xs)
    for i, j in batcher_pairs(len(a)):
        if a[i] > a[j]:
            a[i], a[j] = a[j], a[i]
    return a


# ----------------------------------------------------------- circuit
def _cmp_le(b: Builder, x: LC, y: LC, B: int) -> LC:
    """Boolean [x <= y] for x, y in [0, 2^B): bits of y - x + 2^B (B+2 constraints)."""
    bits = b.to_bits(y - x + (1 << B), B + 1, "sort.comparison")
    return bits[B]


def percentile_sorting(N: int, B: int = 32, L: int = 1000, a: int = 19, b: int = 20,
                       p: int = BN254_R) -> Circuit:
    """Baseline circuit for: the (a/b)-percentile of N samples l_i is at most L."""
    if not (0 < a <= b):
        raise ValueError("need 0 < a <= b")
    if not (0 <= L < (1 << B)) or (1 << (B + 1)) > p:
        raise ValueError("L must be a B-bit constant and 2^(B+1) <= p")
    bd = Builder(p)
    xs: list[LC] = [bd.input(f"l{i}", B) for i in range(N)]
    for i, j in batcher_pairs(N):
        x, y = xs[i], xs[j]
        c = _cmp_le(bd, x, y, B)                 # c = [x <= y]
        lo = bd.mul_raw(c, x - y, "sort.mux") + y  # min(x, y)
        hi = x + y - lo                          # max(x, y), affine
        xs[i], xs[j] = lo, hi
    k = -(-a * N // b)                           # ceil(q N), public
    ok = _cmp_le(bd, xs[k - 1], bd.const(L), B)
    bd.emit(ok, bd.one, bd.one, "root")
    circ = bd.finish(root=ok)
    circ.meta["sorted_forms"] = [f.remap(circ.perm) for f in xs]
    circ.meta["k"] = k
    return circ


def predicted_sorting_constraints(N: int, B: int) -> int:
    return N * (B + 1) + comparator_count(N) * (B + 3) + B + 3
