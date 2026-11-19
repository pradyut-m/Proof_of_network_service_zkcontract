"""Poseidon over the BN254 scalar field, compatible with circomlib/circomlibjs.

Parameters follow circomlib: S-box x^5, R_F = 8 full rounds, R_P from the
table below for width t = number of inputs + 1, initial state [0, inputs],
output state[0]. Round constants and the Cauchy MDS matrix are generated
with the Grain LFSR procedure of the Poseidon paper (Grassi et al.,
USENIX Security 2021), i.e. the reference script `generate_parameters_grain`
invoked as `1 0 254 t 8 R_P p`; they are regenerated here, not copied.
Tests compare outputs with circomlibjs.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Sequence

from .builder import BN254_R, LC, Builder

R_F = 8
R_P_TABLE = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]  # t = 2..17
MAX_INPUTS = len(R_P_TABLE)  # 16


def rounds(t: int) -> tuple[int, int]:
    if not (2 <= t <= MAX_INPUTS + 1):
        raise ValueError("Poseidon width t must be in [2, 17]")
    return R_F, R_P_TABLE[t - 2]


# ----------------------------------------------------- Grain LFSR constants
class _Grain:
    def __init__(self, n: int, t: int, r_f: int, r_p: int):
        def bits(v: int, k: int) -> list[int]:
            return [int(c) for c in bin(v)[2:].zfill(k)]

        # field = 1 (prime field), sbox = 0 (x^alpha)
        self.s = (bits(1, 2) + bits(0, 4) + bits(n, 12) + bits(t, 12)
                  + bits(r_f, 10) + bits(r_p, 10) + [1] * 30)
        assert len(self.s) == 80
        for _ in range(160):
            self._step()

    def _step(self) -> int:
        s = self.s
        nb = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0]
        s.pop(0)
        s.append(nb)
        return nb

    def bit(self) -> int:
        """Self-shrinking output: take pairs (a, b); output b iff a = 1."""
        while True:
            a = self._step()
            b = self._step()
            if a == 1:
                return b

    def integer(self, n: int) -> int:
        v = 0
        for _ in range(n):
            v = (v << 1) | self.bit()  # most significant bit first
        return v


@lru_cache(maxsize=None)
def parameters(t: int, p: int = BN254_R) -> tuple[tuple[int, ...], tuple[tuple[int, ...], ...]]:
    """(round constants C of length (R_F+R_P)*t, MDS matrix M as rows)."""
    r_f, r_p = rounds(t)
    n = p.bit_length()
    g = _Grain(n, t, r_f, r_p)
    consts = []
    for _ in range((r_f + r_p) * t):
        v = g.integer(n)
        while v >= p:
            v = g.integer(n)
        consts.append(v)
    while True:
        xs_ys = [g.integer(n) % p for _ in range(2 * t)]
        while len(set(xs_ys)) != 2 * t:
            xs_ys = [g.integer(n) % p for _ in range(2 * t)]
        xs, ys = xs_ys[:t], xs_ys[t:]
        if all((x + y) % p for x in xs for y in ys):
            break
    mds = tuple(tuple(pow((xs[i] + ys[j]) % p, p - 2, p) for j in range(t))
                for i in range(t))
    return tuple(consts), mds


# ------------------------------------------------------- native permutation
def permute(state: Sequence[int], p: int = BN254_R) -> list[int]:
    t = len(state)
    r_f, r_p = rounds(t)
    C, M = parameters(t, p)
    s = [x % p for x in state]
    for r in range(r_f + r_p):
        s = [(x + C[r * t + i]) % p for i, x in enumerate(s)]
        if r < r_f // 2 or r >= r_f // 2 + r_p:
            s = [pow(x, 5, p) for x in s]
        else:
            s[0] = pow(s[0], 5, p)
        s = [sum(M[i][j] * s[j] for j in range(t)) % p for i in range(t)]
    return s


def hash_native(inputs: Sequence[int], p: int = BN254_R) -> int:
    """circomlib Poseidon(inputs) for 1 <= len(inputs) <= 16."""
    if not (1 <= len(inputs) <= MAX_INPUTS):
        raise ValueError("Poseidon takes 1..16 inputs")
    return permute([0, *inputs], p)[0]


# ------------------------------------------------------------- circuit
def _pow5(b: Builder, x: LC, rule: str) -> LC:
    x2 = b.mul(x, x, rule)
    x4 = b.mul(x2, x2, rule)
    return b.mul(x4, x, rule)


def hash_circuit(b: Builder, inputs: Sequence[LC], rule: str = "poseidon") -> LC:
    """In-circuit Poseidon: 3 constraints per S-box, i.e. 3(R_F*t + R_P)."""
    t = len(inputs) + 1
    r_f, r_p = rounds(t)
    C, M = parameters(t, b.p)
    s: list[LC] = [b.zero, *inputs]
    for r in range(r_f + r_p):
        s = [x + C[r * t + i] for i, x in enumerate(s)]
        if r < r_f // 2 or r >= r_f // 2 + r_p:
            s = [_pow5(b, x, rule) for x in s]
        else:
            s[0] = _pow5(b, s[0], rule)
        s = [LC.sum_of(b.p, ((s[j], M[i][j]) for j in range(t))) for i in range(t)]
    return s[0]


def hash_constraints(n_inputs: int) -> int:
    t = n_inputs + 1
    r_f, r_p = rounds(t)
    return 3 * (r_f * t + r_p)


# --------------------------------------------- hashing long vectors
# Long vectors are hashed by a fixed-length chain: acc_0 = 0,
# acc_{i+1} = Poseidon(acc_i, chunk_i) with chunks of `rate` elements, the
# last chunk zero-padded, and the element count absorbed first. For a fixed
# length this is collision resistant if Poseidon is.
DEFAULT_RATE = 15  # Poseidon width t = 17


def chain_rate(n: int) -> int:
    """Chunk size used for a vector of n elements (Poseidon width rate + 2)."""
    return min(DEFAULT_RATE, max(1, n))


def hash_many_native(xs: Sequence[int], rate: int | None = None,
                     p: int = BN254_R) -> int:
    rate = rate or chain_rate(len(xs))
    acc = hash_native([len(xs)], p)
    for i in range(0, max(len(xs), 1), rate):
        chunk = list(xs[i:i + rate])
        chunk += [0] * (rate - len(chunk))
        acc = hash_native([acc, *chunk], p)
    return acc


def hash_many_circuit(b: Builder, xs: Sequence[LC], rate: int | None = None,
                      rule: str = "poseidon") -> LC:
    rate = rate or chain_rate(len(xs))
    acc = b.const(hash_native([len(xs)], b.p))
    for i in range(0, max(len(xs), 1), rate):
        chunk = list(xs[i:i + rate])
        chunk += [b.zero] * (rate - len(chunk))
        acc = hash_circuit(b, [acc, *chunk], rule)
    return acc


# ------------------------------------------------ packing typed values
def pack_plan(widths: Sequence[int], p: int = BN254_R) -> list[list[tuple[int, int]]]:
    """Group values into field elements: lists of (index, bit offset).

    Each element holds at most bitlen(p) - 1 bits, so packing is injective
    for values that are already range-checked to their widths.
    """
    cap = p.bit_length() - 1
    plan: list[list[tuple[int, int]]] = [[]]
    used = 0
    for i, w in enumerate(widths):
        if w is None or w > cap:
            raise ValueError("only range-checked values narrower than the field can be packed")
        if used + w > cap:
            plan.append([])
            used = 0
        plan[-1].append((i, used))
        used += w
    return [g for g in plan if g]


def pack_native(values: Sequence[int], widths: Sequence[int], p: int = BN254_R) -> list[int]:
    return [sum(values[i] << off for i, off in grp) % p for grp in pack_plan(widths, p)]


def pack_circuit(b: Builder, values: Sequence[LC], widths: Sequence[int]) -> list[LC]:
    return [LC.sum_of(b.p, ((values[i], 1 << off) for i, off in grp))
            for grp in pack_plan(widths, b.p)]
