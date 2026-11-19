"""Baby Jubjub (twisted Edwards curve over the BN254 scalar field) and
EdDSA-Poseidon, compatible with circomlib/circomlibjs.

Curve: a x^2 + y^2 = 1 + d x^2 y^2 with a = 168700, d = 168696. Base8 generates
the prime-order subgroup of order L. A signature (R8, S) on a field element M
under public key A is valid iff R8 and A are on the curve, S < L and

        S * Base8 = R8 + (8 h) * A,   h = Poseidon(R8.x, R8.y, A.x, A.y, M),

which is exactly circomlibjs `eddsa.verifyPoseidon`.
"""
from __future__ import annotations

import hashlib
from typing import Sequence

from .builder import BN254_R, LC, Builder
from .poseidon import hash_circuit, hash_native

P = BN254_R
A_COEF = 168700
D_COEF = 168696
BASE8 = (5299619240641551281634865583518297030282874472190772894086521144482721001553,
         16950150798460657717958625567821834550301663161624707787222815936182638968203)
L_ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041
IDENTITY = (0, 1)
S_BITS = L_ORDER.bit_length()  # 251

Point = tuple[int, int]


# ============================================================== native
def on_curve(Pt: Point) -> bool:
    x, y = Pt[0] % P, Pt[1] % P
    x2, y2 = x * x % P, y * y % P
    return (A_COEF * x2 + y2) % P == (1 + D_COEF * x2 * y2) % P


def add(P1: Point, P2: Point) -> Point:
    x1, y1 = P1
    x2, y2 = P2
    beta = x1 * y2 % P
    gamma = y1 * x2 % P
    delta = (y1 - A_COEF * x1) * (x2 + y2) % P
    tau = beta * gamma % P
    x3 = (beta + gamma) * pow(1 + D_COEF * tau, P - 2, P) % P
    y3 = (delta + A_COEF * beta - gamma) * pow(1 - D_COEF * tau, P - 2, P) % P
    return (x3, y3)


def mul(Pt: Point, k: int) -> Point:
    acc, cur = IDENTITY, Pt
    k = int(k)
    while k:
        if k & 1:
            acc = add(acc, cur)
        cur = add(cur, cur)
        k >>= 1
    return acc


def in_subgroup(Pt: Point) -> bool:
    return on_curve(Pt) and mul(Pt, L_ORDER) == IDENTITY


def validate_public_key(A: Point) -> None:
    """Checks the verifier performs when a monitor key is registered."""
    if not in_subgroup(A) or A == IDENTITY:
        raise ValueError("public key must be a non-identity point of the prime-order subgroup")


def keygen(seed: bytes) -> tuple[int, Point]:
    """Deterministic key pair from a seed: secret scalar a in [1, L), A = a*Base8."""
    a = int.from_bytes(hashlib.sha512(b"zkcontract-key" + seed).digest(), "little") % L_ORDER
    a = a or 1
    return a, mul(BASE8, a)


def sign(a: int, M: int) -> tuple[Point, int]:
    """EdDSA-Poseidon signature on field element M with deterministic nonce."""
    A = mul(BASE8, a)
    nonce_key = hashlib.sha512(b"zkcontract-nonce" + a.to_bytes(32, "little")).digest()
    r = int.from_bytes(hashlib.sha512(nonce_key + (M % P).to_bytes(32, "little")).digest(),
                       "little") % L_ORDER
    R8 = mul(BASE8, r)
    h = hash_native([R8[0], R8[1], A[0], A[1], M % P])
    S = (r + 8 * h * a) % L_ORDER
    return R8, S


def verify(A: Point, M: int, sig: tuple[Point, int]) -> bool:
    R8, S = sig
    if not (on_curve(R8) and on_curve(A)) or not (0 <= S < L_ORDER):
        return False
    h = hash_native([R8[0], R8[1], A[0], A[1], M % P])
    return mul(BASE8, S) == add(R8, mul(A, 8 * h))


# ============================================================= circuit
CPoint = tuple[LC, LC]


def c_const(b: Builder, Pt: Point) -> CPoint:
    return (b.const(Pt[0]), b.const(Pt[1]))


def c_add(b: Builder, P1: CPoint, P2: CPoint, rule: str) -> CPoint:
    """Complete twisted-Edwards addition (6 constraints; fewer with constants)."""
    x1, y1 = P1
    x2, y2 = P2
    beta = b.mul(x1, y2, rule)
    gamma = b.mul(y1, x2, rule)
    delta = b.mul(y1 - x1 * A_COEF, x2 + y2, rule)
    tau = b.mul(beta, gamma, rule)
    x3 = b.div(beta + gamma, b.one + tau * D_COEF, rule)
    y3 = b.div(delta + beta * A_COEF - gamma, b.one - tau * D_COEF, rule)
    return (x3, y3)


def c_on_curve_if(b: Builder, enable: LC, Pt: CPoint, rule: str) -> None:
    x, y = Pt
    x2 = b.mul(x, x, rule)
    y2 = b.mul(y, y, rule)
    x2y2 = b.mul(x2, y2, rule)
    b.assert_zero_if(enable, x2 * A_COEF + y2 - 1 - x2y2 * D_COEF, rule)


def c_select_identity(b: Builder, bit: LC, Pt: CPoint, rule: str) -> CPoint:
    """bit ? Pt : (0, 1)."""
    x, y = Pt
    return (b.mul(bit, x, rule), b.mul(bit, y - 1, rule) + 1)


def c_mul_fixed(b: Builder, bits: Sequence[LC], base: Point, rule: str) -> CPoint:
    """sum_i bits_i * 2^i * base for a constant base (6 constraints per bit after the first)."""
    acc: CPoint | None = None
    cur = base
    for bit in bits:
        sel = c_select_identity(b, bit, c_const(b, cur), rule)  # linear: free
        acc = sel if acc is None else c_add(b, acc, sel, rule)
        cur = add(cur, cur)
    assert acc is not None
    return acc


def c_mul_var(b: Builder, bits: Sequence[LC], Pt: CPoint, rule: str) -> CPoint:
    """sum_i bits_i * 2^i * Pt for a variable point (select 2 + add 6 + double 6 per bit)."""
    acc: CPoint | None = None
    cur = Pt
    for i, bit in enumerate(bits):
        sel = c_select_identity(b, bit, cur, rule)
        acc = sel if acc is None else c_add(b, acc, sel, rule)
        if i + 1 < len(bits):
            cur = c_add(b, cur, cur, rule)
    assert acc is not None
    return acc


def c_verify(b: Builder, A: CPoint, R8: CPoint, S: LC, M: LC, enable: LC,
             rule: str = "eddsa") -> None:
    """In-circuit EdDSA-Poseidon verification, enforced when enable = 1.

    When enable = 0 every constraint remains satisfiable by the dummy
    witness R8 = (0, 1), S = 0, so disabled slots cost the same but accept.
    The public key A must be validated by the verifier (validate_public_key).
    """
    c_on_curve_if(b, enable, R8, rule + ".oncurve")
    s_bits = b.to_bits(S, S_BITS, rule + ".s_range")           # S < 2^251
    s_too_big = b.bits_greater_than_const(s_bits, L_ORDER - 1, rule + ".s_range")
    b.assert_zero_if(enable, s_too_big, rule + ".s_range")      # S < L
    h = hash_circuit(b, [R8[0], R8[1], A[0], A[1], M], rule + ".hash")
    h_bits = b.to_bits_strict(h, rule + ".h_bits")              # canonical h < p
    A8 = A
    for _ in range(3):
        A8 = c_add(b, A8, A8, rule + ".cofactor")               # 8 * A
    right = c_add(b, R8, c_mul_var(b, h_bits, A8, rule + ".mul_var"), rule + ".mul_var")
    left = c_mul_fixed(b, s_bits, BASE8, rule + ".mul_fixed")
    b.assert_zero_if(enable, left[0] - right[0], rule + ".check")
    b.assert_zero_if(enable, left[1] - right[1], rule + ".check")
