"""The compiler Comp_p : L -> R1CS over F_p (Section V-B).

Each rule below is the corresponding bullet of Section V-B:

  * Inputs       : B_j booleanity constraints + 1 recomposition (1 if B_j = 1)
  * Linear terms : affine forms, no constraints
  * Products     : fresh wire w = L_{t1} * L_{t2}                 (1)
  * Comparison   : bits z_0..z_K, booleanity, sum 2^j z_j = L_{t2}-L_{t1}+2^K,
                   output beta = z_K                               (K+2)
  * Connectives  : not -> 1-beta; and -> w = b1*b2 (1);
                   implies -> w = b1*b2, beta = 1-b1+w (1);
                   forall_{i<n} -> product chain (max(n-1,0))
  * Root         : beta * 1 = 1                                    (1)

An R1CS constraint is <a,z> * <b,z> = <c,z> with z = (1, inputs, aux).
Wire 0 is the constant 1. The same rules are available as `compile_formula`
for embedding a contract into a larger circuit (the relation R_C).
"""
from __future__ import annotations

from typing import Iterable, Mapping

from .builder import (BN254_R, LC, Builder, Circuit, Constraint, Hint,  # noqa: F401
                      InadmissibleInput)
from .lang import (Add, And, Atom, Const, Count, Forall, Formula, Implies,
                   Input, Le, Mul, Not, Scale, Sum, Top, inputs_of, postorder)
from .semantics import check_well_ranged, comparison_width, intervals


def compile_formula(b: Builder, phi: Formula, input_lc: Mapping[int, LC]
                    ) -> tuple[LC, dict, dict]:
    """Emit the constraints of phi into `b`; return (beta_phi, L, beta).

    `input_lc` maps id(Input) -> LC of an already declared, range-checked
    input wire. The root constraint is NOT emitted here.
    """
    check_well_ranged(phi, b.p)
    iv = intervals(phi)
    p = b.p
    one = b.one
    L: dict[int, LC] = {}     # term node -> affine form
    beta: dict[int, LC] = {}  # formula node -> affine form in {0,1}

    for node in postorder(phi):
        k = id(node)
        if isinstance(node, Const):
            L[k] = LC.const(p, node.value)
        elif isinstance(node, Input):
            L[k] = input_lc[k]
        elif isinstance(node, Add):
            L[k] = L[id(node.a)] + L[id(node.b)]
        elif isinstance(node, Scale):
            L[k] = L[id(node.t)].scale(node.c)
        elif isinstance(node, Sum):
            L[k] = LC.sum_of(p, ((L[id(t)], 1) for t in node.terms))
        elif isinstance(node, Count):
            L[k] = LC.sum_of(p, ((beta[id(f)], 1) for f in node.formulas))
        elif isinstance(node, Mul):
            L[k] = b.mul_raw(L[id(node.a)], L[id(node.b)], "product")
        elif isinstance(node, Top):
            beta[k] = one
        elif isinstance(node, Atom):
            beta[k] = input_lc[id(node.x)]
        elif isinstance(node, Le):
            lo1, hi1 = iv[id(node.a)]
            lo2, hi2 = iv[id(node.b)]
            K = comparison_width(lo1, hi1, lo2, hi2)
            rhs = L[id(node.b)] - L[id(node.a)] + LC.const(p, 1 << K)
            bits = b.to_bits(rhs, K + 1, "comparison")
            beta[k] = bits[K]
        elif isinstance(node, Not):
            beta[k] = one - beta[id(node.f)]
        elif isinstance(node, And):
            beta[k] = b.mul_raw(beta[id(node.a)], beta[id(node.b)], "and")
        elif isinstance(node, Implies):
            ba, bb = beta[id(node.a)], beta[id(node.b)]
            w = b.mul_raw(ba, bb, "implies")
            beta[k] = one - ba + w
        elif isinstance(node, Forall):
            fs = node.formulas
            if not fs:
                beta[k] = one
            else:
                cur = beta[id(fs[0])]
                for f in fs[1:]:
                    cur = b.mul_raw(cur, beta[id(f)], "forall")
                beta[k] = cur
        else:  # pragma: no cover
            raise TypeError(type(node).__name__)
    return beta[id(phi)], L, beta


def declare_inputs(b: Builder, phi: Formula, public: Iterable[str] = (),
                   prefix: str = "") -> dict[int, LC]:
    """Declare (and range-check) every input of phi; return id(Input) -> LC."""
    ins = inputs_of(phi)
    public = set(public)
    names = {x.name for x in ins}
    for n in public:
        if n not in names:
            raise ValueError(f"public input {n!r} does not occur in the program")
    return {id(x): b.input(prefix + x.name, x.width, x.name in public)
            for x in ins}


def compile_program(phi: Formula, p: int = BN254_R,
                    public: Iterable[str] = ()) -> Circuit:
    """Comp_p(phi). Raises NotWellRanged if Definition 7 fails."""
    if not isinstance(phi, Formula):
        raise TypeError("a program is a formula")
    check_well_ranged(phi, p)
    b = Builder(p)
    input_lc = declare_inputs(b, phi, public)
    root, L, beta = compile_formula(b, phi, input_lc)
    b.emit(root, b.one, b.one, "root")  # beta_phi * 1 = 1
    return b.finish(root=root, term_forms=L, formula_forms=beta)


# --------------------------------------------- Proposition 3 (independent)
def predicted_constraints(phi: Formula) -> int:
    """|Q_phi| from eq. (11), computed from the program alone.

    sum_j (B_j + [B_j > 1]) + n_x + sum_c (K_c + 2) + n_and + n_imp
      + sum_forall max(n-1, 0) + 1
    """
    iv = intervals(phi)
    total = 1  # root
    for node in postorder(phi):
        if isinstance(node, Input):
            total += node.width + (1 if node.width > 1 else 0)
        elif isinstance(node, Mul):
            total += 1
        elif isinstance(node, Le):
            lo1, hi1 = iv[id(node.a)]
            lo2, hi2 = iv[id(node.b)]
            total += comparison_width(lo1, hi1, lo2, hi2) + 2
        elif isinstance(node, (And, Implies)):
            total += 1
        elif isinstance(node, Forall):
            total += max(len(node.formulas) - 1, 0)
    return total
