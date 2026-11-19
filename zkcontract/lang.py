"""The bounded contract language L of Section V-A.

Grammar (paper, Section V-A):

    t   ::= c | x_j | t + t | c * t | t * t | sum_{i<n} t[i] | #_{i<n} phi[i]
    phi ::= TRUE | x_j (width 1) | t <= t | not phi | phi and phi
          | phi => phi | forall_{i<n} phi[i]

Index bounds n are compile-time constants, so bounded quantifiers are
represented by explicit Python lists (the unrolling is done by the caller).

Nodes are compared by identity: a node object that occurs several times
in a program is one node of the program DAG and is compiled once.
"""
from __future__ import annotations

from typing import Iterable, Sequence


# ---------------------------------------------------------------- terms
class Term:
    """Base class of integer-valued terms."""

    __slots__ = ()

    # Arithmetic builders. Multiplication by a constant is the affine
    # production c*t, not the product production t*t (which costs one
    # constraint), so it is normalised to Scale here.
    def __add__(self, other: "Term | int") -> "Term":
        return Add(self, as_term(other))

    def __radd__(self, other: "Term | int") -> "Term":
        return Add(as_term(other), self)

    def __sub__(self, other: "Term | int") -> "Term":
        return Add(self, Scale(-1, as_term(other)))

    def __rsub__(self, other: "Term | int") -> "Term":
        return Add(as_term(other), Scale(-1, self))

    def __neg__(self) -> "Term":
        return Scale(-1, self)

    def __mul__(self, other: "Term | int") -> "Term":
        other = as_term(other)
        if isinstance(other, Const):
            return Scale(other.value, self)
        if isinstance(self, Const):
            return Scale(self.value, other)
        return Mul(self, other)

    def __rmul__(self, other: "Term | int") -> "Term":
        return as_term(other).__mul__(self)

    # Comparison builders (t1 <= t2 is the only primitive comparison).
    def __le__(self, other: "Term | int") -> "Formula":  # type: ignore[override]
        return Le(self, as_term(other))

    def __ge__(self, other: "Term | int") -> "Formula":  # type: ignore[override]
        return Le(as_term(other), self)

    __hash__ = object.__hash__


class Const(Term):
    __slots__ = ("value",)

    def __init__(self, value: int):
        if not isinstance(value, int):
            raise TypeError("constants must be Python integers")
        self.value = value

    def __repr__(self) -> str:
        return f"{self.value}"


class Input(Term):
    """Evidence variable x_j of declared bit width B_j."""

    __slots__ = ("name", "width")

    def __init__(self, name: str, width: int):
        if width < 1:
            raise ValueError("input width must be >= 1")
        self.name = name
        self.width = width

    def __repr__(self) -> str:
        return self.name


class Add(Term):
    __slots__ = ("a", "b")

    def __init__(self, a: Term, b: Term):
        self.a, self.b = a, b

    def __repr__(self) -> str:
        return f"({self.a!r} + {self.b!r})"


class Scale(Term):
    __slots__ = ("c", "t")

    def __init__(self, c: int, t: Term):
        self.c, self.t = c, t

    def __repr__(self) -> str:
        return f"{self.c}*{self.t!r}"


class Mul(Term):
    __slots__ = ("a", "b")

    def __init__(self, a: Term, b: Term):
        self.a, self.b = a, b

    def __repr__(self) -> str:
        return f"({self.a!r} * {self.b!r})"


class Sum(Term):
    __slots__ = ("terms",)

    def __init__(self, terms: Sequence[Term]):
        self.terms = tuple(as_term(t) for t in terms)

    def __repr__(self) -> str:
        return f"sum[{len(self.terms)}]"


class Count(Term):
    __slots__ = ("formulas",)

    def __init__(self, formulas: Sequence["Formula"]):
        self.formulas = tuple(as_formula(f) for f in formulas)

    def __repr__(self) -> str:
        return f"count[{len(self.formulas)}]"


# ------------------------------------------------------------- formulas
class Formula:
    """Base class of Boolean formulas."""

    __slots__ = ()

    def __and__(self, other: "Formula") -> "Formula":
        return And(self, as_formula(other))

    def __rand__(self, other: "Formula") -> "Formula":
        return And(as_formula(other), self)

    def __invert__(self) -> "Formula":
        return Not(self)

    def implies(self, other: "Formula") -> "Formula":
        return Implies(self, as_formula(other))

    __hash__ = object.__hash__


class Top(Formula):
    __slots__ = ()

    def __repr__(self) -> str:
        return "TRUE"


TRUE = Top()


class Atom(Formula):
    """A width-1 input used as a formula."""

    __slots__ = ("x",)

    def __init__(self, x: Input):
        if not isinstance(x, Input) or x.width != 1:
            raise TypeError("only width-1 inputs can be used as formulas")
        self.x = x

    def __repr__(self) -> str:
        return f"[{self.x!r}]"


class Le(Formula):
    __slots__ = ("a", "b")

    def __init__(self, a: Term, b: Term):
        self.a, self.b = a, b

    def __repr__(self) -> str:
        return f"({self.a!r} <= {self.b!r})"


class Not(Formula):
    __slots__ = ("f",)

    def __init__(self, f: Formula):
        self.f = as_formula(f)

    def __repr__(self) -> str:
        return f"~{self.f!r}"


class And(Formula):
    __slots__ = ("a", "b")

    def __init__(self, a: Formula, b: Formula):
        self.a, self.b = as_formula(a), as_formula(b)

    def __repr__(self) -> str:
        return f"({self.a!r} & {self.b!r})"


class Implies(Formula):
    __slots__ = ("a", "b")

    def __init__(self, a: Formula, b: Formula):
        self.a, self.b = as_formula(a), as_formula(b)

    def __repr__(self) -> str:
        return f"({self.a!r} => {self.b!r})"


class Forall(Formula):
    __slots__ = ("formulas",)

    def __init__(self, formulas: Sequence[Formula]):
        self.formulas = tuple(as_formula(f) for f in formulas)

    def __repr__(self) -> str:
        return f"forall[{len(self.formulas)}]"


# --------------------------------------------------------------- helpers
def as_term(x: "Term | int") -> Term:
    if isinstance(x, Term):
        return x
    if isinstance(x, bool):
        raise TypeError("use formulas, not Python booleans, as terms")
    if isinstance(x, int):
        return Const(x)
    raise TypeError(f"cannot use {type(x).__name__} as a term")


def as_formula(f: "Formula | Input") -> Formula:
    if isinstance(f, Formula):
        return f
    if isinstance(f, Input):
        return Atom(f)
    raise TypeError(f"cannot use {type(f).__name__} as a formula")


def inp(name: str, width: int) -> Input:
    return Input(name, width)


def SUM(terms: Iterable[Term]) -> Term:
    return Sum(list(terms))


def COUNT(formulas: Iterable[Formula]) -> Term:
    return Count(list(formulas))


def FORALL(formulas: Iterable[Formula]) -> Formula:
    return Forall(list(formulas))


def IMPLIES(a: Formula, b: Formula) -> Formula:
    return Implies(as_formula(a), as_formula(b))


def NOT(f: Formula) -> Formula:
    return Not(as_formula(f))


def AND(*fs: Formula) -> Formula:
    if not fs:
        return TRUE
    out = as_formula(fs[0])
    for f in fs[1:]:
        out = And(out, as_formula(f))
    return out


# -------------------------------------------------------------- traversal
def children(node: "Term | Formula") -> tuple:
    if isinstance(node, (Const, Input, Top)):
        return ()
    if isinstance(node, (Add, Mul)):
        return (node.a, node.b)
    if isinstance(node, Scale):
        return (node.t,)
    if isinstance(node, Sum):
        return node.terms
    if isinstance(node, Count):
        return node.formulas
    if isinstance(node, Atom):
        return (node.x,)
    if isinstance(node, Le):
        return (node.a, node.b)
    if isinstance(node, Not):
        return (node.f,)
    if isinstance(node, (And, Implies)):
        return (node.a, node.b)
    if isinstance(node, Forall):
        return node.formulas
    raise TypeError(f"unknown node {type(node).__name__}")


def postorder(root: "Term | Formula") -> list:
    """Distinct nodes of the program DAG in post-order (children first)."""
    seen: set[int] = set()
    order: list = []
    stack: list = [(root, False)]
    while stack:
        node, expanded = stack.pop()
        if expanded:
            order.append(node)
            continue
        if id(node) in seen:
            continue
        seen.add(id(node))
        stack.append((node, True))
        for ch in reversed(children(node)):
            if id(ch) not in seen:
                stack.append((ch, False))
    return order


def inputs_of(root: "Term | Formula") -> list[Input]:
    """Distinct inputs in first-occurrence order; names must be unique."""
    out: list[Input] = []
    names: dict[str, Input] = {}
    for node in postorder(root):
        if isinstance(node, Input):
            if node.name in names and names[node.name] is not node:
                raise ValueError(f"two distinct inputs named {node.name!r}")
            if node.name not in names:
                names[node.name] = node
                out.append(node)
    return out
