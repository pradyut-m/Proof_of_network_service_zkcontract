"""A general R1CS builder over F_p, shared by the contract compiler and the
cryptographic gadgets (Poseidon, Baby Jubjub, EdDSA).

Wires are allocated in a provisional order while gadgets are built. When
`finish()` is called they are renumbered into the layout required by the
iden3 .r1cs format: [1, public inputs, private inputs, auxiliary wires].
The witness generator evaluates hints in provisional order and permutes the
result, so gadgets never need to know final indices.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Sequence

#: Scalar field of BN254 (alt_bn128), used by Groth16/PLONK in snarkjs/gnark.
BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617


# ------------------------------------------------------- linear forms
class LC:
    """Affine form sum_i c_i z_i over F_p, stored sparsely (wire -> coeff)."""

    __slots__ = ("p", "terms")

    def __init__(self, p: int, terms: Mapping[int, int] | None = None):
        self.p = p
        self.terms: dict[int, int] = {}
        if terms:
            for w, c in terms.items():
                c %= p
                if c:
                    self.terms[w] = c

    @classmethod
    def const(cls, p: int, c: int) -> "LC":
        return cls(p, {0: c})

    @classmethod
    def wire(cls, p: int, w: int) -> "LC":
        return cls(p, {w: 1})

    @classmethod
    def sum_of(cls, p: int, forms: "Iterable[tuple[LC, int]]") -> "LC":
        """sum_i k_i * f_i in time linear in the total number of terms."""
        acc: dict[int, int] = {}
        for f, k in forms:
            for w, c in f.terms.items():
                acc[w] = acc.get(w, 0) + c * k
        return cls(p, acc)

    def __add__(self, other: "LC | int") -> "LC":
        if isinstance(other, int):
            other = LC.const(self.p, other)
        out = dict(self.terms)
        for w, c in other.terms.items():
            out[w] = (out.get(w, 0) + c) % self.p
        return LC(self.p, out)

    __radd__ = __add__

    def __sub__(self, other: "LC | int") -> "LC":
        if isinstance(other, int):
            other = LC.const(self.p, other)
        return self + other.scale(-1)

    def __rsub__(self, other: int) -> "LC":
        return LC.const(self.p, other) - self

    def scale(self, k: int) -> "LC":
        return LC(self.p, {w: c * k for w, c in self.terms.items()})

    def __mul__(self, k: int) -> "LC":
        if not isinstance(k, int):
            raise TypeError("LC * LC needs a constraint: use Builder.mul")
        return self.scale(k)

    __rmul__ = __mul__

    def evaluate(self, z: Sequence[int]) -> int:
        return sum(c * z[w] for w, c in self.terms.items()) % self.p

    def is_const(self) -> bool:
        return all(w == 0 for w in self.terms)

    def const_value(self) -> int:
        return self.terms.get(0, 0)

    def remap(self, perm: Sequence[int]) -> "LC":
        out = LC(self.p)
        out.terms = {perm[w]: c for w, c in self.terms.items()}
        return out

    def __repr__(self) -> str:
        return " + ".join(f"{c}*z{w}" for w, c in sorted(self.terms.items())) or "0"


@dataclass
class Constraint:
    a: LC
    b: LC
    c: LC
    rule: str


@dataclass
class Hint:
    """How the witness generator computes an auxiliary wire (provisional index).

    kind 'bit' : bit j of the canonical representative of lc
    kind 'prod': lc1 * lc2
    kind 'fn'  : fn(z) for an arbitrary Python function of the partial witness
    """

    wire: int
    kind: str
    args: tuple


class InadmissibleInput(ValueError):
    """Input value outside its declared range (no witness exists)."""


@dataclass
class Circuit:
    p: int
    n_wires: int
    constraints: list[Constraint]
    hints: list[Hint]                    # provisional indices
    inputs: dict[str, tuple[int, int | None]]  # name -> (final wire, width)
    public: list[str]                    # public input names, in wire order
    root: LC | None
    stats: Counter = field(default_factory=Counter)
    term_forms: dict = field(default_factory=dict, repr=False)
    formula_forms: dict = field(default_factory=dict, repr=False)
    perm: list[int] = field(default_factory=list, repr=False)       # prov -> final
    input_prov: dict = field(default_factory=dict, repr=False)      # name -> prov wire
    meta: dict = field(default_factory=dict, repr=False)

    @property
    def num_constraints(self) -> int:
        return len(self.constraints)

    @property
    def num_private_inputs(self) -> int:
        return len(self.inputs) - len(self.public)

    def witness(self, env: Mapping[str, int]) -> list[int]:
        """Assignment of all wires (final order) computed from the inputs."""
        p = self.p
        zp = [0] * self.n_wires
        zp[0] = 1
        for name, (_, width) in self.inputs.items():
            v = env[name]
            if width is None:
                if not (0 <= v < p):
                    raise InadmissibleInput(f"{name}={v} is not a field element")
            elif not (0 <= v < (1 << width)):
                raise InadmissibleInput(f"{name}={v} outside [0, 2^{width})")
            zp[self.input_prov[name]] = v
        for h in self.hints:
            if h.kind == "bit":
                lc, j = h.args
                zp[h.wire] = (lc.evaluate(zp) >> j) & 1
            elif h.kind == "prod":
                lc1, lc2 = h.args
                zp[h.wire] = lc1.evaluate(zp) * lc2.evaluate(zp) % p
            elif h.kind == "fn":
                zp[h.wire] = h.args[0](zp) % p
            else:  # pragma: no cover
                raise ValueError(h.kind)
        z = [0] * self.n_wires
        for i, v in enumerate(zp):
            z[self.perm[i]] = v
        return z

    def first_violation(self, z: Sequence[int]) -> int | None:
        p = self.p
        for i, k in enumerate(self.constraints):
            if k.a.evaluate(z) * k.b.evaluate(z) % p != k.c.evaluate(z):
                return i
        return None

    def is_satisfied(self, z: Sequence[int]) -> bool:
        return self.first_violation(z) is None

    def accepts(self, env: Mapping[str, int]) -> bool:
        """Decide satisfiability via the canonical witness.

        For contract circuits Theorem 5(b) makes the witness unique, so this
        is exact. For circuits with free witness components (e.g. disabled
        signature slots) the canonical witness uses the documented dummies.
        """
        try:
            z = self.witness(env)
        except InadmissibleInput:
            return False
        return self.is_satisfied(z)

    def stats_by_prefix(self) -> Counter:
        out: Counter = Counter()
        for rule, n in self.stats.items():
            out[rule.split(".")[0]] += n
        return out


# ------------------------------------------------------------- builder
class Builder:
    def __init__(self, p: int = BN254_R):
        self.p = p
        self.n = 1                       # provisional wire 0 = constant 1
        self.kind: list[str] = ["one"]
        self.constraints: list[Constraint] = []
        self.hints: list[Hint] = []
        self.stats: Counter = Counter()
        self.inputs: dict[str, tuple[int, int | None, bool]] = {}
        self.meta: dict = {}

    # ----------------------------------------------------- basic objects
    @property
    def one(self) -> LC:
        return LC.const(self.p, 1)

    @property
    def zero(self) -> LC:
        return LC(self.p)

    def const(self, c: int) -> LC:
        return LC.const(self.p, c)

    def _new(self, kind: str) -> int:
        self.n += 1
        self.kind.append(kind)
        return self.n - 1

    def aux(self) -> int:
        return self._new("aux")

    def emit(self, a: LC, b: LC, c: LC, rule: str) -> None:
        self.constraints.append(Constraint(a, b, c, rule))
        self.stats[rule] += 1

    # ------------------------------------------------------------- inputs
    def input(self, name: str, width: int | None = None, public: bool = False,
              rule: str = "input") -> LC:
        """Declare an input. width=None: unrestricted field element (no constraints).

        width=1: one booleanity constraint; width>1: width bits + recomposition.
        """
        if name in self.inputs:
            raise ValueError(f"duplicate input {name!r}")
        w = self._new("pub" if public else "prv")
        self.inputs[name] = (w, width, public)
        x = LC.wire(self.p, w)
        if width is not None:
            if width < 1 or (1 << width) > self.p:
                raise ValueError(f"input width {width} not representable")
            if width == 1:
                self.assert_boolean(x, rule)
            else:
                self.to_bits(x, width, rule)
        return x

    # ---------------------------------------------------------- primitives
    def hint_fn(self, fn: Callable[[Sequence[int]], int]) -> int:
        w = self.aux()
        self.hints.append(Hint(w, "fn", (fn,)))
        return w

    def mul(self, a: LC, b: LC, rule: str) -> LC:
        """Fresh wire w = a * b (1 constraint); constants are folded for free."""
        if a.is_const():
            return b.scale(a.const_value())
        if b.is_const():
            return a.scale(b.const_value())
        w = self.aux()
        self.hints.append(Hint(w, "prod", (a, b)))
        self.emit(a, b, LC.wire(self.p, w), rule)
        return LC.wire(self.p, w)

    def mul_raw(self, a: LC, b: LC, rule: str) -> LC:
        """Fresh wire w = a * b, always 1 constraint (exact rule accounting)."""
        w = self.aux()
        self.hints.append(Hint(w, "prod", (a, b)))
        self.emit(a, b, LC.wire(self.p, w), rule)
        return LC.wire(self.p, w)

    def assert_boolean(self, x: LC, rule: str) -> None:
        self.emit(x, x - self.one, self.zero, rule)  # x (x - 1) = 0

    def assert_zero(self, x: LC, rule: str) -> None:
        self.emit(x, self.one, self.zero, rule)

    def assert_equal(self, a: LC, b: LC, rule: str) -> None:
        self.assert_zero(a - b, rule)

    def assert_zero_if(self, enable: LC, x: LC, rule: str) -> None:
        """enable * x = 0 (1 constraint); enable is a Boolean form."""
        if enable.is_const():
            if enable.const_value() % self.p:
                self.assert_zero(x, rule)
            return
        self.emit(enable, x, self.zero, rule)

    def to_bits(self, x: LC, n: int, rule: str) -> list[LC]:
        """Bits b_0..b_{n-1} with sum 2^j b_j = x (n booleanity + 1 recomposition).

        Satisfiable iff x is the image of an integer in [0, 2^n) (needs 2^n <= p);
        then the bits are unique (Lemma 1).
        """
        if (1 << n) > self.p:
            raise ValueError("2^n > p: decomposition would not be unique; "
                             "use to_bits_strict")
        bits = []
        for j in range(n):
            w = self.aux()
            self.hints.append(Hint(w, "bit", (x, j)))
            b = LC.wire(self.p, w)
            self.assert_boolean(b, rule)
            bits.append(b)
        self.emit(LC.sum_of(self.p, ((b, 1 << j) for j, b in enumerate(bits))),
                  self.one, x, rule)
        return bits

    def to_bits_strict(self, x: LC, rule: str) -> list[LC]:
        """Canonical decomposition into ceil(log2 p) bits with value < p.

        Plain decomposition into bitlen(p) bits is not unique (x and x + p may
        both fit); the extra check sum 2^j b_j <= p - 1 removes the alias.
        """
        n = self.p.bit_length()
        bits = []
        for j in range(n):
            w = self.aux()
            self.hints.append(Hint(w, "bit", (x, j)))
            b = LC.wire(self.p, w)
            self.assert_boolean(b, rule)
            bits.append(b)
        self.emit(LC.sum_of(self.p, ((b, 1 << j) for j, b in enumerate(bits))),
                  self.one, x, rule)
        gt = self.bits_greater_than_const(bits, self.p - 1, rule)
        self.assert_zero(gt, rule)
        return bits

    def bits_greater_than_const(self, bits: Sequence[LC], c: int, rule: str) -> LC:
        """Boolean form [sum 2^j b_j > c] for Boolean wires b (1 constraint per bit).

        Scans from the most significant bit keeping eq = [prefix equal] and
        gt = [prefix greater]: for c_i = 0, w = eq*b_i, gt += w, eq -= w;
        for c_i = 1, eq = eq*b_i.
        """
        if c >= (1 << len(bits)):
            return self.zero
        eq: LC = self.one
        gt: LC = self.zero
        for i in reversed(range(len(bits))):
            if (c >> i) & 1:
                eq = self.mul(eq, bits[i], rule)
            else:
                w = self.mul(eq, bits[i], rule)
                gt = gt + w
                eq = eq - w
        return gt

    def select(self, bit: LC, if_one: LC, if_zero: LC, rule: str) -> LC:
        """bit ? if_one : if_zero  (1 constraint unless both are constants)."""
        return self.mul(bit, if_one - if_zero, rule) + if_zero

    def inverse_hint(self, x: LC) -> LC:
        p = self.p
        w = self.hint_fn(lambda z, x=x: pow(x.evaluate(z), p - 2, p))
        return LC.wire(p, w)

    def div(self, num: LC, den: LC, rule: str) -> LC:
        """q with q * den = num (1 constraint). Requires den != 0 for completeness."""
        p = self.p
        w = self.hint_fn(lambda z, n=num, d=den:
                         n.evaluate(z) * pow(d.evaluate(z), p - 2, p) % p)
        q = LC.wire(p, w)
        self.emit(q, den, num, rule)
        return q

    # -------------------------------------------------------------- finish
    def finish(self, root: LC | None = None, term_forms: dict | None = None,
               formula_forms: dict | None = None) -> Circuit:
        order = ([0] + [w for w in range(1, self.n) if self.kind[w] == "pub"]
                 + [w for w in range(1, self.n) if self.kind[w] == "prv"]
                 + [w for w in range(1, self.n) if self.kind[w] == "aux"])
        perm = [0] * self.n
        for new, old in enumerate(order):
            perm[old] = new
        cons = [Constraint(k.a.remap(perm), k.b.remap(perm), k.c.remap(perm), k.rule)
                for k in self.constraints]
        pubs = sorted((n for n, (w, _, pub) in self.inputs.items() if pub),
                      key=lambda n: perm[self.inputs[n][0]])
        inputs = {n: (perm[w], width) for n, (w, width, _) in
                  sorted(self.inputs.items(), key=lambda kv: perm[kv[1][0]])}
        return Circuit(
            p=self.p, n_wires=self.n, constraints=cons, hints=self.hints,
            inputs=inputs, public=pubs,
            root=root.remap(perm) if root is not None else None,
            stats=self.stats,
            term_forms={k: v.remap(perm) for k, v in (term_forms or {}).items()},
            formula_forms={k: v.remap(perm) for k, v in (formula_forms or {}).items()},
            perm=perm, input_prov={n: w for n, (w, _, _) in self.inputs.items()},
            meta=self.meta)
