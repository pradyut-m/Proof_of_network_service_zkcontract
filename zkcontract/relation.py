"""The proven relation R_C of eq. (15).

    x = (stmt, ctx, {pk_j}_{j<k}, t)          public: ctx, pk_j
    w = (m, S, {sigma_j}_{j in S}, Z)          private

    R_C(x, w) = 1  iff  S subset [k], |S| >= t,
                        for all j in S: Vrfy(pk_j, (ctx, m), sigma_j) = 1,
                        Q_phi(m, Z) = 1.

Encoding used here:

* the evidence m (the contract's inputs, already range-checked) is packed
  into field elements and hashed with a fixed-length Poseidon chain: h_m;
* the signed message is M = Poseidon(ctx, h_m), so each monitor signature
  binds both the context and the evidence;
* monitor j's slot has a selection bit e_j (omitted when t = k) and a
  signature (R8_j, S_j) verified in-circuit by EdDSA-Poseidon whenever
  e_j = 1; sum_j e_j >= t is enforced by a bit decomposition;
* the contract circuit Q_phi is compiled by the Section V rules.

The verifier computes ctx = H(stmt) off-circuit (statement_ctx) and checks
the monitor keys with babyjub.validate_public_key.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

from . import babyjub
from .builder import BN254_R, Builder, Circuit
from .compiler import compile_formula, declare_inputs, predicted_constraints
from .contracts import Program
from .poseidon import (hash_circuit, hash_many_circuit, hash_many_native,
                       hash_native, pack_circuit, pack_native)


@dataclass
class Relation:
    circuit: Circuit
    program: Program
    k: int
    t: int
    breakdown: dict[str, int]

    # -------------------------------------------------- native helpers
    def evidence_vector(self, env: Mapping[str, int]) -> list[int]:
        return [env[x.name] for x in self.program.inputs]

    def evidence_digest(self, env: Mapping[str, int]) -> int:
        widths = [x.width for x in self.program.inputs]
        return hash_many_native(pack_native(self.evidence_vector(env), widths))

    def message(self, ctx: int, env: Mapping[str, int]) -> int:
        """The field element each monitor signs: Poseidon(ctx, h_m)."""
        return hash_native([ctx, self.evidence_digest(env)])

    def full_env(self, env: Mapping[str, int], ctx: int,
                 pks: Sequence[babyjub.Point],
                 sigs: Mapping[int, tuple[babyjub.Point, int]]) -> dict[str, int]:
        """Assemble all circuit inputs; slots without a signature get the dummy."""
        if len(pks) != self.k:
            raise ValueError(f"expected {self.k} public keys")
        out = {x.name: env[x.name] for x in self.program.inputs}
        out["ctx"] = ctx % BN254_R
        for j, A in enumerate(pks):
            out[f"pk{j}_x"], out[f"pk{j}_y"] = A
            if j in sigs:
                (rx, ry), s = sigs[j]
                sel = 1
            else:
                (rx, ry), s, sel = babyjub.IDENTITY, 0, 0
            out[f"R8x{j}"], out[f"R8y{j}"], out[f"S{j}"] = rx, ry, s
            if self.t < self.k:
                out[f"e{j}"] = sel
            elif sel == 0:
                raise ValueError("t = k: every monitor must sign")
        return out


def statement_ctx(fields: Sequence[int]) -> int:
    """ctx = H(stmt) for a statement encoded as a sequence of field elements."""
    return hash_many_native([f % BN254_R for f in fields])


def build_relation(program: Program, k: int = 1, t: int = 1,
                   public: Sequence[str] = ()) -> Relation:
    """Compile R_C for a contract program with t-of-k monitor signatures."""
    if not (1 <= t <= k):
        raise ValueError("need 1 <= t <= k")
    b = Builder(BN254_R)
    ctx = b.input("ctx", None, public=True)
    pks = [(b.input(f"pk{j}_x", None, public=True), b.input(f"pk{j}_y", None, public=True))
           for j in range(k)]

    # Contract circuit Q_phi on the evidence (Section V).
    start = len(b.constraints)
    input_lc = declare_inputs(b, program.formula, public)
    root, _, _ = compile_formula(b, program.formula, input_lc)
    b.emit(root, b.one, b.one, "root")
    n_contract = len(b.constraints) - start

    # Evidence digest and signed message.
    start = len(b.constraints)
    widths = [x.width for x in program.inputs]
    values = [input_lc[id(x)] for x in program.inputs]
    h_m = hash_many_circuit(b, pack_circuit(b, values, widths), rule="evhash")
    n_evhash = len(b.constraints) - start
    start = len(b.constraints)
    msg = hash_circuit(b, [ctx, h_m], rule="msghash")
    n_msghash = len(b.constraints) - start

    # Monitor signatures.
    start = len(b.constraints)
    sels = []
    for j in range(k):
        e = b.input(f"e{j}", 1, rule="threshold") if t < k else b.one
        sels.append(e)
        R8 = (b.input(f"R8x{j}"), b.input(f"R8y{j}"))
        S = b.input(f"S{j}")
        babyjub.c_verify(b, pks[j], R8, S, msg, e, rule=f"sig{j}")
    n_sigs = len(b.constraints) - start

    start = len(b.constraints)
    if t < k:
        # sum e_j - t in [0, 2^K) with 2^K > k - t; negative values wrap and fail.
        K = max(1, (k - t).bit_length())
        total = sum(sels[1:], sels[0]) - t
        b.to_bits(total, K, "threshold")
    n_threshold = len(b.constraints) - start + (k if t < k else 0)
    n_sigs -= k if t < k else 0  # selection-bit booleanity counted under threshold

    circ = b.finish()
    assert n_contract == predicted_constraints(program.formula)
    breakdown = {"contract": n_contract, "evidence_hash": n_evhash,
                 "message_hash": n_msghash, "signatures": n_sigs,
                 "threshold": n_threshold, "total": circ.num_constraints}
    assert sum(v for kk, v in breakdown.items() if kk != "total") == circ.num_constraints
    return Relation(circ, program, k, t, breakdown)
