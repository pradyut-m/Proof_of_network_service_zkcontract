"""Export to the iden3 binary formats (.r1cs v1 and .wtns v2).

These are the formats read by snarkjs (Groth16, PLONK, FFLONK), so a circuit
compiled here can be set up, proved and verified with snarkjs without circom.

Wire layout required by the format: [1, public outputs, public inputs,
private inputs, internal]. The compiler allocates wire 0 = 1, then public
inputs, then private inputs, then auxiliary wires, and this contract
compiler has no public outputs, so the layout already matches.
Field elements are written little-endian in normal (non-Montgomery) form.
"""
from __future__ import annotations

import struct
from typing import Sequence

from .builder import LC, Circuit

_N8 = 32  # bytes per field element for BN254


def _fe(x: int) -> bytes:
    return int(x).to_bytes(_N8, "little")


def _lc_bytes(lc: LC) -> bytes:
    items = sorted(lc.terms.items())
    out = [struct.pack("<I", len(items))]
    for w, c in items:
        out.append(struct.pack("<I", w))
        out.append(_fe(c))
    return b"".join(out)


def _section(kind: int, body: bytes) -> bytes:
    return struct.pack("<IQ", kind, len(body)) + body


def write_r1cs(circ: Circuit, path: str) -> None:
    if circ.p.bit_length() > 8 * _N8:
        raise ValueError("prime too large for 32-byte field elements")
    header = b"".join([
        struct.pack("<I", _N8),
        _fe(circ.p),
        struct.pack("<I", circ.n_wires),
        struct.pack("<I", 0),                       # public outputs
        struct.pack("<I", len(circ.public)),        # public inputs
        struct.pack("<I", circ.num_private_inputs), # private inputs
        struct.pack("<Q", circ.n_wires),            # labels
        struct.pack("<I", circ.num_constraints),
    ])
    cons = b"".join(_lc_bytes(k.a) + _lc_bytes(k.b) + _lc_bytes(k.c)
                    for k in circ.constraints)
    w2l = b"".join(struct.pack("<Q", i) for i in range(circ.n_wires))
    data = (b"r1cs" + struct.pack("<II", 1, 3)
            + _section(1, header) + _section(2, cons) + _section(3, w2l))
    with open(path, "wb") as fh:
        fh.write(data)


def write_wtns(circ: Circuit, z: Sequence[int], path: str) -> None:
    if len(z) != circ.n_wires:
        raise ValueError("witness length does not match the circuit")
    header = struct.pack("<I", _N8) + _fe(circ.p) + struct.pack("<I", len(z))
    body = b"".join(_fe(v % circ.p) for v in z)
    data = (b"wtns" + struct.pack("<II", 2, 2)
            + _section(1, header) + _section(2, body))
    with open(path, "wb") as fh:
        fh.write(data)
