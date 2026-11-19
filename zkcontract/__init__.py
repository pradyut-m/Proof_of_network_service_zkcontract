"""zkcontract: exact compiler from bounded network-service contracts to R1CS.

Implements Section V of "Proving Network-Service Contracts in Zero Knowledge".
"""
from .compiler import (BN254_R, Circuit, InadmissibleInput, compile_program,
                       predicted_constraints)
from .lang import (AND, COUNT, FORALL, IMPLIES, NOT, SUM, TRUE, Atom, Formula,
                   Input, Term, inp)
from .semantics import NotWellRanged, evaluate, intervals

__all__ = [
    "BN254_R", "Circuit", "InadmissibleInput", "compile_program",
    "predicted_constraints", "AND", "COUNT", "FORALL", "IMPLIES", "NOT", "SUM",
    "TRUE", "Atom", "Formula", "Input", "Term", "inp", "NotWellRanged",
    "evaluate", "intervals",
]
