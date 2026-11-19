"""Batcher sorting-network baseline (Table I) against the counting encoding."""
from __future__ import annotations

import itertools
import random

import pytest

from zkcontract import compile_program
from zkcontract.baseline import (batcher_pairs, comparator_count,
                                 percentile_sorting,
                                 predicted_sorting_constraints, sort_native)
from zkcontract.contracts import percentile


@pytest.mark.parametrize("m", range(1, 11))
def test_comparator_count_matches_closed_form(m):
    n = 1 << m
    assert len(batcher_pairs(n)) == comparator_count(n)


@pytest.mark.parametrize("n", [2, 4, 8, 16])
def test_zero_one_principle(n):
    """A comparator network sorts every input iff it sorts every 0/1 input."""
    for bits in itertools.product((0, 1), repeat=n):
        assert sort_native(bits) == sorted(bits)


@pytest.mark.parametrize("N,B", [(4, 8), (16, 10), (64, 32)])
def test_size_matches_formula(N, B):
    assert percentile_sorting(N, B, 100).num_constraints == predicted_sorting_constraints(N, B)


def test_table_I_sorting_entry_N_1024():
    assert percentile_sorting(1024, 32).num_constraints == 876_032


def test_sorted_wires_and_agreement_with_counting():
    rng = random.Random(21)
    N, B = 16, 10
    for L, (a, b) in [(300, (19, 20)), (500, (3, 4)), (100, (1, 2))]:
        sorter = percentile_sorting(N, B, L, a, b)
        counter = compile_program(percentile(N, B, L, a, b).formula)
        k = sorter.meta["k"]
        for _ in range(60):
            lat = [rng.randrange(1 << B) for _ in range(N)]
            env_s = {f"l{i}": x for i, x in enumerate(lat)}
            z = sorter.witness(env_s)
            assert [f.evaluate(z) for f in sorter.meta["sorted_forms"]] == sorted(lat)
            expected = sorted(lat)[k - 1] <= L
            env_c = {}
            for i, x in enumerate(lat):
                env_c[f"v{i}"], env_c[f"l{i}"] = 1, x
            assert sorter.accepts(env_s) == expected == counter.accepts(env_c)
