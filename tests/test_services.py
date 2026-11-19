"""Trace-level tests of the three contracts.

The central property is evidence adequacy (Theorem 1): on admissible traces,
the trace-level satisfaction Sat_C(tau), computed directly from events,
equals the verdict of the compiled circuit on the measured evidence M_T(tau).
"""
from __future__ import annotations

import math
import random

import pytest

from zkcontract.services import (PROBE, RECV, SEND, AvailabilityService, Event,
                                 ForwardingService, LatencyService,
                                 NotAdmissible, availability_of,
                                 downtime_intervals, load_events_csv,
                                 packet_trace, probe_trace, save_events_csv)

# Example 1 of the paper.
EXAMPLE_1 = [Event(SEND, 1, 0), Event(SEND, 2, 5), Event(SEND, 3, 10),
             Event(RECV, 1, 12), Event(RECV, 2, 18), Event(SEND, 4, 20),
             Event(RECV, 3, 25)]


# ------------------------------------------------------------ forwarding
def test_example_1():
    svc = ForwardingService(B=16, N=100, rho=4, a=1, b=4)
    assert svc.counts(EXAMPLE_1) == (4, 3)
    assert svc.sat(EXAMPLE_1) and svc.accepts(EXAMPLE_1)          # theta = 1/4
    tight = ForwardingService(B=16, N=100, rho=4, a=1, b=10)       # theta = 1/10
    assert not tight.sat(EXAMPLE_1) and not tight.accepts(EXAMPLE_1)
    vacuous = ForwardingService(B=16, N=100, rho=3, a=1, b=10)     # A_C fails
    assert vacuous.sat(EXAMPLE_1) and vacuous.accepts(EXAMPLE_1)


def test_receive_count_alone_is_inadequate():
    """M_2(tau) = r(tau) is not adequate (text after Theorem 1)."""
    svc = ForwardingService(B=16, N=100, rho=4, a=1, b=10)
    t1 = EXAMPLE_1                                                  # (s, r) = (4, 3)
    t2 = [e for e in EXAMPLE_1 if e.id != 4]                        # (s, r) = (3, 3)
    assert svc.counts(t1)[1] == svc.counts(t2)[1] == 3
    assert svc.sat(t1) != svc.sat(t2)


def test_forwarding_adequacy_random():
    rng = random.Random(10)
    for _ in range(40):
        a = rng.randint(0, 20)
        svc = ForwardingService(B=16, N=2000, rho=rng.randint(0, 80), a=a,
                                b=rng.randint(max(a, 1), 25),
                                window=(rng.randint(0, 3000), rng.randint(3000, 9000)))
        for _ in range(25):
            tr = packet_trace(rng, rng.randint(0, 80), gap=rng.randint(1, 120),
                              loss=rng.choice([0, 0.05, 0.3, 0.8]),
                              delay=lambda r: r.randint(0, 400))
            assert svc.wf(tr)
            assert svc.sat(tr) == svc.accepts(tr)
            z = svc.witness(tr)
            assert svc.circuit.first_violation(z) in (None, len(svc.circuit.constraints) - 1)


@pytest.mark.parametrize("bad", [
    [Event(RECV, 1, 0)],                                    # receive without send
    [Event(SEND, 1, 0), Event(SEND, 1, 1)],                 # duplicate send
    [Event(SEND, 1, 0), Event(RECV, 1, 2), Event(RECV, 1, 3)],  # duplicate receive
    [Event(SEND, 1, 5), Event(SEND, 2, 4)],                 # time decreases
    [Event(SEND, 1, 1 << 16)],                              # field out of range
    [Event(PROBE, 0, 1, 1)],                                # wrong kind
])
def test_forwarding_rejects_malformed_traces(bad):
    svc = ForwardingService(B=16, N=100)
    assert not svc.wf(bad)
    assert not svc.sat(bad)
    with pytest.raises(NotAdmissible):
        svc.evidence(bad)


# ------------------------------------------------------------- latency
def test_latency_example_and_losses():
    # Ten packets with the delays of the proposal's example; 90th pct = 40.
    delays = [12, 13, 15, 40, 9, 11, 14, 60, 10, 12]
    tr = []
    for i, d in enumerate(delays):
        tr += [Event(SEND, i, 100 * i), Event(RECV, i, 100 * i + d)]
    tr.sort(key=lambda e: (e.t, e.kind != SEND))
    strict = LatencyService(B=16, N=100, slots=16, L=20, a=9, b=10)
    loose = LatencyService(B=16, N=100, slots=16, L=45, a=9, b=10)
    assert not strict.sat(tr) and not strict.accepts(tr)
    assert loose.sat(tr) and loose.accepts(tr)
    # Losing two packets pushes the 90th percentile to infinity.
    lossy = [e for e in tr if not (e.kind == RECV and e.id in (0, 1))]
    assert loose.delays(lossy).count(math.inf) == 2
    assert not loose.sat(lossy) and not loose.accepts(lossy)
    # No samples in the window: the guarantee requires n >= 1.
    empty = LatencyService(B=16, N=100, slots=16, L=45, a=9, b=10, window=(5000, 6000))
    assert not empty.sat(tr) and not empty.accepts(tr)


def test_latency_adequacy_random():
    rng = random.Random(11)
    for _ in range(30):
        a = rng.randint(1, 20)
        svc = LatencyService(B=16, N=400, slots=60, L=rng.randint(0, 600),
                             a=a, b=rng.randint(a, 20),
                             window=(rng.randint(0, 500), rng.randint(500, 9000)))
        built = 0
        while built < 20:
            tr = packet_trace(rng, rng.randint(0, 120), gap=rng.randint(10, 200),
                              loss=rng.choice([0, 0.02, 0.2]),
                              delay=lambda r: r.randint(0, 800))
            if not svc.wf(tr):          # more than `slots` packets in W
                continue
            assert svc.sat(tr) == svc.accepts(tr)
            built += 1


# --------------------------------------------------------- availability
def test_availability_adequacy_random():
    rng = random.Random(12)
    for _ in range(30):
        a = rng.randint(1, 20)
        k = rng.randint(1, 60)
        svc = AvailabilityService(B=32, k=k, a=a, b=rng.randint(a, 20),
                                  window=(0, 10**6))
        for _ in range(20):
            down = downtime_intervals(rng, svc.window, mean_up=rng.choice([1e3, 1e5]),
                                      mean_down=rng.choice([1e2, 1e4]))
            tr = probe_trace(rng, down, svc.window, k)
            assert svc.wf(tr)
            assert svc.sat(tr) == svc.accepts(tr)


def test_availability_rejects_incomplete_schedule():
    svc = AvailabilityService(k=3, window=(0, 100))
    tr = [Event(PROBE, 0, 1, 1), Event(PROBE, 1, 2, 1)]
    assert not svc.wf(tr) and not svc.sat(tr)


def test_probe_model_meets_theorem_3():
    """At the Table II upper bound (k=602, gamma=0.04, delta=1e-3, theta=0.95),
    the threshold rule errs with probability <= delta on both sides."""
    rng = random.Random(13)
    W = (0, 10**6)
    svc = AvailabilityService(k=602, a=19, b=20, window=W)
    trials = 3000
    for mu, should_accept in [(0.99, True), (0.91, False)]:
        down = [(0, round((1 - mu) * (W[1] - W[0])))]        # exactly mu up
        assert abs(availability_of(down, W) - mu) < 1e-9
        wrong = sum(svc.sat(probe_trace(rng, down, W, svc.k)) != should_accept
                    for _ in range(trials))
        # E[wrong] <= 3; P(wrong >= 13) < 1e-4 even at the bound.
        assert wrong <= 12, (mu, wrong)


# ---------------------------------------------------------------- CSV
def test_csv_roundtrip(tmp_path):
    path = tmp_path / "trace.csv"
    save_events_csv(EXAMPLE_1, str(path))
    assert load_events_csv(str(path)) == EXAMPLE_1
